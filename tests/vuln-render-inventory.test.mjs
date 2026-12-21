import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,readFileSync,writeFileSync,statSync,existsSync,symlinkSync,chmodSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {openStore} from '../vulnerability/store.mjs';
import {newKey} from '../vulnerability/access.mjs';
import {digest} from '../vulnerability/policy.mjs';
import {manageInventory} from '../vulnerability/tenants.mjs';
import {createVulnerabilityService} from '../vulnerability/service.mjs';
import {runInventory} from '../scripts/render-inventory.mjs';

const owner='render-owner';
const customer={action:'customer',id:'north',name:'架空の契約先',contracted:true,endsOn:'2099-04-01'};
const asset={action:'asset',id:'north',name:'広報',vendor:'fictional',product:'Sample CMS',version:'2.4',rightsVerified:true};
const add=['customer','north','架空の契約先','--contracted','2099-04-01'];
function setup(t){
  const directory=mkdtempSync(join(tmpdir(),'inventory-unit-'));
  let now='2099-03-01T00:00:00.000Z';
  const store=openStore(join(directory,'db'),{now:()=>now});
  t.after(()=>{store.close();rmSync(directory,{recursive:true,force:true});});
  const key=newKey(),ownerFile=join(directory,'render-admin.token');
  writeFileSync(ownerFile,key+'\n',{mode:0o600});
  const path=join(directory,'render-customers','north.token');
  const inputs=[];
  const fetchImpl=async(url,opts)=>{
    assert.equal(url,'https://site-signal-127.onrender.com/api/vulnerability/inventory');
    assert.equal(opts.method,'POST');assert.equal(opts.redirect,'error');assert.equal(opts.credentials,'omit');
    assert.equal(opts.headers.Authorization,'Bearer '+key);assert.ok(opts.signal instanceof AbortSignal);
    const data=JSON.parse(opts.body);inputs.push(data);
    try{return Response.json(manageInventory(store,data,owner));}
    catch(e){return Response.json({ok:false,error:{message:e.message}},{status:e.status||500});}
  };
  const cli=(args,request=fetchImpl)=>runInventory(args,{directory,fetchImpl:request});
  return {store,directory,key,ownerFile,path,inputs,cli,move:time=>{now=time;}};
}
test('Render inventory uses the authenticated actor, explicit contract and rights, with strict scoped fields',t=>{
  const {store}=setup(t);
  const create={...customer,tokenHash:digest(newKey())};
  const apply=input=>manageInventory(store,input,owner);
  for(const actor of [null,'','anonymous','customer/north'])
    assert.throws(()=>manageInventory(store,create,actor),{status:403});
  for(const input of [null,[],{}, {...create,action:'approve'},{...create,id:'../escape'},
    {...create,name:' '},{...create,actor:'another'},{...create,token:newKey()},{...create,tokenHash:newKey()},
    {...create,contracted:1},{...create,contracted:false},{...create,endsOn:'2099-02-29'},
    {...create,endsOn:'2099-03-01'},{...create,endsOn:'2099-04-01T00:00:00Z'}])
    assert.throws(()=>apply(input),{status:400});
  assert.throws(()=>apply(asset),{status:404});
  assert.deepEqual(apply(create),{ok:true,action:'customer',id:'north'});
  assert.equal(store.get('SELECT ends_at FROM customer').ends_at,'2099-03-31T15:00:00.000Z');
  for(const input of [create,{...create,id:'NORTH',tokenHash:digest(newKey())},{...create,id:'south'},
    {...customer,action:'renew',name:'他社'}])assert.throws(()=>apply(input),{status:409});
  for(const input of [{...asset,rightsVerified:'true'},{...asset,rightsVerified:false},{...asset,verifiedBy:owner},
    {...asset,vendor:''},{...asset,version:''},{...asset,version:'1'.repeat(101)}])
    assert.throws(()=>apply(input),{status:400});
  assert.equal(store.entitled().length,0);
  apply(asset);
  assert.equal(store.get('SELECT verified_by FROM asset').verified_by,owner);
  apply({...create,id:'south',tokenHash:digest(newKey())});
  assert.throws(()=>apply({action:'revoke',id:'south',name:asset.name,vendor:asset.vendor,product:asset.product}),{status:404});
  assert.equal(store.entitled('north').length,1);
  assert.equal(store.entitled('south').length,0);
});
test('Render CLI creates a key only on the Mac, sends its hash, rotates and revokes within one tenant',async t=>{
  const {cli,store,inputs,path,key}=setup(t);
  const stored=()=>readFileSync(path,'utf8').trim();
  const message=await cli(add);
  const original=stored();
  assert.equal(statSync(path).mode&0o777,0o600);
  assert.equal(inputs[0].tokenHash,digest(original));
  assert.ok(store.identify(digest(original)));
  assert.ok(!message.includes(original)&&!message.includes(key));
  await assert.rejects(cli(add),/使用中/);assert.equal(inputs.length,1);
  await cli(['asset','north','広報','Sample CMS','fictional','-','--rights-verified']);
  assert.equal(store.entitled()[0].version,'');
  await cli(['asset','north','広報','Sample CMS','fictional','2.4','--rights-verified']);
  assert.equal(store.entitled().length,1);
  await cli(['rotate','north']);
  const replacement=stored();
  assert.notEqual(original,replacement);assert.ok(!store.identify(digest(original)));
  assert.equal(store.identify(digest(replacement)).id,'north');
  await cli(['suspend','north']);
  assert.equal(store.entitled().length,0);assert.ok(!store.identify(digest(replacement)));
  await assert.rejects(cli(['rotate','north']),/409/);
  assert.equal(stored(),replacement);assert.equal(existsSync(path+'.pending'),false);
  await assert.rejects(cli(['asset','north','広報','Sample CMS','fictional','2.8','--rights-verified']),/409/);
  await cli(['revoke','north','広報','sample_cms','FICTIONAL']);
  await cli(['renew','north','架空の契約先','--contracted','2099-05-01']);
  assert.equal(store.entitled().length,0);
  assert.equal(store.get('SELECT version FROM asset').version,'2.4');
  const audit=store.all('SELECT * FROM audit');
  assert.ok(audit.some(e=>e.action==='顧客キー更新'&&e.actor===owner));
  for(const secret of [key,original,replacement]){
    assert.ok(!JSON.stringify(inputs).includes(secret));assert.ok(!JSON.stringify(audit).includes(secret));
    assert.ok(!JSON.stringify(audit).includes(digest(secret)));
  }
});
test('expired contracts cannot add assets or rotate, renewal requires unchanged identity and a valid date',async t=>{
  const {cli,move,store}=setup(t);
  await cli(add);move('2099-03-31T15:00:00.000Z');
  await assert.rejects(cli(['rotate','north']),/409/);
  await assert.rejects(cli(['renew','north','別の人','--contracted']),/409/);
  await assert.rejects(cli(['renew','north','架空の契約先','--contracted','2099-04-01']),/400/);
  assert.throws(()=>manageInventory(store,asset,owner),{status:409});
  await cli(['renew','north','架空の契約先','--contracted','2099-04-02']);
  manageInventory(store,asset,owner);
  assert.equal(store.entitled().length,1);
});
test('malformed commands and unsafe owner keys fail before contacting the service',async t=>{
  const {cli,inputs,ownerFile}=setup(t);
  for(const args of [[],['customer','north','name'],['customer','north','name','--contracted',''],
    ['asset','north','A','CMS','org','1'],['rotate','north','text'],['suspend','../path']])
    await assert.rejects(cli(args),/render-inventory/);
  chmodSync(ownerFile,0o644);
  await assert.rejects(cli(add),/管理者キー/);
  chmodSync(ownerFile,0o600);
  writeFileSync(ownerFile,'invalid');
  await assert.rejects(cli(add),/管理者キー/);
  rmSync(ownerFile);
  await assert.rejects(cli(add),/管理者キー/);
  writeFileSync(ownerFile+'.other',newKey(),{mode:0o600});
  symlinkSync(ownerFile+'.other',ownerFile);
  await assert.rejects(cli(add),/管理者キー/);
  assert.equal(inputs.length,0);
});
test('unconfirmed response keeps both keys private and does not blindly retry or overwrite a pending key',async t=>{
  const {cli,inputs,key,path}=setup(t);
  await cli(add);
  const old=readFileSync(path,'utf8');
  let calls=0;
  await assert.rejects(cli(['rotate','north'],async()=>{
    calls++;throw Error('private '+key);
  }),err=>!err.message.includes(key)&&err.message.includes('.pending'));
  assert.equal(calls,1);assert.equal(readFileSync(path,'utf8'),old);
  const pending=readFileSync(path+'.pending','utf8');
  assert.equal(statSync(path+'.pending').mode&0o777,0o600);assert.notEqual(pending,old);
  await assert.rejects(cli(['rotate','north']),/未確認/);
  assert.equal(readFileSync(path+'.pending','utf8'),pending);
  assert.equal(inputs.length,1);
});
test('only the configured hosted owner can manage inventory through the service',async t=>{
  const {store,directory,key}=setup(t);
  const tenantKey=newKey();
  let saves=0,reads=0;
  const service=createVulnerabilityService({directory,store,cloud:{
    ownerHash:digest(key),inventory:manageInventory,persist:async()=>{saves++;}
  }});
  const origin='https://site-signal-127.onrender.com';
  const request=(token,input,from=origin)=>service.handle({
    method:'POST',url:'/api/vulnerability/inventory',headers:{
      'content-type':'application/json',origin:from,...(token?{authorization:'Bearer '+token}:{})
    }
  },{},{
    origin,readJson:async()=>{reads++;return input;},
    send:(_,status,data)=>({status,data}),fail:(_,status)=>({status})
  });
  const body={...customer,tokenHash:digest(tenantKey)};
  assert.equal((await request(undefined,body)).status,401);
  assert.equal((await request(newKey(),body)).status,401);
  assert.equal((await request(key,body,'https://different.example')).status,403);
  assert.equal(reads,0);assert.equal(saves,0);
  assert.deepEqual(await request(key,body),{status:200,data:{ok:true,action:'customer',id:'north'}});
  assert.equal((await request(tenantKey,asset)).status,403);
  assert.equal(reads,1);assert.equal(saves,1);assert.equal(store.entitled().length,0);
  const ack=await request(key,asset);
  assert.equal(ack.status,200);assert.equal(ack.data.assetId,store.entitled()[0].id);
  const replacement=newKey();
  assert.equal((await request(key,{action:'rotate',id:'north',tokenHash:digest(replacement)})).status,200);
  assert.equal((await request(tenantKey,asset)).status,401);
  assert.equal((await request(replacement,asset)).status,403);
  assert.equal(saves,3);assert.equal(reads,3);
});
