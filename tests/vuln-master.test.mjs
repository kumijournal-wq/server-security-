import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,readFileSync,statSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {openStore} from '../vulnerability/store.mjs';
import {makeSync,steps} from '../vulnerability/sync.mjs';
import {evaluateAsset,digest,validateRecord} from '../vulnerability/policy.mjs';
import {createVulnerabilityService,lastDue,needsSync} from '../vulnerability/service.mjs';
import {getKey,newKey} from '../vulnerability/access.mjs';
import {createGateway} from '../web/server.mjs';
import {phases} from '../vulnerability/workflow.mjs';

const start='2026-12-01T18:00:00.000Z';
const customer={role:'customer',id:'north',name:'北',actor:'customer/north'};
const admin={role:'admin',name:'管理者',actor:'test-admin'};
const example={cve:'CVE-2099-1234',title:'架空製品に関するお知らせ',summary:'Synthetic test advisory',
  products:[{vendor:'fictional',name:'Sample CMS',versions:[{from:'2.0',to:'3.1'}]}],
  publishedAt:start,modifiedAt:start,cvss:9.8,severity:'critical',refs:['https://bad.example/']};
const other={...example,cve:'CVE-2099-2345',products:[{vendor:'other',name:'別製品',versions:[]}]};
const asset={customerId:'north',name:'確認済み資産',vendor:'Fictional',product:'Sample CMS',version:'2.4',verified:true};
function setup(t){
  const directory=mkdtempSync(join(tmpdir(),'site-master-'));
  let time=Date.parse(start);
  const store=openStore(directory,{now:()=>new Date(time).toISOString()});
  t.after(()=>{store.close();rmSync(directory,{recursive:true,force:true});});
  const token=newKey();
  store.registerCustomer({id:'north',name:'北',contracted:true,tokenHash:digest(token)});
  store.registerCustomer({id:'south',name:'南',contracted:true,tokenHash:digest(newKey())});
  const data={NVD:[example,other],KEV:[{...example,cvss:null,severity:'unknown',products:[{...example.products[0],versions:[]}]}],
    JVN:[{...example,summaryJa:'公式の原文',jvnId:'JVNDB-2099-123456',products:[]}]};
  const options={fetcher:async(name,{now,apiKey})=>{
    if(name!=='NVD')assert.equal(apiKey,undefined);
    if(!data[name])throw Error('secret');
    return {records:structuredClone(data[name]),cursor:now};
  },apiKey:'example',ai:false,products:['Sample CMS']};
  const sync=makeSync(store,options);
  const tick=(n=3600000)=>{time+=n;};
  return {directory,store,sync,options,data,tick,token};
}
async function execute(sync){
  let result;
  for(const step of steps)result=await sync.step(step,result?.id);
  return result;
}
const act=(s,r,action,extra={})=>s.mutate(r.id,{revision:r.revision,action,...extra},admin.actor);

test('coverage is conservative for unavailable identity or range and resolves known priorities',()=>{
  const item={...example,kev:true};
  assert.equal(evaluateAsset(asset,item).priority,'最優先');
  for(const [severity,priority] of Object.entries({critical:'緊急',high:'高',medium:'中',low:'低',unknown:'要確認'}))
    assert.equal(evaluateAsset(asset,{...item,severity,kev:false}).priority,priority);
  for(const input of [{version:''},{version:'2.0-beta'},{vendor:'unknown'},{vendor:''}])
    assert.equal(evaluateAsset({...asset,...input},item).priority,'要確認');
  assert.equal(evaluateAsset({...asset,version:'3.1'},item).outside,true);
  assert.equal(evaluateAsset({...asset,version:'2.0'},item).priority,'最優先');
  for(const versions of [[],[{from:'1',to:'bad'}],[{from:'4',to:'1'}],[{exact:'1',from:'2'}]])
    assert.equal(evaluateAsset(asset,{...item,products:[{...item.products[0],versions}]}).priority,'要確認');
  assert.equal(evaluateAsset({...asset,version:'2'},{...example,products:[{...example.products[0],versions:[{exact:'2.1.5'}]}]}).priority,'要確認');
  assert.equal(evaluateAsset(asset,other),null);
  assert.equal(evaluateAsset(asset,{...item,products:[{...item.products[0],versions:[{fromExclusive:'2.4'}]}]}).outside,true);
});
test('one identity across three sources, delta retention, editorial approval, revocation and scoped notifications',async t=>{
  const {store:s,sync,data,tick}=setup(t);
  s.registerAsset(asset);s.registerAsset({...asset,name:'未確認'});s.registerAsset({...asset,name:'未確認',verified:false});
  s.registerAsset({...asset,customerId:'south',name:'別の契約先'});
  assert.equal((await execute(sync)).changed,1);
  let item=s.find(example.cve);
  assert.deepEqual(item.sources,['NVD','JVN','KEV']);
  assert.equal(s.dashboard(admin).items.length,1);
  assert.equal(s.dashboard(customer).references,0);
  assert.equal(s.dashboard(customer).notifications.length,0);
  assert.equal(s.dashboard(customer).assets.length,1);
  assert.ok(!JSON.stringify(s.dashboard(customer)).includes('別の契約先'));
  assert.ok(!JSON.stringify(item).includes('bad.example'));
  item=act(s,item,'edit',{editorial:{summaryJa:'顧客向けの説明',impact:'影響の説明'}});
  assert.throws(()=>act(s,{...item,revision:1},'approve'),{status:409});
  item=act(s,item,'approve');
  assert.equal(item.approvedBy,admin.actor);
  assert.equal(item.approvedAt,start);
  let dash=s.dashboard(customer);
  assert.equal(dash.findings[0].priority,'最優先');
  assert.equal(dash.findings[0].summaryJa,'顧客向けの説明');
  assert.equal(dash.notifications.length,1);
  assert.match(dash.notifications[0].body,/最|KEV/);
  assert.doesNotMatch(JSON.stringify(dash),/公式の原文|別の契約先|未確認資産/);
  s.markRead(dash.notifications[0].id,customer);
  assert.throws(()=>s.markRead(dash.notifications[0].id,{...customer,id:'south'}),{status:404});
  tick();
  assert.equal((await execute(sync)).changed,0);
  assert.equal(s.find(example.cve).revision,item.revision);
  item=act(s,item,'disable');
  assert.equal(s.dashboard(customer).notifications.length,0);
  item=act(s,item,'enable');
  assert.equal(s.dashboard(customer).notifications.length,1);
  assert.ok(s.dashboard(customer).notifications[0].readAt);
  tick();
  data.KEV=[other];
  assert.equal((await execute(sync)).changed,1);
  const updated=s.find(example.cve);
  assert.equal(updated.kev,false);
  assert.equal(updated.status,'pending');
  assert.equal(updated.active,false);
  assert.equal(s.dashboard(customer).notifications.length,0);
  const restored=act(s,updated,'rollback',{targetRevision:2});
  assert.equal(restored.kev,false);
  assert.equal(restored.editorial.summaryJa,'顧客向けの説明');
  assert.equal(restored.status,'pending');
  act(s,restored,'approve');
  assert.equal(s.dashboard(customer).findings[0].priority,'緊急');
  assert.equal(s.dashboard(customer).notifications.length,1);
  assert.ok(s.details(updated.id).history.length>=8);
  s.registerAsset({...asset,verified:false});
  assert.equal(s.dashboard(customer).notifications.length,0);
  assert.equal(s.dashboard(customer).assets.length,0);
  s.registerCustomer({id:'north',mode:'suspend',name:'北',contracted:false,tokenHash:s.get("SELECT token_hash FROM customer WHERE id='north'").token_hash});
  assert.throws(()=>s.dashboard(customer),{status:403});
});

test('partial sync leaves cursors and accepted findings intact. Withdrawal blocks approval',async t=>{
  const {store:s,sync,data,tick}=setup(t);
  s.registerAsset({...asset,version:''});await execute(sync);
  const current=act(s,s.find(example.cve),'approve');
  assert.equal(s.dashboard(customer).findings[0].priority,'要確認');
  tick();data.NVD=null;data.KEV=[];
  const {status,errors}=await execute(sync);
  assert.equal(status,'partial');assert.equal(errors,2);
  assert.equal(s.overview().lastSuccessAt,start);
  assert.equal(s.overview().sources.find(r=>r.name==='NVD').cursor,start);
  assert.equal(s.find(example.cve).revision,current.revision);
  assert.equal(s.find(example.cve).kev,true);
  assert.doesNotMatch(JSON.stringify(s.dashboard(admin)),/secret/);
  data.NVD=[{...example,withdrawn:true,products:[]}];tick();
  await execute(sync);
  const withdrawn=s.find(example.cve);
  assert.equal(withdrawn.status,'pending');
  assert.throws(()=>act(s,withdrawn,'approve'),{status:409});
  assert.equal(act(s,withdrawn,'reject').status,'rejected');
});

test('one job at a time, no parallel replay or stale writes, incomplete job alerts',async t=>{
  const {store,sync,tick}=setup(t);
  const first=await sync.step('begin');
  assert.ok((await sync.step('begin')).skipped);
  await assert.rejects(sync.step('KEV',first.id),{status:409});
  await assert.rejects(sync.step('NVD','foreign'),{status:409});
  tick();
  sync.expire();
  assert.equal(store.overview().running,false);
  assert.ok(store.dashboard(admin).notifications.length);
  assert.equal((await execute(sync)).status,'ok');
});

test('AI input contains official facts only, failure never discards updates or grants approval',async t=>{
  const {store,options}=setup(t);
  store.registerAsset({...asset,name:'private-label'});
  let input=null;
  const sync=makeSync(store,{...options,ai:true,generate:async row=>{input=row;throw Error('private raw error');}});
  assert.equal((await execute(sync)).changed,1);
  assert.ok(input.kev);
  assert.doesNotMatch(JSON.stringify(input),/private-label|customerId|editorial|token/);
  const current=store.find(example.cve);
  assert.equal(current.aiStatus,'failed');
  assert.equal(current.status,'pending');
  assert.doesNotMatch(JSON.stringify(store.dashboard(admin)),/private raw error/);
  const restored=makeSync(store,{...options,ai:true,generate:async()=>({summary:'案'})});
  await restored.explainItem(current.id,current.revision);
  assert.equal(store.read(current.id).ai.summary,'案');
  assert.equal(store.read(current.id).summaryJa,'公式の原文');
  assert.equal(store.read(current.id).status,'pending');
});

test('numeric range, CVSS and identifier validation. No site lookup for unknown products',()=>{
  for(const row of [{cvss:12},{cve:'bad id'},{products:[{name:'x',versions:[{from:42}]}]}])
    assert.throws(()=>validateRecord({...example,...row},'NVD'));
});

test('administrator, customer and authenticated workflow boundaries over loopback HTTP',async t=>{
  const {directory,store,options,token}=setup(t);
  const svc=createVulnerabilityService({directory,store:store,config:options,trigger:async()=>{}});
  const server=createGateway({port:17840,vulnerability:svc.handle});
  await new Promise((resolve,reject)=>server.once('error',reject).listen(0,'127.0.0.1',resolve));
  t.after(()=>server.close());
  const {request}=await import('node:http');
  const access=getKey(directory,'admin');
  assert.equal(statSync(join(directory,'admin.token')).mode&0o777,0o600);
  async function call(path,key,body,headers={}){
    return new Promise((resolve,reject)=>{
      const req=request({host:'127.0.0.1',port:server.address().port,path,method:body?'POST':'GET',
        headers:{host:'127.0.0.1:17840','Content-Type':'application/json',...(key?{authorization:'Bearer '+key}:{}),...headers}},
        res=>{const chunks=[];res.on('data',v=>chunks.push(v));res.on('end',()=>resolve([res.statusCode,Buffer.concat(chunks).toString()]));});
      req.on('error',reject);req.end(body?JSON.stringify(body):undefined);
    });
  }
  const base='/api/vulnerability/';
  assert.equal((await call(base+'dashboard'))[0],401);
  assert.equal((await call(base+'dashboard',access))[0],200);
  assert.equal((await call(base+'dashboard',token))[0],200);
  assert.equal((await call(base+'dashboard',token,null,{origin:'https://unrelated.example'}))[0],403);
  assert.equal((await call(base+'items/1',token,{action:'approve'}))[0],403);
  assert.equal((await call(base+'sync',token,{}))[0],403);
  assert.equal((await call(base+'sync',access,{}))[0],202);
  assert.equal((await call(base+'sync',access,{}))[0],409);
  assert.equal((await call('/internal/vulnerability/begin',access,{}))[0],403);
  assert.equal((await call('/internal/vulnerability/begin',null,{},{'X-Site-Signal-Sync':getKey(directory,'workflow')}))[0],200);
  assert.equal((await call('/api/vulnerability/dashboard?token='+access,token))[0],403);
});

test('daily n8n schedule, private credential references, deterministic order and no embedded keys',()=>{
  const workflow=JSON.parse(readFileSync(new URL('../workflows/vulnerability-sync.json',import.meta.url)));
  assert.equal(workflow.settings.timezone,'Asia/Tokyo');
  const [clock,hook,...nodes]=workflow.nodes;
  assert.equal(clock.parameters.rule.interval[0].expression,'0 3 * * *');
  assert.equal(hook.parameters.authentication,'headerAuth');
  assert.deepEqual(nodes.map(n=>n.parameters.url.split('/').pop()),steps);
  assert.deepEqual(phases.map(([phase])=>phase),steps);
  for(const node of nodes)assert.equal(node.credentials.httpHeaderAuth.id,'SiteSignalPrivateSync');
  assert.doesNotMatch(JSON.stringify(workflow),/apiKey|Bearer |admin.token/);
  assert.equal(lastDue(Date.parse(start)),start);
  assert.equal(lastDue(Date.parse(start)-1),'2026-11-30T18:00:00.000Z');
});

test('tenant identity cannot be reassigned, normalized duplicates never keep rights after revocation',async t=>{
  const {store:s,sync,token}=setup(t);
  assert.throws(()=>s.registerCustomer({id:'north',name:'unrelated',mode:'renew',tokenHash:digest(token),contracted:true}),{status:409});
  assert.throws(()=>s.registerCustomer({id:'north',name:'北',tokenHash:digest(newKey()),contracted:true}),{status:409});
  s.registerAsset(asset);s.registerAsset({...asset,vendor:'FICTIONAL'});
  assert.equal(s.entitled().length,1);
  await execute(sync);
  act(s,s.find(example.cve),'approve');
  assert.equal(s.dashboard(customer).notifications.length,1);
  s.registerAsset({...asset,vendor:'fictional',verified:false});
  assert.equal(s.dashboard(customer).notifications.length,0);
  assert.equal(s.dashboard(customer).assets.length,0);
});
test('missing NVD details enriched only for fixed service products, even when a private asset also matches',async t=>{
  const {store:s,options,data}=setup(t);
  s.registerAsset({...asset,product:'別製品'});
  data.NVD=[];data.KEV.push(other);
  const lookedUp=[];
  const sync=makeSync(s,{...options,lookup:async ids=>{lookedUp.push(...ids);return [example];}});
  await execute(sync);
  assert.deepEqual(lookedUp,[example.cve]);
  assert.equal(s.find(example.cve).cvss,9.8);
  assert.ok(s.find(other.cve));
  assert.equal(s.find(example.cve).status,'pending');
});
test('late data cursors are visible, and an abandoned or stale decision cannot leak to a customer',async t=>{
  const {store:s,options,data}=setup(t);
  const sync=makeSync(s,{...options,fetcher:async source=>({records:data[source],cursor:'2026-11-01T00:00:00.000Z'})});
  await execute(sync);
  assert.ok(s.dashboard(customer).sources.every(row=>row.status==='lagging'));
  s.registerAsset(asset);
  const original=s.find(example.cve);
  const approved=act(s,original,'approve');
  assert.equal(s.saveAI(original.id,original.revision,{summary:'stale'}),false);
  assert.equal(s.read(original.id).revision,approved.revision);
  assert.doesNotMatch(JSON.stringify(s.dashboard(customer)),/stale/);
});

test('a correction masked by a different primary source still requires a review and preserves each text',async t=>{
  const {store:s,sync,data,tick}=setup(t);
  s.registerAsset(asset);
  await execute(sync);
  const before=act(s,s.find(example.cve),'approve');
  data.KEV[0].summary='Revised synthetic description';
  tick();
  assert.equal((await execute(sync)).changed,1);
  const {item,history}=s.details(before.id);
  assert.equal(item.summary,before.summary);
  assert.equal(item.status,'pending');
  assert.equal(s.dashboard(customer).notifications.length,0);
  const pick=x=>x.sourceRecords.find(r=>r.source==='KEV').summary;
  assert.equal(pick(item),data.KEV[0].summary);
  assert.equal(pick(history[1].item),example.summary);
  const approved=act(s,item,'approve');
  assert.ok(!JSON.stringify(s.dashboard(customer)).includes('Revised synthetic'));
  tick();assert.equal((await execute(sync)).changed,0);
  assert.equal(s.find(example.cve).revision,approved.revision);
});

test('JVN reassignment retires the old binding, unlike absence from a sliding RSS window',async t=>{
  const {store:s,sync,data,tick}=setup(t);
  const j={...data.JVN[0],products:example.products};
  data.KEV=[other];data.NVD=[];data.JVN=[j];
  await execute(sync);
  act(s,s.find(example.cve),'approve');
  tick();data.JVN=[{...other,jvnId:'JVNDB-2099-444444'}];
  await execute(sync);assert.equal(s.find(example.cve).active,true);
  tick();data.JVN=[{...j,cve:null,relatedCves:[example.cve,other.cve]}];
  await execute(sync);
  assert.equal(s.find(example.cve).active,false);
  assert.equal(s.find(example.cve).withdrawn,true);
  assert.equal(s.find(j.jvnId).status,'pending');
  tick();data.JVN=[j];await execute(sync);
  assert.equal(s.find(j.jvnId).withdrawn,true);
  assert.equal(s.find(example.cve).withdrawn,false);
  assert.equal(s.find(example.cve).status,'pending');
});

test('missed runs recover, failed imports retry with a delay and a daily cap',async t=>{
  const {store:s,sync,data,tick}=setup(t);
  const due=()=>needsSync(s,Date.parse(s.now()));
  assert.equal(due(),false);
  tick();assert.equal(due(),true);
  data.NVD=null;
  for(let n=1;n<=3;n++){
    await execute(sync);assert.equal(due(),false);
    tick(7200000);assert.equal(due(),n<3);
  }
  tick(86400000);assert.equal(due(),true);
  data.NVD=[];await execute(sync);tick(7200000);assert.equal(due(),false);
});
