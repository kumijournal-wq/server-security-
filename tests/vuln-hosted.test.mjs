import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {Readable} from 'node:stream';
import {randomBytes} from 'node:crypto';
import {createPublicHandler} from '../scripts/cloudflare-gateway.mjs';
import {createCheckpoint} from '../vulnerability/checkpoint.mjs';
import {hostedAdvisories} from '../vulnerability/hosted.mjs';
import {digest} from '../vulnerability/policy.mjs';

const key=()=>randomBytes(32).toString('base64url');
const host='site-signal-tests.example',origin='https://'+host,api='/api/vulnerability/';

// The instance's disk is unique per boot. Only encrypted bytes survive between
// two simulated Render deployments. No external requests or live tokens.
function setup(t){
  const runtime=mkdtempSync(join(tmpdir(),'hosted-advisory-'));
  const owner=key(),secret=key(),services=new Set();
  const env={SITE_SIGNAL_OWNER_SHA256:digest(owner),SITE_SIGNAL_SNAPSHOT_KEY:secret,SITE_SIGNAL_REDIS_URL:'memory'};
  t.after(()=>{
    for(const service of services)service.close();
    rmSync(runtime,{recursive:true,force:true});
  });
  async function boot(storage={},options={}){
    const service=await hostedAdvisories({runtime,ready:()=>true,env:{...env,...options},
      trigger:async()=>{},factory:({directory,secret})=>{
        const local=createCheckpoint({directory,secret});
        return {...local,
          async restore(){
            if(!storage.bytes)return false;
            await local.importBackup(storage.bytes);
            return true;
          },
          async save(db){storage.bytes=await local.exportBackup(db);}
        };
      }});
    services.add(service);
    const settings={publicOrigin:origin,advisory:()=>service.handle,
      fetchLocal:async()=>{throw Error('Unexpected network request');}};
    const gateway=createPublicHandler({...settings,directHosting:true});
    const tunnel=createPublicHandler({...settings,directHosting:false});
    async function call(endpoint,token,body,{headers={},publicTunnel=false}={}){
      const binary=Buffer.isBuffer(body);
      const payload=body===undefined?null:binary?body:Buffer.from(JSON.stringify(body));
      const req=Readable.from(payload?[payload]:[]);
      req.url=endpoint.startsWith('/')?endpoint:api+endpoint;
      req.method=payload?'POST':'GET';
      req.headers={host,origin,...(token?{authorization:'Bearer '+token}:{}),
        ...(payload?{'content-length':String(payload.length),'content-type':binary?'application/octet-stream':'application/json'}:{}),
        ...headers};
      const result={};
      const res={writeHead(code,h){result.status=code;result.headers=h;},
        end(data){result.data=result.headers['Content-Type']?.startsWith('application/json')?JSON.parse(data):data;}};
      await (publicTunnel?tunnel:gateway)(req,res);
      return result;
    }
    return {call,s:service.store,close(){service.close();services.delete(service);}};
  }
  return {boot,owner};
}

function seed(s){
  const at=s.now();
  s.run("INSERT INTO sync_run(id,started_at,completed_at,status,actor) VALUES(?,?,?,'ok','n8n')",key(),at,at);
  s.addOfficial({cve:'CVE-2099-8888',title:'試験用のお知らせ',customerTitle:'試験製品',sources:['NVD'],refs:[],
    products:[{name:'FictionalCMS',vendor:'Example',versions:[{exact:'2.5'}]}],
    kev:true,severity:'high',cvss:8.2},null,'off',at);
}
const add=(call,owner,id,token)=>call('inventory',owner,{id,action:'customer',name:'契約-'+id,
  contracted:true,tokenHash:digest(token)});

test('only the configured owner has administrative access, tunnel and internal paths stay private',async t=>{
  const {boot,owner}=setup(t);
  await assert.rejects(boot({},{SITE_SIGNAL_OWNER_SHA256:''}));
  await assert.rejects(boot({},{SITE_SIGNAL_ADMIN_TOKEN:key()}));
  const {call,s}=await boot();
  assert.equal((await call('dashboard')).status,401);
  assert.equal((await call('dashboard',key())).status,401);
  assert.equal((await call('dashboard',owner,undefined,{headers:{origin:'https://elsewhere.example'}})).status,403);
  assert.equal((await call('dashboard',owner,undefined,{publicTunnel:true})).status,404);
  assert.equal((await call('/internal/vulnerability/begin',owner,{})).status,404);
  assert.equal((await call('dashboard?token=ignored',owner)).status,404);
  assert.equal((await call('backup',owner)).status,409);
  assert.equal((await call('backup')).status,401);
  const admin=await call('dashboard',owner);
  assert.equal(admin.status,200);
  assert.equal(admin.data.role,'admin');
  assert.equal(admin.data.hosted,true);
  assert.equal(admin.headers['Cache-Control'],'no-store');
  assert.deepEqual((await call('freshness')).data,{ready:true,running:false,updated:false});
  seed(s);
  assert.deepEqual((await call('freshness')).data,{ready:true,running:false,updated:true});
  const north=key(),south=key();
  assert.equal((await add(call,owner,'north',north)).status,200);
  assert.equal((await add(call,owner,'south',south)).status,200);
  for(const [route,body] of [['inventory',{}],['items/1'],['items/1',{revision:1,action:'approve'}],['sync',{}],
    ['backup'],['restore',randomBytes(80)]])assert.equal((await call(route,north,body)).status,403);
  assert.equal((await call('inventory',owner,{action:'asset',id:'north',name:'サイト北',product:'FictionalCMS',
    vendor:'Example',version:'2.5',rightsVerified:true})).status,200);
  assert.equal((await call('dashboard',north)).data.findings.length,0);
  assert.equal((await call('items/1',owner,{revision:1,action:'approve'})).status,200);
  const allowed=(await call('dashboard',north)).data;
  assert.equal(allowed.role,'customer');
  assert.equal(allowed.findings[0].priority,'最優先');
  assert.equal(allowed.notifications.length,1);
  const isolated=(await call('dashboard',south)).data;
  assert.equal(isolated.findings.length,0);
  assert.equal(isolated.notifications.length,0);
  assert.doesNotMatch(JSON.stringify(isolated),/サイト北|north|2099-8888/);
  assert.equal((await call('read',south,{id:allowed.notifications[0].id})).status,404);
});

test('encrypted backup, cold starts, restore into a fresh store, and refusal to replace live decisions',async t=>{
  const {boot,owner}=setup(t);
  const storage={},customer=key();
  const a=await boot(storage);
  seed(a.s);
  assert.equal((await a.call('items/1',owner,{action:'approve',revision:1})).status,200);
  assert.equal((await add(a.call,owner,'onlyTenant',customer)).status,200);
  assert.ok(Buffer.isBuffer(storage.bytes));
  const backup=await a.call('backup',owner);
  assert.equal(backup.status,200);
  assert.equal(backup.headers['Content-Type'],'application/octet-stream');
  assert.match(backup.headers['X-Site-Signal-Version'],/^[a-f0-9]{64}$/);
  for(const word of ['SQLite format','onlyTenant','CVE-2099-8888',customer,owner]){
    assert.equal(storage.bytes.includes(word),false);
    assert.equal(backup.data.includes(word),false);
  }
  a.close();
  await assert.rejects(boot(storage,{SITE_SIGNAL_SNAPSHOT_KEY:key()}),{code:'CHECKPOINT_INVALID'});
  const b=await boot(storage);
  assert.equal((await b.call('dashboard',owner)).data.items[0].status,'approved');
  assert.equal((await b.call('dashboard',customer)).data.role,'customer');
  assert.equal((await b.call('restore',owner,backup.data)).status,409);
  const recovery={};
  const fresh=await boot(recovery);
  const damaged=Buffer.from(backup.data);damaged[40]^=1;
  assert.ok((await fresh.call('restore',owner,damaged)).status>=400);
  assert.equal((await fresh.call('dashboard',owner)).data.items.length,0);
  assert.equal((await fresh.call('restore',owner,backup.data)).status,200);
  assert.equal((await fresh.call('restore',owner,backup.data)).status,409);
  fresh.close();
  const restarted=await boot(recovery);
  assert.equal((await restarted.call('dashboard',customer)).status,200);
  assert.equal((await restarted.call('items/1',owner)).data.item.active,true);
  assert.equal(restarted.s.get("SELECT count(*) AS n FROM audit WHERE action='暗号化バックアップを復元'").n,1);
  const reviewed=await boot();
  seed(reviewed.s);
  assert.equal((await reviewed.call('items/1',owner,{action:'reject',revision:1})).status,200);
  assert.equal((await reviewed.call('restore',owner,backup.data)).status,409);
  assert.equal((await reviewed.call('items/1',owner)).data.item.status,'rejected');
  const contracted=await boot();
  assert.equal((await add(contracted.call,owner,'other',key())).status,200);
  assert.equal((await contracted.call('restore',owner,backup.data)).status,409);
});
