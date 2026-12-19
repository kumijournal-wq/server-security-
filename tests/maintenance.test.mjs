import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Readable } from 'node:stream';
import test from 'node:test';
import { runInNewContext } from 'node:vm';
import { createMaintenance, publicState, renderLedger } from '../security/ledger.mjs';
import { assessUpdates, MAINTENANCE_HOOK, MAINTENANCE_ID } from '../security/workflow.mjs';
import { createPublicHandler } from '../scripts/cloudflare-gateway.mjs';
import { createGateway, WEB_PORT } from '../web/server.mjs';

const workflow = JSON.parse(await readFile(new URL('../workflows/security-maintenance.json',import.meta.url),'utf8'));
const byType = type => workflow.nodes.find(n => n.type === 'n8n-nodes-base.' + type);
const start = Date.parse('2026-12-19T03:15:00Z');
const hour = 3600_000;
const version = '2.40.0';
const notice = {id:'GHSA-2222-3333-4444',severity:'high',title:'Test <tag> & text'};
const feed = (time,extra={}) => ({
  checkedAt:new Date(time).toISOString(),currentVersion:version,latestVersion:version,stableVersion:version,
  updateAvailable:false,majorUpgradeAvailable:false,asvs:{version:'5.0.0'},advisories:[notice],errors:[],...extra,
});

// n8n serializes the result of the Code node before sending the commit request.
function review(input) {
  const source = byType('code').parameters.jsCode;
  const out = runInNewContext('(function(){\n'+source+'\n})()', {
    $input:{first:()=>({json:structuredClone(input)})},
  }, {timeout:1000});
  const items = JSON.parse(JSON.stringify(out));
  assert.deepEqual(items,[{json:{id:input.id,review:assessUpdates(input)}}]);
  return items[0].json;
}

test('the published workflow source uses a private startup hook and a six-hour Tokyo schedule', () => {
  assert.equal(workflow.id,MAINTENANCE_ID);
  assert.equal(workflow.settings.timezone,'Asia/Tokyo');
  const timer = byType('scheduleTrigger'), hook = byType('webhook');
  assert.deepEqual(timer.parameters.rule.interval,[{field:'cronExpression',expression:'15 0,6,12,18 * * *'}]);
  assert.equal(hook.parameters.path,MAINTENANCE_HOOK);
  assert.equal(hook.parameters.httpMethod,'POST');
  const next = node => {
    const edges = workflow.connections[node.name].main.flat();
    assert.equal(edges.length,1);
    return workflow.nodes.find(n => n.name === edges[0].node);
  };
  const collect = next(timer), code = next(collect), commit = next(code);
  assert.equal(next(hook),collect);
  assert.equal(code,byType('code'));
  assert.equal(workflow.connections[commit.name],undefined);
  for (const [node,action] of [[collect,'collect'],[commit,'commit']]) {
    assert.equal(node.parameters.method,'POST');
    assert.equal(node.parameters.url,'http://127.0.0.1:'+WEB_PORT+'/internal/updates/'+action);
    assert.equal(node.parameters.options.redirect.redirect.followRedirects,false);
    assert.deepEqual(node.parameters.headerParameters.parameters,[{name:'X-Site-Signal',value:'maintenance-v1'}]);
  }
});

test('the exported Code node separates maintenance, major migration, new notices and standards changes', () => {
  const previous = feed(start);
  const assess = extra => review({id:'test',feed:feed(start+6*hour,extra),previous}).review;
  assert.deepEqual(assess({}),{status:'checked',high:0,newIds:[],messages:[]});
  const updates = assess({updateAvailable:true,majorUpgradeAvailable:true,asvs:{version:'5.1.0'}});
  assert.equal(updates.status,'review');
  for (const label of ['保守版','メジャー版','ASVS']) assert.ok(updates.messages.some(m => m.includes(label)));
  const extra = {advisories:[notice,{id:'GHSA-aaaa-bbbb-cccc',severity:'critical'}]};
  const priority = assess(extra);
  assert.equal(priority.status,'priority');
  assert.deepEqual(priority.newIds,['GHSA-aaaa-bbbb-cccc']);
  assert.equal(priority.high,1);
  assert.equal(assess({...extra,errors:['取得失敗']}).status,'partial');
});

test('public freshness reports no feed content and rejects future, malformed or expired check times', () => {
  assert.deepEqual(publicState(null,start),{state:'pending',checkedAt:null});
  for (const [time,state] of [[start,'checked'],[start+6*hour,'checked'],[start+7*hour+1,'stale'],[start-1,'stale']]) {
    assert.deepEqual(publicState({latest:{feed:feed(start)}},time),{state,checkedAt:new Date(start).toISOString()});
  }
  assert.equal(publicState({latest:{feed:feed(start,{checkedAt:'invalid'})}},start).state,'stale');
  assert.equal(publicState({latest:{feed:feed(start,{errors:['failed']})}},start).state,'partial');
});

async function storage(t) {
  const directory = await mkdtemp(join(tmpdir(),'site-signal-ledger-'));
  t.after(()=>rm(directory,{recursive:true,force:true}));
  return directory;
}

test('rejects concurrent, expired, replayed and modified commits and deduplicates immediate refreshes', async t => {
  let time = start, calls = 0;
  const ledger = await createMaintenance({
    directory:await storage(t),currentVersion:version,now:()=>time,
    collect:async () => { calls++; return feed(time); },
  });
  const [pending,busy] = await Promise.all([ledger.begin(),ledger.begin()]);
  assert.equal(busy,null);
  assert.deepEqual(await ledger.begin(),pending);
  const candidate = review(pending);
  for (const invalid of [undefined,{...candidate,id:'other'},{...candidate,review:{...candidate.review,high:0}}])
    assert.equal(await ledger.commit(invalid),null);
  time += 120001;
  assert.equal(await ledger.commit(candidate),null);
  assert.equal(ledger.read().history.length,0);
  const next = review(await ledger.begin());
  assert.notEqual(next.id,candidate.id);
  assert.equal((await ledger.commit(next)).state,'checked');
  assert.equal(await ledger.commit(next),null);
  assert.ok((await ledger.commit(review(await ledger.begin()))).ok);
  assert.equal(calls,2);
  assert.equal(ledger.read().history.length,1);
});

test('a partial check preserves the last complete snapshot across restart and escapes dashboard text', async t => {
  const directory = await storage(t);
  let time = start;
  const options = {directory,currentVersion:version,now:()=>time,collect:async () => feed(time,
    time === start+6*hour ? {errors:['missing <source>'],advisories:[]} : {})};
  const ledger = await createMaintenance(options);
  const first = await ledger.begin();
  assert.equal(first.previous,null);
  await ledger.commit(review(first));
  time += 6*hour;
  assert.equal((await ledger.commit(review(await ledger.begin()))).state,'partial');
  const restarted = await createMaintenance(options);
  const data = restarted.read();
  assert.equal(data.history.length,2);
  assert.equal(data.history[0].errors,1);
  assert.deepEqual(data.complete,first.feed);
  assert.deepEqual(data.latest.feed.advisories,[]);
  const html = renderLedger(data);
  assert.match(html,/Test &lt;tag&gt; &amp; text/);
  assert.match(html,/missing &lt;source&gt;/);
  assert.doesNotMatch(html,/<tag>|<source>/);
  time += 6*hour;
  const recovered = await restarted.begin();
  assert.deepEqual(recovered.previous,first.feed);
  assert.deepEqual(review(recovered).review.newIds,[]);
  assert.equal((await restarted.commit(review(recovered))).state,'checked');
  assert.deepEqual(restarted.read().complete,recovered.feed);
});

// Invoke the request handlers in memory. Do not bind a socket or fetch a feed.
const localHost = '127.0.0.1:'+WEB_PORT;
const collectPath = '/internal/updates/collect', commitPath = '/internal/updates/commit';
const privateHeaders = {'x-site-signal':'maintenance-v1','content-type':'application/json'};
async function call(handler, url, {method='GET',headers={},body={}}={}) {
  const req = Readable.from([Buffer.from(JSON.stringify(body))]);
  Object.assign(req,{url,method,headers:{host:localHost,...headers}});
  const out = {};
  await handler(req,{
    writeHead(status,fields) { Object.assign(out,{status,headers:fields}); },
    end(value) { out.body = out.headers['Content-Type'].startsWith('application/json') ? JSON.parse(value) : value; },
  });
  return out;
}

test('loopback accepts the workflow handshake only and blocks cross-origin ledger requests', async t => {
  let calls = 0;
  const maintenance = await createMaintenance({
    directory:await storage(t),currentVersion:version,now:()=>start,
    collect:async params => { calls++; assert.deepEqual(params,{currentVersion:version}); return feed(start); },
  });
  const handler = createGateway({maintenance}).listeners('request')[0];
  const post = {method:'POST',headers:privateHeaders};
  for (const headers of [{origin:'https://site.example'},{'sec-fetch-site':'cross-site'},{'sec-fetch-site':'same-site'},{host:'site.example'}]) {
    for (const url of ['/maintenance','/api/maintenance']) assert.equal((await call(handler,url,{headers})).status,403);
    assert.equal((await call(handler,collectPath,{...post,headers:{...privateHeaders,...headers}})).status,403);
  }
  for (const headers of [{},{'content-type':'application/json'},{...privateHeaders,'content-type':'text/plain'}])
    assert.equal((await call(handler,collectPath,{...post,headers})).status,403);
  assert.equal(calls,0);
  const pending = await call(handler,collectPath,post);
  assert.equal(pending.status,200);
  assert.equal(calls,1);
  assert.equal((await call(handler,commitPath,{...post,body:{id:pending.body.id,review:{}}})).status,409);
  assert.equal((await call(handler,commitPath,{...post,body:review(pending.body)})).status,200);
  const json = await call(handler,'/api/maintenance');
  assert.equal(json.headers['Cache-Control'],'no-store');
  assert.equal(json.body.history.length,1);
  assert.match((await call(handler,'/maintenance')).body,/セキュリティ更新管理/);
});

test('neither Render nor the tunnel forwards maintenance pages, the private hook or update actions', async () => {
  for (const directHosting of [true,false]) {
    let requests = 0;
    const handler = createPublicHandler({publicOrigin:'https://site.example',directHosting,
      fetchLocal:async () => { requests++; throw Error('unexpected upstream'); }});
    for (const url of ['/maintenance','/api/maintenance',collectPath,commitPath,'/webhook/'+MAINTENANCE_HOOK])
      for (const method of ['GET','HEAD','POST']) {
        const result = await call(handler,url,{method,headers:{...privateHeaders,host:'site.example'}});
        assert.equal(result.status,404);
      }
    assert.equal(requests,0);
  }
});
