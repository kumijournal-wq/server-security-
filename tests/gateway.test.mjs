import assert from 'node:assert/strict';
import { Readable } from 'node:stream';
import test from 'node:test';
import { createGateway, WEB_PORT, WEBHOOK } from '../web/server.mjs';

const localHost = '127.0.0.1:' + WEB_PORT;
const sample = { ok: true, report: { checks: [] } };

// Invoke the actual HTTP request listener with a streaming request. No listener binds a socket.
async function send(server, path, { method = 'POST', body = '{}', headers = {} } = {}) {
  const req = Readable.from([Buffer.from(body)]);
  Object.assign(req, { url: path, method, headers: {
    host: localHost, 'content-type': 'application/json', ...headers,
  } });
  const captured = {};
  const res = {
    writeHead(status, fields) { Object.assign(captured, { status, headers: fields }); },
    end(payload) {
      const text = payload?.toString();
      captured.body = text && captured.headers['Content-Type'].startsWith('application/json') ? JSON.parse(text) : text;
    },
  };
  await server.listeners('request')[0](req, res);
  return captured;
}

test('health distinguishes startup and readiness while startup calls never reach n8n', async () => {
  let ready = false;
  let calls = 0;
  const server = createGateway({ isReady: () => ready, callWebhook: async () => { calls++; } });
  let health = await send(server, '/health', { method: 'GET' });
  assert.equal(health.status, 503);
  assert.deepEqual(health.body, { app: 'n8n-site-check', edition: 127, mode:'url-only', workflowId:'SiteSignalReview21', ready: false });
  for (const [path, method] of [['/api/sample','POST'], ['/api/check','POST']]) {
    const res = await send(server, path, { method });
    assert.equal(res.status, 503);
    assert.equal(res.body.error.code, 'STARTING');
  }
  ready = true;
  health = await send(server, '/health', { method: 'GET', headers: {host: 'localhost:' + WEB_PORT} });
  assert.equal(health.status, 200);
  assert.equal(health.body.ready, true);
  assert.equal(health.headers['Cache-Control'], 'no-store');
  assert.equal(calls, 0);
});

test('the local homepage and offline sample can load while n8n starts', async () => {
  const server = createGateway({ isReady: () => false });
  const page = await send(server, '/?utm_source=share', { method: 'GET' });
  assert.equal(page.status, 200);
  assert.match(page.body, /CSV出力（全127項目）/);
  const head = await send(server, '/index.html?from=chat', { method: 'HEAD' });
  assert.equal(head.status, 200);
  assert.deepEqual(head.headers, page.headers);
  assert.equal(head.body, undefined);
  const sample = await send(server, '/sample.json', { method: 'GET' });
  assert.equal(sample.status, 200);
  assert.equal(sample.body.report.checks.length, 127);
  assert.equal((await send(server, '/', { method: 'GET', headers: { host: 'other.site.jp' } })).status, 403);
});

test('rejects unrecognized Host and cross-origin API requests before forwarding', async () => {
  let calls = 0;
  const server = createGateway({callWebhook: async () => { calls++; }});
  for (const [path, headers, code] of [
    ['/health', {host: 'portal.site.jp'}, 'HOST'],
    ['/api/check', {host: 'localhost:80'}, 'HOST'],
    ['/api/sample', {origin: 'https://foreign.site.jp'}, 'ORIGIN'],
    ['/api/check', {origin: 'null'}, 'ORIGIN'],
  ]) {
    const res = await send(server, path, { method: path === '/health' ? 'GET' : 'POST', headers });
    assert.equal(res.status, 403);
    assert.equal(res.body.error.code, code);
  }
  assert.equal(calls, 0);
});

test('forwards only the interpreted URL or sample mode to the fixed n8n webhook', async () => {
  const calls = [];
  const server = createGateway({callWebhook: async (url, config) => {
    calls.push({ url, config });
    return Response.json(sample);
  }});
  const headers = {origin: 'http://' + localHost, cookie: 'browser-only', authorization: 'browser-only'};
  const form = JSON.stringify({url: ' https://page.site.jp/news ', mode: 'sample', answers:{25:'pass'}, score:100, unused:true});
  for (const path of ['/api/check','/api/sample','/api/entry']) {
    const res = await send(server, path, {body: form, headers});
    assert.equal(res.status, 200);
    assert.deepEqual(res.body, sample);
  }
  assert.deepEqual(calls.map(c => JSON.parse(c.config.body)), [{url: 'https://page.site.jp/news'}, {mode: 'sample'},{url:'https://page.site.jp/news',scope:'entry'}]);
  for (const { url, config } of calls) {
    assert.equal(url, WEBHOOK);
    assert.equal(config.method, 'POST');
    assert.equal(config.redirect, 'error');
    assert.ok(config.signal instanceof AbortSignal);
    assert.deepEqual(config.headers, {'Content-Type': 'application/json'});
  }
});

test('invalid and oversized payloads receive client errors without an upstream call', async () => {
  let calls = 0;
  const server = createGateway({callWebhook: async () => { calls++; }});
  for (const [body, headers, status, code] of [
    ['{}', {'content-type': 'text/plain'}, 415, 'CONTENT_TYPE'],
    ['broken', {}, 400, 'INVALID_INPUT'], ['{}', {}, 400, 'URL_REQUIRED'],
    ['{"url":" "}', {}, 400, 'URL_REQUIRED'], ['{}', {'content-length': '5000'}, 413, 'INVALID_INPUT'],
    ['x'.repeat(4100), {}, 413, 'INVALID_INPUT'],
  ]) {
    const res = await send(server, '/api/check', {body, headers});
    assert.equal(res.status, status);
    assert.equal(res.body.error.code, code);
  }
  assert.equal(calls, 0);
});

test('relays structured diagnosis failures and hides unexpected upstream details', async () => {
  const knownError = {ok: false, error: {code: 'NOT_HTML', message: 'このURLはHTMLページを返しませんでした。'}};
  for (const [callWebhook, status, code] of [
    [async () => Response.json(knownError, {status: 422}), 422, 'NOT_HTML'],
    [async () => Response.json(knownError), 422, 'NOT_HTML'],
    [async () => Response.json({ok: true}), 503, 'WORKFLOW_UNAVAILABLE'],
    [async () => new Response('internal-details'), 503, 'WORKFLOW_UNAVAILABLE'],
    [async () => { throw Error('internal-details'); }, 503, 'WORKFLOW_UNAVAILABLE'],
  ]) {
    const res = await send(createGateway({callWebhook}), '/api/sample');
    assert.equal(res.status, status);
    assert.equal(res.body.error.code, code);
    assert.ok(!res.body.error.message.includes('internal-details'));
  }
});

test('limits concurrent webhooks and recovers capacity after a failed execution', async () => {
  const controls = [];
  const server = createGateway({callWebhook: () => new Promise((resolve,reject) => controls.push({resolve,reject}))});
  const pending = Array.from({length: 6}, () => send(server, '/api/sample'));
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(controls.length, 6);
  assert.equal((await send(server, '/api/sample')).status, 429);
  controls[0].reject(Error('offline'));
  assert.equal((await pending[0]).status, 503);
  const next = send(server, '/api/sample');
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(controls.length, 7);
  for (const item of controls.slice(1)) item.resolve(Response.json(sample));
  assert.equal((await next).status, 200);
  await Promise.all(pending);
});

test('older answer payloads and a forged mode cannot change the check endpoint or its report',async()=>{
  const bodies=[];
  const server=createGateway({callWebhook:async(_url,config)=>{
    bodies.push(JSON.parse(config.body));
    return Response.json(sample);
  }});
  const url='https://page.site.jp/';
  for (const path of ['/api/check','/api/sample']) {
    const body=JSON.stringify({url,mode:path==='/api/check'?'sample':'live',answers:{1:'pass',25:'fail'},
      snapshot:{url:'https://other.site.jp/'},report:{score:100}});
    const result=await send(server,path,{body});
    assert.equal(result.status,200);
    assert.deepEqual(result.body,sample);
  }
  assert.deepEqual(bodies,[{url},{mode:'sample'}]);
  const missing=await send(server,'/api/check',{body:JSON.stringify({mode:'sample',answers:{4:'pass'}})});
  assert.equal(missing.status,400);
  assert.equal(missing.body.error.code,'URL_REQUIRED');
  assert.equal(bodies.length,2);
});

test('hosted startup uses identical checks, pins in-flight calls and never retries across engines',async()=>{
  const {readFile}=await import('node:fs/promises');
  const {prepareStartupDiagnosis}=await import('../scripts/startup-diagnosis.mjs');
  const fixture=JSON.parse(await readFile(new URL('../fixtures/sample.json',import.meta.url)));
  const published=JSON.parse(await readFile(new URL('../public/sample.json',import.meta.url)));
  let ready=false,n8nReady=false,release,webhooks=0;
  const observed=[];
  const startup=await prepareStartupDiagnosis(async(url,options)=>{
    assert.equal(url,'http://127.0.0.1:17842/observe');
    assert.equal(options.redirect,'error');
    assert.deepEqual(options.headers,{'Content-Type':'application/json'});
    observed.push(JSON.parse(options.body));
    await new Promise(resolve=>{release=resolve;});
    return Response.json({ok:true,snapshot:fixture,private:'never expose'});
  });
  assert.equal(startup.matchesSample(published),true);
  assert.equal(startup.matchesSample({...published,report:{...published.report,score:-1}}),false);
  const server=createGateway({isReady:()=>ready,hosted:{isN8nReady:()=>n8nReady,runShared:startup.run},
    callWebhook:async()=>{webhooks++;if(webhooks>1) throw Error('private');return Response.json(published);}});
  const health=()=>send(server,'/health',{method:'GET'});
  assert.equal((await health()).status,503);
  assert.equal((await send(server,'/api/sample')).status,503);
  ready=true;
  assert.equal((await health()).body.n8nReady,false);
  assert.deepEqual((await send(server,'/api/sample')).body,{...published,engine:'shared'});
  const url='https://sample.example/';
  const pending=send(server,'/api/entry',{body:JSON.stringify({url,mode:'sample',scope:'full',engine:'n8n',snapshot:fixture.url})});
  await new Promise(resolve=>setImmediate(resolve));
  assert.deepEqual(observed,[{url,scope:'entry'}]);
  n8nReady=true;
  assert.equal((await health()).body.n8nReady,true);
  assert.deepEqual((await send(server,'/api/sample')).body,{...published,engine:'n8n'});
  release();
  assert.deepEqual((await pending).body,{...published,engine:'shared'});
  const failed=await send(server,'/api/check',{body:JSON.stringify({url})});
  assert.equal(failed.status,503);
  assert.equal(failed.body.engine,'n8n');
  assert.equal(webhooks,2);
  assert.equal(observed.length,1);
});

test('shared diagnosis strips collector internals and preserves workflow error statuses',async()=>{
  const {prepareStartupDiagnosis}=await import('../scripts/startup-diagnosis.mjs');
  let respond;
  const startup=await prepareStartupDiagnosis(()=>respond());
  const server=createGateway({hosted:{isN8nReady:()=>false,runShared:startup.run}});
  const check=()=>send(server,'/api/check',{body:JSON.stringify({url:'https://sample.example/'})});
  const error={code:'INVALID_URL',message:'URLを確認してください。'};
  respond=()=>Response.json({ok:false,error:{...error,private:'secret'},snapshot:'secret'},{status:400});
  const result=await check();
  assert.equal(result.status,422);
  assert.deepEqual(result.body,{ok:false,error,engine:'shared'});
  for(const broken of [()=>Response.json({private:'secret'}),()=>{throw Error('secret');}]) {
    respond=broken;
    const failed=await check();
    assert.equal(failed.status,503);
    assert.equal(failed.body.engine,'shared');
    assert.equal(failed.body.error.code,'COLLECTOR_UNAVAILABLE');
    assert.doesNotMatch(JSON.stringify(failed.body),/secret/);
  }
});
