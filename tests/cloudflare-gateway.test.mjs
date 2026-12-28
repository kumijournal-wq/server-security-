import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { Readable } from 'node:stream';
import test from 'node:test';
import { createPublicHandler, hostedGatewayConfig } from '../scripts/cloudflare-gateway.mjs';
import { WEB_PORT, WORKFLOW_ID } from '../web/server.mjs';

const origin = 'https://check.site.jp';
const upstream = 'http://127.0.0.1:' + WEB_PORT;
function call(handle, path, input = {}) {
  const req = Readable.from([Buffer.from(input.body ?? '{}')]);
  req.method = input.method ?? 'POST';
  req.socket = input.socket;
  req.headers = { host: 'check.site.jp', 'content-type': 'application/json', ...input.headers };
  req.url = path;
  const response = {};
  return handle(req, {
    writeHead(status, headers) { Object.assign(response, { status, headers }); },
    end(data) { response.text = data?.toString(); },
  }).then(() => response);
}
function running(extra = {}) {
  const requests = [];
  const handle = createPublicHandler({
    publicOrigin: origin, approvedTargets: 'OWNER.site.jp',
    fetchLocal: async (url, options) => {
      requests.push({ url, options });
      if (url === upstream + '/health') return Response.json({ app: 'n8n-site-check', workflowId: WORKFLOW_ID, ready: true });
      return Response.json({ ok: true });
    },
    ...extra,
  });
  return { handle, requests };
}

test('public host, paths, and POST origin are checked before any upstream request', async () => {
  const { handle, requests } = running();
  for (const [path, method, headers, expected] of [
    ['/api/check', 'POST', { origin: 'https://other.site.jp' }, 403],
    ['/api/sample', 'POST', { host: '127.0.0.1:' + WEB_PORT }, 403],
    ['/api/sample', 'POST', { 'sec-fetch-site': 'cross-site' }, 403],
    ['/api/entry', 'POST', {}, 404], ['/webhook', 'POST', {}, 404],
    ['/rest/settings', 'GET', {}, 404], ['/observe', 'POST', {}, 404],
    ['/app.js?next=admin', 'GET', {}, 404], ['/api/check', 'GET', {}, 404],
    ['/?utm_source=share', 'POST', {}, 404], ['/api/sample?x=1', 'POST', {}, 404],
    ['/health?x=1', 'GET', {}, 404], ['/README.md', 'GET', {}, 404],
    ['//index.html?utm_source=share', 'GET', {}, 404], ['/?x=1', 'HEAD', { host: 'other.site.jp' }, 403],
    ['/health', 'TRACE', {}, 404], ['/api/check', 'POST', { 'content-type': 'text/plain' }, 415],
  ]) assert.equal((await call(handle, path, { method, headers })).status, expected);
  assert.equal((await call(handle, '/api/check', { body: 'x'.repeat(4097) })).status, 413);
  assert.equal((await call(handle, '/api/check', { body: '{}' })).status, 400);
  assert.deepEqual(requests, []);
});

test('scope is calculated from the submitted hostname and explicit config, with no public scope overrides', async () => {
  const { handle, requests } = running();
  const targets = [
    ['https://owner.site.jp/about', true], ['https://check.site.jp/', true],
    ['https://www.owner.site.jp/', false], ['https://owner.site.jp.thirdparty.org/', false],
    ['https://owner.site.jp@sample.org/', false], ['https://external.site.jp/index.html', false],
    ['https://owner.site.jp:8443/', false],
  ];
  for (const [url, full] of targets) {
    const body = JSON.stringify({ url, scope: 'full', mode: 'sample', answers: { 1: 'pass' } });
    const response = await call(handle, '/api/check', { body, headers: {
      origin, 'x-forwarded-host': 'external.site.jp', authorization: 'unused', cookie: 'unused',
    } });
    assert.equal(response.status, 200);
    const request = requests.at(-1);
    assert.equal(request.url, upstream + (full ? '/api/check' : '/api/entry'));
    assert.deepEqual(JSON.parse(request.options.body), full ? { url } : { url, scope: 'entry' });
    assert.deepEqual(request.options.headers, { 'Content-Type': 'application/json' });
    assert.equal(request.options.redirect, 'error');
  }
});

test('health and diagnosis fail closed on a different backend release or offline backend', async () => {
  const requests = [];
  for (const fetchLocal of [
    async url => { requests.push(url); return Response.json({ app: 'n8n-site-check', ready: true, workflowId: 'other' }); },
    async url => { requests.push(url); throw Error('private transport information'); },
  ]) {
    const { handle } = running({ fetchLocal });
    const health = await call(handle, '/health', { method: 'GET' });
    assert.equal(health.status, 503);
    const report = await call(handle, '/api/check', { body: JSON.stringify({ url: 'https://sample.org/' }) });
    assert.equal(report.status, 503);
    assert.doesNotMatch(report.text, /private transport/);
    assert.equal((await call(handle, '/api/sample')).status, 503);
  }
  assert.ok(requests.every(url => url === upstream + '/health'));
});

test('public assets and shared homepage links work without an upstream, including HEAD', async () => {
  let calls = 0;
  const { handle } = running({ fetchLocal: async () => { calls++; throw Error('offline'); } });
  for (const [path, name, type] of [
    ['/', 'index.html', 'text/html'], ['/index.html', 'index.html', 'text/html'],
    ['/?utm_source=share', 'index.html', 'text/html'], ['/index.html?from=chat', 'index.html', 'text/html'],
    ...['app.js','history.js','repair.js','local-zip.js','workbench.js','wp-server.js','wp-plugin.js','wordpress.js','wp-sample.js'].map(name=>['/'+name,name,'text/javascript']), ['/style.css', 'style.css', 'text/css'],
    ['/sample.json', 'sample.json', 'application/json'], ['/sample-data.js', 'sample-data.js', 'text/javascript'],
  ]) {
    const expected = await readFile(new URL('../public/' + name, import.meta.url));
    const get = await call(handle, path, { method: 'GET' });
    assert.equal(get.status, 200);
    assert.equal(get.text, expected.toString());
    assert.equal(get.headers['Content-Type'], type + '; charset=utf-8');
    assert.equal(get.headers['Content-Length'], expected.byteLength);
    assert.equal(get.headers['Strict-Transport-Security'], 'max-age=86400');
    assert.equal(get.headers['X-Content-Type-Options'], 'nosniff');
    assert.match(get.headers['Content-Security-Policy'], /frame-ancestors 'none'/);
    const head = await call(handle, path, { method: 'HEAD' });
    assert.equal(head.status, 200);
    assert.deepEqual(head.headers, get.headers);
    assert.equal(head.text, undefined);
  }
  assert.equal(calls, 0);
});

test('public rate window limits the same visitor, then recovers; static assets consume no quota', async () => {
  let time = 1000;
  const { handle } = running({ now: () => time });
  for (let i = 0; i < 8; i++) assert.equal((await call(handle, '/api/sample')).status, 200);
  const busy = await call(handle, '/api/sample');
  assert.equal(busy.status, 429);
  assert.equal(busy.headers['Retry-After'], '60');
  assert.equal((await call(handle, '/style.css', { method: 'GET' })).status, 200);
  time += 60_000;
  assert.equal((await call(handle, '/api/sample')).status, 200);
});

test('public diagnostic load is bounded across different visitors and in-flight operations', async () => {
  const { handle } = running();
  for (let i = 0; i < 24; i++) {
    const result = await call(handle, '/api/sample', { headers: { 'cf-connecting-ip': '192.0.2.' + (i + 1) } });
    assert.equal(result.status, 200);
  }
  assert.equal((await call(handle, '/api/sample', { headers: { 'cf-connecting-ip': '192.0.2.100' } })).status, 429);

  let release, announce;
  const gate = new Promise(resolve => { release = resolve; });
  const active = new Promise(resolve => { announce = resolve; });
  let started = 0;
  const { handle: slow } = running({ fetchLocal: async url => {
    if (url.endsWith('/health')) return Response.json({ app: 'n8n-site-check', workflowId: WORKFLOW_ID, ready: true });
    if (++started === 3) announce();
    await gate;
    return Response.json({ ok: true });
  } });
  const pending = Promise.all([call(slow, '/api/sample'), call(slow, '/api/sample'), call(slow, '/api/sample')]);
  await active;
  assert.equal((await call(slow, '/api/sample')).status, 429);
  release();
  assert.ok((await pending).every(response => response.status === 200));
  assert.equal((await call(slow, '/api/sample')).status, 200);
});

test('wildcards, subpaths, userinfo and IPs cannot configure public host approval', () => {
  for (const setting of ['*', '*.example.org', 'example.org/path', 'https://example.org', 'a@example.org', '127.0.0.1']) {
    assert.throws(() => running({ approvedTargets: setting }));
  }
  for (const address of ['http://sample.org', 'https://sample.org/path', 'https://127.0.0.1', '', 'https://user@sample.org']) {
    assert.throws(() => running({ publicOrigin: address }));
  }
});

test('hosted mode accepts its configured HTTPS origin or the assigned Render origin and a distinct port', () => {
  const render={RENDER_EXTERNAL_URL:'https://site-signal-ci.onrender.com',PORT:'10000'};
  assert.deepEqual(hostedGatewayConfig(render),{publicOrigin:render.RENDER_EXTERNAL_URL,approvedTargets:'',port:10000});
  assert.deepEqual(hostedGatewayConfig({...render,SITE_CHECK_PUBLIC_ORIGIN:origin,SITE_CHECK_PUBLIC_TARGETS:'owner.site.jp'}),
    {publicOrigin:origin,approvedTargets:'owner.site.jp',port:10000});
  assert.equal(hostedGatewayConfig({SITE_CHECK_PUBLIC_ORIGIN:origin}).port,8080);
  for (const env of [{},{RENDER_EXTERNAL_URL:'https://site.other.org'},
    {RENDER_EXTERNAL_URL:'https://site.onrender.com.other.org'},{...render,SITE_CHECK_PUBLIC_ORIGIN:'http://bad.test'}]) {
    assert.throws(()=>hostedGatewayConfig(env));
  }
  for (const value of ['','0','1.1','-5','1e2','8080/foo','65536','17840','17841','17842','17843']) {
    assert.throws(()=>hostedGatewayConfig({...render,PORT:value}));
  }
});

test('hosted peer quotas ignore client-supplied forwarding headers and canonical health tracks readiness', async () => {
  let ready=false, calls=0;
  const handle=createPublicHandler({publicOrigin:origin,directHosting:true,fetchLocal:async url=>{
    if(url===upstream+'/health') return Response.json({app:'n8n-site-check',workflowId:WORKFLOW_ID,ready});
    calls++;return Response.json({ok:true});
  }});
  assert.equal((await call(handle,'/health',{method:'GET'})).status,503);
  ready=true;
  assert.equal((await call(handle,'/health',{method:'GET'})).status,200);
  assert.equal((await call(handle,'/health',{method:'GET',headers:{host:'other.site.jp','x-forwarded-host':'check.site.jp'}})).status,403);
  const post=(peer,i)=>call(handle,'/api/sample',{socket:{remoteAddress:peer},headers:{
    'cf-connecting-ip':'192.0.2.'+i,'x-forwarded-for':'203.0.113.'+i,'forwarded':'for=203.0.113.'+i}});
  for(let i=1;i<=8;i++) assert.equal((await post('192.0.2.200',i)).status,200);
  assert.equal((await post('192.0.2.200',9)).status,429);
  assert.equal((await post('192.0.2.201',9)).status,200);
  assert.equal(calls,9);
});

test('hosted health distinguishes shared availability from verified n8n and hides backend details',async()=>{
  let state;
  const fetchLocal=async()=>{
    if (!state) throw Error('private');
    return Response.json({app:'n8n-site-check',workflowId:WORKFLOW_ID,private:'secret',...state});
  };
  const hosted=createPublicHandler({publicOrigin:origin,directHosting:true,fetchLocal});
  for (const [value,ready,n8nReady] of [
    [null,false,false],[{ready:false,n8nReady:true},false,false],
    [{ready:true,n8nReady:false},true,false],[{ready:true,n8nReady:true},true,true],
    [{ready:true,n8nReady:true,workflowId:'old'},false,false]
  ]) {
    state=value;
    const response=await call(hosted,'/health',{method:'GET'});
    assert.equal(response.status,ready?200:503);
    assert.deepEqual(JSON.parse(response.text),{ready,n8nReady,workflowId:WORKFLOW_ID});
  }
  state={ready:true,n8nReady:true};
  const tunnel=createPublicHandler({publicOrigin:origin,fetchLocal});
  assert.deepEqual(JSON.parse((await call(tunnel,'/health',{method:'GET'})).text),{ready:true,workflowId:WORKFLOW_ID});
});
