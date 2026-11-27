import assert from 'node:assert/strict';
import { Readable } from 'node:stream';
import test from 'node:test';
import { createPublicHandler } from '../scripts/cloudflare-gateway.mjs';
import { WEB_PORT, WORKFLOW_ID } from '../web/server.mjs';

const origin = 'https://check.site.jp';
const upstream = 'http://127.0.0.1:' + WEB_PORT;
function call(handle, path, input = {}) {
  const req = Readable.from([Buffer.from(input.body ?? '{}')]);
  req.method = input.method ?? 'POST';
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
  }
  assert.ok(requests.every(url => url === upstream + '/health'));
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
