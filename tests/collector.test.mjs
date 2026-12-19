import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { Readable } from 'node:stream';
import { setTimeout as delay } from 'node:timers/promises';
import test from 'node:test';
import { isPublicAddress, observe, parsePageUrl, singleGet } from '../collector/observe.mjs';
import { inspectDeclaredAssets } from '../collector/assets30.mjs';
import { readPublicGuidance } from '../collector/public35.mjs';
import { evaluate127 } from '../scripts/engine.mjs';
import { makeCollector } from '../collector/server.mjs';

const page = 'https://audit.site.jp/news';
const raw = {
  statusCode: 200, headers: { 'content-type': ['text/html; charset=utf-8'] },
  tls: { authorized: true, validTo: '2027-04-01T00:00:00.000Z', protocol: 'TLSv1.3' },
};
const fake = async (response = raw, options = {}, input = page) => observe(input, {
  resolve: async () => ['93.184.216.34'], request: async () => response,
  mailDns: async () => null, head: async () => ({state:'unavailable'}),
  assets: async () => null, policy: async () => null, guidance: async () => null, dnssec: async () => ({state:'unavailable'}), manifest: async () => ({state:'unavailable'}),
  now: () => new Date('2026-11-26T00:00:00Z'), ...options,
});

test('rejects local names, IP encodings, credentials, query/fragment, and non-HTTPS destinations', () => {
  for (const url of [
    'http://site.jp/', 'https://user:pass@site.jp', 'https://@site.jp/', 'https://site.jp:8443',
    'https://[::1]/', 'https://127.1/', 'https://0x7f000001/', 'https://site.jp/?', 'https://site.jp/#',
    'https://site.jp/?x=1', 'https://site.jp/#id', 'https://foo.localhost/', 'https://node.internal/',
    'https://home.arpa/', 'https://server/', 'https://site.jp./', 'https://site.jp\\elsewhere.com',
    'https://foo%2elocal/', 'https://foo..site.jp/', 'https://site.jp/t\nr',
  ]) assert.throws(() => parsePageUrl(url), undefined, url);
  assert.equal(parsePageUrl('https://公的.みんな:443/資料').hostname, new URL('https://公的.みんな/').hostname);
  assert.equal(parsePageUrl(page).pathname, '/news');
});

test('checks IPv4/v6 special ranges, mapped addresses, and IPv6 scope', () => {
  for (const denied of [
    '0.1.2.3', '10.0.0.1', '100.64.2.3', '127.255.0.2', '169.254.169.254', '172.31.255.255',
    '192.0.0.9', '192.31.196.1', '192.52.193.2', '192.88.99.2', '192.168.255.2', '192.175.48.1',
    '198.19.255.255', '203.0.113.10', '224.0.0.1', '239.255.255.255', '255.255.255.255',
    '168.63.129.16', '::1', '::ffff:10.0.0.1', 'fe80::1%en0', '64:ff9b::7f00:1', 'fd00::1',
    '2001::1', '2001:2::1', '2001:db8::1', '2002:7f00:1::', '2620:4f:8000::1', '3fff::1', '2::1',
  ]) assert.equal(isPublicAddress(denied), false, denied);
  for (const allowed of ['1.1.1.1', '93.184.216.34', '2606:4700:4700::1111']) assert.ok(isPublicAddress(allowed), allowed);
});

test('fails before a request when an answer set is empty, malformed or mixed private/public', async () => {
  for (const addresses of [[], ['93.184.216.34', 'fd00::1'], ['malformed']]) {
    let sent = false;
    await assert.rejects(fake(raw, { resolve: async () => addresses, request: async () => { sent = true; } }), { code: 'UNAVAILABLE_HOST' });
    assert.equal(sent, false);
  }
});

test('pins direct HTTPS transport to the selected literal IP with original SNI and Host and only returns structural HTML evidence', async () => {

  const stubGet = (options, respond) => {
    assert.equal(options.hostname, '93.184.216.34');
    assert.equal(options.servername, 'audit.site.jp');
    assert.equal(options.headers.Host, 'audit.site.jp');
    assert.equal(options.path, '/news');
    assert.equal(options.port, 443);
    assert.equal(options.rejectUnauthorized, true);
    assert.equal(options.agent, false);
    assert.equal(options.method, 'GET');
    assert.equal(options.headers.Cookie, undefined);
    assert.equal(options.headers.Authorization, undefined);
    queueMicrotask(() => respond(Object.assign(Readable.from([Buffer.from('<html lang="ja"><title>Private test content</title></html>')]), {
      socket: {
        authorized: true, getPeerCertificate: () => ({valid_to: 'Apr 1 00:00:00 2027 GMT'}),
        getProtocol: () => 'TLSv1.3',
      },
      statusCode: 200, headersDistinct: raw.headers,
    })));
    return new EventEmitter();
  };
  const s = await fake(raw, { request: (url, address, signal) => singleGet(url, address, signal, stubGet) });
  assert.equal(s.url, page);
  assert.equal(s.checkedAt, '2026-11-26T00:00:00.000Z');
  assert.deepEqual(s.tls, {...raw.tls,cipher:null,ocspStapled:false,ocspAdvertised:false});
  assert.ok(s.html);
  assert.ok(!JSON.stringify(s).includes('Private test content'));
});

test('redacts cookies, CSP sources/nonces/reports, unknown headers and unknown policy values', async () => {
  const secrets = ['my-csrf-cookie', 'very-secret', 'private.customer.com', 'private-bucket', 'bXlzZWNyZXQ=', 'secret-token', 'unknown-dir-secret'];
  const { headers } = await fake({...raw, headers: {
    ...raw.headers,
    'set-cookie': [
      '__Host-my-csrf-cookie=very-secret; Secure; HttpOnly; SameSite=Strict; Path=/; Partitioned',
      'my-csrf-cookie=secret-token; SameSite=Mystery; Domain=private.customer.com; Path=/private-bucket',
    ],
    'authorization': ['very-secret'], 'x-extra': ['secret-token'],
    'content-security-policy': ["default-src 'self'; script-src 'nonce-bXlzZWNyZXQ=' https://private.customer.com/private-bucket; report-uri https://private.customer.com/secret-token; unknown-dir-secret very-secret"],
    'strict-transport-security': ['max-age="86400"; includeSubDomains; a="very-secret;secret-token"; b'],
    'x-content-type-options': ['nosniff, very-secret'], 'x-frame-options': ['DENY, very-secret'],
    'referrer-policy': ['very-secret, no-referrer'],
  }});
  for (const secret of secrets) assert.ok(!JSON.stringify(headers).includes(secret), secret);
  assert.deepEqual(headers['set-cookie'], [
    '__Host-cookie=; Secure; HttpOnly; SameSite=Strict; Path=/; Partitioned',
    'cookie=; SameSite=invalid; Domain=present; Path=other',
  ]);
  assert.match(headers['content-security-policy'][0], /'nonce-YQ==' https:\/\/example.org/);
  assert.equal(headers['strict-transport-security'][0], 'max-age=86400; includesubdomains');
  assert.equal(headers['x-content-type-options'][0], 'nosniff, invalid');
  assert.equal(headers['x-frame-options'][0], 'DENY, invalid');
  assert.equal(headers['referrer-policy'][0], 'invalid, no-referrer');
});

test('malformed or duplicate HSTS directives retain invalid state after redaction', async () => {
  for (const value of ['max-age=999;includeSubDomains=wrong', 'max-age=999;a;x=2;A=v', 'max-age=9;not valid', 'max-age=9; x="unterminated']) {
    const { headers } = await fake({...raw, headers: {...raw.headers, 'strict-transport-security': [value]}});
    assert.equal(headers['strict-transport-security'][0], 'max-age=invalid', value);
  }
});

test('returns a partial snapshot for unsupported redirects, HTTP errors, non-HTML pages and TLS errors', async () => {
  for (const [response, code] of [
    [{...raw, statusCode: 302, headers: {location: ['http://dest/?secret']}}, 'REDIRECT'],
    [{...raw, statusCode: 404}, 'HTTP_STATUS'],
    [{...raw, statusCode: 204}, 'NOT_HTML'],
    [{...raw, headers: {'content-type': ['application/json']}}, 'NOT_HTML'],
    [{...raw, headers: {'content-type': ['text/html', 'application/json']}}, 'NOT_HTML'],
    [{...raw, tls: {authorized: false}}, 'TLS_ERROR'],
  ]) {
    const requested = [];
    let policyCalls = 0;
    const snapshot = await fake(raw, {
      request: async target => { requested.push(target.href); return response; },
      head: async () => ({state:'observed', status:301, redirect:'same-https'}),
      mailDns: async () => ({caa:{state:'absent'}}),
      policy: async () => {policyCalls++;},
    });
    assert.deepEqual(requested, [page]);
    assert.equal(policyCalls, 0);
    assert.equal(snapshot.pageFailure.code, code);
    assert.equal(snapshot.httpEntry.redirect, 'same-https');
    assert.equal(snapshot.dns.caa.state, 'absent');
    assert.deepEqual(snapshot.headers, {});
    assert.deepEqual(snapshot.coveragePages, {requested:0,observed:0});
    assert.doesNotMatch(JSON.stringify(snapshot), /dest|secret/);
  }
});
test('returns only public-facing TLS/network errors', async () => {
  for (const [code, expected] of [['CERT_HAS_EXPIRED','TLS_ERROR'], ['ENETUNREACH','FETCH_ERROR'], ['ABORT_ERR','TIMEOUT']]) {
    const snapshot = await fake(raw, {request: async () => { throw Object.assign(new Error('private detail'), { code }); }});
    assert.equal(snapshot.pageFailure.code, expected);
    assert.doesNotMatch(JSON.stringify(snapshot), /private detail/);
  }
});

test('deadline during resolution prevents access; deadline after resolution returns partial observations', async () => {
  const stall = (...args) => delay(1000, undefined, { signal: args.at(-1) });
  await assert.rejects(fake(raw, {resolve:stall, timeout:12}), {code:'TIMEOUT'});
  const snapshot = await fake(raw, {request:stall, timeout:12});
  assert.equal(snapshot.pageFailure.code, 'TIMEOUT');
  assert.deepEqual(snapshot.coveragePages, {requested:0,observed:0});
});

test('normalizes a public HTTP input and sends its page path over HTTPS only', async () => {
  let headCalls = 0;
  const requests = [];
  const input = 'http://audit.site.jp:80/news';
  const snapshot = await fake(raw, {
    request: async target => { requests.push(target.href); return raw; },
    head: async (target,address) => {
      headCalls++;
      assert.equal(target.hostname, 'audit.site.jp');
      assert.equal(address, '93.184.216.34');
      return {state:'observed',status:301,redirect:'same-https'};
    },
  }, input);
  assert.equal(headCalls, 1);
  assert.deepEqual(requests, [page]);
  assert.equal(snapshot.url, page);
  assert.equal(snapshot.requestedUrl, 'http://audit.site.jp/news');
  for (const invalid of ['http://audit.site.jp:443/news','http://audit.site.jp:1234/news',
    'http://@audit.site.jp/','http://audit.site.jp/?','http://audit.site.jp/#','http://audit%2esite.jp/']) {
    await assert.rejects(fake(raw, {}, invalid), {code:'INVALID_URL'});
  }
});

test('validates and pins a www redirect separately while observing the input host HTTP entry', async () => {
  const pins = {'audit.site.jp':'93.184.216.34','www.audit.site.jp':'1.1.1.1'};
  const resolved = [];
  const requests = [];
  const heads = [];
  const policies = [];
  const input = 'https://audit.site.jp/';
  const snapshot = await fake(raw, {
    resolve: async host => { resolved.push(host); return [pins[host]]; },
    request: async (target,address) => {
      requests.push([target.href,address]);
      if (target.href === input) return {...raw,statusCode:301,headers:{location:['https://www.audit.site.jp/']}};
      if (target.pathname === '/') return {...raw,statusCode:302,headers:{location:['/ja/']}};
      return raw;
    },
    head: async (target,address) => { heads.push([target.hostname,address]); return {state:'unavailable'}; },
    policy: async (target,address) => { policies.push([target.hostname,address]); return null; },
  }, input);
  assert.deepEqual(resolved, Object.keys(pins));
  assert.deepEqual(requests, [
    [input,pins['audit.site.jp']], ['https://www.audit.site.jp/',pins['www.audit.site.jp']],
    ['https://www.audit.site.jp/ja/',pins['www.audit.site.jp']],
  ]);
  assert.deepEqual(heads, [['audit.site.jp',pins['audit.site.jp']]]);
  assert.deepEqual(policies, [['www.audit.site.jp',pins['www.audit.site.jp']]]);
  assert.equal(snapshot.url, 'https://www.audit.site.jp/ja/');
  assert.equal(snapshot.requestedUrl, input);
  assert.equal(snapshot.redirectHops, 2);
  assert.equal(snapshot.pageFailure, undefined);
});

test('does not follow disallowed destinations, duplicate locations or redirect loops', async () => {
  for (const locations of [
    ['https://unrelated.site.jp/'], ['/account/members'], ['/?token=hidden'],
    ['https://www.audit.site.jp:8080/'], ['https://user@www.audit.site.jp/'],
    ['/ja/','/en/'], ['/news'], ['http://audit.site.jp/'],
  ]) {
    const calls = [];
    const snapshot = await fake(raw, {
      request: async target => { calls.push(target.href); return {...raw,statusCode:302,headers:{location:locations}}; },
    });
    assert.deepEqual(calls, [page]);
    assert.equal(snapshot.pageFailure.code, 'REDIRECT');
    assert.equal(snapshot.redirectHops, 0);
    assert.equal(snapshot.redirectDowngrade === true, locations[0].startsWith('http://'));
    assert.doesNotMatch(JSON.stringify(snapshot), /token=hidden|unrelated\.site\.jp|account\/members|user@/);
  }
});

test('rejects a redirect resolving to a nonpublic IP before requesting the new host', async () => {
  const requests = [];
  const heads = [];
  await assert.rejects(fake(raw, {
    resolve: async host => host.startsWith('www.') ? ['93.184.216.34','10.0.0.1'] : ['93.184.216.34'],
    request: async target => {
      requests.push(target.hostname);
      return {...raw,statusCode:307,headers:{location:['https://www.audit.site.jp/']}};
    },
    head: async target => { heads.push(target.hostname); return {state:'unavailable'}; },
  }), {code:'UNAVAILABLE_HOST'});
  assert.deepEqual(requests, ['audit.site.jp']);
  assert.deepEqual(heads, []);
});

function serveHtml(target,address,signal,markup,status=200) {
  const get = (_options,respond) => {
    const response = Object.assign(Readable.from([Buffer.from(markup)]), {
      socket:{authorized:true,getPeerCertificate:() => ({}),getProtocol:() => 'TLSv1.3'},
      statusCode:status,headersDistinct:raw.headers,
    });
    queueMicrotask(() => respond(response));
    return new EventEmitter();
  };
  return singleGet(target,address,signal,get);
}

test('samples at most four explicitly linked public pages on the original pin and keeps successful observations', async () => {
  const requested = [];
  const manifests = [];
  const markup = '<link rel="manifest" href="/assets/site.webmanifest">' +
    '<a href="https://else.site.jp/about">unrelated</a><a href="/about?token=hidden">private</a>' +
    '<a href="/news/">current</a><a href="/unknown-path">other</a>' +
    '<a href="/about">about</a><a href="/about">again</a><a href="/">home</a>' +
    '<a href="/company">company</a><a href="/services">services</a><a href="/help">help</a>';
  const snapshot = await fake(raw, {
    request: async (target,address,signal) => {
      requested.push([target.href,address]);
      if (target.pathname === '/news') return serveHtml(target,address,signal,markup);
      if (target.pathname === '/services') throw Error('test-network-details');
      if (target.pathname === '/company') return {...raw,statusCode:303,headers:{location:['/privacy']}};
      return serveHtml(target,address,signal,'<a href="/faq">secondary links are ignored</a>');
    },
    manifest: async (target,address) => {
      manifests.push([target.href,address]);
      return {state:'valid',status:200};
    },
  });
  assert.deepEqual(requested,[page,'https://audit.site.jp/about','https://audit.site.jp/',
    'https://audit.site.jp/company','https://audit.site.jp/services'].map(url => [url,'93.184.216.34']));
  assert.deepEqual(manifests,[['https://audit.site.jp/assets/site.webmanifest','93.184.216.34']]);
  assert.deepEqual(snapshot.manifest,{state:'valid',status:200});
  assert.deepEqual(snapshot.pages.map(child => child.url),['https://audit.site.jp/about','https://audit.site.jp/']);
  assert.deepEqual(snapshot.pages.map(child => child.isHomepage),[false,true]);
  assert.deepEqual(snapshot.coveragePages,{requested:4,observed:2});
  assert.doesNotMatch(JSON.stringify(snapshot), /test-network-details|token=hidden|else\.site\.jp|unknown-path|secondary links/);
});

test('skips offsite, query-bearing, nonconventional or undeclared manifests', async () => {
  for (const tag of ['', '<link rel="manifest" href="https://else.site.jp/manifest.json">',
    '<link rel="manifest" href="/assets/manifest.json?private=demo">','<link rel="manifest" href="/account/manifest.json">']) {
    let called = false;
    const snapshot = await fake(raw, {
      request:(target,address,signal) => serveHtml(target,address,signal,tag),
      manifest:async () => {called = true; return {state:'valid',status:200};},
    });
    assert.equal(called,false);
    assert.equal(snapshot.manifest,null);
    assert.doesNotMatch(JSON.stringify(snapshot), /private=demo|else\.site\.jp|account\/manifest/);
  }
});

test('cancels stalled auxiliary observations without losing the successfully fetched page', async () => {
  const aborted = [];
  const stall = async (name,signal) => {
    try { await delay(1000,undefined,{signal}); }
    catch (error) { aborted.push(name); throw error; }
  };
  const snapshot = await fake(raw, {
    timeout:50,
    request:async (target,_address,signal) => target.href === page ? {...raw,links:['/about'],manifestPath:'/manifest.json'} : stall('child',signal),
    head:(_target,_address,signal) => stall('head',signal),
    mailDns:(_host,signal) => stall('dns',signal),
    manifest:(_target,_address,signal) => stall('manifest',signal),
    policy:(_target,_address,signal) => stall('policy',signal),
  });
  assert.deepEqual(aborted.sort(), ['child','dns','head','manifest','policy']);
  assert.equal(snapshot.statusCode,200);
  assert.equal(snapshot.pageFailure,undefined);
  assert.equal(snapshot.dns,null);
  assert.equal(snapshot.securityTxt,null);
  assert.deepEqual(snapshot.httpEntry,{state:'unavailable'});
  assert.deepEqual(snapshot.manifest,{state:'unavailable'});
  assert.deepEqual(snapshot.coveragePages,{requested:1,observed:0});
});

function call(server, body, { method = 'POST', path = '/observe', type = 'application/json' } = {}) {
  const req = Readable.from([Buffer.from(body)]);
  Object.assign(req, { method, url: path, headers: { 'content-type': type } });
  return new Promise(resolve => {
    const response = { statusCode: 200, setHeader() {}, end(data) { resolve({ status: this.statusCode, body: JSON.parse(data) }); } };
    server.emit('request', req, response);
  });
}

test('internal HTTP handler validates shape/size and returns the n8n envelope', async () => {
  let calls = 0;
  const server = makeCollector({inspect: async () => { calls++; return await fake(); }});
  for (const [input, options, status] of [
    ['{}', {}, 400], ['null', {}, 400], ['×', {}, 400], ['{}', {path: '/else'}, 404],
    ['{}', {type: 'text/plain'}, 415], ['x'.repeat(8300), {}, 413],
  ]) {
    const res = await call(server, input, options);
    assert.equal(res.status, status);
    assert.equal(res.body.ok, false);
    assert.ok(res.body.error.message);
  }
  const res = await call(server, JSON.stringify({url: page}));
  assert.equal(calls, 1);
  assert.equal(res.body.ok, true);
  assert.equal(res.body.snapshot.url, page);
});

test('caps concurrent requests and frees the slot after an error', async () => {
  let started;
  const inspected = new Promise(resolve => { started = resolve; });
  const server = makeCollector({limit: 1, inspect: () => new Promise((_, reject) => { started(reject); })});
  const pending = call(server, JSON.stringify({url: page}));
  const rejectRequest = await inspected;
  assert.equal((await call(server, JSON.stringify({url: page}))).status, 429);
  rejectRequest(new Error('hidden'));
  assert.equal((await pending).body.error.code, 'INTERNAL_ERROR');
  assert.equal((await call(server, '{}')).status, 400);
});

test('URL observation joins sitemap entries only to successful navigation and passes DNSSEC facts into scoring', async () => {
  const requested=[];
  const document=(body,contentType)=>({status:200,contentType,bytes:Buffer.from(body)});
  const observePublicDocs=(target,address,signal,children)=>readPublicGuidance(target,address,signal,children,async resource=>{
    assert.equal(address,'93.184.216.34');
    requested.push(resource.href);
    if (resource.pathname==='/robots.txt') return document('User-agent: *\nAllow: /\nSitemap: '+target.origin+'/sitemap.xml','text/plain');
    const entries=[target.href,new URL('/about',target).href];
    return document('<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'+entries.map(u=>'<url><loc>'+u+'</loc></url>').join('')+'</urlset>','application/xml');
  });
  const dnssec=async (hostname,signal,{family})=>{
    assert.equal(hostname,'audit.site.jp');
    assert.equal(family,4);
    assert.ok(!signal.aborted);
    return {state:'validated',rrType:'A'};
  };
  for (const observeChild of [true,false]) {
    const snapshot=await fake(raw,{
      request:(target,address,signal)=>target.pathname==='/about' && !observeChild
        ? Promise.reject(Error('missing child')) : serveHtml(target,address,signal,'<a href="/about">About</a>'),
      guidance:observePublicDocs,dnssec,
    });
    const report=evaluate127(snapshot);
    assert.equal(report.checks[66].status,'pass');
    assert.equal(report.checks[70].status,'pass');
    assert.equal(report.checks[71].status,observeChild?'pass':'unknown');
    assert.equal(report.checks.length,127);
    assert.doesNotMatch(JSON.stringify(snapshot.publicGuidance),/about|audit\.site/);
  }
  assert.deepEqual(requested,['/robots.txt','/sitemap.xml','/robots.txt','/sitemap.xml'].map(path=>new URL(path,page).href));
});

test('a failed page skips public documents and preserves only independently observed DNSSEC', async () => {
  let fetched=false;
  const snapshot=await fake({...raw,statusCode:503},{
    guidance:async()=>{fetched=true;},
    dnssec:async()=>({state:'validated',rrType:'A'}),
  });
  const report=evaluate127(snapshot);
  assert.equal(fetched,false);
  assert.equal(report.score,null);
  assert.equal(report.checks[66].status,'pass');
  assert.equal(report.checks[70].status,'unknown');
  assert.equal(report.checks[71].status,'unknown');
});

test('error headers from existing navigation are counted without exporting a destination, body or debug token',async()=>{
  const root=await fake(raw,{request:async(target,ip,signal)=>{
    if (target.pathname==='/about') return {...raw,statusCode:410,headers:{'content-type':['text/html'],'x-debug-token':['private-error-id']}};
    const result=await serveHtml(target,ip,signal,'<a href="/about">About</a>');
    result.headers['content-security-policy']=["default-src 'self'"];
    return result;
  }});
  assert.equal(root.pages.length,0);
  assert.equal(root.linkedPageErrors.length,1);
  assert.deepEqual(root.coveragePages,{requested:1,observed:0});
  assert.doesNotMatch(JSON.stringify(root.linkedPageErrors),/private-error-id|about|https?:/);
  const statuses=evaluate127(root).checks;
  for (const [n,expected] of [[76,'pass'],[77,'warn'],[78,'warn'],[122,'warn']]) assert.equal(statuses[n-1].status,expected,'No.'+n);
});

test('a declared public script is resolved, pinned and summarized before n8n evaluates the page', async () => {
  const cdn='static.unit-site.jp';
  const documents=[];
  const assetReads=[];
  const redirects=[];
  for (const permitted of [true,false]) {
    const snapshot=await fake(raw,{
      resolve:async host=>host===cdn ? (permitted?['93.184.216.35']:['93.184.216.35','10.0.0.2']) : ['93.184.216.34'],
      request:async (target,ip,signal)=>{
        redirects.push(target.pathname);
        const rootPage=target.pathname==='/news';
        const markup=rootPage ? '<a href="/about">about</a><script src="https://'+cdn+'/assets/theme.js"></script><form method="post"><input name="pass" type="password"></form>' : '<title>About</title>';
        const result=await serveHtml(target,ip,signal,markup);
        result.headers={...result.headers,'content-security-policy':["script-src 'self' https://"+cdn]};
        return result;
      },
      assets:(pages,options)=>{
        documents.push(pages.map(doc=>doc.url));
        return inspectDeclaredAssets(pages,{...options,read:async (asset,ip)=>{
          assetReads.push([asset.href,ip]);
          const mime='application/javascript';
          return {url:asset.href,status:200,bytes:Buffer.from('const siteSetting = "ocean";'),headers:{'content-type':[mime]},contentType:mime,truncated:false};
        }});
      },
    });
    assert.equal(snapshot.scriptAssets.inspected,permitted?1:0);
    assert.equal(snapshot.pages[0].scriptAssets.declared,0);
    const report=evaluate127(snapshot);
    for (const n of [26,49,105]) assert.equal(report.checks[n-1].status,permitted?'pass':'unknown','No.'+n);
    assert.equal(report.checks[42].status,permitted?'na':'unknown');
    assert.equal(report.checks[51].status,permitted?'na':'unknown');
    assert.doesNotMatch(JSON.stringify(snapshot),/siteSetting|ocean|theme\.js|static\.unit-site/);
  }
  assert.deepEqual(documents,Array(2).fill([page,new URL('/about',page).href]));
  assert.deepEqual(assetReads,[['https://'+cdn+'/assets/theme.js','93.184.216.35']]);
  assert.deepEqual(redirects,['/news','/about','/news','/about']);
});
