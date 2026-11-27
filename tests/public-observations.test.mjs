import assert from 'node:assert/strict';
import {EventEmitter} from 'node:events';
import https from 'node:https';
import {Readable} from 'node:stream';
import test from 'node:test';
import {httpEntryHead, readManifest, readSecurityPolicy} from '../collector/public-observations.mjs';
import {observeStylesheet} from '../collector/stylesheet25.mjs';

const page = new URL('https://audit.site.jp/reports/private-name');
const address = '93.184.216.34';
const signal = new AbortController().signal;
const manifest = new URL('/assets/site.webmanifest',page);
const checkedAt = new Date('2026-11-27T00:00:00Z');

function validateConnection(options,expectedPath,secure) {
  assert.equal(options.hostname,address);
  assert.equal(options.family,4);
  assert.equal(options.port,secure ? 443 : 80);
  assert.equal(options.agent,false);
  assert.equal(options.signal,signal);
  assert.equal(options.path,expectedPath);
  assert.equal(options.headers.Host,page.hostname);
  assert.equal(options.headers['Accept-Encoding'],'identity');
  assert.ok(!Object.keys(options.headers).some(key => /^(cookie|authorization|origin|referer)$/i.test(key)));
  if (secure) {
    assert.equal(options.servername,page.hostname);
    assert.equal(options.rejectUnauthorized,true);
  }
}

test('sends one address-pinned HTTP HEAD /, classifies Location, and never follows or reveals the target', async () => {
  for (const [status,location,category] of [
    [200,undefined,'none'],[301,'https://audit.site.jp/?private=secret','same-https'],
    [308,'https://www.audit.site.jp/reports','same-https'],[302,'https://else.site.jp/private','other-https'],
    [301,'https://audit.site.jp:8443/private','other-https'],[303,'/private','http'],
    [302,'https://[','invalid'],[307,'data:,private','invalid'],
  ]) {
    let sends = 0;
    const send = (options,respond) => {
      sends++;
      validateConnection(options,'/',false);
      assert.equal(options.method,'HEAD');
      const request = new EventEmitter();
      request.end = (...args) => {
        assert.equal(args.length,0);
        queueMicrotask(() => respond({statusCode:status,headers:{location},destroy(){}}));
      };
      return request;
    };
    const facts = await httpEntryHead(page,address,signal,send);
    assert.equal(sends,1);
    assert.deepEqual(facts,{state:'observed',status,redirect:category});
  }
});

function fileFixture(t,targetPath) {
  const queue = [];
  const requests = [];
  // The two public-file readers share a single HTTPS transport. Replace it before either runs.
  t.mock.method(https,'get',(options,respond) => {
    validateConnection(options,targetPath,true);
    const next = queue.shift();
    assert.ok(next,'one declared response per request');
    requests.push(options.path);
    const chunks = (next.chunks ?? [next.body ?? '']).map(chunk => Buffer.from(chunk));
    const body = Readable.from(chunks);
    const headers = {'content-type':next.type ?? 'application/manifest+json',...next.headers};
    Object.assign(body,{statusCode:next.status ?? 200,headers,
      headersDistinct:Object.fromEntries(Object.entries(headers).map(([key,value]) => [key,[value]]))});
    const req = new EventEmitter();
    queueMicrotask(() => respond(body));
    return req;
  });
  return {queue,requests};
}

test('reduces only bounded manifest JSON object responses to delivery facts', async t => {
  const fixture = fileFixture(t,manifest.pathname);
  const exactBytes = Buffer.alloc(65536,32);
  exactBytes.write('{}');
  const cases = [
    [{body:'{"name":"private title","start_url":"/account/hidden"}'},'valid'],
    [{type:'application/json; charset=utf-8',body:'{}'},'valid'],
    [{body:exactBytes},'valid'],
    [{chunks:[exactBytes,' ']},'unavailable'],
    [{headers:{'content-encoding':'gzip'},body:'private'},'unavailable'],
    [{type:'text/html',body:'{"name":"private"}'},'invalid'],
    [{body:Buffer.from([0xc3,0x28])},'invalid'],[{body:'[]'},'invalid'],[{body:'null'},'invalid'],[{body:'{x'},'invalid'],
    [{status:302,headers:{location:'https://hidden.site.jp/private'}},'unavailable'],
    [{status:404,body:'private error'},'missing'],[{status:410},'missing'],[{status:500},'unavailable'],
  ];
  for (const [response,state] of cases) {
    fixture.queue.push(response);
    const facts = await readManifest(manifest,address,signal);
    const {errorHeaders,...base}=facts;
    assert.deepEqual(base,{state,status:response.status ?? 200});
    if (base.status>=400) assert.deepEqual(errorHeaders,{debugHeader:false,html:false,hsts:false,csp:false,nosniff:false,versionShown:false});
    else assert.equal(errorHeaders,undefined);
  }
  assert.deepEqual(fixture.requests,cases.map(() => manifest.pathname));
});

test('uses the standard security policy URL with no redirect or body material returned to the workflow', async t => {
  const path = '/.well-known/security.txt';
  const fixture = fileFixture(t,path);
  const privateText = 'private-team@example.org';
  fixture.queue.push({type:'text/plain; charset=utf-8',
    body:'Contact: mailto:'+privateText+'\nExpires: 2027-03-01T00:00:00Z\nPrivate-Note: private token',
    headers:{'set-cookie':'private-preference=opaque'}});
  const good = await readSecurityPolicy(page,address,signal,checkedAt);
  assert.equal(good.state,'read');
  assert.equal(good.validContacts,1);
  assert.equal(good.expiry,'current');
  assert.doesNotMatch(JSON.stringify(good),/private|opaque|@/);
  fixture.queue.push({status:302,headers:{location:'https://else.site.jp/private'}});
  assert.deepEqual(await readSecurityPolicy(page,address,signal,checkedAt),{state:'redirect',status:302});
  fixture.queue.push({status:404,type:'text/html',headers:{'set-cookie':'another-private=opaque'},body:'site error page text'});
  const missing = await readSecurityPolicy(page,address,signal,checkedAt);
  assert.equal(missing.state,'missing');
  assert.equal(missing.errorHeaders.html,true);
  assert.doesNotMatch(JSON.stringify(missing),/opaque|private|site error page text/);
  assert.deepEqual(fixture.requests,[path,path,path]);
});

test('keeps only enumerated CORS metadata from the declared, successfully read manifest',async t=>{
  const fixture=fileFixture(t,manifest.pathname);
  const headers={'access-control-allow-origin':'null','access-control-allow-headers':'*, X-Private-Header',
    'set-cookie':'secret-cookie=hidden'};
  for (const [response,expected] of [
    [{body:'{"start_url":"/private-location"}',headers},{corsOrigin:'opaque',preflight:{declared:true,wide:true},credentials:'absent'}],
    [{body:'not a manifest',headers},undefined],
    [{status:302,headers},undefined],
    [{body:'{}'},undefined]
  ]) {
    fixture.queue.push(response);
    const result=await readManifest(manifest,address,signal);
    assert.deepEqual(result.corsHeaders,expected);
    assert.doesNotMatch(JSON.stringify(result),/X-Private-Header|secret-cookie|private-location/);
  }
  assert.deepEqual(fixture.requests,Array(4).fill(manifest.pathname));
});

test('reads CORS declarations from the stylesheet response without a body, Origin or additional request',async()=>{
  const path='/assets/main.css';
  let requests=0;
  const get=(options,respond)=>{
    requests++;
    validateConnection(options,path,true);
    assert.equal(options.method,'GET');
    respond({statusCode:200,headersDistinct:{'access-control-allow-origin':['https://private.example'],
      'access-control-allow-methods':['*'],'access-control-allow-credentials':['true']},destroy(){},
      [Symbol.asyncIterator](){assert.fail('unexpected body read');}});
    return new EventEmitter();
  };
  const result=await observeStylesheet(page,address,signal,path,get);
  assert.equal(requests,1);
  assert.deepEqual(result,{state:'observed',status:200,
    corsHeaders:{corsOrigin:'specific',preflight:{declared:true,wide:true},credentials:'enabled'}});
});
