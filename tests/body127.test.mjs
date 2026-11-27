import assert from 'node:assert/strict';
import test from 'node:test';
import { EventEmitter } from 'node:events';
import { Readable } from 'node:stream';
import { brotliCompressSync, deflateSync, gzipSync } from 'node:zlib';
import { singleGet, summarizeResponse } from '../collector/observe.mjs';

const limit=1024*1024;
const page=new URL('https://unit.example.org/report');
const time=new Date('2026-11-27T02:00:00Z');
const markup=Buffer.from('<!doctype html><html lang="ja"><head><title>本文だけの非公開テスト文字列</title></head><body><form method="post"><input type="password" name="test-name-secret"></form></body></html>');

function readFixture(chunks,{headers={},status=200,onRead=()=>{}}={}) {
  let reads=0;
  const transport=(options,respond)=>{
    assert.equal(options.requestOCSP,true);
    assert.equal(options.servername,page.hostname);
    const request=new EventEmitter();
    const socket=Object.assign(new EventEmitter(),{
      authorized:true,getPeerCertificate:()=>({valid_to:'Dec 27 00:00:00 2026 GMT'}),
      getProtocol:()=>'TLSv1.3',getCipher:()=>({standardName:'TLS_AES_128_GCM_SHA256'}),
    });
    const body=Readable.from((async function* () {
      for(const chunk of chunks) {reads++;onRead(reads);yield chunk;}
    })());
    const response=Object.assign(body,{statusCode:status,socket,headersDistinct:{'content-type':['text/html; charset=utf-8'],...headers}});
    queueMicrotask(()=>{
      request.emit('socket',socket);
      socket.emit('OCSPResponse',Buffer.from([1]));
      respond(response);
    });
    return request;
  };
  return singleGet(page,'93.184.216.34',new AbortController().signal,transport);
}

for(const [encoding,pack] of [['identity',v=>v],['gzip',gzipSync],['deflate',deflateSync],['br',brotliCompressSync]]) {
  test('bounds and summarizes one '+encoding+' HTML response without retaining markup or cookie material',async()=>{
    const packed=pack(markup);
    const midpoint=Math.floor(packed.length/2);
    const raw=await readFixture([packed.subarray(0,midpoint),packed.subarray(midpoint)],{
      headers:{'content-encoding':[encoding],'content-length':[String(packed.length)],'set-cookie':['privateName=tokenNeverReturned; Secure; HttpOnly']},
    });
    const snapshot=summarizeResponse(page,raw,time);
    assert.equal(snapshot.html.parsed,true,snapshot.html.reason);
    assert.equal(snapshot.html.byteCount,markup.length);
    assert.equal(snapshot.html.hasTitle,true);
    assert.equal(snapshot.html.forms,1);
    assert.equal(snapshot.html.passwordInputs,1);
    assert.equal(snapshot.tls.cipher,'TLS_AES_128_GCM_SHA256');
    assert.equal(snapshot.tls.ocspStapled,true);
    assert.ok(snapshot.headerFacts.cookies.count===1);
    assert.doesNotMatch(JSON.stringify(snapshot),/本文だけの非公開テスト文字列|test-name-secret|privateName|tokenNeverReturned/);
  });
}

test('discards entire HTML observations when an identity or decompressed response crosses the byte cap',async()=>{
  const oversized=Buffer.concat([markup,Buffer.alloc(limit,32)]);
  const encoded=gzipSync(oversized);
  assert.ok(encoded.length<limit);
  for(const [chunks,headers] of [
    [[markup,Buffer.alloc(limit,32)],{}],
    [[encoded],{'content-encoding':['gzip']}],
  ]) {
    const html=(await readFixture(chunks,{headers})).html;
    assert.equal(html.parsed,false);
    assert.equal(html.reason,'limit');
    assert.equal(html.overSize,true);
    assert.equal(html.hasTitle,undefined);
    assert.equal(html.forms,undefined);
  }
});

test('reads exactly the limit and declines an incomplete compressed body',async()=>{
  const exact=Buffer.concat([markup,Buffer.alloc(limit-markup.length,32)]);
  const html=(await readFixture([exact])).html;
  assert.equal(html.parsed,true);
  assert.equal(html.byteCount,limit);
  const gz=gzipSync(markup);
  const damaged=(await readFixture([gz.subarray(0,gz.length-5)],{headers:{'content-encoding':['gzip']}})).html;
  assert.equal(damaged.parsed,false);
  assert.equal(damaged.forms,undefined);
  assert.equal(damaged.reason,'unavailable');
});

test('skips body reads for redirects, non-HTML media types and unsupported encodings',async()=>{
  for(const [status,headers,code] of [
    [302,{location:['https://other.example/next']},'REDIRECT'],
    [200,{'content-type':['application/json']},'NOT_HTML'],
    [200,{'content-encoding':['unknown-codec']},null],
  ]) {
    let reads=0;
    const raw=await readFixture([markup],{status,headers,onRead:()=>reads++});
    assert.equal(reads,0);
    assert.equal(raw.html.parsed,false);
    if(!code) assert.equal(raw.html.reason,'compressed');
    if(code) assert.throws(()=>summarizeResponse(page,raw,time),{code});
  }
});
