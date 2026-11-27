import assert from 'node:assert/strict';
import test from 'node:test';
import { inspectDeclaredAssets } from '../collector/assets30.mjs';
import { summarizeHtml } from '../collector/page127.mjs';
import { ops127 } from '../rules/ops127.js';

const page='https://app.site.jp/';
const cross='https://cdn.site.jp';
const pin='93.184.216.34',assetPin='8.8.8.8';
const signal=new AbortController().signal;
const src=(value,type='script')=>({src:value,base:page,type});
function doc(sources=[],policies=[],overrides={}) {
  return {url:page,headers:{'content-security-policy':policies},sources,
    html:{parsed:true,linkedScriptCount:sources.length,sourceMapComment:false,inlineScriptCoverage:true},
    opsHeaders:{mapHeader:false},...overrides};
}
const response=(content='const label = "public";',overrides={})=>({status:200,truncated:false,
  bytes:Buffer.from(content),contentType:'application/javascript',headers:{'content-type':['application/javascript']},...overrides});
const status=(page,num=26)=>ops127(page).find(row=>row.number===num).status;
const complete={declared:1,inspected:1,complete:true,allInert:true,mapSignal:false};
const unknown={declared:1,inspected:0,complete:false,allInert:false,mapSignal:false};

test('the original declared public files use a pinned address and only reduced facts leave the collector',async()=>{
  let sources;
  const body='<script defer src="'+cross+'/shelf-v2.4.1.js"></script>';
  const html=summarizeHtml(Buffer.from(body),{url:page,contentType:'text/html; charset=utf-8',onScriptSources:v=>{sources=v;}});
  const root=doc(sources,["default-src 'self'; script-src 'self' "+cross],{html});
  const resolved=[],read=[];
  const [facts]=await inspectDeclaredAssets([root],{address:pin,signal,
    resolveAddress:async(host,token)=>{assert.equal(token,signal);resolved.push(host);return assetPin;},
    read:async(url,addr,token)=>{assert.equal(token,signal);read.push([url.href,addr]);return response();}});
  assert.deepEqual(facts,complete);
  assert.deepEqual(resolved,['cdn.site.jp']);
  assert.deepEqual(read,[[cross+'/shelf-v2.4.1.js',assetPin]]);
  assert.doesNotMatch(JSON.stringify(facts),/public|https?:\/\/|label|\.js/);
  assert.equal(status({...root,scriptAssets:facts}),'pass');
  assert.equal(status({...root,scriptAssets:facts},113),'unknown');
});

test('cross-origin fetch needs a literal origin in effective enforcement, across all supplied policies',async()=>{
  const candidate=src(cross+'/app.js');
  for(const policy of [[],["script-src *"],["default-src https:"],["script-src "+cross+"; script-src-elem 'self'"],
    ["script-src 'self'; script-src "+cross],["script-src "+cross,"default-src 'self'"],["script-src "+cross+", default-src 'self'"],
    ["script-src "+cross+" 'strict-dynamic'"],["sandbox; script-src "+cross],["script-src https://*.site.jp"]]) {
    let calls=0;
    const [facts]=await inspectDeclaredAssets([doc([candidate],policy)],{address:pin,signal,
      resolveAddress:async()=>{calls++;return assetPin;},read:async()=>{calls++;return response();}});
    assert.deepEqual(facts,unknown,JSON.stringify(policy));
    assert.equal(calls,0);
  }
  for(const headers of [{'content-security-policy-report-only':['script-src '+cross]},{}]){
    const root=doc([candidate],[],{headers});
    const [facts]=await inspectDeclaredAssets([root],{address:pin,signal,read:()=>assert.fail()});
    assert.deepEqual(facts,unknown);
  }
  const valid=doc([candidate],['script-src '+cross,'default-src '+cross+'; frame-ancestors '+cross]);
  const [facts]=await inspectDeclaredAssets([valid],{address:pin,signal,resolveAddress:async()=>assetPin,read:async()=>response()});
  assert.deepEqual(facts,complete);
});

test('unsafe, implicit, unlisted or ambiguous URLs are not resolved or requested',async()=>{
  const values=['//cdn.site.jp/x.js','/scripts/../a.js','/scripts/%2e/app.js','/scripts/./a.js','/a.js?','/a.js#frag',
    '/admin/do.js','/assets/app.js.map','data:text/javascript,hello','http://cdn.site.jp/app.js','https://u@cdn.site.jp/a.js',
    'https://cdn.site.jp:444/x.js',' /a.js','/assets/x%2fy.js','/scripts/a b.js','/assets/.hidden.js','https://127.0.0.1/a.js'];
  let calls=0;
  const noRequest={address:pin,signal,resolveAddress:async()=>{calls++;return assetPin;},read:async()=>{calls++;return response();}};
  for (const value of values) {
    const [facts]=await inspectDeclaredAssets([doc([src(value)],['script-src '+cross+' https://127.0.0.1'])],noRequest);
    assert.deepEqual(facts,unknown,value);
  }
  const roots=[doc([{...src('app.js'),base:cross+'/'}]),doc([src(cross+'/app.js')],['script-src '+cross],
    {html:{metaCsp:true,parsed:true,linkedScriptCount:1}})];
  for (const root of roots) assert.deepEqual((await inspectDeclaredAssets([root],noRequest))[0],unknown);
  assert.equal(calls,0);

  for(const badAddress of ['127.0.0.1','10.0.0.5','fd00::1','bad-data',null]) {
    let sent=false;
    const [facts]=await inspectDeclaredAssets([doc([src(cross+'/app.js')],['script-src '+cross])],{
      address:pin,signal,resolveAddress:async()=>badAddress,read:async()=>{sent=true;return response();}});
    assert.equal(sent,false);
    assert.deepEqual(facts,unknown);
  }
});

test('two-file global cap includes failed reads and deduplicates declarations on multiple pages',async()=>{
  const one=src('/static/first.js');
  const two=src('/js/second.js','module');
  const three=src('/assets/third.js');
  const requested=[];
  const facts=await inspectDeclaredAssets([doc([one,one]),doc([two,three,one])],{
    address:pin,signal,resolveAddress:()=>assert.fail('same origin must reuse the input pin'),read:async(url,address)=>{
      assert.equal(address,pin);requested.push(url.pathname);
      if (url.pathname.includes('second')) throw Error('not received');
      return response();
    }});
  assert.deepEqual(requested,['/static/first.js','/js/second.js']);
  assert.deepEqual(facts[0],{...complete,declared:2,inspected:2});
  assert.deepEqual(facts[1],{...unknown,declared:3,inspected:1});
  assert.equal(status({...doc([two,three,one]),scriptAssets:facts[1]}),'unknown');
});

test('incomplete, non-JavaScript and malformed source retain unknown; mapped scripts do not lead to another GET',async()=>{
  for(const altered of [
    {status:302},{status:206},{contentType:'text/html'},{contentType:'application/javascript; charset=shift_jis'},
    {truncated:true},{bytes:Buffer.alloc(65537)},{bytes:Buffer.from([0xff])},{bytes:Buffer.from('const broken =')},
    {headers:{}},{headers:{'content-type':['text/javascript','text/plain']}},
    {headers:{'content-type':['text/javascript'],'content-encoding':['br']}},{url:'https://redirected.site.jp/file.js'},
  ]) {
    const [facts]=await inspectDeclaredAssets([doc([src('/a.js')])],{address:pin,signal,read:async()=>response('1;',altered)});
    assert.deepEqual(facts,unknown,JSON.stringify(Object.keys(altered)));
  }
  for (const sample of [response('1;\n//# sourceMappingURL=private-name.map'),
    response('1;',{headers:{'content-type':['text/javascript'],'x-sourcemap':['https://hidden.site.jp/sensitive.map']}})]) {
    const requested=[];
    const root=doc([src('/a.js')]);
    const [facts]=await inspectDeclaredAssets([root],{address:pin,signal,read:async url=>{requested.push(url.href);return sample;}});
    assert.deepEqual(requested,[page+'a.js']);
    assert.equal(facts.mapSignal,true);
    assert.equal(status({...root,scriptAssets:facts}),'warn');
    assert.equal(status({...root,scriptAssets:facts},113),'unknown');
    assert.doesNotMatch(JSON.stringify(facts),/private|sensitive|hidden/);
  }
});
