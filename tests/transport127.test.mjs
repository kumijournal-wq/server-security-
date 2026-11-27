import test from 'node:test';
import assert from 'node:assert/strict';
import { extraHeaderSnapshot } from '../collector/headers127.mjs';
import rules from '../rules/evaluate.js';
import transport from '../rules/transport127.js';
import { readFileSync } from 'node:fs';

const {url,checkedAt,statusCode,tls,html}=JSON.parse(readFileSync(new URL('../fixtures/sample.json',import.meta.url)));
// Start with one HTML response; each test supplies its own HEAD and additional page observations.
const baseline={url,checkedAt,statusCode,tls,html};
const instant=new Date(baseline.checkedAt);
const expected=[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,29,30,31,35,36,37,38,39,79,80,81,82,83,84,85,86,87,88,89,90,97,98,99,100,117,118,119,120,123,125];
function review(headers={}, options={}) {
  const rawHeaders={'content-type':['text/html'],...headers};
  const snapshot={...baseline,headers:rawHeaders,...extraHeaderSnapshot(new URL(baseline.url),{headers:rawHeaders},instant),...options};
  const legacy=rules.evaluate(snapshot);
  return new Map(transport.transport127(snapshot,legacy,rules.evaluate).map(c=>[c.number,c]));
}

test('53 reference numbers have distinct actionable advice, evidence and source',()=>{
  const checks=review();
  assert.deepEqual([...checks.keys()].sort((a,b)=>a-b),expected);
  assert.equal(new Set([...checks.values()].map(c=>c.advice)).size,53);
  for (const check of checks.values()) {
    assert.ok(check.title && check.advice && check.evidence && check.category);
    assert.equal(check.source,'auto');
    assert.equal(Object.hasOwn(check,'question'),false);
  }
});

test('live TLS observations do not certify server minimum or HTTP redirection policy',()=>{
  const result=review({'strict-transport-security':['max-age=31536000; includeSubDomains; preload']},
    {tls:{authorized:true,validTo:'2027-01-15T00:00:00Z',protocol:'TLSv1.3',cipher:'TLS_AES_128_GCM_SHA256',ocspStapled:true}});
  for (const id of [1,2,3,5,6,7,8,80,81,82,83]) assert.equal(result.get(id).status,'pass','No.'+id);
  for (const id of [4,79,97,117]) assert.equal(result.get(id).status,'unknown','No.'+id);
  for (const id of [118,119,120]) assert.equal(result.get(id).status,'fail','No.'+id);
  assert.equal(review({}, {tls:{authorized:true,cipher:'UNTRUSTED value'}}).get(80).status,'unknown');
});

test('enforced CSP, meta CSP and monitoring are distinguished',()=>{
  assert.equal(review({}, {html:{parsed:true,metaCsp:true}}).get(9).status,'pass');
  assert.equal(review({}, {html:{parsed:true,metaCsp:true}}).get(84).status,'fail');
  assert.equal(review({}, {html:{parsed:true,metaCsp:false}}).get(9).status,'fail');
  const policies={'content-security-policy':["default-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; require-trusted-types-for 'script'; report-to group"],'reporting-endpoints':['group="https://logs.example/path?secret=privacy"']};
  const result=review(policies);
  for(const id of [9,12,13,14,15,84,85,86]) assert.equal(result.get(id).status,'pass','No.'+id);
  const reportOnly=review({'content-security-policy-report-only':["require-trusted-types-for 'script'; report-uri /monitor"]});
  assert.equal(reportOnly.get(86).status,'na');
  assert.equal(reportOnly.get(15).status,'pass');
  const misplaced=review({'content-security-policy':["script-src * http:; report-uri /legacy; report-to missing"]});
  for(const id of [12,13,14,15,85,86]) assert.equal(misplaced.get(id).status,'warn','No.'+id);
  const empty=review({'content-security-policy':['report-to missing']});
  assert.equal(empty.get(13).status,'warn');
  assert.equal(empty.get(14).status,'warn');
});

test('header rules assess the selected response, and never need a crafted Origin',()=>{
  const hdr={'permissions-policy':['camera=(), geolocation=()'],'cross-origin-opener-policy':['same-origin'],'cross-origin-embedder-policy':['require-corp'],'cross-origin-resource-policy':['same-site'],'x-permitted-cross-domain-policies':['none'],'access-control-allow-origin':['https://team.example'],'access-control-allow-credentials':['true'],vary:['Accept-Encoding, Origin']};
  const result=review(hdr);
  for(const id of [19,20,21,22,23,29,30,100]) assert.equal(result.get(id).status,'pass','No.'+id);
  for(const id of [99,125]) assert.equal(result.get(id).status,'unknown');
  assert.equal(review({'access-control-allow-origin':['null']}).get(29).status,'fail');
  assert.equal(review({'access-control-allow-origin':['*'],'access-control-allow-credentials':['true']}).get(30).status,'warn');
  assert.equal(review({'permissions-policy':['camera=(), camera=*']}).get(19).status,'warn');
  assert.equal(review({'access-control-allow-origin':['https://a.example','https://b.example']}).get(29).status,'warn');
});

test('cookie attributes, prefix and separate partitioned/None checks retain no raw identifiers',()=>{
  const raw={'set-cookie':['__Host-customerSecret=privateToken; Secure; HttpOnly; Path=/; SameSite=Lax; Max-Age=120','tracking=dataNeverCopied; SameSite=None; Max-Age=34560000; Domain=private.example','x=y; Partitioned','__Secure-Wrong=y','large='+'X'.repeat(4100)]};
  const snapshot=extraHeaderSnapshot(new URL(baseline.url),{headers:raw},instant);
  assert.doesNotMatch(JSON.stringify(snapshot),/customerSecret|privateToken|tracking|dataNeverCopied|private\.example|__Secure-Wrong|XXXXX/);
  const result=review(raw);
  for (const id of [38,88,89]) assert.equal(result.get(id).status,'fail','No.'+id);
  for (const id of [39,87,90]) assert.equal(result.get(id).status,'warn','No.'+id);
  const good=review({'set-cookie':['__Host-session=small; Path=/; Secure; SameSite=None; Partitioned; Max-Age=100; Expires=Wed, 01 Jan 2042 00:00:00 GMT']});
  for(const id of [38,39,87,88,89,90]) assert.equal(good.get(id).status,'pass','No.'+id);
  for(const id of [38,39,87,88,89,90]) assert.equal(review().get(id).status,'na','No.'+id);
  const partial=review({'set-cookie':['id=1; SameSite=None; Secure','other=1; Partitioned']});
  assert.equal(partial.get(38).status,'pass');
  assert.equal(partial.get(89).status,'fail');
});

test('unsupported or unobserved response facts stay unknown on older snapshots',()=>{
  const check=review({}, {headerFacts:undefined});
  for(const id of [19,20,21,22,23,29,30,38,39,87,88,89,90]) assert.equal(check.get(id).status,'unknown','No.'+id);
  assert.equal(check.get(31).status,'unknown');
  assert.equal(review({'cache-control':['private, no-store']}).get(31).status,'pass');
});


test('one plain HEAD is interpreted without assigning a target-dependent result on a network error',()=>{
  for (const [status,redirect,wanted] of [
    [301,'same-https','pass'],[307,'other-https','warn'],[301,'http','fail'],[200,'none','fail'],
    [302,'invalid','fail'],[405,'none','unknown'],[403,'none','unknown'],[304,'none','unknown'],
  ]) {
    const res=review({}, {httpEntry:{state:'observed',status,redirect}});
    assert.equal(res.get(4).status,wanted);
  }
  assert.equal(review({}, {httpEntry:{state:'unavailable'}}).get(4).status,'unknown');
});

test('OCSP applies to advertised responders and successful legacy negotiation is positive evidence',()=>{
  for (const [protocol,ocspStapled,ocspAdvertised,minimum,staple] of [
    ['TLSv1.1',false,true,'fail','warn'],['TLSv1.3',false,false,'unknown','na'],
    ['TLSv1.3',false,undefined,'unknown','unknown'],['TLSv1.2',true,true,'unknown','pass'],
  ]) {
    const res=review({}, {tls:{protocol,ocspStapled,ocspAdvertised}});
    assert.equal(res.get(79).status,minimum);
    assert.equal(res.get(81).status,staple);
  }
});

test('sampled HTML report reuses HSTS and frame policy parsing, bounds coverage, and detects independently missing headers',()=>{
  const secured={'content-type':['text/html'],'strict-transport-security':['max-age=86400'],
    'content-security-policy':["default-src 'self'; frame-ancestors 'none'"],'x-content-type-options':['nosniff']};
  const extra={...baseline,headers:secured,html:{parsed:true,passwordSignals:1},headerFacts:{noStore:true}};
  const page2=review(secured,{pages:[extra]});
  for (const id of [97,117,118,119,120]) {
    assert.equal(page2.get(id).status,'pass','No.'+id);
    assert.match(page2.get(id).evidence,/2ページ/);
  }
  const bad=review(secured,{pages:[{...extra,headers:{'content-type':'text/html','strict-transport-security':'max-age=0','x-frame-options':'DENY'}}]});
  assert.equal(bad.get(97).status,'warn');
  for (const id of [117,119,120]) assert.equal(bad.get(id).status,'fail');
  assert.equal(bad.get(118).status,'pass');
  const partial=review(secured,{pages:[extra],coveragePages:{requested:2,observed:1}});
  for (const id of [97,117,118,119,120]) assert.equal(partial.get(id).status,'unknown');
  for (const id of [97,117,118,119,120]) assert.equal(review(secured).get(id).status,'unknown');
  assert.equal(review(secured,{pages:[{...extra,headers:{...secured,'content-security-policy':['frame-ancestors *']}}]}).get(119).status,'warn');
});

test('observed auth and shared cache metadata may give useful results but do not certify unobserved flows',()=>{
  const auth={parsed:true,passwordSignals:1,sessionParameterLinks:2};
  const result=review({'access-control-allow-methods':['GET, *']},{html:auth});
  for(const id of [31,98,123,125]) assert.equal(result.get(id).status,'warn');
  assert.equal(result.get(99).status,'unknown');
  assert.equal(result.get(100).status,'unknown');
  const safe=review({'cache-control':['no-store']},{html:auth});
  for(const id of [31,98,100]) assert.equal(safe.get(id).status,'pass');
  const common=review({}, {html:{parsed:true,passwordSignals:0,sessionParameterLinks:0}});
  for(const id of [31,98,99,100,123,125]) assert.equal(common.get(id).status,'unknown');
  const metadata=extraHeaderSnapshot(new URL(baseline.url),{headers:{'access-control-allow-headers':['very-private-name,*']}},instant);
  assert.deepEqual(metadata.headerFacts.preflight,{declared:true,wide:true});
  assert.ok(!JSON.stringify(metadata).includes('very-private-name'));
});

test('No.123 reports static HTTP(S) references only after complete parsing and prevents pass on missed coverage',()=>{
  const html={parsed:true,sessionParameterLinks:0,sessionUrlReferences:4,sessionUrlUnknown:0};
  const checked=review({}, {html}).get(123);
  assert.equal(checked.status,'pass');
  assert.match(checked.evidence,/4件/);
  assert.match(checked.evidence,/ログイン後/);
  for(const extra of [{html:{...html,sessionUrlUnknown:1}},{html:{...html,sessionUrlReferences:0}},
    {html,pages:[{...baseline,headers:{'content-type':['text/html']},html:{parsed:false}}]}, {html,coveragePages:{requested:1,observed:0}}]) {
    assert.equal(review({},extra).get(123).status,'unknown');
  }
  assert.equal(review({}, {html:{...html,sessionParameterLinks:1,sessionUrlUnknown:1}}).get(123).status,'warn');
});

test('No.125 includes preflight permission headers disclosed on additional public pages',()=>{
  const child={...baseline,headers:{'content-type':['text/html']},...extraHeaderSnapshot(new URL(baseline.url),{headers:{'access-control-allow-headers':['*']}},instant)};
  assert.equal(review({},{pages:[child]}).get(125).status,'warn');
  assert.equal(review({},{pages:[child]}).get(99).status,'unknown');
});

test('No.99 flags broad explicit origins on normal HTML responses and leaves dynamic selection unproven',()=>{
  for (const origin of ['*','null']) {
    assert.equal(review({'access-control-allow-origin':[origin]}).get(99).status,'warn');
    const child={...baseline,headers:{'content-type':['text/html']},...extraHeaderSnapshot(new URL(baseline.url),{headers:{'access-control-allow-origin':[origin]}},instant)};
    assert.equal(review({},{pages:[child]}).get(99).status,'warn');
  }
  for (const origin of ['https://reader.example','invalid','*, null']) {
    assert.equal(review({'access-control-allow-origin':[origin]}).get(99).status,'unknown');
  }
  assert.equal(review({vary:['Origin']}).get(99).status,'unknown');
});

test('No.99 and No.125 identify only explicit reviewable declarations on the named static response',()=>{
  for (const [key,state,label] of [['manifest','valid','PWAマニフェスト'],['stylesheetResponse','observed','CSS参照先']]) {
    function onAsset(headers,overrides={}) {
      const {headerFacts}=extraHeaderSnapshot(new URL(baseline.url),{headers},instant);
      return review({},{[key]:{state,status:200,corsHeaders:headerFacts,...overrides}});
    }
    const flagged=onAsset({'access-control-allow-origin':['null'],'access-control-allow-methods':['GET,*']});
    for (const n of [99,125]) {
      assert.equal(flagged.get(n).status,'warn');
      assert.ok(flagged.get(n).evidence.includes(label+'1件'));
      assert.ok(flagged.get(n).evidence.includes('未観測'));
    }
    for (const [headers,overrides] of [
      [{'access-control-allow-origin':['*']}],
      [{'access-control-allow-origin':['https://reader.example'],'access-control-allow-methods':['GET,HEAD']}],
      [{'access-control-allow-origin':['null','null'],'access-control-allow-methods':['*,bad token']}],
      [{allow:['GET,HEAD,OPTIONS']}],
      [{'access-control-allow-origin':['null'],'access-control-allow-methods':['*']},{status:302}],
      [{'access-control-allow-origin':['null'],'access-control-allow-methods':['*']},{state:'unavailable'}]
    ]) {
      const result=onAsset(headers,overrides);
      for (const n of [99,125]) assert.equal(result.get(n).status,'unknown');
    }
  }
});

test('legacy TLS on a separately observed same-origin HTML connection is evidence about the minimum',()=>{
  const extra=(url,protocol,authorized=true)=>({...baseline,url,headers:{'content-type':['text/html']},tls:{authorized,protocol}});
  const previous={...baseline.tls,protocol:'TLSv1.3'};
  const local=new URL('/about',baseline.url).href;
  const result=review({}, {tls:previous,pages:[extra(local,'TLSv1.1')]});
  assert.equal(result.get(79).status,'fail');
  assert.match(result.get(79).evidence,/2接続分/);
  for (const child of [extra(local,'TLSv1.2'),extra(local,'TLSv1.1',false),extra('https://other.example/about','TLSv1.1')]) {
    assert.equal(review({}, {tls:previous,pages:[child]}).get(79).status,'unknown');
  }
});
