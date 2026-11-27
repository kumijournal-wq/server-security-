import assert from 'node:assert/strict';
import { observeStylesheet } from '../collector/stylesheet25.mjs';
import {inspectDeclaredAssets} from '../collector/assets30.mjs';
import { samplePublicGuidance } from './sample-public35.mjs';
import { summarizeResponse } from '../collector/observe.mjs';
import { summarizeHtml } from '../collector/page127.mjs';
import { summarizeSecurityTxt } from '../collector/policy-auto.mjs';
import { observeDns } from '../collector/dns127.mjs';
import { httpEntryHead, readManifest } from '../collector/public-observations.mjs';
// Replay the exact two pages and public settings used in the first URL-only edition.
export async function makeSampleSnapshot({includeStylesheet=true,includeManifestHeaders=includeStylesheet}={}) {
  const origin=new URL('https://sample.example/');
  const now=new Date('2026-11-27T04:00:00.000Z');
  const contentType='text/html; charset=utf-8';
  const headers={
    'content-type':[contentType],'strict-transport-security':['max-age=86400'],
    'content-security-policy':["default-src 'self'; script-src 'self' 'unsafe-inline' https://static.example.invalid; style-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'; report-to policy"],
    'reporting-endpoints':['policy="/reports"'],'referrer-policy':['strict-origin-when-cross-origin'],
    'x-frame-options':['SAMEORIGIN'],'permissions-policy':['camera=(), microphone=(), geolocation=()'],
    'cross-origin-opener-policy':['same-origin'],'cross-origin-resource-policy':['same-origin'],
    'x-permitted-cross-domain-policies':['none'],allow:['GET, HEAD']
  };
  const tls={authorized:true,validTo:'2027-02-25T04:00:00.000Z',protocol:'TLSv1.3',cipher:'TLS_AES_128_GCM_SHA256',ocspStapled:false,ocspAdvertised:false};
  function htmlPage(path,title,head,body,extra){
    const url=new URL(path,origin);
    const bytes=Buffer.from('<!doctype html><html lang="ja"><head><meta charset="utf-8"><title>'+title+'</title><link rel="canonical" href="'+url.href+'"><link rel="stylesheet" href="/assets/main.css">'+head+'</head><body>'+body+'</body></html>');
    let links=[],manifestPath,sources=[],cssPath;
    const html=summarizeHtml(bytes,{url:url.href,contentType,onPublicLinks:v=>{links=v;},onManifest:v=>{manifestPath=v;},onScriptSources:v=>{sources=v;},onStylesheet:v=>{cssPath=v;}});
    assert.ok(html.parsed,html.reason);
    return {snapshot:summarizeResponse(url,{statusCode:200,tls,headers:{...headers,...extra},html},now),links,manifestPath,cssPath,assetInput:{url:url.href,html,headers,sources}};
  }
  const home=htmlPage('/','海辺の図書室','<link rel="manifest" href="/site.webmanifest"><script defer src="https://static.example.invalid/shelf-v2.4.1.js"></script>',
    '<nav><a href="/about">図書室について</a></nav><h1>海辺の図書室</h1><form method="post" action="/account"><input name="reader" autocomplete="username"><input type="password" name="password" autocomplete="current-password" minlength="12"><input type="hidden" name="csrf_token" value=""><button>読者ページへ</button></form><a href="https://reading.example.invalid/" target="_blank" rel="noopener noreferrer">読書案内</a>',
    {'set-cookie':['__Host-reader=synthetic; Path=/; Secure; HttpOnly; SameSite=Lax','view=synthetic; SameSite=Lax'],'cache-control':['no-store'],'x-content-type-options':['nosniff']});
  const about=htmlPage('/about','図書室について','','<nav><a href="/">ホーム</a></nav><h1>図書室について</h1><p>資料と利用時間をご案内します。</p><script>console.log("about");</script>',{});
  assert.deepEqual(home.links,['/about']);
  assert.equal(home.manifestPath,'/site.webmanifest');
  assert.equal(about.snapshot.html.inlineConsoleLog,true);
  const url=new URL('/.well-known/security.txt',origin).href;
  const securityTxt=summarizeSecurityTxt({url,status:200,contentType:'text/plain; charset=utf-8',bytes:Buffer.from('Contact: mailto:security@example.invalid\nExpires: 2027-06-01T00:00:00Z\nCanonical: '+url+'\nPreferred-Languages: ja, en\n'),truncated:false},now);
  const records={
    'sample.example.':'v=spf1 ip4:192.0.2.12 -all',
    '_dmarc.sample.example.':'v=DMARC1; p=none; rua=mailto:aggregate@example.invalid',
    '_mta-sts.sample.example.':'v=STSv1; id=Nov2026',
    '_smtp._tls.sample.example.':'v=TLSRPTv1; rua=mailto:tls-reports@example.invalid'
  };
  const resolver={cancel(){},resolveTxt:async h=>[[records[h]]],resolveCaa:async()=>[{critical:0,issue:'issuer.example.invalid'}],resolveMx:async()=>[{priority:10,exchange:'mail.example.invalid'}]};
  const dns=await observeDns(origin.hostname,undefined,{resolver});
  const httpEntry=await httpEntryHead(origin,'192.0.2.8',undefined,(_options,cb)=>({on(){},end(){cb({statusCode:301,headers:{location:origin.href},destroy(){}});}}));
  // This additional fictional response supplies the formerly unobserved asset.
  // Run it through the same fetch checks and static parser used for an ordinary URL.
  const jsMime='application/javascript; charset=utf-8';
  const scriptFacts=await inspectDeclaredAssets([home.assetInput,about.assetInput],{
    address:'93.184.216.34',signal:new AbortController().signal,
    resolveAddress:async host=>{assert.equal(host,'static.example.invalid');return '93.184.216.35';},
    read:async (asset,ip)=>{
      assert.equal(asset.href,'https://static.example.invalid/shelf-v2.4.1.js');
      assert.equal(ip,'93.184.216.35');
      return {url:asset.href,status:200,contentType:jsMime,headers:{'content-type':[jsMime]},truncated:false,
        bytes:Buffer.from('const shelfDesignVersion = "2.4.1"; const shelfAccent = "#216c73";')};
    },
  });
  home.snapshot.scriptAssets=scriptFacts[0];
  about.snapshot.scriptAssets=scriptFacts[1];
  const pages=[about.snapshot];
  const fixture={...home.snapshot,requestedUrl:origin.href,dns,httpEntry,securityTxt,manifest:{state:'valid',status:200},pages,redirectHops:0,coveragePages:{requested:home.links.length,observed:pages.length}};
  // The fictional site's original records contain no validated DNSSEC answer.
  fixture.dnssec={state:'unavailable',rrType:'A'};
  fixture.publicGuidance=await samplePublicGuidance(origin,pages);
  // The v3 pages already share this stylesheet. v4 adds one fictional response
  // to illustrate a broken link and error-header findings on a normal asset GET.
  if (includeStylesheet) {
    assert.equal(home.cssPath,'/assets/main.css');
    assert.equal(about.cssPath,home.cssPath);
    fixture.stylesheetResponse=await observeStylesheet(origin,'93.184.216.34',new AbortController().signal,home.cssPath,(opts,cb)=>{
      assert.equal(opts.path,home.cssPath);
      assert.equal(opts.method,'GET');
      cb({statusCode:404,headersDistinct:{'content-type':['text/html; charset=utf-8'],server:['DemoHost/1.0'],
        'x-debug-token':['fictional'],'strict-transport-security':['max-age=86400'],'x-content-type-options':['nosniff']},destroy(){}});
      return {on(){}};
    });
  }
  // v5 records the fictional GET headers of the manifest already linked by the v4 HTML.
  if (includeManifestHeaders) {
    fixture.manifest=await readManifest(new URL(home.manifestPath,origin),'93.184.216.34',undefined,async url=>{
      assert.equal(url.href,'https://sample.example/site.webmanifest');
      return {status:200,contentType:'application/manifest+json',bytes:Buffer.from('{"name":"海辺の図書室"}'),
        truncated:false,headers:{'access-control-allow-origin':['null'],'access-control-allow-methods':['*']}};
    });
  }
  const json=JSON.stringify(fixture);
  assert.doesNotMatch(json,/@|synthetic|\.invalid|192\.0\.2/);
  assert.equal(fixture.securityTxt.syntax,true);
  return fixture;
}
