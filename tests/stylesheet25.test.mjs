import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { summarizeHtml } from '../collector/page127.mjs';
import { observe } from '../collector/observe.mjs';
import { observeStylesheet } from '../collector/stylesheet25.mjs';
import { makeSampleSnapshot } from '../fixtures/sample-source.mjs';
import { evaluate127 } from '../scripts/engine.mjs';

const page=new URL('https://audit.site.jp/');
const publicIp='93.184.216.34';
const signal=new AbortController().signal;
function capture(markup) {
  let path=null;
  const html=summarizeHtml(Buffer.from(markup),{url:page.href,contentType:'text/html; charset=utf-8',onStylesheet:p=>{path=p;}});
  assert.ok(html.parsed);
  return path;
}

test('selects just the first ordinary same-origin stylesheet in the parsed document',()=>{
  const link=href=>'<link rel="stylesheet" href="'+href+'">';
  assert.equal(capture('<base href="/assets/">'+link('layout.v2.css')+link('print.css')),'/assets/layout.v2.css');
  for (const href of ['https://other.site.jp/x.css','//local.site.jp/x.css','/a.css?id=1','/x%2e.css','/../x.css','/a.css#part','data:text/css,x','/.hidden/file.css']) {
    assert.equal(capture(link(href)),null);
  }
  for (const attributes of ['rel="alternate stylesheet"','rel="stylesheet" disabled','rel="stylesheet" crossorigin="use-credentials"','rel="preload" as="style"']) {
    assert.equal(capture('<link '+attributes+' href="/a.css">'),null);
  }
});

test('reads only status and boolean headers, pins the destination, leaves redirects and bodies unread',async()=>{
  for (const status of [200,302,404]) {
    let closed=false;
    const get=(opts,respond)=>{
      assert.equal(opts.hostname,publicIp);
      assert.equal(opts.servername,page.hostname);
      assert.equal(opts.headers.Host,page.hostname);
      assert.equal(opts.signal,signal);
      assert.equal(opts.path,'/style.css');
      assert.ok(opts.rejectUnauthorized);
      respond({statusCode:status,headersDistinct:{location:['https://outside.site.jp/'],'x-debug-token':['private-marker']},
        destroy(){closed=true;},[Symbol.asyncIterator](){throw Error('body access');}});
      return new EventEmitter();
    };
    const result=await observeStylesheet(page,publicIp,signal,'/style.css',get);
    assert.equal(result.status,status);
    assert.ok(closed);
    assert.equal(result.errorHeaders?.debugHeader,status===404?true:undefined);
    assert.doesNotMatch(JSON.stringify(result),/private-marker|outside\.site/);
  }
  for (const [ip,path] of [[publicIp,'/details'],['127.0.0.1','/style.css'],[publicIp,'//elsewhere/assets.css'],[publicIp,'/style.css?x=1']]) {
    assert.equal(await observeStylesheet(page,ip,signal,path,()=>assert.fail('unexpected request')),null);
  }
});

test('entry scope reads declared CSS and manifest only for successful HTML',async()=>{
  const extra=()=>assert.fail('entry-only must not inspect more resources');
  for(const status of [200,302]) {
    const paths=[], styles=[], manifests=[];
    const snap=await observe(page.href,{scope:'entry',entryDnssec:false,resolve:async()=>[publicIp],
      request:async url=>{
        paths.push(url.href);
        return {statusCode:status,tls:{authorized:true},headers:{'content-type':['text/html'],location:['/about']},
          links:['/about'],cssPath:'/assets/main.css',manifestPath:'/site.webmanifest',sources:[]};
      },assets:extra,stylesheet:async (url,ip,signal,path)=>{
        styles.push(path);
        return {state:'observed',status:404,errorHeaders:{debugHeader:true,html:true,csp:false,hsts:false,nosniff:false,versionShown:true}};
      },mailDns:extra,dnssec:extra,head:extra,guidance:extra,policy:extra,manifest:async (url,ip)=>{assert.equal(ip,publicIp); manifests.push(url.pathname); return {state:'valid',status:200};}});
    assert.deepEqual(manifests,status===200?['/site.webmanifest']:[]);
    assert.deepEqual(paths,[page.href]);
    assert.deepEqual(styles,status===200?['/assets/main.css']:[]);
    assert.equal(snap.scope,'entry');
    const r=evaluate127(snap);
    assert.equal(r.scope,'entry');
    if (status===200) {
      for (const [n,state] of [[76,'pass'],[77,'warn'],[122,'warn']]) assert.equal(r.checks.find(c=>c.number===n).status,state);
    }
    assert.equal(r.checks.length,127);
    assert.equal(r.pagesObserved,status===200?1:0);
    assert.match(r.checks.find(c=>c.number===67).evidence,/単一ページ/);
  }
});

test('404 sample extension changes precisely four outcomes and keeps original page observations',async()=>{
  const base=await makeSampleSnapshot({includeStylesheet:false});
  const updated=await makeSampleSnapshot({includeManifestHeaders:false});
  const {stylesheetResponse,...same}=updated;
  assert.deepEqual(same,base);
  assert.equal(stylesheetResponse.status,404);
  const before=evaluate127(base),after=evaluate127(updated);
  assert.deepEqual(before.coverage,{assessed:93,unknown:25,notApplicable:9});
  assert.deepEqual(after.coverage,{assessed:97,unknown:21,notApplicable:9});
  assert.deepEqual(after.checks.filter((c,i)=>before.checks[i].status!==c.status).map(c=>[c.number,c.status]),[[76,'pass'],[77,'warn'],[78,'warn'],[122,'warn']]);
  const original=evaluate127({...base,stylesheetResponse:{state:'observed',status:200}});
  assert.deepEqual(original.coverage,before.coverage);
});
