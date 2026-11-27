import test from 'node:test';
import assert from 'node:assert/strict';
import {readPublicGuidance,summarizeRobots,summarizeSitemap} from '../collector/public35.mjs';
import {samplePublicGuidance} from '../fixtures/sample-public35.mjs';
import {summarizeOpsHeaders} from '../collector/dns127.mjs';
import {ops127} from '../rules/ops127.js';

const page=new URL('https://sample.example/');
const signal=()=>new AbortController().signal;
const xmlNS='http://www.sitemaps.org/schemas/sitemap/0.9';
const plain=(text,contentType='text/plain',rest={})=>({bytes:Buffer.from(text),status:200,contentType,...rest});
const rule=(snapshot,id)=>ops127(snapshot).find(row=>row.number===id);
const urlset=entries=>'<urlset xmlns="'+xmlNS+'">'+entries+'</urlset>';
const xml=t=>plain(t,'application/xml');
const loc=url=>'<url><loc>'+url+'</loc></url>';

test('all listed locations match independently obtained public HTML in the original fictional site',async()=>{
  const publicGuidance=await samplePublicGuidance(page,[{url:new URL('/about',page).href,statusCode:200}]);
  assert.equal(publicGuidance.robots.rules,1);
  assert.deepEqual([publicGuidance.sitemap.entries,publicGuidance.sitemap.publicMatches],[2,2]);
  for(const n of [71,72]) assert.equal(rule({publicGuidance},n).status,'pass');
  assert.doesNotMatch(JSON.stringify(publicGuidance),/https?:|about|sample\./);
});
test('robots directives never generate requests, and a sitemap needs an exact explicitly advertised URL',async()=>{
  for(const alternative of ['https://another.example/sitemap.xml','https://user@sample.example/sitemap.xml','https://sample.example/nested.xml','/sitemap.xml','https://sample.example/sitemap.xml?x=1']) {
    const called=[];
    const read=async target=>{
      called.push(target.href);
      return plain('User-agent: *\nDisallow: /do-not-request/\nSitemap: '+alternative);
    };
    const publicGuidance=await readPublicGuidance(page,'192.0.2.1',signal(),[],read);
    assert.deepEqual(called,[new URL('/robots.txt',page).href]);
    assert.equal(rule({publicGuidance},71).status,'unknown');
    assert.equal(rule({publicGuidance},72).status,'unknown');
    assert.doesNotMatch(JSON.stringify(publicGuidance),/do-not-request|https?:/);
  }
});
test('public documents preserve partial, timeout, MIME and non-UTF8 as inconclusive',()=>{
  for(const raw of [plain('User-agent: *','text/html'),plain('User-agent: *','text/plain; charset=iso-8859-1'),
    plain('User-agent: *','text/plain',{truncated:true}),plain('User-agent: *','text/plain',{bytes:Buffer.from([0xff])}),{status:302}]) {
    assert.equal(rule({publicGuidance:{robots:summarizeRobots(raw,page)}},71).status,'unknown');
  }
  assert.equal(rule({publicGuidance:{robots:summarizeRobots({status:404},page)}},71).status,'na');
  assert.equal(rule({publicGuidance:{robots:summarizeRobots(plain('User-agent: *\nbad record'),page)}},71).status,'unknown');
});
test('sitemap observation reads just the explicitly advertised standard file and never follows a location',async()=>{
  const calls=[],ip='192.0.2.1',controller=new AbortController();
  const read=async(target,addr,sig)=>{
    assert.equal(addr,ip);assert.equal(sig,controller.signal);calls.push(target.pathname);
    return target.pathname==='/robots.txt'?plain('User-agent: *\nAllow: /\nSitemap: '+page.origin+'/sitemap.xml'):
      xml(urlset(loc(page.href)+loc(page.origin+'/private-unverified')+loc('https://another.example/')));
  };
  const publicGuidance=await readPublicGuidance(page,ip,controller.signal,[null,{url:page.origin+'/private-unverified',statusCode:403}],read);
  assert.deepEqual(calls,['/robots.txt','/sitemap.xml']);
  assert.equal(publicGuidance.sitemap.entries,3);
  assert.equal(publicGuidance.sitemap.publicMatches,1);
  assert.equal(rule({publicGuidance},72).status,'unknown');
  assert.doesNotMatch(JSON.stringify(publicGuidance),/private|another|https?:/);
});
test('malformed XML, unsupported documents/DTD, duplicate locations, and indexes cannot pass as a verified list',()=>{
  for (const body of ['<urlset/>','<html/>','<urlset xmlns="'+xmlNS+'"><url></urlset>',
    '<!DOCTYPE urlset SYSTEM "file:///never-read">'+urlset(loc(page.href)),
    urlset('<url><loc>'+page.href+'</loc><loc>'+page.href+'</loc></url>'),urlset('<url/>'),
    urlset(loc('https://user:password@sample.example/')),urlset(''),
    '<sitemapindex xmlns="'+xmlNS+'"><sitemap><loc>https://sample.example/second.xml</loc></sitemap></sitemapindex>']) {
    const sitemap=summarizeSitemap(xml(body),page);
    assert.equal(rule({publicGuidance:{sitemap}},72).status,'unknown');
    assert.doesNotMatch(JSON.stringify(sitemap),/user|password|never-read|second\.xml/);
  }
});
test('naturally returned public guidance errors contribute facts, while absent debug headers cannot clear an error body',async()=>{
  const read=async()=>({status:404,headers:{'content-type':['text/html'],'x-debug-token-link':['https://redacted.example/secret'],'x-content-type-options':['nosniff']}});
  const publicGuidance=await readPublicGuidance(page,'',signal(),[],read);
  const snapshot={publicGuidance,headers:{'content-security-policy':"default-src 'none'",'x-content-type-options':'nosniff'}};
  assert.equal(rule(snapshot,76).status,'pass');
  for(const n of [77,78,122]) assert.equal(rule(snapshot,n).status,'warn');
  assert.doesNotMatch(JSON.stringify(publicGuidance),/redacted|secret|https?:/);
  const hidden=summarizeRobots({status:503,headers:{'content-type':['text/html']}},page);
  const error={publicGuidance:{robots:hidden}};
  for (const n of [76,77,78,122]) assert.equal(rule(error,n).status,'unknown');
});
test('Allow must be explicit, case-correct, read-only and present on every observed page',()=>{
  const h=allow=>({opsHeaders:summarizeOpsHeaders({allow})});
  assert.equal(rule({...h('GET, HEAD'),pages:[h('GET, OPTIONS')]},124).status,'pass');
  for(const allow of ['GET, POST','Get','HEAD','',undefined]) assert.equal(rule({...h('GET, HEAD'),pages:[h(allow)]},124).status,'unknown');
  assert.equal(rule({...h('GET'),pages:[h('GET, CONNECT')]},124).status,'warn');
});
test('source map absence requires complete inline-only JS and header evidence on each page',()=>{
  const base={html:{parsed:true,inlineScriptCoverage:true,linkedScriptCount:0,sourceMapComment:false},opsHeaders:{mapHeader:false}};
  assert.equal(rule(base,26).status,'pass');
  assert.equal(rule({...base,pages:[{...base,html:{...base.html,linkedScriptCount:1}}]},26).status,'unknown');
  assert.equal(rule({...base,pages:[{opsHeaders:{mapHeader:true}}]},26).status,'warn');
});
