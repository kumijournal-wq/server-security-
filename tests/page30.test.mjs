import assert from 'node:assert/strict';
import test from 'node:test';
import { summarizeDeclaredScript, summarizeHtml } from '../collector/page127.mjs';
import rules from '../rules/page127.js';

const url='https://site.example/';
const html=(markup,options={})=>summarizeHtml(Buffer.from(markup),{url,contentType:'text/html; charset=utf-8',...options});
const results=(page,rest={})=>new Map(rules.page127({html:page,...rest}).map(r=>[r.number,r]));
const ids=[43,49,52,105];
const states=list=>ids.map(id=>list.get(id).status);
const input='<input name="user-password" type="password">';
const script='<script src="/present.js"></script>';
const covered={declared:1,inspected:1,complete:true,allInert:true,mapSignal:false};

test('literal program proof uses a positive grammar, retains no values and never executes the script',()=>{
  const local=(s,type)=>summarizeDeclaredScript(Buffer.from(s),type);
  for(const code of ['','"use strict";','const labels=["private-value",7,{items:[false,null]}];', 'console.log("private-value");']) {
    const result=local(code);
    assert.deepEqual(result,{parsed:true,inert:true,sourceMapComment:false});
    assert.doesNotMatch(JSON.stringify(result),/private-value/);
  }
  for(const code of ['import "./module.js"','import("./app.js")','const x=getLabel()','let x=1','const console={};','console["log"]("x")','console.log(other)','function onLoad(){}','const a={get x(){return 1}}','const a={...obj}','const a={ [key]:1 }','const a=/(.*)/;']) {
    assert.equal(local(code,'module').inert,false,code);
  }
  assert.equal(local('/*# sourceMappingURL=private.map */').sourceMapComment,true);
  for(const data of [null,Buffer.from([255]),Buffer.alloc(65537),Buffer.from('const ='),Buffer.from('/*')]) {
    assert.deepEqual(summarizeDeclaredScript(data),{parsed:false,inert:false,sourceMapComment:null});
  }
});

test('declarations remain local, maintain multiplicity and cap callback capture without undercounting sources',()=>{
  let sources;
  const markup='<base href="/assets/">'+Array(9).fill('<script type="module" src="private.js"></script>').join('');
  const h=html(markup,{onScriptSources:v=>{sources=v;}});
  assert.equal(h.linkedScriptCount,9);
  assert.equal(sources.length,8);
  assert.deepEqual(sources[0],{src:'private.js',base:url+'assets/',type:'module'});
  assert.deepEqual(sources[0],sources[7]);
  assert.doesNotMatch(JSON.stringify(h),/private\.js|\/assets/);
  assert.deepEqual(states(results(h,{scriptAssets:covered})).slice(0,3),['unknown','unknown','unknown']);
});

test('bounded positive checks require every declared source and a closed document',()=>{
  const h=html(script+input);
  assert.deepEqual(states(results(h,{scriptAssets:covered})),['na','pass','na','pass']);
  for(const incomplete of [null,{...covered,declared:0},{...covered,inspected:0},{...covered,complete:false},{...covered,allInert:false}]) {
    assert.deepEqual(states(results(h,{scriptAssets:incomplete})),Array(4).fill('unknown'));
  }
  for(const el of ['<iframe></iframe>','<iframe srcdoc="hi"></iframe>','<svg></svg>','<object></object>','<template shadowrootmode="open"></template>','<script type="importmap">{}</script>','<a href="java&#9;script:void(0)">a</a>','<a href="&#1;javascript:void(0)">a</a>','<link rel="modulepreload" href="/m.js">','<script>app.init()</script>','<button onclick="noop()">x</button>','<script src=""></script>','<meta http-equiv="refresh" content="1; url=/">']) {
    assert.deepEqual(states(results(html(script+input+el),{scriptAssets:covered})),Array(4).fill('unknown'),el);
  }
  assert.equal(results(html(input+'<script>console.log("render");</script>')).get(105).status,'pass');
  assert.deepEqual(states(results(html(script+input),{scriptAssets:covered,pages:[{html:html(script+input)}]})),Array(4).fill('unknown'));
  assert.equal(results(html(input+'<form method="post" action="/account"></form>')).get(127).status,'unknown');
});

test('paste proof covers effective password controls and declines ambiguous presentability',()=>{
  for (const markup of [input+'<input disabled type="password">','<input type="password" maxlength="0">','<input type="password" maxlength="20">','<div inert>'+input+'</div>','<section hidden>'+input+'</section>','<dialog>'+input+'</dialog>']) {
    assert.equal(results(html(markup)).get(105).status,'unknown',markup);
  }
  assert.equal(results(html('<fieldset disabled>'+input+'</fieldset>')).get(105).status,'na');
  assert.equal(results(html('<fieldset disabled><legend>'+input+'</legend></fieldset>')).get(105).status,'pass');
  assert.equal(results(html('<input type="password" readonly>')).get(105).status,'warn');
});

test('authorization links are inapplicable only in observed documents with no possible navigation',()=>{
  const plain=html('<p>Hours</p><script>const day=7;</script>');
  const status=(markup,rest)=>results(html(markup),rest).get(127).status;
  assert.equal(results(plain).get(127).status,'na');
  assert.equal(results({...plain,hasNavigationMarkup:undefined}).get(127).status,'unknown');
  for (const markup of ['<a href="/start">Continue</a>','<area href="#">','<link rel="authorization_endpoint" href="/go">',
    '<form method="post"></form>','<noscript><a href="/go">Go</a></noscript>',
    '<meta http-equiv="refresh" content="0; url=/go">','<script>run()</script>',script,'<iframe></iframe>']) {
    assert.equal(status(markup),'unknown',markup);
  }
  assert.equal(results(plain,{pages:[{html:html('<a href="/start">Go</a>')}]}).get(127).status,'unknown');
  const a='<a href="https://id.example/?client_id=c&amp;response_type=code&amp;code_challenge_method=S256&amp;code_challenge='+('a'.repeat(43))+'">Go</a>';
  assert.equal(results(plain,{pages:[{html:html(a)}]}).get(127).status,'pass');
});
