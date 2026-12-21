import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {TextEncoder} from 'node:util';
import {evaluate127,withHardening} from '../scripts/engine.mjs';
import {summarizeHtml} from '../collector/page127.mjs';
import repair from '../public/repair.js';

const read=path=>readFileSync(new URL('../'+path,import.meta.url),'utf8');
const fixture=()=>JSON.parse(read('fixtures/sample.json'));
const url='https://sample.example/';
const page=(text,options={})=>repair.plan({name:'index.html',url,text,...options});
function apply(text,changes) {
  const edits=changes.flatMap(c=>c.edits).sort((a,b)=>b.start-a.start);
  let next=text.length;
  for (const {start,end,value} of edits) {
    assert.ok(start>=0 && start<=end && end<=next);
    next=start;
    text=text.slice(0,start)+value+text.slice(end);
  }
  return text;
}

test('only real changes to the copied static HTML improve the original 127-rule fixture',()=>{
  const data=fixture();
  data.headers['set-cookie']=['__Host-cookie=; Path=/; Secure; HttpOnly; SameSite=Lax'];
  data.headers['strict-transport-security']=['max-age=31536000'];
  const src='<!doctype html><html lang="ja"><head><title>Demo</title><meta name="generator" content="Demo">'+
    '<link rel="canonical" href="http://sample.example/"></head><body><img src="http://sample.example/a.png">'+
    '<a href="/about" target="_blank">About</a><form action="http://sample.example/submit" method="post">'+
    '<button>Send</button></form></body></html>';
  const evaluate=text=>evaluate127({...data,html:summarizeHtml(Buffer.from(text),{url,contentType:'text/html'})});
  const before=evaluate(src);
  const copy=structuredClone(before);
  const {changes}=page(src,{checks:before.checks});
  const output=apply(src,changes);
  assert.deepEqual(before,copy);
  assert.equal(changes.length,6);
  assert.equal(new Set(changes.map(c=>c.id)).size,6);
  assert.deepEqual(page(output).changes,[]);
  const after=evaluate(output);
  assert.equal(after.checks.length,127);
  for (const number of [27,40,48,55,57,59]) {
    assert.ok(['warn','fail'].includes(before.checks[number-1].status));
    assert.equal(after.checks[number-1].status,'pass');
  }
  assert.deepEqual([before.score,after.score],[85,91]);
  assert.equal(after.summary.unknown,before.summary.unknown);
  assert.ok(after.summary.fail>0);
  assert.equal(before.grade,'B');
  assert.equal(after.grade,'A');
});

test('static offsets protect scripts, comments, templates and non-ASCII content without executing markup',()=>{
  const sandbox={URL,TextEncoder};
  runInNewContext(read('public/repair.js'),sandbox);
  const inert='<a href="/" target="_blank">Sample</a>';
  const protectedText='先頭 🐳 İ\r\n<!-- '+inert+' -->\r\n<script>throw new Error(\''+inert+'\');</ScRiPt >'+
    '<textarea>'+inert+'</textarea><template><template>'+inert+'</template></template>'+
    '<style>/* '+inert+' */</style><svg><foreignObject>'+inert+'</foreignObject></svg>';
  const text=protectedText+'<A href="/" target="_BLANK" rel=nofollow>次へ</A>\r\n';
  const {changes}=sandbox.SiteRepair.plan({text,url,name:'A.HTM'});
  assert.equal(changes.length,1);
  assert.equal(apply(text,changes),protectedText+'<A href="/" target="_BLANK" rel="nofollow noopener">次へ</A>\r\n');
  assert.ok(Object.isFrozen(sandbox.SiteRepair));
});

test('only literal same-host HTTP addresses can change and explicit link policies are preserved',()=>{
  const leave=['http://other.example/a','http://sample.example.other.example/x','http://sample.example@other.example/',
    'http://sample.example:81/x','http://sample.example&#x40;other.example/','//sample.example/x','data:text/plain,value'];
  const links=['noreferrer','NoOpener','opener','no&#111;pener'].map(r=>'<a href="/" target="_blank" rel="'+r+'">ok</a>').join('');
  const keep=leave.map(address=>'<img src="'+address+'">').join('')+links;
  const assets='<script src="HTTP://SAMPLE.EXAMPLE/code.js"></script><video poster="http://sample.example/p"></video>';
  const forms='<button formaction="http://sample.example/submit">ok</button>';
  const candidate=keep+assets+forms;
  const {changes,notes}=page(candidate);
  assert.ok(notes.length);
  assert.equal(apply(candidate,changes),keep+assets.replace(/http:/gi,'https:')+forms.replace('http:','https:'));
  for (const target of ['http://sample.example/','https://user@sample.example/','invalid']) {
    assert.deepEqual(page(candidate,{url:target}).changes,[]);
  }
});

test('malformed, ambiguous and dynamic input produces no partial edits',()=>{
  for (const txt of ['<script>unclosed','<a href="x" href="y">','<!-- open','<template>','<meta charset=Shift_JIS>',
      '<input value="dynamic {{value}}">','<?php echo 1; ?>','<% call() %>','\u0000','<img src="missing>',
      '<template/>','<template><script /></template>','<head></head>','<head>','<noscript><!-- a --></noscript>']) {
    const out=page('<head></head><body><a target="_blank" href="a">a</a>'+txt);
    assert.deepEqual(out.changes,[],txt);
    assert.ok(out.notes.length);
  }
  assert.deepEqual(page('<head></head>',{name:'index.php'}).changes,[]);
  assert.deepEqual(page('<head></head>',{name:'index.html.js'}).changes,[]);
  assert.deepEqual(page('a'.repeat(1100)+'<head></head>').changes,[]);
  assert.deepEqual(page('\uFEFF<head></head>').changes,[]);
});

test('Pages root adds only absent, pre-approved literals, retaining custom headers and line endings',()=>{
  const data=fixture();
  delete data.headers['x-content-type-options'];
  delete data.headers['referrer-policy'];
  data.headerFacts.legacyCrossDomain='absent';
  const report=evaluate127(data);
  const options={name:'_headers',checks:report.checks,templates:withHardening(report).hardening.files};
  const original='# Local copy\r\n/\r\n  referrer-policy: same-origin';
  const result=page(original,options);
  assert.equal(result.changes.length,1);
  const out=apply(original,result.changes);
  assert.equal(out,original+'\r\n  X-Content-Type-Options: nosniff\r\n  X-Permitted-Cross-Domain-Policies: none\r\n');
  assert.deepEqual(page(out,options).changes,[]);
  assert.deepEqual(page(original,{...options,url:url+'nested'}).changes,[]);
  assert.deepEqual(page(original,{...options,checks:[]}).changes,[]);
  assert.deepEqual(page('/*\n  X-Test: test',options).changes,[]);
  const injected=[{name:'_headers',content:options.templates[0].content+'  X-Other: ignored\n'}];
  assert.deepEqual(page(original,{...options,templates:injected}).changes,[]);
});
