import assert from 'node:assert/strict';
import test from 'node:test';
import {summarizeHtml} from '../collector/page127.mjs';
import rules from '../rules/page127.js';

const url='https://site.example/start';
function summarize(markup, options={}) {
  return summarizeHtml(Buffer.isBuffer(markup) ? markup : Buffer.from(markup), {url,contentType:'text/html; charset=utf-8',...options});
}
const map = html => new Map(rules.page127({html}).map(c => [c.number,c]));
const sha = 'sha256-' + Buffer.alloc(32,123).toString('base64');

test('all 39 assigned reference numbers occur once with individual remedies and automatic evidence',()=>{
  const rows=rules.page127({});
  const numbers=[32,34,40,41,42,43,44,45,46,47,48,49,50,51,52,53,54,55,56,57,58,59,60,73,74,75,95,96,101,102,103,104,105,106,107,108,109,121,127];
  assert.deepEqual(rows.map(c=>c.number).sort((a,b)=>a-b),numbers);
  assert.equal(new Set(rows.map(c=>c.advice)).size,numbers.length);
  assert.ok(rows.every(c=>c.status==='unknown' && c.advice.length>12));
  assert.equal(rows.filter(c=>c.source==='auto').length,39);
  assert.ok(rows.every(c=>!Object.hasOwn(c,'question')));
});

test('parse5 resolves base URLs and entities; embedded template and script text contribute no elements',()=>{
  const html=summarize(`<!doctype html><html lang="ja"><head>
    <title>Private title</title><base href="https://cdn.priv.example/assets/">
    <meta name="generator" content="private generator">
    <meta http-equiv="Content-Security-Policy" content="default-src 'self'">
    <meta charset="utf-8"><link rel="canonical" href="/home"><link rel="manifest" href="site.webmanifest">
    <script src="app-1.2.3.js" integrity="${sha}"></script>
    <link rel="stylesheet" href="https&#x3a;//css.priv.example/v1.0.1.css" integrity="sha256-invalid">
    </head><body>
    <script>const note = '<img src="http://fake.example/">';</script>
    <template><script src="http://hidden.example"></script></template>
    <img src="http&#58;//img.priv.example/private.jpg" onclick="privateHandler()">
    <iframe src="/embed" sandbox></iframe><iframe src="/other" srcdoc="private"></iframe>
    <a href="/about" target="_blank" rel="noopener">open</a></body></html>`);
  assert.ok(html.parsed,html.reason);
  assert.ok(html.hasTitle && html.validLang && html.metaCsp && html.metaUtf8 && html.generatorMeta);
  assert.equal(html.manifestLinks,1); assert.equal(html.httpsCanonical,1);
  assert.equal(html.scriptExternal,1); assert.equal(html.scriptOrigins,1);
  assert.equal(html.scriptWithIntegrity,1); assert.equal(html.styleWithIntegrity,0);
  assert.equal(html.versionedAssets,2);
  assert.equal(html.insecureResources,1); assert.equal(html.inlineEvents,1);
  assert.equal(html.sandboxedFrames,1); assert.equal(html.externalFrames,1);
  const checks=map(html);
  assert.equal(checks.get(40).status,'fail');
  assert.equal(checks.get(45).status,'pass'); assert.equal(checks.get(47).status,'warn');
  assert.equal(checks.get(48).status,'pass'); assert.equal(checks.get(50).status,'warn');
  assert.equal(checks.get(51).status,'pass'); assert.equal(checks.get(95).status,'pass');
  assert.doesNotMatch(JSON.stringify({html,checks:[...checks.values()]}),/priv\.example|privateHandler|Private title|private generator|private\.jpg|sha256-invalid/i);
});

test('password checks cover associated forms, submit-button overrides, hints and browser maxlength parsing',()=>{
  const html=summarize(`<base href="https://assets.example/"><form id="login" action="/submit" method="POST"></form>
    <input form="login" type="password" autocomplete="current-password" maxlength="+8">
    <input autocomplete="new-password" type="text" value="private-value">
    <button form="login" formaction="http://legacy.example" formmethod="GET">Send</button>
    <button form="login" formaction="https://other.example" formmethod="dialog">Confirm</button>
    <input form="login" type="submit" disabled formaction="https://disabled.example">
    <form><input type="password" maxlength="128"></form>`);
  assert.equal(html.passwordSignals,3); assert.equal(html.passwordInputs,2);
  assert.equal(html.shortPasswords,1); assert.equal(html.submitTargets,3);
  assert.equal(html.nonHttpsTargets,1); assert.equal(html.passwordTargets,3);
  assert.equal(html.nonPostPasswords,2); assert.equal(html.untrustedPasswordTargets,2);
  const checks=map(html);
  for (const number of [58,59,107,108]) assert.equal(checks.get(number).status,'fail');
  for (const number of [104,106]) assert.equal(checks.get(number).status,'warn');
  assert.ok(!JSON.stringify(html).includes('private-value'));
});

test('empty and unavailable scopes preserve the distinction between n/a and absence of evidence',()=>{
  const checks=map(summarize('<p>Hello</p>'));
  for(const number of [45,46,47,48,51,57,58,59,95,104,106,107,108]) assert.equal(checks.get(number).status,'na');
  assert.equal(checks.get(54).status,'warn'); assert.equal(checks.get(55).status,'pass');
  assert.equal(checks.get(60).status,'na');
  assert.equal(checks.get(43).status,'na');
  for(const number of [73,101,103]) assert.equal(checks.get(number).status,'unknown');
  assert.equal(map(summarize('<img srcset="x.jpg 1x">')).get(40).status,'pass');
  assert.equal(map(summarize('<img srcset="x.jpg something">')).get(40).status,'unknown');
  assert.equal(map(summarize('<img srcset="data:image/png;base64,QQ== 1x, http://img.example/a 2x">')).get(40).status,'fail');
  assert.equal(summarize('<hr>'.repeat(10001)).reason,'limit');
  const truncated=summarize('<title>part',{truncated:true,contentLength:2000000});
  assert.equal(map(truncated).get(32).status,'warn');
  assert.equal(map(truncated).get(54).status,'unknown');
  assert.equal(map(truncated).get(34).status,'pass');
  assert.equal(summarize('?',{contentEncoding:'gzip'}).byteCount,null);
  assert.equal(map(summarize('x',{contentType:'application/xhtml+xml'})).get(56).status,'unknown');
});

test('unlabeled non-ASCII text and unsupported declared encodings are not guessed',()=>{
  assert.equal(summarize('日本語',{contentType:'text/html'}).reason,'encoding');
  const hinted=summarize('<head><meta charset="utf-8"><title>日本語</title></head>',{contentType:'text/html'});
  assert.ok(hinted.parsed && hinted.metaUtf8 && hinted.hasTitle);
  assert.equal(summarize('<html>',{contentType:'text/html;charset=not-a-real-encoding'}).reason,'encoding');
  assert.equal(summarize(Buffer.from([0xff,0xff])).reason,'encoding');
  assert.equal(summarize('<!-- <meta charset=utf-8> -->日本語',{contentType:'text/html'}).reason,'encoding');
  assert.ok(summarize('<title>ASCII</title>',{contentType:'text/html'}).parsed);
});
