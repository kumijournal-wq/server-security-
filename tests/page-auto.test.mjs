import assert from 'node:assert/strict';
import test from 'node:test';
import {summarizeHtml} from '../collector/page127.mjs';
import rules from '../rules/page127.js';

const url='https://site.example/start';
const html=(markup,options={})=>summarizeHtml(Buffer.from(markup),{url,contentType:'text/html; charset=utf-8',...options});
const checks=s=>new Map(rules.page127(s).map(c=>[c.number,c]));
const row=(h,n)=>checks({html:h}).get(n);

test('only explicitly linked public editorial landing pages leave via the local callback',()=>{
  const refs=['/en/about/', '/company.html','/news/?id=private','/purchase/17','https://outside.example/about','https://@site.example/faq','/x/../info','/%69nfo','/contact/#x','/jp/faq/','/private/profile','/staff/account/','/about.pdf'];
  const markup=refs.map(ref=>'<a href="'+ref+'">x</a>').join('')+
    '<a rel="nofollow" href="/help">private</a><a download href="/faq">file</a>'+
    '<a href="/company.html">duplicate</a><template><a href="/support"></a></template>';
  let links;
  const h=html(markup,{onPublicLinks:paths=>{links=paths;}});
  assert.deepEqual(links,['/en/about/','/company.html','/jp/faq/']);
  assert.doesNotMatch(JSON.stringify(h),/\/company|profile|site\.example|private|\/faq/i);
  let external;
  html('<base href="https://other.example"><a href="/info">', {onPublicLinks:v=>{external=v;}});
  assert.deepEqual(external,[]);
});

test('first effective manifest is restricted, and declaration is distinct from delivery',()=>{
  const withPath=(ref,extra='')=>{
    let called=null;
    const h=html('<link rel="manifest" href="'+ref+'">'+extra,{onManifest:v=>{called=v;}});
    return {h,called};
  };
  const first=withPath('/assets/site.webmanifest');
  assert.equal(first.called,'/assets/site.webmanifest');
  assert.equal(row(first.h,53).status,'unknown');
  assert.equal(checks({html:first.h,manifest:{state:'valid'}}).get(53).status,'pass');
  for(const state of ['invalid','missing']) assert.equal(checks({html:first.h,manifest:{state}}).get(53).status,'warn');
  for(const href of ['/assets/secret/manifest.json','/manifest.json?sid=x','https://away.example/manifest.json','/admin/manifest.json']) {
    assert.equal(withPath(href,'<link rel="manifest" href="/manifest.json">').called,null);
  }
  assert.equal(row(html('<p>ordinary</p>'),53).status,'na');
});

test('inline API evidence comes from syntactic declarations; comments, strings and values do not leak',()=>{
  const h=html(`<script>const fictitious="console.log('test'); new WebSocket('ws://fake.example')";
    // navigator.serviceWorker.register('comment-only');
    const sample=new WebSocket('wss://private.example/secret-path'); navigator.serviceWorker.register('/secret-sw.js');
    console.log("hidden-message");
    //# sourceMappingURL=private-name.map
    </script><script src="/same-origin-js"></script><script type="application/json">{"fake":"console.log"}</script>`);
  assert.equal(h.wsInsecure,0);assert.equal(h.wsSecure,1);assert.equal(h.serviceWorkerCalls,1);
  assert.equal(h.inlineConsoleLog,true);assert.equal(h.sourceMapComment,true);assert.equal(h.linkedScriptCount,1);
  assert.equal(row(h,41).status,'pass');assert.equal(row(h,52).status,'pass');
  assert.doesNotMatch(JSON.stringify(h),/private\.example|fake\.example|hidden-message|private-name|secret-path|secret-sw|same-origin-js/);
  const uncertain=html('<script>let x=;;</script>');
  assert.equal(uncertain.inlineConsoleLog,null);assert.equal(uncertain.sourceMapComment,null);
  const dynamic=html('<script>new WebSocket(url)</script>');
  assert.equal(row(dynamic,41).status,'unknown');
  assert.equal(checks({html:dynamic,headers:{'content-security-policy':"connect-src 'none'"}}).get(41).status,'pass');
  assert.equal(row(html('<script>new WebSocket("ws://endpoint.invalid/test")</script>'),41).status,'warn');
});

test('form evidence respects submit overrides, hidden-field markers, disabled fieldsets and password paste declarations',()=>{
  const h=html(`<form method="post"><input type="hidden" name="csrfmiddlewaretoken" value="sensitive-token">
    <input type="password" name="pw" onpaste="return false;"><button formmethod="get">alt</button></form>
    <form><fieldset disabled><input name="ignored" type="password"></fieldset></form>`);
  for(const [n,status] of [[60,'pass'],[105,'warn'],[109,'fail']]) assert.equal(row(h,n).status,status);
  assert.equal(h.sensitiveTargets,2);
  assert.doesNotMatch(JSON.stringify(h),/sensitive-token|csrfmiddlewaretoken/);
  assert.equal(row(html('<form method="post"><input name="user"></form>'),60).status,'unknown');
  assert.equal(row(html('<form method="post"><input name="otp" autocomplete="one-time-code"></form>'),109).status,'pass');
  assert.equal(row(html('<input type="password" onpaste="app()">'),105).status,'unknown');
});

test('reports OAuth and session parameter hints without copying links or parameter values',()=>{
  const h=html('<a href="https://auth.example/enter?client_id=privateClient&amp;response_type=token&amp;session_id=privateSession">Sign in</a>');
  assert.equal(row(h,127).status,'warn');assert.equal(h.sessionParameterLinks,1);
  assert.doesNotMatch(JSON.stringify(h),/auth\.example|privateClient|privateSession/);
  const modern=html('<a href="/allow?client_id=x&amp;response_type=code&amp;code_challenge_method=S256&amp;code_challenge='+'A'.repeat(43)+'">Sign in</a>');
  assert.equal(row(modern,127).status,'pass');
  assert.equal(row(html('<a href="/news">News</a>'),127).status,'unknown');
});

test('a lower-page finding contributes to the numbered result; coverage is scoped to actual fetches',()=>{
  const primary=html('<html lang="ja"><title>ok</title><p>news</p>');
  const secondary=html('<html lang="ja"><title>ok</title><form><input name="p" type="password"></form>');
  const r=checks({html:primary,pages:[{html:secondary}],coveragePages:{requested:2,observed:1}});
  assert.equal(r.get(109).status,'fail');assert.match(r.get(109).evidence,/追加ページ1/);
  assert.equal(r.get(121).status,'pass');assert.equal(r.get(96).status,'warn');
  for(const id of [43,49]) assert.equal(r.get(id).status,'na');
  for(const id of [73,74,75,101,102,103]) assert.equal(r.get(id).status,'unknown');
  assert.ok([...r.values()].every(c=>c.source==='auto' && !('question' in c)));
  assert.equal(checks({html:primary,pages:[],coveragePages:{requested:0,observed:0}}).get(96).status,'na');
});

test('HTTPS self in the enforced connect policy excludes plaintext WebSockets',()=>{
  const page=html('<script src="/display.js"></script>');
  const check=(headers,origin=url)=>checks({html:page,url:origin,headers}).get(41);
  assert.equal(check({'content-security-policy':"default-src 'self'"}).status,'pass');
  assert.equal(check({'content-security-policy':"default-src 'self'; connect-src ws: wss:"}).status,'unknown');
  assert.equal(check({'content-security-policy':"connect-src ws:; connect-src 'self'"}).status,'unknown');
  assert.equal(check({'content-security-policy-report-only':"connect-src 'self'"}).status,'unknown');
  assert.equal(check({'content-security-policy':"connect-src 'self'"},'http://site.example/').status,'unknown');
});

test('worker and DOM controls require effective policies and handle conflicting declarations',()=>{
  const page=html('<script>navigator.serviceWorker.register("worker.js")</script>');
  const rowFor=(policy,h=page,trustedTypes=false)=>checks({html:h,headers:{'content-security-policy':policy},headerFacts:{policy:{trustedTypes}}});
  assert.equal(rowFor("script-src 'self'; child-src 'none'").get(52).status,'warn');
  assert.equal(rowFor("child-src 'none'; worker-src 'self'").get(52).status,'pass');
  assert.equal(rowFor("worker-src 'none'",html('<p>a</p>')).get(52).status,'na');
  assert.equal(rowFor("script-src 'self'",page,true).get(49).status,'pass');
  assert.equal(rowFor("script-src 'unsafe-eval'",page,true).get(49).status,'unknown');
  assert.equal(rowFor("script-src 'none'").get(49).status,'na');
  assert.equal(rowFor("script-src 'none'; script-src-attr 'unsafe-inline'").get(49).status,'unknown');
  const mixed=checks({html:page,pages:[{html:page,headers:{'content-security-policy':"worker-src 'none'"}}]});
  assert.equal(mixed.get(52).status,'warn');
});

test('Window messaging report observes the send declaration without identifying a destination or claiming runtime access',()=>{
  const observed=html('<script>window.parent.postMessage("private-content","*"); worker.postMessage("other","*")</script>');
  assert.equal(observed.windowMessageCalls,1);assert.equal(observed.windowWildcardMessages,1);
  assert.equal(row(observed,43).status,'warn');
  assert.equal(row(html('<script>window.opener.postMessage("hello",{targetOrigin:"*"})</script>'),43).status,'warn');
  assert.equal(row(html('<script>function sample(window){window.postMessage("hello","*")}</script>'),43).status,'unknown');
  assert.doesNotMatch(JSON.stringify(observed),/private-content|other|postMessage/);
  assert.equal(row(html('<script>const example="window.postMessage(x,y)";</script>'),43).status,'na');
  assert.equal(checks({html:observed,headers:{'content-security-policy':"script-src 'none'"}}).get(43).status,'na');
  assert.equal(checks({html:html('<p>primary</p>'),pages:[{html:observed}]}).get(43).status,'warn');
});

test('password paste findings consider the ancestor path, read-only controls and script execution policy',()=>{
  const h=html('<aside onpaste="return false"><input type="password"></aside><input type="password">');
  assert.equal(h.ancestorOrFieldPasteBlocks,1);assert.equal(h.blockedPasswordPaste,0);assert.equal(row(h,105).status,'warn');
  const r=html('<input type="password" readonly>');
  assert.equal(r.readonlyPasswords,1);assert.equal(row(r,105).status,'warn');
  const blocked=checks({html:h,headers:{'content-security-policy':"script-src 'none'"}}).get(105);
  assert.equal(blocked.status,'pass');
  assert.equal(checks({html:h,headers:{'content-security-policy':"script-src 'self'; script-src-attr 'none'"}}).get(105).status,'unknown');
});

test('weak/ambiguous PKCE declarations and URL references retain only aggregate counts',()=>{
  const link=(params,base='/grant')=>html('<map><area href="'+base+'?client_id=x&amp;response_type=code&amp;'+params+'"></map>');
  assert.equal(row(link('code_challenge_method=plain&amp;code_challenge=private-value'),127).status,'warn');
  assert.equal(row(link('code_challenge=private-value'),127).status,'warn');
  assert.equal(row(link('code_challenge_method=S256&amp;code_challenge=x'),127).status,'unknown');
  assert.equal(row(link('code_challenge_method=S256&amp;code_challenge='+'x'.repeat(43),'http://other.example/grant'),127).status,'warn');
  const counts=html('<a href="/news?sessionid=never-saved"></a><form action="https://"></form><a href="mailto:help@example.invalid"></a><form></form>');
  assert.equal(counts.sessionParameterLinks,1);assert.equal(counts.sessionUrlReferences,1);assert.equal(counts.sessionUrlUnknown,1);
  assert.doesNotMatch(JSON.stringify(counts),/never-saved|sessionid|help@/);
});
