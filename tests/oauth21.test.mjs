import assert from 'node:assert/strict';
import test from 'node:test';
import { observe } from '../collector/observe.mjs';
import { summarizeOAuthRedirect } from '../collector/page127.mjs';
import rules from '../rules/page127.js';
import { evaluate127 } from '../scripts/engine.mjs';

const page = new URL('https://public.example/');
const prefix = 'https://identity.example/sign-in?client_id=fictional-client&response_type=';
const challenge = 'B'.repeat(42)+'A';
const good = 'code&code_challenge_method=S256&code_challenge=' + challenge;
const raw = location => ({statusCode:302, tls:{authorized:true}, headers:{location:[location]}});
const reduced = raw => {
  const mode = summarizeOAuthRedirect(page,raw);
  return {url:page.href,tls:raw.tls,statusCode:raw.statusCode,pageFailure:{code:'REDIRECT'},
    ...(mode?{oauthRedirect:mode}:{})};
};
const check = snapshot => rules.page127(snapshot).find(c=>c.number===127);

test('assesses an explicitly declared OAuth mode on a naturally returned redirect without storing its destination',()=>{
  for (const [location,status] of [
    [prefix+good+'&state=private-value','pass'],
    [prefix+'token','warn'],
    [prefix+'id_token','warn'],
    [prefix+'code&code_challenge_method=plain&code_challenge=private-value','warn'],
    [prefix+'code&code_challenge=private-value','warn'],
    [prefix.replace('https://','http://')+good,'warn'],
  ]) {
    const snapshot=reduced(raw(location)), row=check(snapshot);
    assert.equal(row.status,status);
    assert.match(row.evidence,/Location/);
    assert.doesNotMatch(JSON.stringify([snapshot,row]),/fictional-client|private-value|identity\.example|authorize\?|BBBBBBBBBB/);
  }
});

test('declines non-redirect, unauthenticated, ambiguous and opaque OAuth observations',()=>{
  for (const data of [
    {...raw(prefix+good),statusCode:200},{...raw(prefix+good),statusCode:304},
    {...raw(prefix+good),tls:{authorized:false}},
    {...raw(prefix+good),headers:{location:[prefix+good,prefix+'token']}},
    raw('/login'),raw('/login#access_token=fictional'),raw('mailto:x@y.example'),
    raw('/authorize?client_id=fictional-client&response_type='+good),raw(prefix.replace('https:','')+good),
    raw(prefix+good+'&state=bad%'),raw(prefix+good+'&state=first&state=second'),raw(prefix+good+'&state=%00'),
    raw(prefix+'code&code_challenge_method=plain'),raw(prefix+'token+unsupported'),
    raw(prefix.replace('https:','http:')+good+'&response_type=token'),
    raw(prefix+good+'#secret'),raw(prefix.replace('identity','u:p@identity')+good),
    raw(prefix+'code'),raw(prefix+'code&code_challenge_method=S256&code_challenge=short'),
    raw(prefix+good+'&response_type=token'),raw(prefix+good+'&client_id=other'),
    raw(prefix.replace('fictional-client','')+good),raw(' /login'),
  ]) assert.equal(check(reduced(data)).status,'unknown');
  assert.equal(check({...reduced(raw(prefix+good)),pageFailure:null}).status,'unknown');
  assert.equal(check({...reduced(raw(prefix+good)),oauthRedirect:'unrecognized'}).status,'unknown');
});

test('the URL-only collector and report preserve only the declared OAuth result on an initial redirect',async()=>{
  const entry='https://audit.site.jp/';
  for (const scope of ['entry','full']) {
    const reads=[];
    const snapshot=await observe(entry,{
      scope,resolve:async()=>['93.184.216.34'],
      request:async target=>{reads.push(target.href); return raw(prefix+good+'&state=private-value');},
      head:async()=>null,mailDns:async()=>null,dnssec:async()=>null,
    });
    assert.deepEqual(reads,[entry]);
    assert.equal(snapshot.pageFailure?.code,'REDIRECT');
    const report=evaluate127(snapshot);
    assert.equal(report.checks.length,127);
    assert.equal(report.checks[126].status,'pass');
    assert.match(report.checks[126].evidence,/S256/);
    assert.equal(report.checks[125].status,'unknown');
    assert.equal(report.score,null);
    assert.doesNotMatch(JSON.stringify([report,snapshot]),/fictional-client|private-value|identity\.example|BBBBBBBBBB/);
  }
});

test('a later redirect cannot supply OAuth evidence about the input URL',async()=>{
  const entry='https://audit.site.jp/';
  const landing=entry+'home';
  const reads=[];
  const snapshot=await observe(entry,{
    scope:'full',resolve:async()=>['93.184.216.34'],
    request:async target=>{reads.push(target.href); return raw(target.href===entry ? landing : prefix+good);},
    head:async()=>null,mailDns:async()=>null,dnssec:async()=>null,
  });
  assert.deepEqual(reads,[entry,landing]);
  assert.equal(snapshot.oauthRedirect,undefined);
  assert.equal(evaluate127(snapshot).checks[126].status,'unknown');
});
