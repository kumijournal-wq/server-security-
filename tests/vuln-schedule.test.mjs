import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';

const workflow=readFileSync(new URL('../.github/workflows/daily-advisories.yml',import.meta.url),'utf8');
const script=workflow.split("<<'NODE'\n")[1].split('\n          NODE')[0];
const origin='https://site-signal-127.onrender.com';
const health={ready:true,n8nReady:true,workflowId:'SiteSignalReview21'};
const fresh={ready:true,updated:true,running:false};

// Execute the exact workflow code with a simulated clock and no network.
async function verify(start,reply){
  const calls=[],lines=[],status={exitCode:0};
  let clock=Date.parse(start);
  const initial=clock;
  const record=line=>lines.push(line);
  await runInNewContext('(async()=>{'+script+'\n})()',{
    console:{log:record,error:record},process:status,
    Date:class extends Date { static now(){return clock;} },
    setTimeout(resolve,delay){clock+=delay;resolve();},
    AbortSignal:{timeout:ms=>ms},
    async fetch(url,options){
      const path=url.slice(origin.length);
      calls.push({url,path,options,clock});
      const body=reply(path,clock,calls.length);
      if(body instanceof Error)throw body;
      return body instanceof Response?body:Response.json(body);
    }
  });
  for(const {url,path,options} of calls){
    assert.equal(url,origin+path);
    assert.ok(['/health','/api/vulnerability/freshness'].includes(path));
    assert.equal(options.method,'GET');
    assert.equal(options.cache,'no-store');
    assert.equal(options.redirect,'error');
    assert.equal(options.credentials,'omit');
    assert.ok(!options.headers && !options.body);
    assert.equal(options.signal,20000);
  }
  return {calls,elapsed:clock-initial,log:lines.join('\n'),code:status.exitCode};
}

test('daily verification uses a read-only public runner and Japanese morning schedule',()=>{
  assert.match(workflow,/cron: '47 17 \* \* \*'/);
  assert.match(workflow,/cron: '43 20,23 \* \* \*'/);
  assert.match(workflow,/workflow_dispatch:/);
  assert.match(workflow,/permissions: \{\}/);
  assert.match(workflow,/runs-on: ubuntu-24\.04/);
  assert.match(workflow,/timeout-minutes: 48/);
  assert.match(workflow,/cancel-in-progress: false/);
  assert.doesNotMatch(workflow,/uses:|secrets\.|github\.token|timezone:|pull_request:|push:/i);
});

test('02:47 JST preflight waits for a new day despite previously successful imports',async()=>{
  const due=Date.parse('2026-12-22T03:00:00+09:00');
  const check=await verify('2026-12-22T02:47:00+09:00',(path,now,n)=>{
    if(n===1)return Error('private error');
    if(path==='/health')return {...health,n8nReady:n>3};
    if(now<due)return fresh;
    if(now<due+60_000)return {...fresh,running:true};
    if(now<due+120_000)return {...fresh,updated:false};
    return fresh;
  });
  assert.equal(check.code,0);
  const checks=check.calls.filter(c=>c.path!=='/health');
  assert.equal(checks.length,3);
  assert.ok(checks[0].clock>due);
  assert.ok(checks.at(-1).clock>=due+120_000);
  assert.doesNotMatch(check.log,/private error/);
});

test('delayed schedule, fallback and manual checks use the last elapsed 03:00 JST',async()=>{
  for(const hour of ['03:01','05:43','08:43','16:00']){
    const check=await verify('2026-12-22T'+hour+':00+09:00',path=>path==='/health'?health:fresh);
    assert.equal(check.code,0);
    assert.equal(check.elapsed,0);
    assert.equal(check.calls.length,2);
  }
});

test('unavailable, malformed, stale or in-flight responses lead to a bounded failure',async()=>{
  for(const reply of [
    ()=>({...health,workflowId:'other'}),
    ()=>({...health,n8nReady:false}),
    ()=>Error('private'),
    ...[()=>new Response('private'),()=>Response.json(fresh,{status:503}),()=>({...fresh,updated:'true'}),
        ()=>({...fresh,ready:false}),()=>({...fresh,running:true}),()=>({updated:true})]
      .map(make=>path=>path==='/health'?health:make())
  ]){
    const check=await verify('2026-12-22T03:31:00+09:00',reply);
    assert.equal(check.code,1);
    assert.match(check.log,/::error::/);
    assert.equal(check.elapsed,30*60_000);
    assert.ok(check.calls.length<=60);
  }
});
