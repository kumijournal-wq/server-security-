import assert from 'node:assert/strict';
import test from 'node:test';
import { observe } from '../collector/observe.mjs';
import { makeSampleSnapshot } from '../fixtures/sample-source.mjs';
import { evaluate127 } from '../scripts/engine.mjs';

test('v5 preserves the v4 fixture and changes only the two disclosed manifest findings',async()=>{
  const oldSnapshot=await makeSampleSnapshot({includeManifestHeaders:false});
  const newSnapshot=await makeSampleSnapshot();
  const {corsHeaders,...oldManifest}=newSnapshot.manifest;
  assert.ok(corsHeaders);
  assert.deepEqual({...newSnapshot,manifest:oldManifest},oldSnapshot);
  const old=evaluate127(oldSnapshot),updated=evaluate127(newSnapshot);
  assert.deepEqual(old.checks.filter(row=>row.status==='unknown').map(row=>row.number),
    [25,67,68,73,74,75,79,99,101,102,103,110,111,112,113,114,115,116,125,126,127]);
  assert.deepEqual(updated.checks.filter((row,i)=>row.status!==old.checks[i].status).map(row=>[row.number,row.status]),
    [[99,'warn'],[125,'warn']]);
  assert.deepEqual(updated.coverage,{assessed:99,unknown:19,notApplicable:9});
});

test('entry DNSSEC uses the supplied hostname and connected address family only when enabled',async()=>{
  for (const [enabled,state,ip,expected] of [
    [false,'validated','93.184.216.34','unknown'],[true,'validated','93.184.216.34','pass'],
    [true,'validated','2606:4700:4700::1111','pass'],[true,'unavailable','93.184.216.34','unknown'],
  ]) {
    const dnsCalls=[];
    const snapshot=await observe('https://unit.site.jp/path',{
      scope:'entry',entryDnssec:enabled,resolve:async()=>[ip],
      request:async()=>({statusCode:200,tls:{authorized:true},headers:{'content-type':['text/html']}}),
      dnssec:async(host,signal,{family})=>{
        dnsCalls.push([host,family]);
        assert.ok(signal instanceof AbortSignal);
        return {state,rrType:family===4?'A':'AAAA',validator:'cloudflare-doh'};
      },
      mailDns:()=>assert.fail('entry mode must not request mail records'),
    });
    const report=evaluate127(snapshot);
    assert.deepEqual(dnsCalls,enabled?[['unit.site.jp',ip.includes(':')?6:4]]:[]);
    assert.equal(report.checks[66].status,expected);
    assert.equal(report.checks[60].status,'unknown');
    if (expected==='pass') assert.match(report.checks[66].evidence,/Cloudflare/);
  }
});
