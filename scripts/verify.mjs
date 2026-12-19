import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

import { WORKFLOW_ID } from '../web/server.mjs';

const portal='http://127.0.0.1:17840';
const expected=JSON.parse(await readFile(new URL('../public/sample.json',import.meta.url),'utf8'));
async function post(path,body,headers={}) {
  return fetch(portal+path,{method:'POST',headers:{'Content-Type':'application/json',...headers},
    body:JSON.stringify(body),signal:AbortSignal.timeout(40000)});
}
function verifyReport(report) {
  assert.equal(report.mode,'url-only');
  assert.equal(report.revision,5);
  const count=127+(report.catalog?.added??0);
  assert.equal(new Set(report.checks.map(row=>row.id)).size,count);
  assert.deepEqual(report.checks.map(item=>item.number),Array.from({length:count},(_,i)=>i+1));
  assert.equal(new Set(report.checks.map(item=>item.advice)).size,count);
  for (const item of report.checks) {
    assert.ok(item.evidence?.trim() && item.advice?.trim());
    assert.ok(item.source==='auto' && !item.question);
  }
  for (const key of ['pass','warn','fail','unknown','na']) {
    assert.equal(report.summary[key],report.checks.filter(item=>item.status===key).length);
  }
  const {assessed,unknown,notApplicable}=report.coverage;
  assert.equal(assessed+unknown+notApplicable,count);
  if (report.pageFailure) assert.equal(report.score,null);
}
const health=await (await fetch(portal+'/health')).json();
assert.ok(health.ready && health.workflowId===WORKFLOW_ID);
const sample=await post('/api/sample',{});
assert.equal(sample.status,200);
assert.deepEqual(await sample.json(),expected);
verifyReport(expected.report);
const override=await post('/api/sample',{answers:{'1':'fail','68':'pass'}});
assert.deepEqual(await override.json(),expected);
console.log('n8nのサンプルと配布版が全127項目で一致しました。全項目に根拠と個別対策があります。');
const invalid=await post('/api/check',{url:'https://127.0.0.1/'});
assert.equal(invalid.status,422);
assert.equal((await invalid.json()).error.code,'INVALID_URL');
const malformed=await post('/api/check',{});
assert.equal(malformed.status,400);
const crossOrigin=await post('/api/check',{url:'https://sample.example/'},{Origin:'https://sample.example'});
assert.equal(crossOrigin.status,403);
console.log('URLの入力検証および同一オリジン制限を確認しました。');
if (process.argv[2]) {
  const live=await post('/api/check',{url:process.argv[2]});
  const body=await live.json();
  assert.ok(live.ok && body.ok,body.error?.message || '診断に失敗しました。');
  verifyReport(body.report);
  const {url,pagesObserved,pageFailure,score,summary,coverage}=body.report;
  console.log(JSON.stringify({url,pagesObserved,pageFailure,score,summary,coverage}));
}
