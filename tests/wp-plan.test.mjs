import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {wordpressSnapshot} from '../fixtures/wordpress-source.mjs';
import {evaluate127,withHardening} from '../scripts/engine.mjs';
import {score127} from '../rules/score127.js';
import review from '../public/wordpress.js';
import history from '../public/history.js';

const read=p=>readFileSync(new URL('../'+p,import.meta.url),'utf8');
const fixture=JSON.parse(read('fixtures/sample.json'));
const scoredValue=checks=>score127({checks}).score;
const reportFor=snapshot=>{
  const {report,hardening}=withHardening(evaluate127(snapshot));
  return {...report,hardening};
};
const baseline=reportFor(wordpressSnapshot(fixture));
const after=reportFor(wordpressSnapshot(fixture,true));
const selected=(report,host)=>review.options(report,host).filter(row=>row.recommended).map(row=>row.id);
const plan=(report,host,ids=selected(report,host))=>review.plan({report,scoredValue,demo:true},host,ids);

test('WordPress example is reproducible from observations and the existing engine, including all seven corrections',()=>{
  const data={window:{}};
  runInNewContext(read('public/wp-sample.js'),data,{timeout:1000});
  assert.deepEqual(JSON.parse(JSON.stringify(data.window.SITE_WP_SAMPLE)),withHardening(evaluate127(wordpressSnapshot(fixture))));
  const diff=history.compare(baseline,after);
  assert.deepEqual(diff.improved,[17,18,23,27,40,48,57]);
  assert.deepEqual(diff.worse,[]);
  assert.equal(diff.changedCoverage,false);
  assert.equal(after.summary.unknown,baseline.summary.unknown);
  assert.deepEqual([baseline.grade,baseline.score,after.grade,after.score],['B',86,'A',91]);
  const copy=structuredClone(baseline);
  for(const host of ['nginx','apache']) {
    const output=plan(baseline,host);
    assert.deepEqual(output.direct.sort((a,b)=>a-b),diff.improved);
    assert.equal(after.score,output.estimate);
    assert.ok(output.files.some(f=>f.name.includes(host==='nginx'?'nginx':'htaccess')));
    assert.ok(output.review.includes('復旧'));
    for(const row of baseline.checks.filter(c=>['warn','fail','unknown'].includes(c.status))) {
      assert.ok(output.review.includes('No.'+row.number+'　'+row.title),row.title);
    }
    assert.deepEqual(plan(after,host).direct,[]);
    assert.equal(plan(after,host).plugin,'');
  }
  assert.deepEqual(baseline,copy);
});

test('hosting choices, PHP debug options and generic protection give no unverified score increase',()=>{
  const output=plan(baseline,'managed');
  assert.deepEqual(output.direct,[27,40,48,57]);
  assert.deepEqual(output.pending.map(row=>row.number),[10]);
  assert.equal(output.estimate,89);
  assert.deepEqual(plan(baseline,'nginx',['wp-debug','php-errors','wp-protect','nginx-version','wp-editor']).estimate,86);
  const http={...baseline,url:'http://sample.example/'};
  assert.equal(plan(http,'apache').plugin,'');
  assert.deepEqual(plan(http,'apache').direct,[]);
  assert.throws(()=>plan(baseline,'managed',['head-17']));
  assert.throws(()=>plan(baseline,'apache',['assets','assets']));
  assert.throws(()=>plan({...baseline,score:92},'nginx'));
  assert.throws(()=>plan({...baseline,pageFailure:{}},'apache'));
});

test('server templates and PHP are never constructed from source text, site name or page evidence',()=>{
  const copy=structuredClone(baseline);
  copy.url='https://injected.example/';
  for (const row of copy.checks) row.evidence=row.advice=row.title='injected.example';
  for(const a of copy.hardening.actions) a.change=a.problem='injected.example';
  const a=plan(baseline,'nginx'), b=plan(copy,'nginx');
  assert.equal(a.plugin,b.plugin);
  assert.deepEqual(a.files,b.files);
  assert.doesNotMatch(b.plugin,/injected/);
  assert.match(b.review,/injected/);
});
