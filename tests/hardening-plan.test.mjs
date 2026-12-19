import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {runInNewContext} from 'node:vm';
import test from 'node:test';
import {extraHeaderSnapshot} from '../collector/headers127.mjs';
import {buildHardeningPlan as plan} from '../hardening/plan.js';
import {evaluate127, hardeningSource} from '../scripts/engine.mjs';

const fixture = JSON.parse(await readFile(new URL('../fixtures/sample.json', import.meta.url), 'utf8'));
const baseline = evaluate127(fixture);
const missing = structuredClone(fixture);
delete missing.headers['x-content-type-options'];
delete missing.headers['referrer-policy'];
missing.headerFacts.legacyCrossDomain = 'absent';
const withoutHeaders = evaluate127(missing);
const lines = file => file.content.trim().split('\n').filter(line => !line.startsWith('#'));

test('sample plan ranks observed issues only and does not mutate the original report', () => {
  const copy = structuredClone(baseline);
  const result = plan(copy);
  assert.deepEqual(copy, baseline);
  assert.equal(result.version, 1);
  assert.deepEqual(result.files, []); // No changes to the top page based on a subpage finding.
  assert.match(result.summary, /要改善2件、要確認16件、判定不能19件/);
  assert.equal(result.actions.length, 18);
  assert.equal(result.actions[0].id, 35);
  assert.equal(result.actions[0].priority, '高');
  for (const action of result.actions) {
    const row = copy.checks[action.id - 1];
    assert.ok(['warn', 'fail'].includes(row.status));
    assert.equal(action.title, row.title);
    assert.equal(action.change, row.advice);
    assert.ok(action.problem.includes(row.evidence));
    assert.equal(action.priority, {high:'高', medium:'中', low:'低'}[row.priority]);
  }
  assert.match(result.actions.find(a => a.id === 10).verify, /Report-Only/);
  assert.match(result.actions.find(a => a.id === 7).rollback, /即時には解除できません/);
  copy.checks.reverse();
  assert.deepEqual(plan(copy), result);
});

test('all 127 rules can suggest recovery steps without promoting unknowns to failures', () => {
  const copy = structuredClone(baseline);
  copy.checks.forEach(row => { row.status = 'warn'; });
  const {actions} = plan(copy);
  assert.equal(new Set(actions.map(a => a.id)).size, 127);
  assert.ok(actions.every(a => a.verify && a.rollback && a.problem && a.change));
  for (const status of ['unknown', 'pass', 'na']) {
    copy.checks.forEach(row => { row.status = status; });
    assert.deepEqual(plan(copy).actions, []);
    assert.deepEqual(plan(copy).files, []);
  }
});

test('only proven missing fields become fixed, root-scoped Cloudflare Pages and NGINX proposals', () => {
  const {files} = plan(withoutHeaders);
  assert.deepEqual(files.map(file => file.name), ['_headers', 'site-signal.nginx.conf']);
  assert.deepEqual(lines(files[0]), [
    '/',
    '  X-Content-Type-Options: nosniff',
    '  Referrer-Policy: strict-origin-when-cross-origin',
    '  X-Permitted-Cross-Domain-Policies: none'
  ]);
  assert.deepEqual(lines(files[1]), [
    'add_header X-Content-Type-Options "nosniff" always;',
    'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
    'add_header X-Permitted-Cross-Domain-Policies "none" always;'
  ]);
  const copy = structuredClone(withoutHeaders);
  copy.checks[33].status = 'warn';
  assert.ok(plan(copy).files.every(file => !file.content.includes('nosniff')));
  copy.checks.forEach(row => { delete row.headerAbsent; });
  assert.deepEqual(plan(copy).files, []);
});

test('do not append new headers to malformed, weaker or repeated declarations', () => {
  const copy = structuredClone(fixture);
  copy.headers['x-content-type-options'] = ['invalid', 'nosniff'];
  copy.headers['referrer-policy'] = ['unsafe-url'];
  copy.headerFacts.legacyCrossDomain = 'invalid';
  const result = plan(evaluate127(copy));
  for (const id of [17,18,23]) assert.ok(result.actions.some(a => a.id === id));
  assert.deepEqual(result.files, []);
});

test('re-evaluating a fixture with the proposed header values clears the three issues and stops file output', () => {
  const copy = structuredClone(missing);
  const [pages] = plan(withoutHeaders).files;
  const headers = {};
  for (const line of lines(pages).slice(1)) {
    const [field, value] = line.trim().split(': ');
    headers[field.toLowerCase()] = [value];
  }
  const {headerFacts} = extraHeaderSnapshot(new URL(copy.url), {headers}, new Date(copy.checkedAt));
  copy.headerFacts.legacyCrossDomain = headerFacts.legacyCrossDomain;
  copy.headers['x-content-type-options'] = headers['x-content-type-options'];
  copy.headers['referrer-policy'] = headers['referrer-policy'];
  const rechecked = evaluate127(copy);
  for (const number of [17, 18, 23]) {
    assert.equal(rechecked.checks[number - 1].status, 'pass');
  }
  assert.deepEqual(plan(rechecked).files, []);
  assert.deepEqual(plan(rechecked).actions, plan(baseline).actions);
});

test('a path, failed observation or unobserved page cannot generate a root configuration', () => {
  for (const fields of [
    {url:'https://sample.example/news/'}, {url:'http://sample.example/'},
    {url:'https://sample.example/?query=1'}, {url:'https://sample.example/\nother'},
    {pageFailure:{code:'HTTP_STATUS'}}, {pagesObserved:0}
  ]) assert.deepEqual(plan({...withoutHeaders, ...fields}).files, []);
});

test('untrusted values cannot change the configuration, filenames or file scope', () => {
  const copy = structuredClone(withoutHeaders);
  copy.url = 'https://untrusted.example/';
  for (const row of copy.checks) {
    row.title = row.evidence = row.advice = '<tag>\r\n  custom: value\n\u202e';
  }
  const result = plan(copy);
  assert.deepEqual(result.files, plan(withoutHeaders).files);
  for (const action of result.actions) {
    for (const key of ['title', 'problem', 'change']) assert.doesNotMatch(action[key], /[<>\r\n\u202e]/);
  }
});

test('incomplete, duplicated, invalid and incompatible reports are rejected', () => {
  for (const fields of [
    {revision:6}, {checks:[]}, {checks:[baseline.checks[1], ...baseline.checks.slice(1)]},
    {checks:[{...baseline.checks[0], priority:'toString'}, ...baseline.checks.slice(1)]}
  ]) assert.throws(() => plan({...baseline, ...fields}), /127項目/);
  assert.throws(() => plan(null), /127項目/);
});

test('n8n Code runs without external access and preserves a failed diagnosis', async () => {
  const source = '(function(){\n' + await hardeningSource() + '\n})()';
  const run = json => JSON.parse(JSON.stringify(runInNewContext(source,
    {$input:{first:()=>({json})}}, {timeout:1000})[0].json));
  assert.deepEqual(run({ok:true,report:withoutHeaders}),
    {ok:true,report:withoutHeaders,hardening:plan(withoutHeaders)});
  const failure = {ok:false,error:{code:'NO_OBSERVATION'}};
  assert.deepEqual(run(failure), failure);
});
