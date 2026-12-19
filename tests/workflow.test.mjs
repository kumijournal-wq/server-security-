import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { runInNewContext } from 'node:vm';
import { evaluate127, n8nEngineSource, withHardening, hardeningSource } from '../scripts/engine.mjs';
import { WEBHOOK } from '../web/server.mjs';

const read = name => readFile(new URL('../' + name, import.meta.url), 'utf8');
const [workflowSource, fixtureSource, publicJson, sampleScript] = await Promise.all([
  read('workflows/site-check.json'), read('fixtures/sample.json'),
  read('public/sample.json'), read('public/sample-data.js'),
]);
const workflow = JSON.parse(workflowSource);
const fixture = JSON.parse(fixtureSource);
const byName = new Map(workflow.nodes.map(node => [node.name, node]));
const byType = type => workflow.nodes.find(node => node.type === 'n8n-nodes-base.' + type);
const webhook = byType('webhook');
const branch = byType('if');
const observe = byType('httpRequest');
const respond = byType('respondToWebhook');

function next(node, output = 0) {
  const edges = workflow.connections[node.name]?.main[output] || [];
  assert.equal(edges.length, 1, node.name + ' / output ' + output);
  const [edge] = edges;
  assert.equal(edge.type, 'main');
  assert.equal(edge.index, 0);
  assert.ok(byName.has(edge.node));
  return byName.get(edge.node);
}
const sampleNode = next(branch);
const evaluationNode = next(sampleNode);

function runCode(node, json, webhookBody = {}) {
  assert.equal(node.type, 'n8n-nodes-base.code');
  // Match the n8n Code node's item interface in a fresh JS realm. No require,
  // module or process object from the build host is supplied.
  const context = { $input:{first:()=>({json})}, $:()=>({first:()=>({json:{body:webhookBody}})}) };
  const result = runInNewContext('(function () {\n' + node.parameters.jsCode + '\n})()', context, { timeout: 1000 });
  assert.ok(Array.isArray(result));
  assert.equal(result.length, 1);
  return JSON.parse(JSON.stringify(result[0].json));
}

function expression(value, json) {
  const match = /^=\{\{\s*([\s\S]*?)\s*\}\}$/.exec(value);
  assert.ok(match, 'expected an n8n expression');
  return runInNewContext('(' + match[1] + ')', { $json: json }, { timeout: 1000 });
}

test('one webhook has sample and live paths converging on one evaluation and one response', () => {
  assert.equal(byName.size, workflow.nodes.length);
  assert.equal(new Set(workflow.nodes.map(node => node.id)).size, workflow.nodes.length);
  assert.equal(workflow.nodes.length, 7);
  assert.equal(webhook.parameters.httpMethod, 'POST');
  assert.equal(webhook.parameters.responseMode, 'responseNode');
  assert.equal(new URL(WEBHOOK).pathname, '/webhook/' + webhook.parameters.path);
  assert.equal(next(webhook), branch);
  assert.equal(next(branch, 1), observe);
  assert.equal(next(observe), evaluationNode);
  assert.equal(next(evaluationNode).name,'ホームページ強化エージェント');
  assert.equal(next(next(evaluationNode)), respond);
  assert.equal(workflow.connections[respond.name], undefined);
  assert.equal(respond.parameters.respondWith, 'firstIncomingItem');
});

test('the exported Code node contains the current rules and both UI samples equal its complete report', async () => {
  assert.ok(evaluationNode.parameters.jsCode.startsWith(await n8nEngineSource()));
  const observation = runCode(sampleNode, {});
  assert.deepEqual(observation, { ok: true, snapshot: fixture });
  const payload = runCode(evaluationNode, observation);
  assert.deepEqual(payload, { ok: true, report: evaluate127(fixture) });
  const agent=next(evaluationNode);
  assert.equal(agent.parameters.jsCode,await hardeningSource());
  const result=runCode(agent,payload);
  assert.deepEqual(result,withHardening(payload.report));
  assert.deepEqual(JSON.parse(publicJson), result);
  const browser = { window: {} };
  runInNewContext(sampleScript, browser, { timeout: 1000 });
  assert.deepEqual(JSON.parse(JSON.stringify(browser.window.SITE_CHECK_SAMPLE)), result);
  assert.deepEqual(payload.report.checks.map(c=>c.number),Array.from({length:127},(_,i)=>i+1));
  assert.equal(new Set(payload.report.checks.map(c=>c.category)).size,13);
  assert.equal(new Set(payload.report.checks.map(c=>c.advice)).size,127);
  assert.equal(payload.report.mode, 'url-only');
  assert.equal(payload.report.revision,5);
  assert.equal(payload.report.pagesObserved, 2);
  assert.ok(payload.report.checks.every(c=>c.title && c.evidence && c.advice && c.source==='auto' && !Object.hasOwn(c,'question')));
  assert.equal(payload.report.coverage.assessed + payload.report.coverage.unknown + payload.report.coverage.notApplicable, 127);
  const states = new Map(payload.report.checks.map(c=>[c.number,c.status]));
  for (const number of [4,61,69,70,91,92,96]) assert.equal(states.get(number),'pass','No.'+number);
  // No category without a confirmed outcome counts toward the score.
  const remaining=[25,26,43,49,52,67,68,73,74,75,76,77,78,79,99,101,102,103,105,110,111,112,113,114,115,116,122,125,126,127];
  assert.deepEqual(remaining.filter(n=>states.get(n)==='pass'),[26,49,76,105]);
  assert.deepEqual(remaining.filter(n=>states.get(n)==='na'),[43,52]);
  assert.equal(remaining.filter(n=>states.get(n)==='unknown').length,19);
  assert.deepEqual(remaining.filter(n=>states.get(n)==='warn'),[77,78,99,122,125]);
  for (const n of [41,71,72,123,124]) assert.equal(states.get(n),'pass');
  assert.deepEqual(payload.report.coverage,{assessed:99,unknown:19,notApplicable:9});
  assert.equal(states.get(28),'warn');
  assert.equal(states.get(25),'unknown');
  assert.deepEqual(fixture.coveragePages,{requested:1,observed:1});
  assert.doesNotMatch(fixtureSource,/mailto:|<html|@|synthetic|\.invalid/);
});

test('live mode sends only the supplied URL to the local collector even with extra input', () => {
  const condition = branch.parameters.conditions.conditions[0];
  assert.equal(condition.operator.type, 'boolean');
  assert.equal(condition.operator.operation, 'true');
  assert.equal(expression(condition.leftValue, { body: { mode: 'sample' } }), true);
  for (const item of [{}, { body: { mode: 'live' } }, { body: { url: 'https://site.example/page' } }]) {
    assert.equal(expression(condition.leftValue, item), false);
  }

  const body = { url: 'https://site.example/page', mode: 'live', answers:{25:'pass'}, other: 'do-not-forward' };
  assert.equal(observe.parameters.method, 'POST');
  assert.equal(observe.parameters.url, 'http://127.0.0.1:17842/observe');
  assert.deepEqual(JSON.parse(JSON.stringify(expression(observe.parameters.jsonBody, { body }))), { url: body.url });

  assert.deepEqual(JSON.parse(JSON.stringify(expression(observe.parameters.jsonBody, {body:{...body,scope:'entry'}}))),{url:body.url,scope:'entry'});

  // Independent snapshot with a different response and target exercises the live payload.
  const snapshot = { ...fixture, requestedUrl:body.url, url:body.url, pages:[], headers:{'content-type':'application/xhtml+xml'}, html:null, tls:{} };
  const output = runCode(evaluationNode, { ok: true, snapshot }, body);
  assert.deepEqual(output, { ok: true, report: evaluate127(snapshot) });
  assert.equal(output.report.url, body.url);
  assert.ok(output.report.summary.unknown >= 3);
  assert.equal(expression(respond.parameters.options.responseCode, output), 200);
});

test('validation errors and collector outages use separate error responses without diagnostic scores', () => {
  const badInput = { code: 'INVALID_URL', message: 'HTTPSの公開ページを指定してください。' };
  const rejected = runCode(evaluationNode, { ok: false, error: { ...badInput, internal: 'private' } });
  assert.deepEqual(rejected, { ok: false, error: badInput });
  assert.deepEqual(runCode(next(evaluationNode),rejected),rejected);
  assert.equal(expression(respond.parameters.options.responseCode, rejected), 422);
  assert.equal(observe.onError, 'continueRegularOutput');
  const outage = runCode(evaluationNode, { error: 'network detail' });
  assert.equal(outage.error.code, 'COLLECTOR_UNAVAILABLE');
  assert.equal(outage.report, undefined);
  assert.doesNotMatch(JSON.stringify(outage), /network detail/);
  assert.equal(expression(respond.parameters.options.responseCode, outage), 503);
});

test('client-supplied answers and scores cannot override evidence in the engine or workflow', () => {
  const baseline = evaluate127(fixture);
  const answers = Object.fromEntries(baseline.checks.map(c=>[c.number,'pass']));
  assert.deepEqual(evaluate127(fixture, answers), baseline);
  const spoof = {mode:'sample',answers,score:100};
  const observation = runCode(sampleNode, {body:spoof}, spoof);
  const result = runCode(evaluationNode, {...observation,answers,score:100}, spoof);
  assert.deepEqual(result.report, baseline);
  assert.equal(result.report.coverage.unknown, result.report.summary.unknown);
  assert.ok(result.report.coverage.unknown>0);
});

test('unavailable HTML still returns all 127 rows and advice with independent DNS and HTTP evidence', () => {
  const failed = {url:fixture.url, checkedAt:fixture.checkedAt, statusCode:null, headers:{}, tls:{},
    httpEntry:fixture.httpEntry, dns:fixture.dns, pageFailure:{code:'FETCH_ERROR',message:'公開ページを取得できませんでした。'}};
  const result = runCode(evaluationNode, {ok:true,snapshot:failed});
  assert.equal(result.ok,true);
  const report=result.report;
  assert.equal(expression(respond.parameters.options.responseCode, result),200);
  assert.deepEqual(report.pageFailure,failed.pageFailure);
  assert.equal(report.score,null);
  assert.equal(report.grade,null);
  assert.equal(report.pagesObserved,0);
  assert.equal(report.checks.length,127);
  assert.ok(report.checks.every(c=>c.evidence && c.advice && c.source==='auto'));
  const byNumber=new Map(report.checks.map(c=>[c.number,c]));
  for (const number of [1,2,3,8,25,28,33,69,70,91,96,122]) {
    assert.equal(byNumber.get(number).status,'unknown','No.'+number);
  }
  for (const number of [4,61,92]) assert.equal(byNumber.get(number).status,'pass','No.'+number);
});

test('a directly observed root HTTP error preserves established TLS facts and the status code', () => {
  const failed = {url:fixture.url, checkedAt:fixture.checkedAt, statusCode:503, tls:fixture.tls, headers:{},
    pageFailure:{code:'HTTP_STATUS',message:'サイトが正常な応答を返しませんでした。'}};
  const report=runCode(evaluationNode,{ok:true,snapshot:failed}).report;
  const checks=new Map(report.checks.map(c=>[c.number,c]));
  assert.equal(report.score,null);
  assert.equal(checks.get(2).status,'pass');
  assert.equal(checks.get(33).status,'fail');
  assert.match(checks.get(33).evidence,/503/);
  for (const number of [4,8,61]) assert.equal(checks.get(number).status,'unknown','No.'+number);
});

test('an observed HTTPS-to-HTTP redirect is reported even when no HTML was received', () => {
  const failed={url:fixture.url, checkedAt:fixture.checkedAt, statusCode:302, tls:fixture.tls, headers:{},
    redirectDowngrade:true, pageFailure:{code:'REDIRECT',message:'転送を確認しました。'}};
  const {report}=runCode(evaluationNode,{ok:true,snapshot:failed});
  const downgrade=report.checks.find(c=>c.number===83);
  assert.equal(downgrade.status,'fail');
  assert.match(downgrade.evidence,/HTTPへの転送/);
  assert.equal(report.score,null);
  assert.equal(report.pagesObserved,0);
});
