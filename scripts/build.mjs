import { writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { wordpressSnapshot } from '../fixtures/wordpress-source.mjs';
import { makeSampleSnapshot } from '../fixtures/sample-source.mjs';
import {buildVulnerability} from '../vulnerability/workflow.mjs';
import { buildMaintenance } from '../security/workflow.mjs';
import { WORKFLOW_ID, WEBHOOK_PATH } from '../web/server.mjs';
import { evaluate127, n8nEngineSource, hardeningSource, withHardening } from './engine.mjs';

const base = fileURLToPath(new URL('../', import.meta.url));
const rules = await n8nEngineSource();
const sample = await makeSampleSnapshot();


function uuid(value) {
  const h = createHash('sha256').update(value).digest('hex');
  return [h.slice(0,8), h.slice(8,12), '4'+h.slice(13,16), '8'+h.slice(17,20), h.slice(20,32)].join('-');
}
function node(name, type, version, position, parameters, extra = {}) {
  return {id: uuid(name), name, type: 'n8n-nodes-base.'+type, typeVersion: version, position, parameters, ...extra};
}
const hook = '診断リクエスト', route = 'サンプル診断ですか', observe = 'HTTPS応答を取得', fixture = 'サンプルの観測値', rate = '設定の判定と採点', harden = 'ホームページ強化エージェント', respond = '診断結果を返す';

const nodes = [
  node(hook, 'webhook', 2.1, [0, 80], {httpMethod:'POST', path:WEBHOOK_PATH, responseMode:'responseNode', options:{}}, {webhookId:uuid(hook+WORKFLOW_ID)}),
  node(route, 'if', 2.2, [240,80], {conditions:{options:{caseSensitive:true,leftValue:'',typeValidation:'strict',version:2},conditions:[{id:uuid(route),leftValue:"={{ $json.body?.mode === 'sample' }}",rightValue:'',operator:{type:'boolean',operation:'true',singleValue:true}}],combinator:'and'},options:{}}),
  node(fixture,'code',2,[500,-40],{jsCode:'return [{json:{ok:true,snapshot:'+JSON.stringify(sample)+'}}];'}),
  node(observe,'httpRequest',4.2,[500,200],{
    method:'POST',url:'http://127.0.0.1:17842/observe',sendBody:true,specifyBody:'json',
    jsonBody:"={{ $json.body?.scope === 'entry' ? {url:$json.body.url,scope:'entry'} : {url: typeof $json.body?.url === 'string' ? $json.body.url : ''} }}",
    options:{timeout:22000,redirect:{redirect:{followRedirects:false}},response:{response:{neverError:true,responseFormat:'json'}}}
  },{onError:'continueRegularOutput'}),
  node(rate,'code',2,[780,80],{jsCode: rules+`

const input = $input.first().json;
if (input.ok === true && input.snapshot) {
  return [{json:{ok:true,report:engines.makeReport127(input.snapshot, engines)}}];
}
if (input.ok === false && typeof input.error?.message === 'string') {
  return [{json:{ok:false,error:{code:input.error.code,message:input.error.message}}}];
}
return [{json:{ok:false,error:{code:'COLLECTOR_UNAVAILABLE',message:'取得サービスに接続できません。起動状態を確認してください。'}}}];`}),
  node(harden,'code',2,[1030,80],{jsCode:await hardeningSource()}),
  node(respond,'respondToWebhook',1.4,[1290,80],{respondWith:'firstIncomingItem',options:{responseCode:"={{ $json.ok ? 200 : ($json.error.code === 'COLLECTOR_UNAVAILABLE' ? 503 : 422) }}",responseHeaders:{entries:[{name:'Cache-Control',value:'no-store'}]}}})
];
const edge = name => [{node:name,type:'main',index:0}];
const connections = Object.fromEntries([[hook,[edge(route)]],[route,[edge(fixture),edge(observe)]],[fixture,[edge(rate)]],[observe,[edge(rate)]],[rate,[edge(harden)]],[harden,[edge(respond)]]].map(([key,main])=>[key,{main}]));
const workflow = {name:'Site Signal | URL自動診断 基本127項目＋自動更新 v5',id:WORKFLOW_ID,versionId:uuid(JSON.stringify(nodes)),active:false,nodes,connections,settings:{executionOrder:'v1',saveDataErrorExecution:'none',saveDataSuccessExecution:'none',saveManualExecutions:false,saveExecutionProgress:false},pinData:{}};
const report = withHardening(evaluate127(sample));
const wpExample = withHardening(evaluate127(wordpressSnapshot(sample)));
await writeFile(join(base,'public/wp-sample.js'),'window.SITE_WP_SAMPLE = '+JSON.stringify(wpExample).replaceAll('<','\\u003c')+';\n');
const maintenance=buildMaintenance({node,uuid,edge});
await writeFile(join(base,'workflows/security-maintenance.json'),JSON.stringify(maintenance,null,2)+'\n');
await writeFile(join(base,'fixtures/sample.json'),JSON.stringify(sample,null,2)+'\n');
await writeFile(join(base,'workflows/site-check.json'),JSON.stringify(workflow,null,2)+'\n');
await writeFile(join(base,'public/sample.json'),JSON.stringify(report,null,2)+'\n');
await writeFile(join(base,'public/sample-data.js'),'window.SITE_CHECK_SAMPLE = '+JSON.stringify(report).replaceAll('<','\\u003c')+';\n');
await writeFile(join(base,'workflows/vulnerability-sync.json'),JSON.stringify(buildVulnerability({node,uuid,edge}),null,2)+'\n');
