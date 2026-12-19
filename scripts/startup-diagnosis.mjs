import {readFile} from 'node:fs/promises';
import {isDeepStrictEqual} from 'node:util';
import {evaluate127, n8nEngineSource, withHardening, hardeningSource} from './engine.mjs';

const readJson=async path=>JSON.parse(await readFile(new URL('../'+path,import.meta.url),'utf8'));
const unavailable=()=>({status:503,data:{ok:false,error:{
  code:'COLLECTOR_UNAVAILABLE',message:'取得サービスに接続できません。起動状態を確認してください。'
}}});

// Verify the installed rules and exercise all 127 checks before admitting traffic.
// No external URL is fetched for startup or sample requests.
export async function prepareStartupDiagnosis(fetchLocal=fetch) {
  const [fixture,published,workflow,source,plan]=await Promise.all([
    readJson('fixtures/sample.json'),readJson('public/sample.json'),
    readJson('workflows/site-check.json'),n8nEngineSource(),hardeningSource()
  ]);
  const sample=withHardening(evaluate127(fixture));
  if (sample.report.checks.length!==127 || !isDeepStrictEqual(JSON.parse(JSON.stringify(sample)),published) ||
      !workflow.nodes.some(node=>node.parameters.jsCode===plan) ||
      !workflow.nodes.some(node=>node.type==='n8n-nodes-base.code' && node.parameters.jsCode.startsWith(source))) {
    throw Error('共有ルールと配布済みの診断結果またはワークフローが一致しません。');
  }
  return {
    matchesSample:data=>isDeepStrictEqual(data,published),
    async run(payload) {
      if (payload.mode==='sample') return {status:200,data:sample};
      try {
        // Same collector, timeout and error mapping as the n8n workflow. Never send
        // raw observations or additional collector response fields to the browser.
        const response=await fetchLocal('http://127.0.0.1:17842/observe',{
          method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload),
          redirect:'error',signal:AbortSignal.timeout(22000)
        });
        const input=await response.json();
        if (response.ok && input.ok===true && input.snapshot) {
          return {status:200,data:withHardening(evaluate127(input.snapshot))};
        }
        if (input.ok===false && typeof input.error?.code==='string' && typeof input.error.message==='string') {
          const {code,message}=input.error;
          return {status:code==='COLLECTOR_UNAVAILABLE'?503:422,data:{ok:false,error:{code,message}}};
        }
      } catch { /* Keep connection and parser details private. */ }
      return unavailable();
    }
  };
}
