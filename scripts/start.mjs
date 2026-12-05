import { spawn, spawnSync } from 'node:child_process';
import { createServer as createPortProbe } from 'node:net';
import { createServer as createHttpServer } from 'node:http';
import { constants } from 'node:fs';
import { access, mkdir, readFile, writeFile } from 'node:fs/promises';
import { delimiter, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as sleep } from 'node:timers/promises';
import { createGateway, WEB_PORT, WEBHOOK, WORKFLOW_ID } from '../web/server.mjs';
import { createPublicHandler, hostedGatewayConfig } from './cloudflare-gateway.mjs';

const base=fileURLToPath(new URL('../',import.meta.url));
const runtime=join(base,'.runtime');
const portal='http://127.0.0.1:'+WEB_PORT;
const children=new Set();
const shutdown=new AbortController();
let gateway, publicGateway, collector, startup, n8nReady=false, stopping=false;
function openPage() {
  if (process.argv.includes('--open') && process.platform==='darwin') spawnSync('open',[portal],{stdio:'ignore'});
}
async function currentPortal() {
  try {
    const response=await fetch(portal+'/health',{signal:AbortSignal.timeout(800)});
    const status=await response.json();
    return status.app==='n8n-site-check' ? status : null;
  } catch { return null; }
}
async function assertPort(port) {
  const probe=createPortProbe();
  await new Promise((resolve,reject)=>probe.once('error',err=>reject(Error(err.code==='EADDRINUSE' ? 'ポート '+port+' は使用中です。' : 'ポート '+port+' でローカル接続を開始できません ('+err.code+')。'))).listen(port,'127.0.0.1',()=>probe.close(resolve)));
}
async function findCli() {
  const paths=[process.env.SITE_CHECK_N8N_BIN,...(process.env.PATH??'').split(delimiter).map(p=>join(p,'n8n')),join(base,'../../n8n/node_modules/n8n/bin/n8n')];
  for (const p of paths.filter(Boolean)) {
    try { await access(p,constants.R_OK); return p; } catch {}
  }
  throw Error('n8n 2.x の実行ファイルが見つかりません。README.md の「開発環境の準備」を参照してください。');
}
function stop(code) {
  if (stopping) return;
  stopping=true;
  shutdown.abort();
  for (const server of [publicGateway,gateway,collector]) {
    server?.close();
    server?.closeAllConnections();
  }
  for (const child of children) child.kill('SIGTERM');
  process.exitCode=code;
  if (children.size) setTimeout(()=>{for (const child of children) child.kill('SIGKILL');},7000).unref();
}
process.once('SIGTERM',()=>stop(0));
process.once('SIGINT',()=>stop(0));
function launch(args,env,service=false) {
  const child=spawn(process.execPath,args,{cwd:base,env,stdio:'inherit'});
  children.add(child);
  return new Promise((resolve,reject)=>{
    child.once('error',error=>{children.delete(child);reject(error);});
    child.once('exit',(code,signal)=>{
      children.delete(child);
      if (service && !stopping) reject(Error('サービスが終了しました ('+(code??signal)+')。'));
      else if (code===0 || stopping) resolve();
      else reject(Error('n8n コマンドが終了コード '+code+' を返しました。'));
    });
  });
}
const onError=error=>{if (!stopping) {console.error(error.message);stop(1);}};
async function main() {
  const hosted=process.argv.includes('--public') ? hostedGatewayConfig(process.env) : null;
  // A hosted instance must own its backend. The Mac launcher may reopen an existing one.
  const current=hosted ? null : await currentPortal();
  if (stopping) return;
  if (current) {
    if (current.ready) {
      if (current.workflowId!==WORKFLOW_ID) throw Error('旧版が動作しています。旧版のターミナルでControl+Cを押し、URL自動診断版を起動してください。');
      console.log('診断画面 '+portal);openPage();
    }
    else console.log('別のウィンドウで専用n8nを起動しています。完了すると診断画面を利用できます。');
    return;
  }
  if (+process.versions.node.split('.')[0]<24) throw Error('Node.js 24 以上で起動してください。');
  const cli=await findCli();
  if (stopping) return;
  // Own the UI port before touching the private database. Another launch cannot import concurrently.
  gateway=createGateway({
    isReady:()=>!stopping && (hosted ? Boolean(collector?.listening && startup) : n8nReady),
    hosted:hosted ? {isN8nReady:()=>n8nReady,runShared:payload=>startup.run(payload)} : null
  });
  await new Promise((resolve,reject)=>gateway.once('error',reject).listen(WEB_PORT,'127.0.0.1',resolve));
  await Promise.all([17841,17842,17843].map(assertPort));
  if (stopping) return;
  if (hosted) {
    // Reuse the gateway process for the collector on small hosts. Both engines
    // use the same loopback listener, including its observation concurrency cap.
    process.env.SITE_CHECK_N8N_BIN=cli;
    const [{makeCollector},{prepareStartupDiagnosis}]=await Promise.all([
      import('../collector/server.mjs'),import('./startup-diagnosis.mjs')
    ]);
    startup=await prepareStartupDiagnosis();
    if (stopping) return;
    collector=makeCollector();
    await new Promise((resolve,reject)=>collector.once('error',reject).listen(17842,'127.0.0.1',resolve));
    if (stopping) return;
    const handler=createPublicHandler({...hosted,directHosting:true});
    publicGateway=createHttpServer({requestTimeout:15000,headersTimeout:10000},handler);
    await new Promise((resolve,reject)=>publicGateway.once('error',reject).listen(hosted.port,'0.0.0.0',resolve));
    console.log('共有ルールで公開診断の受付を開始しました。');
  }
  await mkdir(runtime,{recursive:true,mode:0o700});
  const env=Object.fromEntries(Object.entries(process.env).filter(([key])=>!(/^(N8N_|DB_|EXECUTIONS_|QUEUE_|WEBHOOK_URL$|NODE_OPTIONS$|NODE_PATH$)/).test(key)));
  Object.assign(env,{
    PATH:dirname(process.execPath)+delimiter+(env.PATH??''), N8N_USER_FOLDER:runtime,
    N8N_PORT:'17841',N8N_HOST:'127.0.0.1',N8N_LISTEN_ADDRESS:'127.0.0.1',N8N_PROTOCOL:'http',
    N8N_WEBHOOK_URL:'http://127.0.0.1:17841/',N8N_RUNNERS_BROKER_PORT:'17843',N8N_RUNNERS_BROKER_LISTEN_ADDRESS:'127.0.0.1',
    N8N_RUNNERS_GRANT_TOKEN_TTL:'300',N8N_DIAGNOSTICS_ENABLED:'false',N8N_VERSION_NOTIFICATIONS_ENABLED:'false',N8N_TEMPLATES_ENABLED:'false',
    N8N_PERSONALIZATION_ENABLED:'false',N8N_SECURE_COOKIE:'false',
    N8N_SSRF_PROTECTION_ENABLED:'true',N8N_SSRF_ALLOWED_IP_RANGES:'127.0.0.1/32',
    EXECUTIONS_DATA_SAVE_ON_ERROR:'none',EXECUTIONS_DATA_SAVE_ON_SUCCESS:'none',
    EXECUTIONS_DATA_SAVE_MANUAL_EXECUTIONS:'false',GENERIC_TIMEZONE:'Asia/Tokyo'
  });
  const stamp=join(runtime,'installed-workflow.txt');
  let installed=false;
  try {installed=(await readFile(stamp,'utf8')).trim()===WORKFLOW_ID;} catch {}
  if (stopping) return;
  if (!installed) {
    console.log('専用のn8nに診断ワークフローを登録しています。');
    await launch([cli,'import:workflow','--input='+join(base,'workflows/site-check.json')],env);
    if (stopping) return;
    await launch([cli,'publish:workflow','--id='+WORKFLOW_ID],env);
    if (stopping) return;
    await writeFile(stamp,WORKFLOW_ID+'\n',{mode:0o600});
  }
  if (stopping) return;
  if (!hosted) launch([join(base,'collector/server.mjs')],{...env,SITE_CHECK_N8N_BIN:cli,HOST:'127.0.0.1',PORT:'17842'},true).catch(onError);
  launch([cli,'start'],env,true).catch(onError);
  console.log('n8nの起動と診断ワークフローの準備を待っています。');
  const deadline=Date.now()+600000;
  while (Date.now()<deadline && !stopping) {
    try {
      const res=await fetch('http://127.0.0.1:17841/healthz/readiness',{signal:AbortSignal.any([shutdown.signal,AbortSignal.timeout(700)])});
      if (res.ok) {
        const sample=await fetch(WEBHOOK,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({mode:'sample'}),signal:AbortSignal.any([shutdown.signal,AbortSignal.timeout(65000)])});
        const data=await sample.json();
        if (!sample.ok || !data.ok || data.report?.checks?.length!==127 || data.report?.revision!==5 || (hosted && !startup.matchesSample(data))) {await sleep(2000);continue;}
        if (stopping) return;
        n8nReady=true;
        console.log(hosted ? '公開診断画面 '+hosted.publicOrigin : '\n診断画面 '+portal+'   |   終了 Ctrl+C\n');
        openPage();
        return;
      }
    } catch { /* The editor can answer before the workflow or its JS runner is ready. */ }
    await sleep(500);
  }
  if (!stopping) throw Error('n8nの起動を確認できませんでした。');
}
main().catch(onError);
