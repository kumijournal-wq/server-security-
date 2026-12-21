import { spawn, spawnSync } from 'node:child_process';
import { createServer as createPortProbe } from 'node:net';
import { createServer as createHttpServer } from 'node:http';
import { homedir } from 'node:os';
import { createHash } from 'node:crypto';
import { createMaintenance } from '../security/ledger.mjs';
import { MAINTENANCE_HOOK, MAINTENANCE_ID } from '../security/workflow.mjs';
import { constants } from 'node:fs';
import { access, mkdir, readFile, realpath, writeFile } from 'node:fs/promises';
import { delimiter, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as sleep } from 'node:timers/promises';
import { createGateway, WEB_PORT, WEBHOOK, WORKFLOW_ID } from '../web/server.mjs';
import { createPublicHandler, hostedGatewayConfig } from './cloudflare-gateway.mjs';

const base=fileURLToPath(new URL('../',import.meta.url));
const runtime=join(base,'.runtime','managed-service');
const portal='http://127.0.0.1:'+WEB_PORT;
const children=new Set();
const shutdown=new AbortController();
let gateway, publicGateway, collector, startup, vulnerability, n8nReady=false, stopping=false;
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
  // The dedicated Mac instance is isolated from other n8n projects on this host.
  // Only an explicitly selected, fully installed release can replace the default CLI.
  if (process.platform==='darwin') {
    const selected=await readFile(join(base,'.runtime','n8n-version'),'utf8').catch(e=>{
      if(e.code!=='ENOENT') throw e;
      return '';
    });
    if (selected.trim()) {
      const version=selected.trim();
      if (!/^2\.\d+\.\d+$/.test(version)) throw Error('指定された保守版が不正です。');
      const pkg=join(homedir(),'Library/Application Support/SiteSignal','n8n-'+version,'node_modules/n8n');
      const meta=JSON.parse(await readFile(join(pkg,'package.json'),'utf8'));
      if (meta.name!=='n8n'||meta.version!==version) throw Error('専用n8nのバージョンを確認してください。');
      return join(pkg,'bin/n8n');
    }
  }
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
  const cloudEnabled=Boolean(hosted&&process.env.SITE_SIGNAL_OWNER_SHA256);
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
  let maintenance;
  gateway=createGateway({
    vulnerability:(...args)=>vulnerability?.handle(...args),
    enablePrivate:()=>Boolean(vulnerability),
    maintenance:{read:()=>maintenance?.read()||{summary:{state:"pending"},history:[]}, begin:()=>maintenance?.begin(),commit:item=>maintenance?.commit(item)},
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
    const handler=createPublicHandler({...hosted,directHosting:true,advisory:cloudEnabled?()=>vulnerability?.handle:null});
    publicGateway=createHttpServer({requestTimeout:15000,headersTimeout:10000},handler);
    await new Promise((resolve,reject)=>publicGateway.once('error',reject).listen(hosted.port,'0.0.0.0',resolve));
    console.log('共有ルールで公開診断の受付を開始しました。');
  }
  await mkdir(runtime,{recursive:true,mode:0o700});
  const metadata=JSON.parse(await readFile(join(dirname(await realpath(cli)),'../package.json'),'utf8'));
  if (metadata.name!=='n8n') throw Error('n8nを確認できません。');
  maintenance=await createMaintenance({directory:runtime,currentVersion:metadata.version});
  if(cloudEnabled){
    try {
      const {hostedAdvisories}=await import('../vulnerability/hosted.mjs');
      vulnerability=await hostedAdvisories({runtime,ready:()=>n8nReady&&!stopping});
      console.log('Site Signal 所有者認証と専用保管先を確認しました。');
    }catch(e){
      const code=/^CHECKPOINT_[A-Z]+$/.test(e.code)?e.code:'CONFIG';
      console.warn('Site Signal 管理機能を停止しました。設定と保管先を確認してください。',code);
    }
  }else if(!hosted && process.env.SITE_SIGNAL_VULNERABILITIES!=='off'){
    process.env.SITE_CHECK_N8N_BIN=cli;
    try {
      const {createVulnerabilityService}=await import('../vulnerability/service.mjs');
      vulnerability=createVulnerabilityService({ready:()=>n8nReady&&!stopping});
    }catch{console.warn('脆弱性管理を開始できません。データの保存先、認証設定と権限を確認してください。URL診断は継続します。');}
  }
  const env=Object.fromEntries(Object.entries(process.env).filter(([key])=>!(/^(SITE_SIGNAL_|NVD_API_KEY|N8N_|DB_|EXECUTIONS_|QUEUE_|WEBHOOK_URL$|NODE_OPTIONS$|NODE_PATH$)/).test(key)));
  Object.assign(env,{
    PATH:dirname(process.execPath)+delimiter+(env.PATH??''), N8N_USER_FOLDER:runtime,
    N8N_PORT:'17841',N8N_HOST:'127.0.0.1',N8N_LISTEN_ADDRESS:'127.0.0.1',N8N_PROTOCOL:'http',
    N8N_WEBHOOK_URL:'http://127.0.0.1:17841/',N8N_RUNNERS_BROKER_PORT:'17843',N8N_RUNNERS_BROKER_LISTEN_ADDRESS:'127.0.0.1',
    N8N_RUNNERS_GRANT_TOKEN_TTL:'300',N8N_DIAGNOSTICS_ENABLED:'false',N8N_VERSION_NOTIFICATIONS_ENABLED:'false',N8N_TEMPLATES_ENABLED:'false',
    N8N_PERSONALIZATION_ENABLED:'false',N8N_PUBLIC_API_DISABLED:'true',N8N_BLOCK_ENV_ACCESS_IN_NODE:'true',
    N8N_COMMUNITY_PACKAGES_ENABLED:'false',N8N_DISABLE_UI:'true',
    N8N_SSRF_PROTECTION_ENABLED:'true',N8N_SSRF_ALLOWED_IP_RANGES:'127.0.0.1/32',
    EXECUTIONS_DATA_SAVE_ON_ERROR:'none',EXECUTIONS_DATA_SAVE_ON_SUCCESS:'none',
    EXECUTIONS_DATA_SAVE_MANUAL_EXECUTIONS:'false',GENERIC_TIMEZONE:'Asia/Tokyo'
  });
  const stamp=join(runtime,'installed-workflow.txt');
  if(vulnerability){
    try { await vulnerability.install(cli,env,launch,runtime); }
    catch {
      console.warn('脆弱性管理用のn8n認証情報を登録できませんでした。');
      vulnerability.close(); vulnerability=null;
    }
  }
  const names=['site-check','security-maintenance'];
  if(vulnerability)names.push('vulnerability-sync');
  const definitions=await Promise.all(names.map(async name=>
    JSON.parse(await readFile(join(base,'workflows',name+'.json'),'utf8'))));
  const ids=[WORKFLOW_ID,MAINTENANCE_ID];
  if(vulnerability)ids.push(vulnerability.id);
  if (definitions.some((wf,i)=>wf.id!==ids[i])) throw Error('ワークフローIDを確認してください。');
  const bundle=JSON.stringify(definitions);
  const fingerprint=createHash('sha256').update(bundle).digest('hex');
  let installed=false;
  try {installed=(await readFile(stamp,'utf8')).trim()===fingerprint;} catch {}
  if (stopping) return;
  if (!installed) {
    console.log('専用のn8nに診断ワークフローを登録しています。');
    const input=join(runtime,'managed-workflows.json');
    await writeFile(input,bundle,{mode:0o600});
    await launch([cli,'import:workflow','--input='+input],env);
    if (stopping) return;
    for (const id of ids) {
      await launch([cli,'publish:workflow','--id='+id],env);
      if (stopping) return;
    }
    await writeFile(stamp,fingerprint+'\n',{mode:0o600});
  }
  if (stopping) return;
  if (!hosted) launch([join(base,'collector/server.mjs')],{...env,SITE_CHECK_N8N_BIN:cli,HOST:'127.0.0.1',PORT:'17842'},true).catch(onError);
  // Under a 512 MiB cgroup the default V8 old-space limit (~256 MiB) can
  // abort n8n during workflow activation. Keep the increase local to this
  // child: no NODE_OPTIONS propagation to the gateway or task runner.
  const startFlags=hosted?['--max-old-space-size=288']:[];
  launch([...startFlags,cli,'start'],env,true).catch(onError);
  console.log('n8nの起動と診断ワークフローの準備を待っています。');
  const deadline=Date.now()+600000;
  while (Date.now()<deadline && !stopping) {
    try {
      const res=await fetch('http://127.0.0.1:17841/healthz/readiness',{signal:AbortSignal.any([shutdown.signal,AbortSignal.timeout(700)])});
      if (res.ok) {
        const sample=await fetch(WEBHOOK,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({mode:'sample'}),signal:AbortSignal.any([shutdown.signal,AbortSignal.timeout(65000)])});
        const data=await sample.json();
        if (!sample.ok || !data.ok || data.report?.checks?.length!==127 || data.report?.revision!==5 || data.hardening?.version!==1 || (hosted && !startup.matchesSample(data))) {await sleep(2000);continue;}
        if (stopping) return;
        n8nReady=true;
        vulnerability?.start();
        if(!hosted&&vulnerability){
          const protect=()=>import('./render-backup.mjs').then(m=>m.backupWhenDue()).catch(()=>console.warn('公開版のバックアップを再確認します。'));
          void protect();
          setInterval(protect,3600_000).unref();
        }
        // A feed failure must not block a visitor's diagnosis.
        void fetch('http://127.0.0.1:17841/webhook/'+MAINTENANCE_HOOK,{
          method:'POST',headers:{'Content-Type':'application/json'},body:'{}',redirect:'error',
          signal:AbortSignal.any([shutdown.signal,AbortSignal.timeout(90000)])
        }).then(async response=>{
          if (!response.ok || !(await response.json()).ok) throw Error('maintenance');
        }).catch(()=>console.warn('初回の公式情報の確認に失敗しました。次の定期実行時に再確認します。'));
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
