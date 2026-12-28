import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { readCatalog, catalogSummary } from '../security/catalog.mjs';
import { renderLedger } from '../security/ledger.mjs';

const assets = new Map([
  ['/', ['index.html','text/html; charset=utf-8']],
  ['/index.html',['index.html','text/html; charset=utf-8']],
  ...['app.js','history.js','repair.js','local-zip.js','workbench.js','wp-server.js','wp-plugin.js','wordpress.js','wp-sample.js'].map(name=>['/'+name,[name,'text/javascript; charset=utf-8']]),
  ['/style.css',['style.css','text/css; charset=utf-8']],
  ['/sample.json',['sample.json','application/json; charset=utf-8']],
  ['/sample-data.js',['sample-data.js','text/javascript; charset=utf-8']]
]);
const root = new URL('../public/', import.meta.url);
export const WEB_PORT = 17840;
export const WORKFLOW_ID = 'SiteSignalReview21';
export const WEBHOOK_PATH = 'site-check-review-21';
export const WEBHOOK = 'http://127.0.0.1:17841/webhook/'+WEBHOOK_PATH;

export const responseHeaders = Object.freeze({
  'Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
});

export async function serveStatic(req, res, headers = responseHeaders) {
  if (req.method !== 'GET' && req.method !== 'HEAD') return false;
  // Shared links may carry tracking parameters. All other routes require an exact match.
  const path = req.url.startsWith('/?') || req.url.startsWith('/index.html?') ? '/' : req.url;
  if (path==='/api/catalog') {
    const body=JSON.stringify(catalogSummary(await readCatalog()));
    res.writeHead(200,{...headers,'Content-Type':'application/json; charset=utf-8','Content-Length':Buffer.byteLength(body)});
    res.end(req.method==='HEAD' ? undefined : body);
    return true;
  }
  const asset = assets.get(path);
  if (!asset) return false;
  const [name, type] = asset;
  let data;
  try {
    data = await readFile(new URL(name, root));
  } catch {
    const error = JSON.stringify({ ok: false, error: { code: 'NOT_FOUND', message: 'ファイルが見つかりません。' } });
    res.writeHead(404, { ...headers, 'Content-Type': 'application/json; charset=utf-8' });
    res.end(req.method === 'HEAD' ? undefined : error);
    return true;
  }
  res.writeHead(200, { ...headers, 'Content-Type': type, 'Content-Length': data.byteLength });
  res.end(req.method === 'HEAD' ? undefined : data);
  return true;
}

function send(res, status, data, type='application/json; charset=utf-8') {
  res.writeHead(status, {...responseHeaders,'Content-Type':type});
  res.end(typeof data === 'string' || Buffer.isBuffer(data) ? data : JSON.stringify(data));
}
function fail(res, status, code, message) { send(res,status,{ok:false,error:{code,message}}); }
export async function readJson(req, maxBytes = 4096) {
  if (Number(req.headers['content-length']) > maxBytes) throw Error('size');
  const parts = [];
  let length=0;
  for await (const part of req) {
    length+=part.length;
    if (length>maxBytes) throw Error('size');
    parts.push(part);
  }
  return JSON.parse(Buffer.concat(parts).toString('utf8'));
}

export function createGateway({port=WEB_PORT, callWebhook=fetch, isReady=()=>true, hosted=null, maintenance=null, vulnerability=null, enablePrivate=()=>Boolean(vulnerability)}={}) {
  const hosts = new Set(['localhost:'+port,'127.0.0.1:'+port]);
  let pending=0;
  return createServer({requestTimeout:15000,headersTimeout:10000}, async (req,res) => {
    if (!hosts.has(req.headers.host)) return fail(res,403,'HOST','ローカルの診断画面から開いてください。');
    if(hosted && enablePrivate() && req.url.startsWith('/internal/vulnerability/')){
      return vulnerability(req,res,{send,fail,readJson,headers:responseHeaders});
    }
    if(!hosted && enablePrivate() && (['/vulnerabilities','/vulnerabilities.js','/vulnerabilities.css'].includes(req.url) ||
      req.url.startsWith('/api/vulnerability/') || req.url.startsWith('/internal/vulnerability/'))){
      return vulnerability(req,res,{send,fail,readJson,headers:responseHeaders});
    }
    // Never forward these routes through the public gateway. No caller can
    // choose a feed URL, add arbitrary files or write a deployment setting.
    if (maintenance && (req.url.startsWith('/internal/updates/') || ['/maintenance','/api/maintenance'].includes(req.url))) {
      if (req.headers.origin || ['cross-site','same-site'].includes(req.headers['sec-fetch-site']))
        return fail(res,403,'ORIGIN','このMacから開いてください。');
      if (req.method==='GET' && req.url==='/maintenance')
        return send(res,200,renderLedger(maintenance.read()),'text/html; charset=utf-8');
      if (req.method==='GET' && req.url==='/api/maintenance') return send(res,200,maintenance.read());
      if (req.method!=='POST' || req.headers['x-site-signal']!=='maintenance-v1' ||
          req.headers['content-type']?.split(';')[0]!=='application/json')
        return fail(res,403,'PRIVATE','専用ワークフローから実行してください。');
      try {
        const input=await readJson(req, 32768);
        const result=req.url==='/internal/updates/collect' ? await maintenance.begin()
          : req.url==='/internal/updates/commit' ? await maintenance.commit(input) : null;
        return result ? send(res,200,result) : fail(res,409,'NO_UPDATE','記録対象を確認してください。');
      } catch { return fail(res,503,'UPDATE_FAILED','更新情報を記録できません。'); }
    }
    if (await serveStatic(req,res)) return;
    const ready=isReady();
    if (req.method==='GET' && req.url==='/health') return send(res,ready?200:503,{app:'n8n-site-check',edition:127,mode:'url-only',workflowId:WORKFLOW_ID,ready,...(hosted?{n8nReady:ready && hosted.isN8nReady()}:{})});
    if (!ready) return fail(res,503,'STARTING','n8nを準備しています。起動ファイルに診断画面のURLが表示されてから開いてください。');
    if (req.method!=='POST' || !['/api/check','/api/sample','/api/entry'].includes(req.url)) return fail(res,404,'NOT_FOUND','ページが見つかりません。');
    if (req.headers.origin && req.headers.origin!=='http://'+req.headers.host) return fail(res,403,'ORIGIN','同じ診断画面から実行してください。');
    if (req.headers['content-type']?.split(';')[0].trim().toLowerCase()!=='application/json') return fail(res,415,'CONTENT_TYPE','JSON形式で送信してください。');
    let input;
    try { input=await readJson(req); }
    catch (error) { return fail(res,error.message==='size'?413:400,'INVALID_INPUT','入力の形式または長さを確認してください。'); }
    const isSample=req.url==='/api/sample';
    if (!isSample && (typeof input?.url!=='string' || !input.url.trim() || input.url.length>2048)) return fail(res,400,'URL_REQUIRED','診断する公開ページのURLを入力してください。');
    const payload=isSample ? {mode:'sample'} : {url:input.url.trim(),...(req.url==='/api/entry'?{scope:'entry'}:{})};
    if (pending>=6) return fail(res,429,'BUSY','実行中の診断が終了してからもう一度お試しください。');
    pending++;
    // Select exactly once. A request in progress must never be repeated at handover.
    const engine=hosted && !hosted.isN8nReady()?'shared':'n8n';
    const respond=(status,data)=>send(res,status,hosted?{...data,engine}:data);
    try {
      if (engine==='shared') {
        const {status,data}=await hosted.runShared(payload);
        return respond(status,data);
      }
      const result=await callWebhook(WEBHOOK, {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload),redirect:'error',signal:AbortSignal.timeout(35000)});
      const data=await result.json();
      if (result.ok && data.ok===true && Array.isArray(data.report?.checks)) return respond(200,data);
      if (data.ok===false && typeof data.error?.message==='string') return respond(result.status>=400?result.status:422,data);
      throw Error('unexpected webhook response');
    } catch { return respond(503,{ok:false,error:{code:'WORKFLOW_UNAVAILABLE',message:'n8nの診断ワークフローが応答しません。起動状態を確認して再度お試しください。'}}); }
    finally { pending--; }
  });
}
