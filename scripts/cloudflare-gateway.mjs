import { createServer } from 'node:http';
import { isIP } from 'node:net';
import { pathToFileURL } from 'node:url';
import { WEB_PORT, WORKFLOW_ID } from '../web/server.mjs';

const backend = 'http://127.0.0.1:' + WEB_PORT;
export const TUNNEL_PORT = 17844;
const staticRoutes = new Set(['/', '/index.html', '/app.js', '/style.css', '/sample.json', '/sample-data.js']);
const jsonRoutes = new Set(['/api/check', '/api/sample']);
const publicHeaders = {
  'Cache-Control': 'no-store',
  'Strict-Transport-Security': 'max-age=86400',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
};

function parsePublicOrigin(value) {
  let url;
  try { url = new URL(value); } catch {}
  if (!url || url.protocol !== 'https:' || url.username || url.password || url.port ||
      url.pathname !== '/' || url.search || url.hash || !validHost(url.hostname)) {
    throw Error('SITE_CHECK_PUBLIC_ORIGIN に公開するHTTPSオリジンを指定してください。');
  }
  return url;
}

function validHost(name) {
  return name.length <= 253 && !isIP(name) && name.includes('.') &&
    name.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label));
}

function parseApprovedHosts(setting, origin) {
  const hosts = new Set([origin.hostname]);
  for (const name of setting.split(',').map(value => value.trim()).filter(Boolean)) {
    if (/[\s/\\@:?%#*]/u.test(name)) throw Error('SITE_CHECK_PUBLIC_TARGETS にはドメイン名をカンマ区切りで指定してください。');
    const host = parsePublicOrigin('https://' + name).hostname;
    hosts.add(host);
  }
  return hosts;
}

function fullScopeAllowed(raw, approved) {
  let target;
  try { target = new URL(raw); } catch { return false; }
  return ['https:', 'http:'].includes(target.protocol) && !target.username && !target.password &&
    !target.port && !target.search && !target.hash && approved.has(target.hostname);
}

function json(res, status, body, extra = {}) {
  res.writeHead(status, { ...publicHeaders, 'Content-Type': 'application/json; charset=utf-8', ...extra });
  res.end(JSON.stringify(body));
}
function fail(res, status, code, message, extra) {
  json(res, status, { ok: false, error: { code, message } }, extra);
}

async function readBody(req) {
  if (Number(req.headers['content-length']) > 4096) throw Error('size');
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > 4096) throw Error('size');
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

export function createPublicHandler({ publicOrigin, approvedTargets = '', fetchLocal = fetch, now = Date.now }) {
  const origin = parsePublicOrigin(publicOrigin);
  const hosts = parseApprovedHosts(approvedTargets, origin);
  const windowMs = 60_000;
  let resetAt = 0, used = 0, pending = 0;
  const quota = new Map();

  function acceptRequest(req) {
    const time = now();
    if (time >= resetAt) {
      resetAt = time + windowMs;
      used = 0;
      quota.clear();
    }
    const ip = req.headers['cf-connecting-ip'];
    const key = typeof ip === 'string' && isIP(ip) ? ip : 'unknown';
    const count = quota.get(key) || 0;
    if (pending >= 3 || used >= 24 || count >= 8) return false;
    quota.set(key, count + 1);
    used++;
    return true;
  }

  async function health() {
    const result = await fetchLocal(backend + '/health', { redirect: 'error', signal: AbortSignal.timeout(2500) });
    if (!result.ok) return false;
    const status = await result.json();
    return status.app === 'n8n-site-check' && status.ready === true && status.workflowId === WORKFLOW_ID;
  }

  return async function handle(req, res) {
    if (req.headers.host !== origin.host) return fail(res, 403, 'HOST', '公開用の診断URLから開いてください。');
    const reading = req.method === 'GET' || req.method === 'HEAD';
    const isPost = req.method === 'POST' && jsonRoutes.has(req.url);
    if (!(reading && (staticRoutes.has(req.url) || req.url === '/health')) && !isPost) {
      return fail(res, 404, 'NOT_FOUND', 'ページが見つかりません。');
    }
    let path = req.url;
    let body;
    if (isPost) {
      if ((req.headers.origin !== undefined && req.headers.origin !== origin.origin) || req.headers['sec-fetch-site'] === 'cross-site') {
        return fail(res, 403, 'ORIGIN', '同じ診断画面から実行してください。');
      }
      if (req.headers['content-type']?.split(';')[0].trim().toLowerCase() !== 'application/json') {
        return fail(res, 415, 'CONTENT_TYPE', 'JSON形式で送信してください。');
      }
      let input;
      try { input = await readBody(req); } catch (e) {
        return fail(res, e.message === 'size' ? 413 : 400, 'INVALID_INPUT', '入力の形式または長さを確認してください。');
      }
      body = '{}';
      if (path === '/api/check') {
        const url = typeof input?.url === 'string' ? input.url.trim() : '';
        if (!url || url.length > 2048) return fail(res, 400, 'URL_REQUIRED', '診断する公開ページのURLを入力してください。');
        if (fullScopeAllowed(url, hosts)) body = JSON.stringify({ url });
        else {
          path = '/api/entry';
          body = JSON.stringify({ url, scope: 'entry' });
        }
      }
      if (!acceptRequest(req)) return fail(res, 429, 'BUSY', '診断が混み合っています。1分後に再度お試しください。', { 'Retry-After': '60' });
      pending++;
    }
    try {
      if (isPost || ['/', '/index.html', '/health'].includes(path)) {
        const ready = await health();
        if (path === '/health') return json(res, ready ? 200 : 503, { ready, workflowId: WORKFLOW_ID });
        if (!ready) return fail(res, 503, 'STARTING', '診断サービスを準備しています。少し待ってから再度お試しください。');
      }
      const options = { method: isPost ? 'POST' : 'GET', redirect: 'error', signal: AbortSignal.timeout(isPost ? 38_000 : 5000) };
      if (isPost) Object.assign(options, { headers: { 'Content-Type': 'application/json' }, body });
      const result = await fetchLocal(backend + path, options);
      const data = await result.arrayBuffer();
      res.writeHead(result.status, { ...publicHeaders, 'Content-Type': result.headers.get('content-type') || 'application/octet-stream' });
      res.end(req.method === 'HEAD' ? undefined : Buffer.from(data));
    } catch {
      fail(res, 503, 'SERVICE_UNAVAILABLE', '診断サービスに接続できません。少し待ってから再度お試しください。');
    } finally {
      if (isPost) pending--;
    }
  };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const handle = createPublicHandler({
    publicOrigin: process.env.SITE_CHECK_PUBLIC_ORIGIN,
    approvedTargets: process.env.SITE_CHECK_PUBLIC_TARGETS,
  });
  const server = createServer({ requestTimeout: 15_000, headersTimeout: 10_000 }, handle);
  server.listen(TUNNEL_PORT, '127.0.0.1', () => {
    console.log('公開用ゲートウェイ http://127.0.0.1:' + TUNNEL_PORT);
  });
}
