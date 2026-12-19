import http from 'node:http';
import { readCatalog } from '../security/catalog.mjs';
import { pathToFileURL } from 'node:url';
import { ObservationError, observe } from './observe.mjs';

const bodyLimit = 8192;
const busy = () => new ObservationError('BUSY', 'ほかの診断を処理中です。少し待ってからお試しください。', 429);
const invalidBody = () => new ObservationError('INVALID_REQUEST', 'URLを指定したJSONリクエストを送信してください。', 400);

function readInput(req) {
  return new Promise((resolve, reject) => {
    let length = 0;
    const chunks = [];
    const finish = (fn, result) => {
      clearTimeout(timer);
      req.off('data', onData);
      req.off('end', onEnd);
      req.off('aborted', onAbort);
      fn(result);
    };
    const onData = chunk => {
      length += chunk.length;
      if (length > bodyLimit) finish(reject, new ObservationError('TOO_LARGE', '入力が大きすぎます。URLのみを送信してください。', 413));
      else chunks.push(chunk);
    };
    const onEnd = () => {
      let data;
      try { data = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { /* rejected below */ }
      if (!data || typeof data.url !== 'string') finish(reject, invalidBody());
      else finish(resolve, {url:data.url,scope:data.scope==='entry'?'entry':'full'});
    };
    const onAbort = () => finish(reject, invalidBody());
    const timer = setTimeout(() => finish(reject, new ObservationError('TIMEOUT', '入力の受信がタイムアウトしました。', 408)), 5000);
    req.on('data', onData);
    req.once('end', onEnd);
    req.once('aborted', onAbort);
    req.once('error', onAbort);
  });
}

export function makeCollector({ inspect = observe, limit = 4 } = {}) {
  let active = 0;
  const server = http.createServer({ maxHeaderSize: 8192, requestTimeout: 7000, headersTimeout: 5000 }, async (req, res) => {
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Connection', 'close');
    let started = false;
    try {
      if (req.method !== 'POST' || req.url !== '/observe') throw new ObservationError('NOT_FOUND', 'このエンドポイントは利用できません。', 404);
      if (req.headers['content-type']?.split(';')[0].trim().toLowerCase() !== 'application/json') {
        throw new ObservationError('CONTENT_TYPE', 'Content-Type に application/json を指定してください。', 415);
      }
      if (active >= limit) throw busy();
      active++;
      started = true;
      const {url,scope}=await readInput(req);
      const snapshot = await inspect(url,{scope,catalog:await readCatalog()});
      res.end(JSON.stringify({ ok: true, snapshot }));
    } catch (err) {
      const known = err instanceof ObservationError;
      res.statusCode = known ? err.status : 500;
      res.end(JSON.stringify({ ok: false, error: {
        code: known ? err.code : 'INTERNAL_ERROR',
        message: known ? err.message : '診断を完了できませんでした。',
      } }));
    } finally {
      if (started) active--;
    }
  });
  server.maxConnections = 48;
  server.setTimeout(25000, socket => socket.destroy());
  return server;
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  makeCollector().listen(Number(process.env.PORT || 17842), process.env.HOST || '127.0.0.1');
}
