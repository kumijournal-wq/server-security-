import { spawn, spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { basename, isAbsolute, join } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { setTimeout as sleep } from 'node:timers/promises';
import { createPublicHandler, TUNNEL_PORT } from './cloudflare-gateway.mjs';

const defaultDirectory = fileURLToPath(new URL('../.runtime/cloudflare/', import.meta.url));
const destination = 'http://127.0.0.1:' + TUNNEL_PORT;
const cloudflaredArgs = ['tunnel', '--no-autoupdate', '--protocol', 'http2', '--url', destination];
const quickOrigin = /^https:\/\/[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.trycloudflare\.com$/;
const announcement = /^\|\s*Your quick Tunnel has been created! Visit it at \(it may take some time to be reachable\):\s*\|$/;

// Only the first URL in the official creation banner belongs to this tunnel.
export function readCreationBanner() {
  let expectUrl = false, accepted = false;
  return line => {
    if (accepted) return null;
    if (line.length > 8192) { expectUrl = false; return null; }
    let message;
    if (line.startsWith('{')) {
      try {
        const log = JSON.parse(line);
        if (log.level === 'info' && typeof log.message === 'string') message = log.message;
      } catch { /* Not a cloudflared record. */ }
    } else {
      message = /^\d{4}-\d\d-\d\dT\S+\s+INF\s+(\|.*\|)$/.exec(line)?.[1];
    }
    const candidate = expectUrl && message?.match(/^\|\s+(\S+)\s+\|$/)?.[1];
    expectUrl = typeof message === 'string' && announcement.test(message);
    if (!candidate || !quickOrigin.test(candidate)) return null;
    accepted = true;
    return candidate;
  };
}

function lookupProcess(pid) {
  const read = field => {
    const result = spawnSync('/bin/ps', ['-ww', '-p', String(pid), '-o', field], {
      encoding:'utf8', timeout:2000, env:{...process.env, LC_ALL:'C'},
    });
    return result.status === 0 ? result.stdout.trim() : '';
  };
  const executable = read('comm=');
  const command = read('command=');
  // Read lstart last so PID reuse while inspecting arguments cannot validate a new process.
  return [read('lstart='), executable, command];
}

export function matchesAdopted(record, lookup = lookupProcess) {
  if (!Number.isSafeInteger(record?.pid) || record.pid < 2 || typeof record.startedAt !== 'string' ||
      !record.startedAt.trim() || typeof record.origin !== 'string' || !quickOrigin.test(record.origin)) return false;
  const [startedAt, executable, command] = lookup(record.pid);
  if (startedAt !== record.startedAt || basename(executable) !== 'cloudflared') return false;
  // macOS ps prints argv as plain text. Strip the executable before examining whole arguments.
  const args = /^(?:(?:[^\n]*\/)?cloudflared)\s+(tunnel\s+.*)$/.exec(command)?.[1].split(/\s+/) || [];
  const index = args.indexOf('--url');
  return index >= 0 && args[index+1] === destination &&
    args.filter(arg => arg === '--url' || arg.startsWith('--url=')).length === 1;
}

function writeOrigin(file, origin) {
  const temp = file + '.' + randomUUID() + '.tmp';
  try {
    writeFileSync(temp, origin + '\n', {flag:'wx', mode:0o600});
    renameSync(temp, file);
  } finally { rmSync(temp, {force:true}); }
}

async function runOwnedTunnel({binary, signal, activate, originTimeoutMs}) {
  if (!isAbsolute(binary)) throw Error('cloudflaredの絶対パスを指定してください。');
  const child = spawn(binary, cloudflaredArgs, {stdio:['ignore','pipe','pipe']});
  let closed = false, published = false, killTimer, failure;
  const stop = () => {
    if (closed || killTimer) return;
    child.kill('SIGTERM');
    killTimer = setTimeout(() => { if (!closed) child.kill('SIGKILL'); }, 4000);
  };
  // A pipe can finish after the process has exited. The outer supervisor clears the handler on close.
  const finished = new Promise(resolve => {
    child.once('error', () => { failure = Error('cloudflaredを起動できませんでした。'); });
    child.once('close', () => { closed = true; resolve(); });
  });
  const originTimer = setTimeout(() => { failure = Error('公開URLの通知を受け取れませんでした。'); stop(); }, originTimeoutMs);
  for (const stream of [child.stdout, child.stderr]) {
    const readLine = readCreationBanner();
    createInterface({input:stream, crlfDelay:Infinity}).on('line', line => {
      if (published || signal.aborted || failure || child.exitCode !== null || child.signalCode !== null) return;
      const origin = readLine(line);
      if (!origin) return;
      published = true;
      clearTimeout(originTimer);
      try { activate(origin); } catch { failure = Error('公開URLを保存できませんでした。'); stop(); }
    });
  }
  signal.addEventListener('abort', stop, {once:true});
  if (signal.aborted) stop();
  try {
    await finished;
    if (!signal.aborted) throw failure || Error('Cloudflareトンネルが終了しました。');
  } finally {
    signal.removeEventListener('abort', stop);
    clearTimeout(originTimer);
    clearTimeout(killTimer);
  }
}

export async function runQuickPublication({
  signal, directory = defaultDirectory, binary = process.env.SITE_CHECK_CLOUDFLARED_BIN || join(directory, 'cloudflared'),
  approvedTargets = process.env.SITE_CHECK_PUBLIC_TARGETS || '', port = TUNNEL_PORT, pollMs = 15000,
  originTimeoutMs = 90000, verifyAdopted = matchesAdopted, onListening,
}) {
  mkdirSync(directory, {recursive:true, mode:0o700});
  const file = join(directory, 'public-url.txt');
  const adoptionFile = join(directory, 'adopted.json');
  let handler;
  const server = createServer({requestTimeout:15000, headersTimeout:10000}, (req, res) => {
    if (handler) return handler(req,res);
    res.writeHead(503, {'Cache-Control':'no-store', 'Content-Type':'text/plain; charset=utf-8'});
    res.end('公開URLを準備しています。');
  });
  // Bind before changing any state so a competing launch cannot disturb the current gateway.
  await new Promise((resolve,reject) => server.once('error',reject).listen(port,'127.0.0.1',resolve));
  function activate(origin) {
    const next = createPublicHandler({publicOrigin:origin, approvedTargets});
    writeOrigin(file, origin);
    handler = next;
  }
  function clear() {
    handler = undefined;
    rmSync(file, {force:true});
  }
  try {
    onListening?.(server.address().port);
    if (signal.aborted) return;
    let adopted;
    try { adopted = JSON.parse(readFileSync(adoptionFile,'utf8')); } catch { /* Missing or stale handoff. */ }
    if (verifyAdopted(adopted)) {
      activate(adopted.origin);
      do {
        try { await sleep(pollMs,undefined,{signal}); } catch (error) { if (!signal.aborted) throw error; }
        if (signal.aborted) return; // The adopted process is owned by its original supervisor.
      } while (verifyAdopted(adopted));
    }
    clear();
    rmSync(adoptionFile,{force:true});
    if (!signal.aborted) await runOwnedTunnel({binary,signal,activate,originTimeoutMs});
  } finally {
    try { clear(); } finally {
      server.closeAllConnections();
      await new Promise(resolve => server.close(resolve));
    }
  }
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const controller = new AbortController();
  for (const event of ['SIGINT','SIGTERM']) process.once(event, () => controller.abort());
  runQuickPublication({signal:controller.signal}).catch(() => {
    console.error('公開処理が終了しました。自動再起動で接続を再試行します。');
    process.exitCode = 1;
  });
}
