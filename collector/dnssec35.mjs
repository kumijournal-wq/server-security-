import { execFile } from 'node:child_process';
import { isIP } from 'node:net';
import { promisify } from 'node:util';

const run = promisify(execFile);
const binaries = process.platform === 'darwin'
  ? ['/opt/homebrew/opt/bind/bin/delv', '/usr/local/opt/bind/bin/delv', '/usr/bin/delv']
  : ['/usr/bin/delv', '/usr/local/bin/delv'];

function validName(host) {
  return typeof host === 'string' && host.length <= 253 && !isIP(host) && host.includes('.') &&
    host.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label));
}

// delv emits a trust comment followed by its RRset. Require the requested
// owner, class, type and an actual address; an unrelated or negative RRset
// cannot vouch for the address used by the website.
export function summarizeDelv(hostname, rrType, stdout) {
  const unavailable = {state:'unavailable', rrType};
  if (!validName(hostname) || !['A','AAAA'].includes(rrType) || typeof stdout !== 'string') return unavailable;
  const owner = hostname.toLowerCase()+'.';
  let trust = null;
  const states = new Set();
  for (const raw of stdout.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    if (line.startsWith(';')) {
      trust = line === '; fully validated' ? 'validated' : line === '; unsigned answer' ? 'unsigned' : null;
      continue;
    }
    const [name, ttl, dnsClass, type, address, extra] = line.split(/\s+/);
    if (name?.toLowerCase() !== owner) continue;
    if (type !== rrType || dnsClass !== 'IN' || !/^\d+$/.test(ttl) || extra !== undefined ||
        isIP(address) !== (rrType === 'A' ? 4 : 6) || !trust) return unavailable;
    states.add(trust);
  }
  return states.size === 1 ? {state:[...states][0], rrType} : unavailable;
}

export async function observeDnssec(hostname, signal, {family=4, execute=run}={}) {
  const rrType = family === 6 ? 'AAAA' : 'A';
  const unavailable = {state:'unavailable', rrType};
  if (!validName(hostname) || ![4,6].includes(family) || signal?.aborted) return unavailable;
  for (const binary of binaries) {
    const args = ['-q',hostname+'.','-t',rrType,'+trust','+nodnssec'];
    // Apple's bundled BIND 9.10 also knows the retired DLV trust path.
    if (process.platform === 'darwin' && binary === '/usr/bin/delv') args.push('+nodlv');
    try {
      const {stdout, stderr} = await execute(binary,args,{signal,timeout:3000,maxBuffer:32768,encoding:'utf8',
        env:{LANG:'C',LC_ALL:'C'},windowsHide:true});
      if (stderr?.trim()) return unavailable;
      return summarizeDelv(hostname,rrType,stdout);
    } catch (e) {
      if (e.code !== 'ENOENT') return unavailable;
    }
  }
  return unavailable;
}
