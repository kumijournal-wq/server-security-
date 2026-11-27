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

function checkedAddressAnswer(hostname,rrType,reply) {
  const type=rrType==='A'?1:28;
  const canon=name=>typeof name==='string'?name.replace(/\.$/,'').toLowerCase():'';
  const question=reply?.Question;
  if (reply?.Status!==0 || reply.AD!==true || reply.CD!==false || reply.TC!==false ||
      !Array.isArray(question) || question.length!==1 || question[0]?.type!==type ||
      canon(question[0].name)!==hostname.toLowerCase() || !Array.isArray(reply.Answer)) return false;
  let owner=hostname.toLowerCase();
  const seen=new Set();
  // The authenticated Answer section can contain a CNAME chain. Follow only
  // links already in that answer; unrelated records do not establish a result.
  while (seen.size<16 && !seen.has(owner)) {
    seen.add(owner);
    const records=reply.Answer.filter(r=>canon(r?.name)===owner);
    const aliases=records.filter(r=>r.type===5);
    const addresses=records.filter(r=>r.type===type);
    if (addresses.length) return aliases.length===0 && addresses.every(r=>typeof r.data==='string' && isIP(r.data)===(type===1?4:6));
    if (aliases.length!==1 || !validName(canon(aliases[0].data))) return false;
    owner=canon(aliases[0].data);
  }
  return false;
}

async function cloudflareDnssec(hostname,rrType,signal,request) {
  const unavailable={state:'unavailable',rrType};
  const query=new URL('https://cloudflare-dns.com/dns-query');
  query.search=new URLSearchParams({name:hostname+'.',type:rrType,do:'1',cd:'0'});
  const timeout=AbortSignal.timeout(2500);
  try {
    const response=await request(query,{headers:{Accept:'application/dns-json'},redirect:'error',credentials:'omit',
      signal:signal?AbortSignal.any([signal,timeout]):timeout});
    if (response.status!==200 || !/^application\/dns-json(?:;|$)/i.test(response.headers.get('content-type') || '') ||
        !response.body || Number(response.headers.get('content-length'))>65536) {
      await response.body?.cancel();
      return unavailable;
    }
    let size=0;
    const chunks=[];
    for await (const chunk of response.body) {
      size+=chunk.length;
      if (size>65536) return unavailable;
      chunks.push(chunk);
    }
    const reply=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks,size)));
    return checkedAddressAnswer(hostname,rrType,reply)?{state:'validated',rrType,validator:'cloudflare-doh'}:unavailable;
  } catch {return unavailable;}
}

export async function observeDnssec(hostname, signal, {family=4, execute=run, resolver=process.env.SITE_CHECK_DNSSEC_RESOLVER, request=fetch}={}) {
  const rrType = family === 6 ? 'AAAA' : 'A';
  const unavailable = {state:'unavailable', rrType};
  if (!validName(hostname) || ![4,6].includes(family) || signal?.aborted) return unavailable;
  if (resolver==='cloudflare') return cloudflareDnssec(hostname,rrType,signal,request);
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
