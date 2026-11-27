import { Resolver } from 'node:dns/promises';
import { isIP } from 'node:net';

// Only aggregate DNS facts leave this module. Addresses, mailbox names, policy
// destinations, TXT contents, issuer names, and MX hostnames stay in the collector.
function spfSyntax(terms) {
  // A policy consisting of literal IP mechanisms and all needs no secondary lookup.
  let complex=false;
  for (const raw of terms) {
    if (/^[a-z][a-z0-9._-]*=/.test(raw)) { complex=true; continue; }
    const term=raw.replace(/^[?~+-]/,'');
    if (term==='all') continue;
    const address=/^ip([46]):([^/]+)(?:\/(\d+))?$/.exec(term);
    if (address) {
      if (isIP(address[2])!==Number(address[1]) || address[2].includes('%') ||
        (address[3] && (!/^(?:0|[1-9]\d*)$/.test(address[3]) || Number(address[3])>(address[1]==='4' ? 32 : 128)))) return 'invalid';
    } else if (/^(?:a|mx|ptr|include|exists)(?:$|[:/])/.test(term)) {
      complex=true;
    } else return 'invalid';
  }
  return complex ? 'complex' : 'simple';
}
function summarizeSpf(text) {
  const records = text.filter(s => /^v=spf1(?: |$)/i.test(s));
  const terms = records.length === 1 ? records[0].toLowerCase().split(/ +/).slice(1).filter(Boolean) : [];
  // "all" matches every remaining sender; later mechanisms cannot affect the result.
  const all = terms.find(s => /^[+?~-]?all$/.test(s));
  const redirect = terms.some(s => /^redirect=\S+$/.test(s));
  const endings = { '-all':'hardfail', '~all':'softfail', '?all':'neutral', '+all':'allow', all:'allow' };
  return {
    count: records.length,
    ...(records.length===1 ? {syntax:spfSyntax(terms)} : {}),
    ending: all ? endings[all] : redirect ? 'redirect' : 'unspecified',
    dnsTerms: terms.filter(s => /^[+?~-]?(?:include:|a(?:$|[:/])|mx(?:$|[:/])|exists:|ptr(?:$|:))|^redirect=/.test(s)).length,
  };
}

function policyRecord(text, version) {
  const dmarc = version === 'v=DMARC1';
  const matching = text.filter(s => {
    const first = s.split(';',1)[0].trimEnd();
    return dmarc ? /^[vV][ \t]*=[ \t]*DMARC1$/.test(first) : first === version;
  });
  const fields = new Map();
  let ambiguous = false;
  if (matching.length === 1) {
    for (const part of matching[0].split(';').slice(1)) {
      const equal = part.indexOf('=');
      if (equal < 1) continue;
      const name = part.slice(0,equal).trim();
      const key = dmarc ? name.toLowerCase() : name;
      if (fields.has(key)) ambiguous = true;
      fields.set(key,part.slice(equal+1).trim());
    }
  }
  return { count:matching.length, fields, ambiguous };
}

function reportUri(uri, allowHttps) {
  try {
    const target = new URL(uri);
    if (target.protocol === 'mailto:') return /^[^\s@]+@[^\s@]+$/.test(target.pathname);
    return allowHttps && target.protocol === 'https:' && !!target.hostname && !target.username && !target.password;
  } catch { return false; }
}

function summarizeDmarc(text) {
  const {count,fields,ambiguous} = policyRecord(text,'v=DMARC1');
  const p = fields.get('p')?.toLowerCase() ?? 'none';
  return {
    count,
    policy: count===1 && !ambiguous && ['none','quarantine','reject'].includes(p) ? p : null,
    testing: fields.get('t')?.toLowerCase() === 'y',
    partialLegacy: fields.has('pct') && /^(?:\d|[1-9]\d)$/.test(fields.get('pct')),
    report: !ambiguous && (fields.get('rua') ?? '').split(',').some(v => reportUri(v.trim().replace(/!\d+[kmgt]?$/i,''),false)),
  };
}

function summarizeSts(text) {
  const {count,fields,ambiguous} = policyRecord(text,'v=STSv1');
  return {count,versionId:!ambiguous && /^[a-zA-Z0-9]{1,32}$/.test(fields.get('id') ?? '')};
}

function summarizeRpt(text) {
  const {count,fields,ambiguous} = policyRecord(text,'v=TLSRPTv1');
  const destinations = (fields.get('rua') || '').split(',');
  return {count,report:!ambiguous && destinations.every(s => reportUri(s.trim(),true))};
}

function summarizeCaa(records) {
  return {
    count: records.length,
    issue: records.some(r => typeof r.issue === 'string'),
    wildcardOnly: records.some(r => typeof r.issuewild === 'string') && !records.some(r => typeof r.issue === 'string'),
  };
}

function summarizeMx(records) {
  return {nullMx: records.length === 1 && records[0].priority === 0 && ['', '.'].includes(records[0].exchange)};
}

export function summarizeOpsHeaders(headers) {
  const versions = ['server','x-powered-by'].flatMap(k => [].concat(headers?.[k] ?? []));
  const allow=[].concat(headers?.allow ?? []).flatMap(line=>line.split(',')).map(s=>s.trim());
  const mapHeader=['sourcemap','x-sourcemap'].some(k=>[].concat(headers?.[k] ?? []).some(v=>v.trim()));
  const allowReadOnly=allow.includes('GET') && allow.filter(Boolean).every(m=>['GET','HEAD','OPTIONS'].includes(m));
  return {mapHeader,allowReadOnly,allowDeclared:allow.some(Boolean),allowExtended:allow.some(m=>['TRACE','CONNECT'].includes(m.toUpperCase())),versionShown:versions.some(s => /(?:[a-z][a-z0-9_.-]*\/\d+\b|\b\d+\.\d+(?:\.\d+)*\b)/i.test(s))};
}

export async function observeDns(hostname, signal, {resolver = new Resolver({timeout:1300,tries:1}), timeout=2400}={}) {
  // Caller validated and resolved this exact public hostname before collecting.
  // A trailing dot keeps local resolver search suffixes out of the query.
  const host = hostname + '.';
  const names = ['spf','dmarc','caa','mx','sts','rpt'];
  const result = Object.fromEntries(names.map(k => [k,{state:'unavailable'}]));
  if (signal?.aborted) return result;
  const timer = AbortSignal.timeout(timeout);
  const deadline = signal ? AbortSignal.any([signal,timer]) : timer;
  let finishTimeout;
  const onTimeout = new Promise(resolve => { finishTimeout = resolve; });
  function cancel() { resolver.cancel(); finishTimeout(); }
  deadline.addEventListener('abort',cancel,{once:true});
  async function query(key, read, format) {
    try {
      const answers = await read();
      if (!deadline.aborted) result[key] = {state:'ok',...format(answers)};
    } catch (err) {
      if (!deadline.aborted && ['ENODATA','ENOTFOUND'].includes(err.code)) result[key] = {state:'ok',...format([])};
    }
  }
  const txt = (key,name,format) => query(key,() => resolver.resolveTxt(name),answers => format(answers.map(parts => parts.join(''))));
  try {
    await Promise.race([onTimeout, Promise.all([
      txt('spf',host,summarizeSpf), txt('dmarc','_dmarc.'+host,summarizeDmarc),
      query('caa',() => resolver.resolveCaa(host),summarizeCaa), query('mx',() => resolver.resolveMx(host),summarizeMx),
      txt('sts','_mta-sts.'+host,summarizeSts), txt('rpt','_smtp._tls.'+host,summarizeRpt),
    ])]);
  } finally { deadline.removeEventListener('abort',cancel); }
  return result;
}
