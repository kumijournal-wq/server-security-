import { isIP } from 'node:net';
import { readPublicFile } from './public-observations.mjs';
import { isPublicAddress } from './public-address.mjs';
import { summarizeDeclaredScript } from './page127.mjs';

const maxFiles = 2;
const maxDeclarations = 8;
const jsMime = /^(?:text|application)\/(?:java|ecma)script(?:\s*;\s*charset\s*=\s*(?:utf-8|"utf-8"))?\s*$/i;
// A root-level filename or a file under conventional static asset directories.
const assetPath = /^\/(?:(?:assets|static|js|scripts|dist|build|vendor|lib|_next)\/(?:[a-z0-9_-]+\/){0,5})?[a-z0-9_-]+(?:\.[a-z0-9_-]+)*\.m?js$/i;

function policyAllows(origin, pageOrigin, values) {
  let explicit = false;
  for (const value of values) {
    if (typeof value !== 'string') return false;
    for (const policy of value.split(',')) {
      const directives = new Map();
      for (const part of policy.split(';')) {
        const [name,...tokens] = part.trim().split(/\s+/);
        const key = name.toLowerCase();
        if (key && !directives.has(key)) directives.set(key,tokens);
      }
      const sandbox = directives.get('sandbox');
      if (sandbox && !sandbox.some(s=>s.toLowerCase()==='allow-scripts')) return false;
      const sources = directives.get('script-src-elem') ?? directives.get('script-src') ?? directives.get('default-src');
      if (!sources) continue;
      const names = sources.map(s=>s.toLowerCase());
      if (names.includes("'strict-dynamic'")) return false;
      if (names.includes(origin)) explicit = true;
      else if (origin !== pageOrigin || !names.includes("'self'")) return false;
    }
  }
  return origin === pageOrigin || explicit;
}

function assetUrl(source, page, document) {
  const {src,base,type} = source || {};
  if (!['script','module'].includes(type) || typeof src!=='string' || !src || src.length>512 ||
      typeof base!=='string' || /[^\x21-\x7e]|[%?#@\\]/.test(src) ||
      src.startsWith('//') || /(?:^|\/)\.\.(?:\/|$)/.test(src) || /\/\.\//.test(src)) return null;
  if (src.includes(':') && !/^https:\/\/[^/]+\//i.test(src)) return null;
  try {
    // A different document base can rewrite relative references. Only accept the
    // observed document's own origin as the base for our supplemental request.
    const baseUrl = new URL(base);
    if (baseUrl.origin!==page.origin || baseUrl.username || baseUrl.password) return null;
    const url = new URL(src,baseUrl);
    if (url.protocol!=='https:' || url.port || url.username || url.password || url.search || url.hash ||
        isIP(url.hostname) || !url.hostname.includes('.') || !assetPath.test(url.pathname)) return null;
    if (!url.hostname.split('.').every(label=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label))) return null;
    // Uninspected meta CSP may impose an additional restriction.
    if (document.html?.metaCsp) return null;
    const policies = [].concat(document.headers?.['content-security-policy'] ?? []);
    return policyAllows(url.origin,page.origin,policies) ? url : null;
  } catch { return null; }
}

function scriptResponse(raw, url, sourceType) {
  if (!raw || raw.status!==200 || raw.truncated!==false || !Buffer.isBuffer(raw.bytes) ||
      raw.bytes.length>65536 || !jsMime.test(raw.contentType || '') ||
      !raw.headers || (raw.url && raw.url!==url.href)) return null;
  const contentTypes=[].concat(raw.headers['content-type'] ?? []);
  if (contentTypes.length!==1 || !jsMime.test(contentTypes[0])) return null;
  const contentEncoding=[].concat(raw.headers['content-encoding'] ?? []);
  if (contentEncoding.some(value=>typeof value!=='string' || value.trim().toLowerCase()!=='identity')) return null;
  const syntax=summarizeDeclaredScript(raw.bytes,sourceType);
  const mapHeader = ['sourcemap','x-sourcemap'].some(name=>
    [].concat(raw.headers[name] ?? []).some(value=>typeof value==='string' && value.trim()!==''));
  return {
    parsed:syntax.parsed===true && typeof syntax.sourceMapComment==='boolean',
    inert:syntax.inert===true,
    mapSignal:mapHeader || syntax.sourceMapComment===true,
  };
}

// Source URLs, raw headers, file bytes and resolution results remain local.
// A URL shared by several declarations consumes one request from the run-wide limit.
// The same bytes can still be parsed differently for a classic script and a module.
export async function inspectDeclaredAssets(documents, {address,resolveAddress,signal,read=readPublicFile}) {
  if (!documents.length) return [];
  const files = new Map();
  const reads = new Map();
  const origin = new URL(documents[0].url).origin;
  const plans = documents.map(document=>{
    const page=new URL(document.url);
    const declared=document.html?.linkedScriptCount;
    const refs=[];
    const sources=Array.isArray(document.sources) ? document.sources : [];
    if (isPublicAddress(address) && page.origin===origin && document.html?.parsed===true && Number.isSafeInteger(declared) && declared>=0) {
      for (const source of sources.slice(0,Math.min(declared,maxDeclarations))) {
        const url=assetUrl(source,page,document);
        if (!url || (!files.has(url.href) && files.size>=maxFiles)) continue;
        files.set(url.href,url);
        refs.push({url,type:source.type});
      }
    }
    return {declared,refs,known:document.html?.parsed===true && Number.isSafeInteger(declared) &&
      declared>=0 && sources.length===declared};
  });

  await Promise.all([...files.values()].map(async url=>{
    try {
      signal?.throwIfAborted();
      const pin=url.origin===origin ? address : await resolveAddress(url.hostname,signal);
      if (!isPublicAddress(pin)) return;
      signal?.throwIfAborted();
      const raw=await read(url,pin,signal);
      signal?.throwIfAborted();
      reads.set(url.href,raw);
    } catch { /* This declaration remains unobserved. */ }
  }));
  const summaries=new Map();
  return plans.map(({declared,known,refs})=>{
    let inspected=0,inert=0,mapSignal=false;
    for (const {url,type} of refs) {
      const key=type+' '+url.href;
      if (!summaries.has(key)) summaries.set(key,scriptResponse(reads.get(url.href),url,type));
      const fact=summaries.get(key);
      if (fact?.mapSignal) mapSignal=true;
      if (!fact?.parsed) continue;
      inspected++;
      if (fact.inert) inert++;
    }
    const complete=known && inspected===declared;
    return {declared:Number.isSafeInteger(declared) ? declared : null,inspected,complete,allInert:complete && inert===declared,mapSignal};
  });
}
