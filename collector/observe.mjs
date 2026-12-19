import { Resolver } from 'node:dns/promises';
import https from 'node:https';
import { readPublicGuidance } from './public35.mjs';
import { publicErrorHeaders } from './policy-auto.mjs';
import { observeDnssec } from './dnssec35.mjs';
import { httpEntryHead, readSecurityPolicy, readManifest } from './public-observations.mjs';
import { createGunzip, createBrotliDecompress, createInflate } from 'node:zlib';
import { Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { summarizeHtml, summarizeOAuthRedirect } from './page127.mjs';
import { observeDns, summarizeOpsHeaders } from './dns127.mjs';
import { observeCatalog } from '../security/catalog.mjs';
import { extraHeaderSnapshot } from './headers127.mjs';
import { isIP } from 'node:net';
import { isPublicAddress } from './public-address.mjs';
import { inspectDeclaredAssets } from './assets30.mjs';
import { observeStylesheet } from './stylesheet25.mjs';
export {isPublicAddress};

export class ObservationError extends Error {
  constructor(code, message, status = 422) {
    super(message);
    this.code = code;
    this.status = status;
  }
}

const invalidUrl = () => new ObservationError('INVALID_URL', 'クエリや認証情報を含まない、標準ポートの公開サイトURLを入力してください。', 400);
const unavailableHost = () => new ObservationError('UNAVAILABLE_HOST', 'このホストは公開サイトとして確認できませんでした。');
const timedOut = () => new ObservationError('TIMEOUT', 'サイトから時間内に応答がありませんでした。時間をおいて再度お試しください。', 504);

export function parsePageUrl(input) {
  if (typeof input !== 'string' || input.length > 2048) throw invalidUrl();
  const value = input.trim();
  if (!/^https:\/\//i.test(value) || /[\s\x00-\x1f\x7f\\?#]/u.test(value)) throw invalidUrl();
  const authority = value.slice(8).split('/')[0];
  if (/[@%]/.test(authority)) throw invalidUrl();
  let page;
  try { page = new URL(value); } catch { throw invalidUrl(); }
  const host = page.hostname;
  if (page.protocol !== 'https:' || page.port || page.username || page.password ||
      isIP(host) || !host.includes('.') || host.length > 253 ||
      !host.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) {
    throw invalidUrl();
  }
  if (/(?:^|\.)(?:localhost|local|internal|lan|home|corp|arpa|test|example|invalid|onion|alt)$/.test(host)) throw unavailableHost();
  return page;
}

async function resolveHost(host, signal) {
  const resolver = new Resolver({ timeout: 2400, tries: 2 });
  const cancel = () => resolver.cancel();
  signal.throwIfAborted();
  signal.addEventListener('abort', cancel, { once: true });
  try {
    // The final dot disables search-domain expansion in resolver configurations.
    const fqdn = host + '.';
    const answers = await Promise.allSettled([resolver.resolve4(fqdn), resolver.resolve6(fqdn)]);
    signal.throwIfAborted();
    const addresses = [];
    for (const answer of answers) {
      if (answer.status === 'fulfilled') addresses.push(...answer.value);
      else if (!['ENOTFOUND', 'ENODATA'].includes(answer.reason?.code)) throw unavailableHost();
    }
    return addresses;
  } finally {
    signal.removeEventListener('abort', cancel);
  }
}

const maxBodyBytes = 1024 * 1024;
// Stop on both wire and decoded byte limits; retain structural facts only.
async function pageFacts(response, page, signal, callbacks) {
  const headers=response.headersDistinct;
  const contentType=headers['content-type']?.[0] || '';
  const encoding=(headers['content-encoding']?.join(',') || 'identity').trim().toLowerCase();
  const rawLength=headers['content-length']?.[0];
  const contentLength=encoding==='identity' && /^\d+$/.test(rawLength) ? Number(rawLength) : null;
  const options={url:page.href,contentType,contentLength,contentEncoding:'identity',truncated:false,...callbacks};
  const decompress={gzip:createGunzip,br:createBrotliDecompress,deflate:createInflate};
  if (response.statusCode<200 || response.statusCode>=300 || !/^(text\/html|application\/xhtml\+xml)(?:\s*;|$)/i.test(contentType) ||
      (encoding!=='identity' && !Object.hasOwn(decompress,encoding))) {
    return summarizeHtml(null,{...options,contentEncoding:encoding});
  }
  const chunks=[];
  let wire=0;
  let size=0;
  let overDecoded=false;
  let readIssue;
  const wireLimit = new Transform({ transform(chunk,_enc,callback) {
    wire+=chunk.length;
    callback(wire>maxBodyBytes ? Error('wire limit') : null,chunk);
  }});
  const stages=[response,wireLimit];
  if (encoding!=='identity') stages.push(decompress[encoding]());
  try {
    await pipeline(...stages,async function consume(source) {
      for await (const chunk of source) {
        if (size+chunk.length>maxBodyBytes) {
          overDecoded=true; chunks.push(chunk.subarray(0,maxBodyBytes-size)); size=maxBodyBytes;
          throw Error('decoded limit');
        }
        chunks.push(chunk); size+=chunk.length;
      }
    },{signal});
  } catch {
    options.truncated=true;
    if (encoding==='identity' && wire>maxBodyBytes) overDecoded=true;
    if (!overDecoded && wire<=maxBodyBytes) readIssue='unavailable';
  }
  const facts=summarizeHtml(Buffer.concat(chunks,size),options);
  if (readIssue) facts.reason=readIssue;
  if (overDecoded) facts.overSize=true;
  return facts;
}

export function singleGet(page, address, signal, get = https.get) {
  return new Promise((resolve, reject) => {
    let stapled=false;
    const request = get({
      hostname: address, port: 443, family: isIP(address), servername: page.hostname,
      method: 'GET', path: page.pathname, headers: {
        Host: page.hostname, Accept: 'text/html, application/xhtml+xml', 'Accept-Encoding': 'identity',
        'User-Agent': 'SiteCheck/2.0', Connection: 'close',
      },
      signal, rejectUnauthorized: true, requestOCSP:true, agent: false, maxHeaderSize: 32 * 1024,
    }, async response => {
      try {
        const socket = response.socket;
        const cert=socket.getPeerCertificate();
        const expiration = Date.parse(cert?.valid_to);
        const cipher=socket.getCipher?.();
        const tls={authorized:socket.authorized===true, validTo:Number.isFinite(expiration)?new Date(expiration).toISOString():null,
          protocol:socket.getProtocol(),cipher:cipher?.standardName || cipher?.name || null,ocspStapled:stapled,ocspAdvertised:cert ? Object.keys(cert.infoAccess || {}).some(key=>/^OCSP - URI$/i.test(key)) : null};
        let links=[],manifestPath=null,sources=[],cssPath=null;
        const html=await pageFacts(response,page,signal,{onPublicLinks:paths=>{links=paths;},onManifest:path=>{manifestPath=path;},onScriptSources:refs=>{sources=refs;},onStylesheet:path=>{cssPath=path;}});
        resolve({statusCode:response.statusCode,headers:response.headersDistinct,tls,html,links,manifestPath,sources,cssPath});
      } catch (err) { reject(err); }
      finally { response.destroy(); }
    });
    request.once('socket',socket=>socket.once('OCSPResponse',bytes=>{stapled=Boolean(bytes?.length);}));
    request.maxHeadersCount = 0;
    request.on('error', reject);
  });
}

const cspKeywords = new Set(["'none'", "'self'", "'unsafe-inline'", "'unsafe-eval'",
  "'unsafe-hashes'", "'strict-dynamic'", "'wasm-unsafe-eval'", "'unsafe-allow-redirects'",
  "'report-sample'", "'inline-speculation-rules'", "'trusted-types-eval'", "'script'"]);
const cspSchemes = new Set(['http:', 'https:', 'ws:', 'wss:', 'data:', 'blob:', 'filesystem:', 'mediastream:', 'ftp:']);
const sourceDirectives = new Set(['default-src', 'script-src', 'script-src-elem', 'script-src-attr',
  'style-src', 'style-src-elem', 'style-src-attr', 'object-src', 'base-uri', 'frame-ancestors',
  'form-action', 'media-src', 'frame-src', 'img-src', 'connect-src', 'font-src', 'child-src',
  'worker-src', 'manifest-src', 'prefetch-src']);

function sourceType(token) {
  const lower = token.toLowerCase();
  if (token === '*' || cspKeywords.has(lower) || cspSchemes.has(lower)) return lower;
  if (/^'nonce-[a-z0-9+/_-]+={0,2}'$/i.test(token)) return "'nonce-YQ=='";
  const hash = /^'(sha256|sha384|sha512)-[a-z0-9+/_-]+={0,2}'$/i.exec(token);
  if (hash) return "'" + hash[1].toLowerCase() + '-' + Buffer.alloc(Number(hash[1].slice(3)) / 8).toString('base64') + "'";
  // Keep the shape of valid host sources while omitting host, port number, and path details.
  const host = /^(?:(https?:\/\/|wss?:\/\/))?(\*\.|\*(?=:|\/|$))?([a-z0-9.-]*)(?::(\d+|\*))?(?:\/[^\s]*)?$/i.exec(token);
  if (host && (host[3] || host[2] === '*') && (!host[3] || host[3].split('.').every(label => /^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)$/i.test(label)))) {
    return (host[1]?.toLowerCase() || '') + (host[2] || '') + (host[3] ? 'example.org' : '') + (host[4] === '*' ? ':*' : '');
  }
  return '?';
}

function redactPolicy(value) {
  return value.split(',').map(policy => policy.split(';').map(part => {
    const [rawName, ...tokens] = part.trim().split(/\s+/);
    const name = rawName.toLowerCase();
    if (!name) return '';
    if (sourceDirectives.has(name)) return [name, ...tokens.map(sourceType)].join(' ');
    if (['upgrade-insecure-requests', 'block-all-mixed-content', 'report-uri', 'report-to',
      'require-trusted-types-for', 'trusted-types', 'sandbox'].includes(name)) {
      return tokens.length ? name + ' [specified]' : name;
    }
    return 'other-directive';
  }).filter(Boolean).join('; ')).join(', ');
}

function redactCookie(value) {
  const [pair, ...attrs] = value.split(';');
  const name = pair.split('=')[0].trim();
  const prefix = name.startsWith('__Host-') ? '__Host-' : name.startsWith('__Secure-') ? '__Secure-' : '';
  const sanitized = [prefix + 'cookie='];
  for (const attr of attrs) {
    const equal = attr.indexOf('=');
    const key = (equal < 0 ? attr : attr.slice(0, equal)).trim().toLowerCase();
    const val = equal < 0 ? '' : attr.slice(equal + 1).trim();
    if (key === 'secure') sanitized.push('Secure');
    if (key === 'httponly') sanitized.push('HttpOnly');
    if (key === 'partitioned') sanitized.push('Partitioned');
    if (key === 'samesite') {
      const known = { strict: 'Strict', lax: 'Lax', none: 'None' };
      sanitized.push('SameSite=' + (Object.hasOwn(known, val.toLowerCase()) ? known[val.toLowerCase()] : 'invalid'));
    }
    if (key === 'domain' && val) sanitized.push('Domain=present');
    if (key === 'path') sanitized.push('Path=' + (val === '/' ? '/' : 'other'));
  }
  return sanitized.join('; ');
}

function redactHsts(value) {
  // Treat a malformed field as a whole. Quoted extension values may contain semicolons.
  const directive = /([!#$%&'*+.^_`|~\w-]+)(?:[\t ]*=[\t ]*([!#$%&'*+.^_`|~\w-]+|"(?:\\[\t\x20-\x7e\x80-\xff]|[\t\x20\x21\x23-\x5b\x5d-\x7e\x80-\xff])*"))?[\t ]*(?:;|$)/y;
  const seen = new Set();
  const retained = [];
  let offset = 0;
  while (offset < value.length) {
    if (/[;\t ]/.test(value[offset])) { offset++; continue; }
    directive.lastIndex = offset;
    const match = directive.exec(value);
    if (!match) return 'max-age=invalid';
    offset = directive.lastIndex;
    const key = match[1].toLowerCase();
    if (seen.has(key)) return 'max-age=invalid';
    seen.add(key);
    const val = match[2]?.replace(/^"(.*)"$/, '$1').replace(/\\(.)/g, '$1');
    if (key === 'max-age') {
      if (!val || !/^\d+$/.test(val)) return 'max-age=invalid';
      retained.push('max-age=' + val);
    } else if (key === 'includesubdomains') {
      if (val !== undefined) return 'max-age=invalid';
      retained.push(key);
    } else if (key === 'preload' && val === undefined) retained.push(key);
  }
  return retained.join('; ');
}

const recognizedReferrers = new Set(['no-referrer', 'no-referrer-when-downgrade', 'origin',
  'origin-when-cross-origin', 'same-origin', 'strict-origin', 'strict-origin-when-cross-origin', 'unsafe-url']);
const headerTransforms = {
  'strict-transport-security': redactHsts,
  'content-security-policy': redactPolicy,
  'content-security-policy-report-only': redactPolicy,
  'x-content-type-options': value => value.split(',').map(v => v.trim().toLowerCase() === 'nosniff' ? 'nosniff' : 'invalid').join(', '),
  'x-frame-options': value => value.split(',').map(v => /^(DENY|SAMEORIGIN)$/i.test(v.trim()) ? v.trim().toUpperCase() : 'invalid').join(', '),
  'referrer-policy': value => value.split(',').map(v => v.trim().toLowerCase()).map(v => recognizedReferrers.has(v) ? v : 'invalid').join(', '),
  'set-cookie': redactCookie,
};
export function summarizeResponse(page, raw, now) {
  const status = raw.statusCode;
  if (!raw.tls?.authorized) throw new ObservationError('TLS_ERROR', '証明書の信頼性を確認できませんでした。HTTPS設定をご確認ください。');
  if (status >= 300 && status < 400) {
    throw new ObservationError('REDIRECT', 'ページが転送を返しました。ブラウザで転送後のHTTPSページを開き、そのURLを入力してください。');
  }
  if (!Number.isInteger(status) || status < 200 || status >= 300) {
    throw new ObservationError('HTTP_STATUS', 'サイトが正常な応答を返しませんでした。公開ページのURLをご確認ください。');
  }
  const types = raw.headers['content-type'] || [];
  const type = types.length === 1 ? types[0].split(';')[0].trim().toLowerCase() : '';
  if ([204, 205].includes(status) || !['text/html', 'application/xhtml+xml'].includes(type)) {
    throw new ObservationError('NOT_HTML', 'このURLはHTMLページを返しませんでした。公開ページのURLをご確認ください。');
  }
  const headers = { 'content-type': type };
  for (const [name, transform] of Object.entries(headerTransforms)) {
    if (raw.headers[name]) headers[name] = raw.headers[name].map(transform);
  }
  return { url:page.href, statusCode:status, headers, tls:raw.tls, checkedAt:now.toISOString(),
    html:raw.html ?? null,opsHeaders:summarizeOpsHeaders(raw.headers), ...extraHeaderSnapshot(page,raw,now) };
}

function publicError(error,signal) {
  if (error instanceof ObservationError) return error;
  if (signal.aborted || error?.code==='ABORT_ERR' || ['AbortError','TimeoutError'].includes(error?.name)) return timedOut();
  if (/CERT|TLS|SSL|ISSUER|SELF_SIGNED|VERIFY_LEAF|SIGNATURE/i.test(error?.code || '')) {
    return new ObservationError('TLS_ERROR','証明書またはTLS接続を検証できませんでした。HTTPS設定をご確認ください。');
  }
  return new ObservationError('FETCH_ERROR','サイトに接続できませんでした。公開状況をご確認ください。',502);
}

function sameSiteRedirect(page,raw) {
  if (![301,302,303,307,308].includes(raw.statusCode)) return null;
  const values=raw.headers.location || [];
  if (values.length!==1) return null;
  try {
    const next=parsePageUrl(new URL(values[0],page).href);
    if (next.hostname.replace(/^www\./,'')!==page.hostname.replace(/^www\./,'')) return null;
    const conventional=/^\/(?:[a-z]{2}(?:-[a-z]{2})?\/)?(?:(?:index(?:\.html?)?|home|top)\/?)?$/i;
    const samePath=next.pathname.replace(/\/$/,'')===page.pathname.replace(/\/$/,'');
    return samePath || conventional.test(next.pathname) ? next : null;
  } catch { return null; }
}

export async function observe(input, {
  catalog, resolve=resolveHost, request=singleGet, mailDns=observeDns, head=httpEntryHead,
  entryDnssec=process.env.SITE_CHECK_DNSSEC_RESOLVER==='cloudflare',
  policy=readSecurityPolicy, manifest=readManifest, guidance=readPublicGuidance, dnssec=observeDnssec, assets=inspectDeclaredAssets, stylesheet=observeStylesheet, scope='full', timeout=18000, now=()=>new Date(),
}={}) {
  // For a supplied HTTP URL, first examine the page over HTTPS. HTTP is used only for HEAD /.
  const value=typeof input==='string' ? input.trim() : input;
  const fromHttp=typeof value==='string' && /^http:\/\//i.test(value);
  let secureInput=value;
  if (fromHttp) {
    const authority=value.slice(7).split('/')[0];
    if (authority.includes(':') && !/^[^:]+:80$/.test(authority)) throw invalidUrl();
    secureInput=value.replace(/^http:\/\/([^/]+)/i,(_match,host)=>'https://'+host.replace(/:80$/,''));
  }
  const page=parsePageUrl(secureInput);
  const requestedUrl=fromHttp ? page.href.replace(/^https:/,'http:') : page.href;
  const signal=AbortSignal.timeout(timeout);
  const budget=ms=>AbortSignal.any([signal,AbortSignal.timeout(ms)]);
  async function resolveAddress(host,lookupSignal=signal) {
    parsePageUrl('https://'+host+'/');
    let addresses;
    try {addresses=await resolve(host,lookupSignal);}
    catch(error) {throw publicError(error,lookupSignal);}
    if (!addresses.length || !addresses.every(isPublicAddress)) throw unavailableHost();
    return addresses.find(a=>isIP(a)===4) || addresses[0];
  }
  let current=page;
  const inputAddress=await resolveAddress(page.hostname);
  let address=inputAddress;
  let raw, snapshot, failure, oauthRedirect;
  let redirectDowngrade=false;
  const visited=new Set();
  try {
    for (let hop=0;hop<=2;hop++) {
      visited.add(current.href);
      raw=await request(current,address,budget(8500));
      if ([301,302,303,307,308].includes(raw.statusCode) && raw.headers.location?.length===1) {
        try { redirectDowngrade=new URL(raw.headers.location[0],current).protocol==='http:'; } catch { /* No valid redirect. */ }
      }
      const declaredAuth=summarizeOAuthRedirect(current,raw);
      oauthRedirect=hop===0 ? declaredAuth : null;
      const next=scope==='entry' || declaredAuth ? null : sameSiteRedirect(current,raw);
      if (!next || visited.has(next.href) || hop===2) break;
      if (next.hostname!==current.hostname) address=await resolveAddress(next.hostname);
      current=next;
      raw=undefined;
    }
    snapshot=summarizeResponse(current,raw,now());
  } catch(error) {
    if (error instanceof ObservationError && error.code==='UNAVAILABLE_HOST') throw error;
    failure=publicError(error,signal);
    snapshot={url:current.href,checkedAt:now().toISOString(),headers:{},tls:raw?.tls || {},statusCode:raw?.statusCode ?? null,
      ...(oauthRedirect?{oauthRedirect}:{}),pageFailure:{code:failure.code,message:failure.message}};
  }

  if (catalog) snapshot.extensions=observeCatalog(catalog,failure?null:raw.headers);
  const aux=budget(4200);
  const cssResponse=!failure && raw?.cssPath
    ? stylesheet(current,address,aux,raw.cssPath).catch(()=>null) : null;
  const manifestPath=!failure && raw?.manifestPath;
  const hasManifest=typeof manifestPath==='string' && /^\/(?:[a-z][a-z-]{0,24}\/)?(?:[a-z][a-z0-9-]{0,48}\.webmanifest|manifest\.json)$/i.test(manifestPath);
  const manifestResponse=hasManifest ? manifest(new URL(manifestPath,current),address,aux).catch(()=>({state:'unavailable'})) : null;
  const signedAddress=scope!=='entry' || entryDnssec
    ? dnssec(current.hostname,aux,{family:isIP(address)}).catch(()=>({state:'unavailable'})) : null;
  if (scope==='entry') {
    const [stylesheetResponse,manifestFacts,dnssecFacts]=await Promise.all([cssResponse,manifestResponse,signedAddress]);
    return {...snapshot,...(manifestFacts?{manifest:manifestFacts}:{}),...(dnssecFacts?{dnssec:dnssecFacts}:{}),...(stylesheetResponse?{stylesheetResponse}:{}),scope:'entry',requestedUrl,
      redirectDowngrade,redirectHops:0,pages:[],coveragePages:{requested:0,observed:0}};
  }
  // All requests reuse a public address verified for the final hostname. Additional page links
  // originate from conventional navigation. Their responses never trigger further navigation.
  const candidates=[...new Set(!failure ? raw?.links || [] : [])].filter(path=>
    typeof path==='string' && (path==='/' || /^\/[a-z][a-z0-9./_-]{0,100}$/i.test(path)) &&
    !path.includes('..') && path!==current.pathname).slice(0,4);
  function assetInput(summary,response) {
    // Source URLs and original policy hosts stay inside the collector.
    return {url:summary.url,html:summary.html,headers:{'content-security-policy':response.headers?.['content-security-policy'] || []},sources:response.sources || []};
  }
  const linkedPages=Promise.all(candidates.map(async path=>{
    const target=new URL(path,current);
    try {
      const result=await request(target,address,aux);
      if (result.tls?.authorized===true && result.statusCode>=400 && result.statusCode<=599) {
        return {error:{state:'observed',status:result.statusCode,errorHeaders:publicErrorHeaders(result.headers)}};
      }
      const child=summarizeResponse(target,result,now());
      return {summary:{...child,isHomepage:target.pathname==='/'},document:assetInput(child,result)};
    } catch {return null;}
  }));
  const successful=linkedPages.then(rows=>rows.filter(row=>row?.summary));
  const loadPages=successful.then(rows=>rows.map(row=>row.summary));
  const scriptFacts=failure ? null : successful.then(rows=>assets(
    [assetInput(snapshot,raw),...rows.map(row=>row.document)],
    {address,resolveAddress,signal:budget(3500)}
  )).catch(()=>null);
  const [dns,httpEntry,securityTxt,manifestFacts,pages,publicGuidance,dnssecFacts,checkedScripts]=await Promise.all([
    mailDns(current.hostname,aux).catch(()=>null),
    head(page,inputAddress,aux).catch(()=>({state:'unavailable'})),
    failure ? null : policy(current,address,aux,now()).catch(()=>null),
    manifestResponse,
    loadPages,
    failure ? null : guidance(current,address,aux,loadPages).catch(()=>null),
    signedAddress,
    scriptFacts,
  ]);
  if (Array.isArray(checkedScripts) && checkedScripts.length===pages.length+1) {
    [snapshot,...pages].forEach((summary,i)=>{summary.scriptAssets=checkedScripts[i];});
  }
  const linkedPageErrors=(await linkedPages).filter(row=>row?.error).map(row=>row.error);
  const stylesheetResponse=await cssResponse;
  return {...snapshot,...(stylesheetResponse?{stylesheetResponse}:{}),requestedUrl,redirectDowngrade,dns,dnssec:dnssecFacts,publicGuidance,httpEntry,securityTxt,manifest:manifestFacts,pages,linkedPageErrors,
    redirectHops:visited.size-1,coveragePages:{requested:candidates.length,observed:pages.length}};
}
