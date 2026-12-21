import { realpathSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { readPublicFile } from './public-observations.mjs';
import { publicErrorHeaders } from './policy-auto.mjs';

export function xmlParser() {
  const local=createRequire(import.meta.url);
  try { return local('saxes').SaxesParser; } catch {}
  const candidates=[process.env.SITE_CHECK_N8N_BIN,fileURLToPath(new URL('../../../n8n/node_modules/n8n/bin/n8n',import.meta.url))];
  for (const cli of candidates.filter(Boolean)) {
    try {
      const n8n=createRequire(realpathSync(cli));
      const nodes=createRequire(n8n.resolve('n8n-nodes-base'));
      return createRequire(nodes.resolve('jsdom'))('saxes').SaxesParser;
    } catch {}
  }
  return null;
}
const Parser=xmlParser();
const sitemapNamespace='http://www.sitemaps.org/schemas/sitemap/0.9';

function documentText(response, mime) {
  const {status,bytes,contentType,headers,truncated}=response || {};
  if (!Number.isInteger(status)) return {state:'unavailable'};
  const result={status};
  if (status>=400 && headers) result.errorHeaders=publicErrorHeaders(headers);
  if ([404,410].includes(status)) return {...result,state:'missing'};
  if (status!==200 || truncated || !bytes || bytes.length>65536) return {...result,state:'unavailable'};
  const charset=(contentType || '').split(';').slice(1).map(param=>param.trim()).filter(param=>/^charset\s*=/i.test(param));
  if (!mime.test(contentType || '') || charset.some(param=>!/^charset\s*=\s*(?:utf-8|"utf-8")$/i.test(param))) return {...result,state:'format'};
  try { return {...result,text:new TextDecoder('utf-8',{fatal:true}).decode(bytes)}; }
  catch { return {...result,state:'format'}; }
}

export function summarizeRobots(response,page) {
  const doc=documentText(response,/^text\/plain(?:\s*;|$)/i);
  if (doc.state) return doc;
  let rules=0, detailed=0, groups=0, malformed=false, canonicalMap=false;
  const expectedMap=new URL('/sitemap.xml',page).href;
  for (const raw of doc.text.split(/\r\n|\n|\r/)) {
    const line=raw.split('#',1)[0].trim();
    if (!line) continue;
    const pos=line.indexOf(':');
    if (pos<1) { malformed=true; continue; }
    const name=line.slice(0,pos).trim().toLowerCase(), value=line.slice(pos+1).trim();
    if (name==='user-agent') {
      if (!/^(?:\*|[A-Za-z_-]+)$/.test(value)) malformed=true;
      else groups++;
    } else if (name==='sitemap') {
      if (value===expectedMap) canonicalMap=true;
    } else if (name==='allow' || name==='disallow') {
      if (!groups || (value && !value.startsWith('/'))) malformed=true;
      rules++;
      if (value && !['/','/*','/$','/*$'].includes(value)) detailed++;
    } else if (!/^[a-z][a-z\d_-]*$/i.test(name)) malformed=true;
  }
  return {state:'read',status:doc.status,groups,rules,detailed,malformed,canonicalMap};
}

export function summarizeSitemap(response,page,children=[]) {
  const doc=documentText(response,/^(?:text|application)\/xml(?:\s*;|$)/i);
  if (doc.state) return doc;
  if (!Parser) return {state:'unavailable',status:doc.status};
  const observed=new Set([page.href,...children.filter(p=>p && p.statusCode>=200 && p.statusCode<300).map(p=>p.url)]);
  let entries=0, publicMatches=0, invalid=0, root='', currentLoc='', locCount=0, inLoc=false;
  const stack=[];
  const unsupported=()=>{throw Error('unsupported sitemap');};
  try {
    const parser=new Parser({xmlns:true});
    parser.on('doctype',unsupported);
    parser.on('error',unsupported);
    parser.on('xmldecl',decl=>{if (decl.encoding && !/^utf-8$/i.test(decl.encoding)) unsupported();});
    parser.on('opentag',tag=>{
      stack.push(tag.uri===sitemapNamespace ? tag.local : '');
      if (stack.length===1) {
        root=stack[0];
        if (!['urlset','sitemapindex'].includes(root)) unsupported();
      } else if (root==='urlset') {
        if (stack.length===2) {
          if (stack[1]!=='url') unsupported();
          locCount=0;
        }
        if (stack.length===3 && stack[2]==='loc') {locCount++; currentLoc=''; inLoc=true;}
        if (inLoc && stack.length>3) unsupported();
      }
    });
    function collect(value) {if (inLoc) currentLoc+=value;}
    parser.on('text',collect);
    parser.on('cdata',collect);
    parser.on('closetag',()=>{
      if (root==='urlset' && stack.length===3 && inLoc) {
        inLoc=false;
        try {
          const raw=currentLoc.trim();
          if (!/^https?:\/\//i.test(raw) || raw.length>=2048 || /[\s\\]/.test(raw)) throw Error();
          const url=new URL(raw);
          if (url.username || url.password || url.hash) throw Error();
          if (url.origin===page.origin && observed.has(url.href)) publicMatches++;
        } catch { invalid++; }
        currentLoc='';
      } else if (root==='urlset' && stack.length===2) {
        if (locCount!==1) invalid++;
        entries++;
      }
      stack.pop();
    });
    parser.write(doc.text).close();
  } catch { return {state:'format',status:doc.status}; }
  if (root==='sitemapindex') return {state:'index',status:doc.status};
  return {state:'read',status:doc.status,entries,publicMatches,invalid};
}

// No paths from robots rules or XML entries become request destinations.
export async function readPublicGuidance(page,address,signal,observedChildren=[],read=readPublicFile) {
  const safeRead=async path=>{
    try { return await read(new URL(path,page),address,signal); }
    catch { return null; }
  };
  const robots=summarizeRobots(await safeRead('/robots.txt'),page);
  let sitemap={state:'unobserved'};
  if (robots.canonicalMap && !signal.aborted) {
    const response=await safeRead('/sitemap.xml');
    sitemap=summarizeSitemap(response,page,await observedChildren);
  }
  return {robots,sitemap};
}
