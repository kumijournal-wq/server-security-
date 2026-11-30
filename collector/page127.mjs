import { realpathSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

import { stylesheetPath } from './stylesheet25.mjs';

const localRequire = createRequire(import.meta.url);
function loadParser(name) {
  try { return localRequire(name).parse; } catch {}
  const candidates = [
    process.env.SITE_CHECK_N8N_BIN,
    fileURLToPath(new URL('../../../n8n/node_modules/n8n/bin/n8n', import.meta.url)),
  ];
  for (const cli of candidates.filter(Boolean)) {
    try {
      const n8n = createRequire(realpathSync(cli));
      if (name === 'acorn') {
        try { return n8n('acorn').parse; } catch { /* The Docker image uses a pnpm layout. */ }
        const nodes = createRequire(n8n.resolve('n8n-nodes-base'));
        return nodes('acorn').parse;
      }
      const nodes = createRequire(n8n.resolve('n8n-nodes-base'));
      const cheerio = createRequire(nodes.resolve('cheerio'));
      return cheerio(name).parse;
    } catch {}
  }
  return null;
}
const parse = loadParser('parse5');
const parseJs = loadParser('acorn');
const limit = 1024 * 1024;
const htmlNS = 'http://www.w3.org/1999/xhtml';

function attrs(node) {
  return Object.fromEntries((node.attrs || []).filter(a => !a.namespace).map(a => [a.name, a.value]));
}

function declaredCharset(value) {
  return /(?:^|;)\s*charset\s*=\s*(?:"([^"]+)"|'([^']+)'|([^;\s]+))/i.exec(value)?.slice(1).find(Boolean);
}

function metaEncoding(a) {
  return a.charset?.trim() || (a['http-equiv']?.trim().toLowerCase() === 'content-type' && declaredCharset(a.content || '')) || '';
}

function prescan(bytes) {
  const tree = parse(bytes.subarray(0, 1024).toString('latin1'));
  const html = tree.childNodes.find(n => n.tagName === 'html');
  const head = html?.childNodes.find(n => n.tagName === 'head');
  return head?.childNodes.filter(n => n.tagName === 'meta').map(n => metaEncoding(attrs(n))).find(Boolean);
}

function integrity(value = '') {
  return value.trim().split(/\s+/).some(token => {
    const match = /^(sha256|sha384|sha512)-([a-z0-9+/]+={0,2})(?:\?[^\s]*)?$/i.exec(token);
    return match && match[1] === match[1].toLowerCase() &&
      Buffer.from(match[2], 'base64').length === Number(match[1].slice(3)) / 8;
  });
}
function explicitVersion(url) {
  // A version-looking path is an operational hint, not proof of immutable CDN content.
  return /(?:^|[\/@_.-])v?\d+\.\d+\.\d+(?=$|[\/._+-])/i.test(url.pathname) ||
    [...url.searchParams].some(([key, value]) => /^(?:v|ver|version)$/i.test(key) && /^v?\d+\.\d+\.\d+(?:[-+][\w.-]+)?$/i.test(value));
}
function safeUrl(raw, base) {
  if (!raw?.trim()) return null;
  try { return new URL(raw, base); } catch { return null; }
}
function tokens(value = '') { return value.toLowerCase().trim().split(/\s+/).filter(Boolean); }
function isHTTP(url) { return ['http:', 'https:'].includes(url?.protocol); }

// Classify only the declaration; never retain identifiers, challenge values or destinations.
function authorizationDeclaration(target) {
  if (!isHTTP(target)) return null;
  const params = target.searchParams;
  if (!params.has('response_type') || !params.has('client_id')) return null;
  const facts = {insecure:false,implicit:false,plain:false,codeS256:false};
  const emptyOrInvalidParameter = [...params].some(([key,value]) =>
    !key || !value.trim() || /[\x00-\x1f\x7f\ufffd]/.test(key+value));
  if (target.username || target.password || target.hash || new Set(params.keys()).size!==params.size || emptyOrInvalidParameter) return facts;
  const types = params.get('response_type').split(' ');
  if (new Set(types).size!==types.length || types.some(type=>!['code','token','id_token'].includes(type))) return facts;
  const method = params.get('code_challenge_method');
  const challenge = params.get('code_challenge');
  if (method && !challenge) return facts;
  facts.insecure = target.protocol!=='https:';
  facts.implicit = types.includes('token') || (types.includes('id_token') && !types.includes('code'));
  facts.plain = method === 'plain' || (!method && Boolean(challenge));
  facts.codeS256 = !facts.insecure && types.length === 1 && types[0] === 'code' && method === 'S256' &&
    /^[A-Za-z0-9_-]{43}$/.test(challenge || '');
  return facts;
}

export function summarizeOAuthRedirect(page, raw) {
  if (page?.protocol!=='https:' || raw?.tls?.authorized!==true || ![301,302,303,307,308].includes(raw.statusCode)) return null;
  const values = raw.headers?.location;
  if (!Array.isArray(values) || values.length !== 1) return null;
  const location = values[0];
  if (typeof location!=='string' || location.length>8192 || !/^https?:\/\/[^/?#]/i.test(location) ||
      /[\s\x00-\x1f\x7f\\#]|%(?![0-9a-f]{2})/i.test(location)) return null;
  const facts = authorizationDeclaration(safeUrl(location));
  if (!facts) return null;
  if (facts.insecure) return 'http-endpoint';
  if (facts.implicit) return 'front-channel-token';
  if (facts.plain) return 'plain-challenge';
  return facts.codeS256 ? 'code-s256' : 'unspecified';
}

// Optional transport callbacks see only explicitly linked, conventional public resources.
// A URL never becomes a network destination just because its name appears in this list.
const publicPage = /^\/(?:(?:en|ja|jp|fr|de|es|ko|zh)(?:-[a-z]{2})?\/)?(?:(?:about(?:-us)?|company|profile|corporate|contact(?:-us)?|access|news|topics|information|info|services?|products?|solutions?|business|support|help|faq|guide|privacy(?:-policy)?|terms(?:-of-service)?|legal|accessibility|overview|index)(?:\.html?)?\/?|)$/i;
const publicManifest = /^\/(?:(?:assets|static|public)\/)?(?:manifest\.json|(?:site|manifest|app)\.webmanifest)$/i;
function candidatePath(raw,base,url,pattern) {
  if (!raw || raw !== raw.trim() || /[\s\\?#%@]/.test(raw) || /(?:^|\/)\.{1,2}(?:\/|$)/.test(raw.replace(/^\.\//,''))) return null;
  const resolved=safeUrl(raw,base);
  if (!resolved || resolved.origin!==url.origin || resolved.protocol!=='https:' ||
      resolved.username || resolved.password || resolved.search || resolved.hash || !pattern.test(resolved.pathname)) return null;
  return resolved.pathname;
}

function standardScriptType(a) {
  const type=(a.type || '').trim().toLowerCase();
  return type==='module' ? 'module' : (!type || /^(?:text|application)\/(?:x-)?(?:java|ecma)script(?:1\.[0-5])?$/.test(type)) ? 'script' : null;
}

// Accept only complete programs made of literal data and literal console messages.
function inertProgram(ast) {
  function literal(node) {
    return node?.type==='Literal' && (node.value===null || ['string','number','boolean'].includes(typeof node.value)) && !node.regex && !node.bigint;
  }
  function data(node) {
    if (literal(node)) return true;
    if (node?.type==='ArrayExpression') return node.elements.every(data);
    if (node?.type!=='ObjectExpression') return false;
    return node.properties.every(p=>p.type==='Property' && p.kind==='init' && !p.method && !p.computed && !p.shorthand &&
      (p.key.type==='Identifier' || literal(p.key)) && data(p.value));
  }
  function simpleStatement(statement) {
    if (statement.type==='EmptyStatement') return true;
    if (statement.type==='VariableDeclaration' && statement.kind==='const') {
      return statement.declarations.every(d=>d.id.type==='Identifier' && d.id.name!=='console' && data(d.init));
    }
    if (statement.type!=='ExpressionStatement') return false;
    const expr=statement.expression;
    if (literal(expr)) return true;
    return expr.type==='CallExpression' && !expr.optional && expr.callee.type==='MemberExpression' &&
      !expr.callee.computed && !expr.callee.optional && expr.callee.object.type==='Identifier' &&
      expr.callee.object.name==='console' && expr.callee.property.name==='log' && expr.arguments.every(literal);
  }
  return ast.body.every(simpleStatement);
}

function parseScriptFacts(source,sourceType) {
  let sourceMapComment=false;
  const ast=parseJs(source,{ecmaVersion:'latest',sourceType,onComment(_block,comment) {
    if (/^\s*[#@]\s*sourceMappingURL\s*=\s*\S/.test(comment)) sourceMapComment=true;
  }});
  return {ast,sourceMapComment};
}

export function summarizeDeclaredScript(bytes,sourceType='script') {
  const unavailable={parsed:false,inert:false,sourceMapComment:null};
  if (!parseJs || !(bytes instanceof Uint8Array) || bytes.byteLength>65536 || !['script','module'].includes(sourceType)) return unavailable;
  try {
    const text=new TextDecoder('utf-8',{fatal:true}).decode(bytes);
    const {ast,sourceMapComment}=parseScriptFacts(text,sourceType);
    return {parsed:true,inert:inertProgram(ast),sourceMapComment};
  } catch { return unavailable; }
}

// Inspect a bounded inline syntax tree for ordinary platform API declarations.
// The aggregate stores only counts and booleans. No source, arguments or endpoints are retained.
function inlineFacts(text,sourceType,stats) {
  if (!parseJs || text.length>65536 || stats.length+text.length>131072 || stats.count>=32) {stats.complete=false;return;}
  stats.count++; stats.length+=text.length;
  try {
    const {ast,sourceMapComment}=parseScriptFacts(text,sourceType);
    if (sourceMapComment) stats.map=true;
    if (!inertProgram(ast)) stats.inert=false;
    const nodes=[ast];
    let messages=0,wildcardMessages=0,uncertainWindow=false;
    function bindsWindow(pattern) {
      if (!pattern) return false;
      if (pattern.type==='Identifier') return pattern.name==='window';
      if (pattern.type==='AssignmentPattern' || pattern.type==='RestElement') return bindsWindow(pattern.left || pattern.argument);
      if (pattern.type==='ArrayPattern') return pattern.elements.some(bindsWindow);
      if (pattern.type==='ObjectPattern') return pattern.properties.some(p=>bindsWindow(p.value || p.argument));
      return false;
    }
    const name=(n,k)=>n?.type==='Identifier' && n.name===k;
    const member=(n,k)=>n?.type==='MemberExpression' && ((!n.computed && name(n.property,k)) ||
      (n.computed && n.property?.type==='Literal' && n.property.value===k));
    while(nodes.length) {
      const n=nodes.pop();
      if (n.type==='WithStatement' || bindsWindow(n.id) || bindsWindow(n.param) ||
          bindsWindow(n.local) || n.params?.some(bindsWindow)) uncertainWindow=true;
      if(n.type==='CallExpression') {
        // Only classify calls spelled as window-to-window messages. Worker and MessagePort
        // postMessage calls have different arguments and must not be classified here.
        if (member(n.callee,'postMessage')) {
          const receiver=n.callee.object;
          const windowReference=name(receiver,'window') ||
            (['parent','top','opener'].some(key=>member(receiver,key)) && name(receiver.object,'window'));
          if (windowReference) {
            messages++;
            const target=n.arguments[1];
            const options=target?.type==='ObjectExpression' && target.properties;
            const literal=options?.length===1 && options[0].type==='Property' && !options[0].computed &&
              (name(options[0].key,'targetOrigin') || options[0].key.value==='targetOrigin') ? options[0].value : target;
            if (literal?.type==='Literal' && literal.value==='*') wildcardMessages++;
          }
        }
        if(member(n.callee,'log') && name(n.callee.object,'console')) stats.log=true;
        if(member(n.callee,'register') && member(n.callee.object,'serviceWorker') &&
            name(n.callee.object.object,'navigator')) stats.sw++;
      }
      if(n.type==='NewExpression' && (name(n.callee,'WebSocket') ||
          (member(n.callee,'WebSocket') && ['window','globalThis','self'].some(k=>name(n.callee.object,k))))) {
        const operand=n.arguments[0];
        const literal=operand?.type==='Literal' && typeof operand.value==='string' ? operand.value : null;
        const u=literal && safeUrl(literal); // Only classify explicit absolute schemes.
        if(u?.protocol==='ws:') stats.ws++;
        else if(u?.protocol==='wss:') stats.wss++;
        else stats.wsDynamic++;
      }
      for(const v of Object.values(n)) {
        if(Array.isArray(v)) {for(const child of v) if(child?.type) nodes.push(child);}
        else if(v?.type) nodes.push(v);
      }
    }
    if (!uncertainWindow) {stats.messages+=messages; stats.wildcardMessages+=wildcardMessages;}
  } catch {stats.complete=false;}
}

function treeFacts(tree, url, {onPublicLinks,onManifest,onScriptSources,onStylesheet}) {
  const stack = [{node: tree, inHead:false, form:null, disabledFieldset:false, inheritedPasteBlock:false, hiddenOrInert:false}];
  const elements = [], firstId = new Map();
  let baseElement, baseTarget;
  let closedDocument=true;
  while (stack.length) {
    const {node,inHead,form,disabledFieldset,inheritedPasteBlock,hiddenOrInert} = stack.pop();
    const standard = node.namespaceURI === htmlNS;
    const tag = standard ? node.tagName : '';
    const head = inHead || tag === 'head';
    const a = attrs(node);
    const pasteBlock=inheritedPasteBlock || (standard &&
      /^\s*(?:return\s+false|event\.preventDefault\(\s*\))\s*;?\s*$/.test(a.onpaste || ''));
    // Foreign markup, shadow templates and embedded documents may execute code
    // that the ordinary HTML script-element scan does not cover.
    if (node.tagName && !standard) closedDocument=false;
    const notInteractive=hiddenOrInert || 'hidden' in a || 'inert' in a || (tag==='dialog' && !('open' in a));
    const el = {tag,a,node,head,form,disabledFieldset,pasteBlock,notInteractive};
    if (tag) {
      if (elements.length >= 20000) return null;
      elements.push(el);
      if (a.id && !firstId.has(a.id)) firstId.set(a.id, el);
      if (tag === 'base' && 'href' in a && !baseElement) baseElement = el;
      if (tag === 'base' && 'target' in a && baseTarget === undefined) baseTarget = a.target;
    }
    const disablesChildren=tag==='fieldset' && 'disabled' in a;
    const firstLegend=disablesChildren && node.childNodes.find(n=>n.tagName==='legend' && n.namespaceURI===htmlNS);
    for (let i=(node.childNodes?.length || 0)-1; i>=0; i--) {
      const child=node.childNodes[i];
      stack.push({node:child,inHead:head,form:tag === 'form' ? el : form,
        disabledFieldset:disabledFieldset || (disablesChildren && child!==firstLegend),inheritedPasteBlock:pasteBlock,hiddenOrInert:notInteractive});
    }
  }
  const baseHref = safeUrl(baseElement?.a.href,url);
  const base = baseHref && !['data:', 'javascript:'].includes(baseHref.protocol) ? baseHref : url;
  const facts = {
    generatorMeta:false,metaCsp:false,metaUtf8:false,hasTitle:false,validLang:false,
    resources:0,insecureResources:0,ambiguousResources:0,legacy:0,scriptExternal:0,scriptWithIntegrity:0,
    scriptOrigins:0,styleExternal:0,styleWithIntegrity:0,blankLinks:0,explicitNoOpener:0,explicitOpener:0,
    inlineEvents:0,externalFrames:0,sandboxedFrames:0,manifestLinks:0,canonical:0,httpsCanonical:0,
    forms:0,submitTargets:0,nonHttpsTargets:0,passwordSignals:0,passwordInputs:0,passwordHints:0,
    shortPasswords:0,passwordTargets:0,nonPostPasswords:0,untrustedPasswordTargets:0,
    externalAssets:0,versionedAssets:0,unknownAssetUrls:0,
    postForms:0,postFormsWithCsrfField:0,sensitiveTargets:0,sensitiveGets:0,
    blockedPasswordPaste:0,passwordPasteHandlers:0,manifestDeclarations:0,manifestHttps:0,
    oauthLinks:0,oauthImplicit:0,oauthCodePkce:0,oauthWeakChallenge:0,oauthInsecureEndpoint:0,
    hasNavigationMarkup:false,
    sessionParameterLinks:0,sessionUrlReferences:0,sessionUrlUnknown:0,linkedScriptCount:0,
    readonlyPasswords:0,ancestorOrFieldPasteBlocks:0,hiddenOrInertPasswords:0,disabledPasswords:0,
  };
  const origins = new Set(), passwordForms = new Set(), overrides = new Map();
  const declaredCsrfForms=new Set(), sensitiveForms=new Set(), links=new Set();
  const scriptSources=[];
  const scripts={count:0,length:0,complete:true,inert:true,map:false,log:false,ws:0,wss:0,wsDynamic:0,sw:0,messages:0,wildcardMessages:0};
  let manifestPath=null, cssPath=null;
  const csrfNames=new Set(['csrfmiddlewaretoken','authenticity_token','__requestverificationtoken','_csrf','csrf_token','_csrf_token']);
  const sessionKey=/^(?:jsessionid|phpsessid|aspsessionid|sessionid|session_id)$/i;
  function owner(el) {
    if ('form' in el.a) { const named=firstId.get(el.a.form); return named?.tag === 'form' ? named : null; }
    return el.form;
  }
  function inspectResource(raw) {
    if (!raw?.trim()) return;
    facts.resources++;
    const resolved = safeUrl(raw,base);
    if (!resolved) facts.ambiguousResources++;
    if (resolved?.protocol === 'http:') facts.insecureResources++;
  }

  function inspectSrcset(value) {
    if (!value?.trim()) return;
    const space = /[\t\n\f\r ]/;
    let pos = 0;
    while (pos < value.length) {
      while (pos < value.length && (space.test(value[pos]) || value[pos] === ',')) pos++;
      const start = pos;
      while (pos < value.length && !space.test(value[pos])) pos++;
      let candidate = value.slice(start,pos);
      if (!candidate) break;
      // WHATWG collects non-space characters first, so a comma inside a data URL stays in the URL.
      if (candidate.endsWith(',')) {
        candidate = candidate.replace(/,+$/, '');
      } else {
        const afterUrl = pos;
        while (pos < value.length && value[pos] !== ',') pos++;
        const descriptor = value.slice(afterUrl,pos).trim();
        if (descriptor && !/^(?:[1-9]\d*w|(?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?x)$/.test(descriptor)) {
          facts.ambiguousResources++;
          continue;
        }
      }
      inspectResource(candidate);
    }
  }

  for (const el of elements) {
    const {tag,a,head,node} = el;
    const rel = tokens(a.rel);
    // Include opaque and non-HTTP targets. A form can navigate without an action
    // and noscript can expose links when the browser parses it with scripts off.
    if (tag==='form' || tag==='noscript' || 'href' in a || 'formaction' in a) facts.hasNavigationMarkup=true;
    if (['iframe','frame','frameset','fencedframe','object','embed','applet','portal','template'].includes(tag) ||
        tag==='link' && rel.some(r=>['import','modulepreload','serviceworker'].includes(r)) ||
        tag==='meta' && a['http-equiv']?.trim().toLowerCase()==='refresh' ||
        a.id==='console' || a.name==='console' ||
        node.attrs.some(attr=>/^on/i.test(attr.name) ||
          ['href','src','action','formaction','data'].includes(attr.name) &&
          /^(?:javascript|data|blob):/i.test(attr.value.replace(/[\t\n\r]/g,'').replace(/^[\x00-\x20]+/,'')))) closedDocument=false;
    if (tag === 'meta' && head) {
      if (a.name?.trim().toLowerCase() === 'generator' && a.content?.trim()) facts.generatorMeta = true;
      if (/^(utf-8|utf8)$/i.test(metaEncoding(a))) facts.metaUtf8 = true;
      if (a['http-equiv']?.trim().toLowerCase() === 'content-security-policy' &&
        /(?:^|;)\s*(?:default|script|style|img|object|connect|font|worker|frame|media)-src(?:\s+|\s*(?:;|$))/i.test(a.content || '')) facts.metaCsp = true;
    }
    if (tag === 'title' && head && node.childNodes.some(n => n.value?.trim())) facts.hasTitle = true;
    if (tag === 'html' && a.lang?.trim()) {
      try { facts.validLang = Intl.getCanonicalLocales(a.lang.trim()).length === 1; } catch {}
    }
    if (tag === 'link' && head && rel.includes('canonical')) {
      facts.canonical++;
      if (safeUrl(a.href,base)?.protocol === 'https:') facts.httpsCanonical++;
    }
    if (tag === 'link' && rel.includes('manifest') && 'href' in a) {
      facts.manifestDeclarations++;
      const target=safeUrl(a.href,base);
      if(isHTTP(target)) facts.manifestLinks++;
      if(target?.protocol==='https:') facts.manifestHttps++;
      if(facts.manifestDeclarations===1) manifestPath=candidatePath(a.href,base,url,publicManifest);
    }
    if (!cssPath && tag==='link' && rel.includes('stylesheet') && !rel.includes('alternate') && !('disabled' in a) &&
        (!a.type || a.type.toLowerCase()==='text/css') && a.crossorigin?.toLowerCase()!=='use-credentials') {
      cssPath=candidatePath(a.href,base,url,stylesheetPath);
    }
    if (tag==='a' && 'href' in a && !('download' in a) && !rel.some(token=>['nofollow','external','sponsored','ugc'].includes(token)) && links.size<6) {
      const path=candidatePath(a.href,base,url,publicPage);
      if(path && path.replace(/\/$/,'')!==url.pathname.replace(/\/$/,'')) links.add(path);
    }
    const refs=tag==='a' || tag==='area' ? [a.href] : tag==='form' ? [a.action] : ['button','input'].includes(tag) ? [a.formaction] : [];
    for(const raw of refs) {
      const target=safeUrl(raw,base);
      if (!target && raw?.trim()) facts.sessionUrlUnknown++;
      if(!isHTTP(target)) continue;
      facts.sessionUrlReferences++;
      if([...target.searchParams.keys()].some(k=>sessionKey.test(k)) || /;jsessionid=/i.test(target.pathname)) facts.sessionParameterLinks++;
      if (tag==='a' || tag==='area') {
        const declaration=authorizationDeclaration(target);
        if (declaration) facts.oauthLinks++;
        if (declaration?.implicit) facts.oauthImplicit++;
        if (declaration?.insecure) facts.oauthInsecureEndpoint++;
        if (declaration?.plain) facts.oauthWeakChallenge++;
        if (declaration?.codeS256) facts.oauthCodePkce++;
      }
    }
    if (tag==='script') {
      const scriptType=standardScriptType(a);
      if (!scriptType || 'language' in a || 'for' in a || 'event' in a ||
          ('charset' in a && !/^(?:utf-8|utf8)$/i.test(a.charset.trim()))) closedDocument=false;
      if (scriptType && 'src' in a) {
        if (!a.src.trim()) closedDocument=false;
        else {
          facts.linkedScriptCount++;
          if (scriptSources.length<8) scriptSources.push({src:a.src,base:base.href,type:scriptType});
        }
      } else if (scriptType) {
        inlineFacts(node.childNodes.map(n=>n.value || '').join(''),scriptType,scripts);
      }
    }
    if (tag === 'object' || tag === 'embed' || tag === 'applet') {
      if (tag === 'applet' || 'classid' in a || /(?:shockwave-flash|silverlight|java-applet|java-vm)/i.test(a.type || '') ||
          /\.(?:swf|xap|class)(?:[?#]|$)/i.test(a.data || a.src || '')) facts.legacy++;
    }
    if (Object.keys(a).some(k => /^on[a-z]+$/.test(k))) facts.inlineEvents++;
    if (['a','area'].includes(tag) && 'href' in a && (a.target ?? baseTarget ?? '').toLowerCase() === '_blank') {
      facts.blankLinks++;
      if (rel.includes('noopener') || rel.includes('noreferrer')) facts.explicitNoOpener++;
      else if (rel.includes('opener')) facts.explicitOpener++;
    }
    if (['img','source','audio','video','track','script','embed','input'].includes(tag) ||
        tag === 'iframe' && !('srcdoc' in a)) inspectResource(a.src);
    if (tag === 'video') inspectResource(a.poster);
    if (tag === 'object') inspectResource(a.data);
    if (tag === 'link' && rel.some(r => ['stylesheet','icon','preload','modulepreload','manifest'].includes(r))) inspectResource(a.href);
    if (tag === 'img' || tag === 'source') inspectSrcset(a.srcset);
    if (tag === 'script' || tag === 'link' && rel.includes('stylesheet')) {
      const raw = tag === 'script' ? a.src : a.href;
      const asset = safeUrl(raw,base);
      if (raw?.trim() && !asset) facts.unknownAssetUrls++;
      if (isHTTP(asset) && asset.origin !== url.origin) {
        facts.externalAssets++;
        if (explicitVersion(asset)) facts.versionedAssets++;
        if (tag === 'script') {
          origins.add(asset.origin); facts.scriptExternal++;
          if (integrity(a.integrity)) facts.scriptWithIntegrity++;
        } else {
          facts.styleExternal++;
          if (integrity(a.integrity)) facts.styleWithIntegrity++;
        }
      }
    }
    if (tag === 'iframe' && !('srcdoc' in a)) {
      const frame = safeUrl(a.src,base);
      if (isHTTP(frame) && frame.origin !== url.origin) {
        facts.externalFrames++;
        if ('sandbox' in a) facts.sandboxedFrames++;
      }
    }
    if (tag === 'form') facts.forms++;
    if (tag==='input' && (a.type || '').toLowerCase()==='password' && ('disabled' in a || el.disabledFieldset)) facts.disabledPasswords++;
    if (!['input','button'].includes(tag) || 'disabled' in a || el.disabledFieldset) continue;
    const type = (a.type || '').toLowerCase();
    const form = owner(el);
    if (tag === 'input') {
      const hints = tokens(a.autocomplete);
      const hint = hints.includes('current-password') || hints.includes('new-password');
      if (hint || type === 'password') facts.passwordSignals++;
      if (form && a.name && (type==='password' || hint || hints.some(h=>['one-time-code','cc-number','cc-csc'].includes(h)))) sensitiveForms.add(form);
      if (form && type==='hidden' && csrfNames.has((a.name || '').toLowerCase())) declaredCsrfForms.add(form);
      if (type === 'password') {
        facts.passwordInputs++;
        if (el.notInteractive) facts.hiddenOrInertPasswords++;
        if ('readonly' in a) facts.readonlyPasswords++;
        if (el.pasteBlock) facts.ancestorOrFieldPasteBlocks++;
        if ('onpaste' in a) {
          facts.passwordPasteHandlers++;
          if (/^\s*(?:return\s+false|event\.preventDefault\(\s*\))\s*;?\s*$/.test(a.onpaste)) facts.blockedPasswordPaste++;
        }
        if (form) passwordForms.add(form);
        if (hint) facts.passwordHints++;
        const length = /^\s*\+?(\d+)/.exec(a.maxlength || '');
        if (length && Number(length[1]) < 64) facts.shortPasswords++;
      }
    }
    const submit = tag === 'button' ? !['button','reset'].includes(type) : ['submit','image'].includes(type);
    if (form && submit && ('formaction' in a || 'formmethod' in a)) {
      if (!overrides.has(form)) overrides.set(form,[]);
      overrides.get(form).push(a);
    }
  }
  facts.scriptOrigins = origins.size;
  for (const form of elements.filter(el => el.tag === 'form')) {
    let hasPost=false;
    for (const button of [{},...(overrides.get(form) || [])]) {
      const method = (button.formmethod ?? form.a.method ?? 'get').toLowerCase();
      if (method === 'dialog') continue;
      if (method === 'post') hasPost=true;
      if (sensitiveForms.has(form)) { facts.sensitiveTargets++; if(method!=='post') facts.sensitiveGets++; }
      const action = button.formaction ?? form.a.action;
      const dest = action?.trim() ? safeUrl(action,base) : url;
      facts.submitTargets++;
      if (dest?.protocol !== 'https:') facts.nonHttpsTargets++;
      if (passwordForms.has(form)) {
        facts.passwordTargets++;
        if (method !== 'post') facts.nonPostPasswords++;
        if (dest?.protocol !== 'https:' || dest.origin !== url.origin) facts.untrustedPasswordTargets++;
      }
    }
    if (hasPost) {
      facts.postForms++;
      if(declaredCsrfForms.has(form)) facts.postFormsWithCsrfField++;
    }
  }
  Object.assign(facts,{
    closedDocumentScripts:closedDocument && scripts.complete && scripts.inert,inlineScriptCount:scripts.count,
    inlineScriptCoverage:scripts.complete,sourceMapComment:scripts.map || (scripts.complete ? false : null),
    inlineConsoleLog:scripts.log || (scripts.complete ? false : null),wsInsecure:scripts.ws,wsSecure:scripts.wss,
    wsUnresolved:scripts.wsDynamic,serviceWorkerCalls:scripts.sw,
    windowMessageCalls:scripts.messages,windowWildcardMessages:scripts.wildcardMessages,
  });
  if(onStylesheet && cssPath) onStylesheet(cssPath);
  if(onPublicLinks) onPublicLinks([...links]);
  if(onScriptSources) onScriptSources(scriptSources);
  if(onManifest && manifestPath) onManifest(manifestPath);
  return facts;
}

/** Retains counts and booleans only. Never executes markup or loads referenced resources. */
export function summarizeHtml(bytes, {url, contentType = '', truncated = false, contentLength = null, contentEncoding = 'identity',onPublicLinks,onManifest,onScriptSources,onStylesheet} = {}) {
  const body = Buffer.isBuffer(bytes) ? bytes : bytes instanceof Uint8Array ? Buffer.from(bytes) : null;
  const plain = !contentEncoding || String(contentEncoding).trim().toLowerCase() === 'identity';
  const reliableLength = contentLength !== null && contentLength !== '' && Number.isSafeInteger(Number(contentLength)) && Number(contentLength) >= 0;
  const charset = declaredCharset(contentType);
  const out = {parsed:false, reason:'unavailable', htmlType:/^\s*(?:text\/html|application\/xhtml\+xml)\s*(?:;|$)/i.test(contentType),
    httpCharset:!!charset, httpUtf8:/^(utf-8|utf8)$/i.test(charset || ''),
    byteCount:plain ? (body && !truncated ? body.length : reliableLength ? Number(contentLength) : null) : null};
  if (!plain) return {...out, reason:'compressed'};
  if (!body) return out;
  if (truncated || body.length > limit) return {...out,reason:'limit'};
  if (!/^\s*text\/html\s*(?:;|$)/i.test(contentType)) return {...out,reason:'format'};
  if (!parse) return {...out,reason:'parser'};
  try {
    const bom = body[0] === 0xef && body[1] === 0xbb && body[2] === 0xbf ? 'utf-8' :
      body[0] === 0xff && body[1] === 0xfe ? 'utf-16le' : body[0] === 0xfe && body[1] === 0xff ? 'utf-16be' : null;
    const encoding = bom || charset || prescan(body) || (!body.some(x => x > 127 || x === 27 || x === 0) && 'utf-8');
    if (!encoding) return {...out,reason:'encoding'};
    let markup;
    try { markup = new TextDecoder(encoding,{fatal:true}).decode(body); }
    catch { return {...out,reason:'encoding'}; }
    // Bound DOM construction even for a compact page made entirely of tiny tags.
    let delimiters = 0;
    for (let i = markup.indexOf('<'); i >= 0; i = markup.indexOf('<', i + 1)) {
      if (++delimiters > 10000) return {...out,reason:'limit'};
    }
    const facts = treeFacts(parse(markup),new URL(url),{onPublicLinks,onManifest,onScriptSources,onStylesheet});
    if (!facts) return {...out,reason:'limit'};
    if (facts.linkedScriptCount>0 && new TextDecoder(encoding).encoding!=='utf-8') facts.closedDocumentScripts=false;
    return {...out,...facts,parsed:true,reason:'ok',bomUtf8:bom === 'utf-8'};
  } catch { return {...out,reason:'parse'}; }
}
