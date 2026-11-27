/* Only enumerated policy states and counts leave the collector. */
function fields(headers, name) {
  return [].concat(headers[name] ?? []).map(value => value.trim());
}

function enumHeader(headers, key, allowed) {
  const values = fields(headers, key);
  if (!values.length) return 'absent';
  if (values.length !== 1) return 'invalid';
  const token = values[0].split(';', 1)[0].trim();
  return allowed.includes(token) ? token : 'invalid';
}

function originType(headers) {
  const values = fields(headers, 'access-control-allow-origin');
  if (!values.length) return 'absent';
  if (values.length !== 1) return 'invalid';
  const value = values[0];
  if (value === '*') return 'any';
  if (value === 'null') return 'opaque';
  try {
    const url = new URL(value);
    if (['https:', 'http:'].includes(url.protocol) && url.origin === value) return 'specific';
  } catch { /* Invalid origin syntax grants no readable response. */ }
  return 'invalid';
}

function hasWildcard(values) {
  const tokens=values.flatMap(value=>value.split(',').map(token=>token.trim())).filter(Boolean);
  return tokens.includes('*') && tokens.every(token=>/^[!#$%&'*+.^_`|~a-zA-Z0-9-]+$/.test(token));
}

function corsPolicy(headers) {
  const credentials=fields(headers,'access-control-allow-credentials');
  const methods=fields(headers,'access-control-allow-methods');
  const names=fields(headers,'access-control-allow-headers');
  return {
    corsOrigin:originType(headers),
    preflight:{declared:methods.length+names.length>0,wide:hasWildcard(methods) || hasWildcard(names)},
    credentials:!credentials.length ? 'absent' : credentials.length===1 && credentials[0]==='true' ? 'enabled' : 'invalid'
  };
}

// Keep a resource's old wire shape when the response carried no CORS declarations.
export function declaredCorsHeaders(headers={}) {
  const summary=corsPolicy(headers);
  return summary.corsOrigin!=='absent' || summary.preflight.declared || summary.credentials!=='absent'
    ? {corsHeaders:summary} : {};
}

function cookies(headers, now) {
  const result = { count:0, overYear:0, invalidExpiry:0, domain:0, rootPath:0, rootPathReview:0, prefixed:0,
    prefixInvalid:0, partitioned:0, partitionedInsecure:0, sameSiteNone:0, noneInsecure:0, oversized:0 };
  for (const field of fields(headers, 'set-cookie')) {
    const [pair, ...attributes] = field.split(';');
    const equals = pair.indexOf('=');
    if (equals <= 0) continue;
    const name = pair.slice(0, equals).trim();
    const value = pair.slice(equals + 1).trim();
    const attrs = new Map();
    for (const attribute of attributes) {
      const pos = attribute.indexOf('=');
      const key = (pos < 0 ? attribute : attribute.slice(0, pos)).trim().toLowerCase();
      if (key) attrs.set(key, pos < 0 ? '' : attribute.slice(pos+1).trim());
    }
    result.count++;
    const age = attrs.get('max-age');
    const expires = attrs.get('expires');
    const validAge = age !== undefined && /^-?\d+$/.test(age);
    const validExpires = expires !== undefined && Number.isFinite(Date.parse(expires));
    if (validAge ? Number(age) > 31536000 : validExpires && Date.parse(expires) - now.getTime() > 31536000000) result.overYear++;
    if (!validAge && !validExpires && (age !== undefined || expires !== undefined)) result.invalidExpiry++;
    if (attrs.get('domain')) result.domain++;
    if (attrs.get('path') === '/') result.rootPath++;
    const secure = attrs.has('secure');
    const hostPrefix = name.toLowerCase().startsWith('__host-');
    if (!hostPrefix && attrs.get('path') === '/') result.rootPathReview++;
    if (hostPrefix || name.toLowerCase().startsWith('__secure-')) {
      result.prefixed++;
      if (!secure || (hostPrefix && (attrs.has('domain') || attrs.get('path') !== '/'))) result.prefixInvalid++;
    }
    if (attrs.has('partitioned')) {
      result.partitioned++;
      if (!secure) result.partitionedInsecure++;
    }
    if (attrs.get('samesite')?.toLowerCase() === 'none') {
      result.sameSiteNone++;
      if (!secure) result.noneInsecure++;
    }
    // Node decodes HTTP/1 header octets as Latin-1. Count original wire bytes.
    if (Buffer.byteLength(name + value, 'latin1') > 4096) result.oversized++;
  }
  return result;
}

function policyDetails(headers, page) {
  const known = fields(headers, 'content-security-policy');
  const reports = fields(headers, 'content-security-policy-report-only');
  let trustedTypes = false;
  let reportUri = false;
  let fallbackOnly = false;
  let reportGroup = false;
  const reportingGroups = new Set();
  for (const line of fields(headers,'reporting-endpoints')) {
    for (const match of line.matchAll(/(?:^|,)\s*([a-z*][a-z0-9_.*-]*)\s*=\s*"([^"\\]*)"\s*(?=,|$)/g)) {
      try { if (new URL(match[2],page).protocol==='https:') reportingGroups.add(match[1]); } catch {}
    }
  }
  function secureEndpoint(token) {
    try { return new URL(token,page).protocol==='https:'; } catch { return false; }
  }
  function inspect(lines, enforced) {
    for (const policy of lines.flatMap(line => line.split(','))) {
      const seen = new Set();
      let hasUri=false, hasGroup=false, groupResolved=false;
      for (const entry of policy.split(';')) {
        const [name, ...values] = entry.trim().split(/\s+/);
        const key = name.toLowerCase();
        if (seen.has(key)) continue;
        seen.add(key);
        if (enforced && key==='require-trusted-types-for' && values.includes("'script'")) trustedTypes=true;
        if (key==='report-uri' && values.some(secureEndpoint)) hasUri=true;
        if (key==='report-to') {
          hasGroup=true;
          groupResolved=values.length===1 && reportingGroups.has(values[0]);
        }
      }
      if (groupResolved) reportGroup=true;
      if (hasUri && !hasGroup) reportUri=true;
      if (hasUri && hasGroup && !groupResolved) fallbackOnly=true;
    }
  }
  inspect(known,true);
  inspect(reports,false);
  return {trustedTypes,reportGroup,reportUri,fallbackOnly};
}

function permissions(headers) {
  const values = fields(headers,'permissions-policy');
  if (!values.length) return 'absent';
  const sensitive = new Set(['camera','microphone','geolocation','usb','payment','display-capture']);
  // Confirm explicit denials. Other expressions require a use-case review.
  const sensitiveRules = new Map();
  for (const field of values) {
    for (const setting of field.split(',')) {
      const match = /^\s*([a-z-]+)\s*=\s*(.*?)\s*$/.exec(setting);
      if (match && sensitive.has(match[1])) sensitiveRules.set(match[1], /^\(\s*\)$/.test(match[2]));
    }
  }
  return [...sensitiveRules.values()].some(Boolean) ? 'restricted' : 'unconfirmed';
}

export function extraHeaderSnapshot(page, raw, now) {
  const h = raw.headers;
  const vary = fields(h,'vary').flatMap(v=>v.toLowerCase().split(',').map(s=>s.trim()));
  return {headerFacts:{
    permissions:permissions(h),
    coop:enumHeader(h,'cross-origin-opener-policy',['same-origin','same-origin-allow-popups','unsafe-none','noopener-allow-popups']),
    coep:enumHeader(h,'cross-origin-embedder-policy',['require-corp','credentialless','unsafe-none']),
    corp:enumHeader(h,'cross-origin-resource-policy',['same-origin','same-site','cross-origin']),
    legacyCrossDomain:enumHeader(h,'x-permitted-cross-domain-policies',['none','master-only','by-content-type','all','by-ftp-filename']),
    ...corsPolicy(h),
    varyOrigin:vary.includes('origin') || vary.includes('*'),
    noStore:fields(h,'cache-control').some(value=>value.toLowerCase().split(',').some(v=>v.trim()==='no-store')),
    policy:policyDetails(h,page),
    cookies:cookies(h,now)
  }};
}
