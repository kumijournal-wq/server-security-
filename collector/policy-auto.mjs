const textLimit = 64 * 1024;

export function publicErrorHeaders(headers) {
  if (!headers) return undefined;
  const values = name => [].concat(headers[name] ?? []);
  return {
    debugHeader:['x-debug-token-link','x-debug-token'].some(key=>values(key).some(s=>s.trim())),
    html:values('content-type').some(x=>/^\s*(text\/html|application\/xhtml\+xml)(?:\s*;|$)/i.test(x)),
    hsts:values('strict-transport-security').some(x=>/(?:^|;)\s*max-age\s*=\s*"?[1-9]\d*"?\s*(?:;|$)/i.test(x)),
    csp:values('content-security-policy').some(x=>x.trim().length>0),
    nosniff:values('x-content-type-options').some(x=>x.trim().toLowerCase()==='nosniff'),
    versionShown:[...values('server'),...values('x-powered-by')].some(x=>/(?:[a-z][a-z0-9_.-]*\/\d+\b|\b\d+\.\d+(?:\.\d+)*\b)/i.test(x)),
  };
}

function absoluteUri(value) {
  if (!/^[A-Za-z][A-Za-z0-9+.-]*:[^\s]+$/.test(value) || /[^\x21-\x7e]|[<>"{}|\\^`]|%(?![\da-f]{2})/i.test(value)) return false;
  try {
    const uri = new URL(value);
    if (uri.protocol==='http:') return false;
    if (uri.protocol==='https:') return /^https:\/\//i.test(value) && !!uri.hostname;
    if (uri.protocol==='mailto:') return /^[^@\s]+@[^@\s]+$/.test(decodeURIComponent(uri.pathname));
    if (uri.protocol==='tel:') return /[0-9]/.test(uri.pathname);
    return true;
  } catch { return false; }
}

// Strictly distinguish malformed dates from valid dates unsupported by Date (leap seconds).
function expiry(value, checkedAt) {
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:Z|[+-](\d{2}):(\d{2}))$/i.exec(value);
  if (!m) return 'invalid';
  const [year,month,day,hour,minute,second] = m.slice(1,7).map(Number);
  const leap = year%4===0 && (year%100!==0 || year%400===0);
  const days = [31,leap?29:28,31,30,31,30,31,31,30,31,30,31];
  if (month<1 || month>12 || day<1 || day>days[month-1] || hour>23 || minute>59 ||
      second>60 || Number(m[7])>23 || Number(m[8])>59) return 'invalid';
  if (second===60) return 'unknown';
  const stamp=Date.parse(value), reference=new Date(checkedAt).getTime();
  return !Number.isFinite(stamp) || !Number.isFinite(reference) ? 'unknown' : stamp>reference ? 'current' : 'expired';
}

function signedBody(lines) {
  if (lines[0]!=='-----BEGIN PGP SIGNED MESSAGE-----') return lines;
  const start=lines.findIndex(line=>!line.length);
  const end=lines.indexOf('-----BEGIN PGP SIGNATURE-----',start+1);
  const tail=lines.indexOf('-----END PGP SIGNATURE-----',end+1);
  if (start<1 || end<=start || tail<=end || lines.slice(tail+1).some(line=>line.trim())) return null;
  // Parse only cleartext between the armor sections. No signature trust is inferred.
  return lines.slice(start+1,end).map(line=>line.replace(/^- /,''));
}

/** Observes a single known HTTPS policy file. Returns counts and enums only. */
export function summarizeSecurityTxt(response, checkedAt) {
  const {status, contentType, bytes, truncated, url, headers}=response ?? {};
  if (!Number.isInteger(status)) return {state:'unavailable'};
  if (status<200 || status>=300) {
    const state = [404,410].includes(status) ? 'missing' : status>=300 && status<400 ? 'redirect' : 'unavailable';
    const errorHeaders=status>=400 ? publicErrorHeaders(headers) : undefined;
    return {state,status,...(errorHeaders ? {errorHeaders} : {})};
  }
  if (status!==200) return {state:'unavailable',status};
  if (typeof contentType!=='string' || contentType.split(';')[0].trim().toLowerCase()!=='text/plain') return {state:'mime',status};
  if (truncated || bytes?.length>textLimit) return {state:'limit',status};
  if (!(bytes instanceof Uint8Array)) return {state:'unavailable',status};
  const charset = /(?:^|;)\s*charset\s*=\s*(?:"([^"]*)"|([^;\s]+))/i.exec(contentType);
  if (charset && (charset[1] ?? charset[2]).toLowerCase()!=='utf-8') return {state:'encoding',status};
  let text;
  try { text=new TextDecoder('utf-8',{fatal:true}).decode(bytes); }
  catch { return {state:'encoding',status}; }
  const lines=signedBody(text.split(/\r?\n/));
  if (!lines) return {state:'armor',status};
  const fieldValues=new Map();
  let syntax=true;
  for (const line of lines) {
    if (!line || line.startsWith('#')) continue;
    const field=/^([!-9;-~]+): (.*)$/.exec(line);
    if (!field || /[\u0000-\u0008\u000b-\u001f\u007f]/.test(line)) { syntax=false; continue; }
    const key=field[1].toLowerCase();
    if (!fieldValues.has(key)) fieldValues.set(key,[]);
    fieldValues.get(key).push(field[2].trim());
  }
  const get=k=>fieldValues.get(k) ?? [];
  const contacts=get('contact'), expirations=get('expires');
  const canonical=get('canonical');
  let canonicalMatches=null;
  if (canonical.length && url) {
    canonicalMatches=canonical.some(value=>{
      try { return new URL(value).href===new URL(url).href; } catch { return false; }
    });
  }
  const contactUris=contacts.filter(absoluteUri);
  const supported=value=>/^(https|mailto|tel):/i.test(value);
  const validContacts=contactUris.filter(supported).length;
  const unsupportedContacts=contactUris.filter(value=>!supported(value)).length;
  const until=expirations.length===1 ? expiry(expirations[0],checkedAt) : expirations.length ? 'duplicate' : 'absent';
  const invalidUri=['contact','canonical','acknowledgments','encryption','policy','hiring'].some(k=>get(k).some(v=>!absoluteUri(v)));
  const lang=get('preferred-languages');
  const validLang=lang.length<=1 && lang.every(v=>v.split(',').every(t=>/^[a-z]{1,8}(?:-[a-z0-9]{1,8})*$/i.test(t.trim())));
  const valid=syntax && !invalidUri && validLang && contactUris.length>0 && ['current','expired','unknown'].includes(until);
  return {state:'read',status,validContacts,unsupportedContacts,contacts:contacts.length,expiry:until,syntax:valid,canonicalListed:canonical.length>0,canonicalMatches};
}
