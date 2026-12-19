import {createHash} from 'node:crypto';
import {readFile} from 'node:fs/promises';

// Covered by one or more of the original 127 checks. New names are appended,
// never inserted into an existing number or used to construct executable code.
export const covered=['cache-control','content-security-policy','cross-origin-embedder-policy',
  'cross-origin-opener-policy','cross-origin-resource-policy','permissions-policy','referrer-policy',
  'strict-transport-security','x-content-type-options','x-frame-options','x-permitted-cross-domain-policies'];
export const builtIn=['clear-site-data','x-dns-prefetch-control'];
const safeName=name=>typeof name==='string' && /^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/.test(name) &&
  name.length<=64 && !['constructor','prototype','cookie','set-cookie','authorization','proxy-authorization'].includes(name);
const listValid=names=>Array.isArray(names) && names.length<=64 && new Set(names).size===names.length && names.every(safeName);

export function validateRecommendations(names) {
  if (!listValid(names) || !covered.slice(0,2).every(item=>names.includes(item)) ||
      !names.includes('strict-transport-security')) throw Error('推奨一覧を検証できません。');
  return names;
}

// Also runs in n8n, with no filesystem or network access.
export function chooseHeaders({active,covered,recommended}) {
  const known=new Set([...covered,...active]);
  const additions=recommended.filter(name=>!known.has(name)).sort();
  const removed=[...known].filter(name=>!recommended.includes(name));
  const hold=additions.length>8 || active.length+additions.length>64 || removed.length>5;
  return {names:hold?active:[...active,...additions],added:hold?[]:additions,held:hold?additions:[],removed,hold};
}

export function currentCatalog(saved) {
  const names=saved?.names;
  if(!listValid(names) || !builtIn.every((name,i)=>names[i]===name) || names.some(name=>covered.includes(name)))
    return {names:[...builtIn],checkedAt:null};
  return {names:[...names],checkedAt:Number.isFinite(Date.parse(saved.checkedAt))?saved.checkedAt:null};
}

const path=new URL('../.runtime/managed-service/security-updates.json',import.meta.url);
export async function readCatalog(file=path) {
  try {
    return currentCatalog(JSON.parse(await readFile(file,'utf8')).catalog);
  } catch { return currentCatalog(); }
}

export function catalogSummary(catalog) {
  const {names,checkedAt}=currentCatalog(catalog);
  return {base:127,total:127+names.length,added:names.length,categories:14,
    version:'5-'+createHash('sha256').update(JSON.stringify(names)).digest('hex').slice(0,16),checkedAt};
}

// Only classifications of selected fields may leave the collector, never
// response values, unknown header names or any visitor-supplied rule.
export function observeCatalog(catalog,headers) {
  const {names}=currentCatalog(catalog);
  const entries=names.map(name=>{
    if (!headers) return {name,state:'unobserved'};
    if (!Object.hasOwn(headers,name)) return {name,state:'absent'};
    const values=[].concat(headers[name]);
    if (!values.length || !values.every(v=>typeof v==='string' && v.trim())) return {name,state:'empty'};
    if (name==='x-dns-prefetch-control') {
      const value=values.length===1?values[0].trim().toLowerCase():'';
      return {name,state:['on','off'].includes(value)?value:'invalid'};
    }
    if (name==='clear-site-data') {
      const tokens=values.flatMap(line=>line.split(',').map(v=>v.trim()));
      return {name,state:tokens.includes('"*"')?'all':tokens.some(v=>['"storage"','"cookies"'].includes(v))?'session':'present'};
    }
    return {name,state:'present'};
  });
  const {version,checkedAt}=catalogSummary(catalog);
  return {version,checkedAt,entries};
}
