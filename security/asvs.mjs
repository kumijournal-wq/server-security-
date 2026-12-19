import { createHash } from 'node:crypto';
import baseline from './asvs-baseline.json' with {type:'json'};

// OWASP ASVS v5.0.0, English flat JSON, 345 controls. Store only stable IDs
// and hashes of normalized descriptions. A new edition is a review input,
// never executable logic or proof that a site satisfies a requirement.
const original = baseline.requirements;
const count = Object.keys(original).length;
const firstRelease = Date.parse('2025-05-30T09:35:31Z');
const maxBytes = 512 * 1024;
const maxChanges = Math.floor(count / 4);
const idPattern = /^V[1-9]\d{0,2}\.[1-9]\d{0,2}\.[1-9]\d{0,2}$/;
const validVersion = v => typeof v === 'string' &&
  /^[1-9]\d{0,2}(?:\.(?:0|[1-9]\d{0,2})){2}$/.test(v) && Number(v.split('.')[0]) >= 5;

function source(asvs) {
  const {version,url} = asvs ?? {};
  const timestamp=asvs?.source==='project-and-atom'?asvs.updatedAt:asvs?.publishedAt;
  const tag = typeof url === 'string' &&
    /^https:\/\/github\.com\/OWASP\/ASVS\/releases\/tag\/(v?(\d+\.\d+\.\d+)(?:_release)?)$/.exec(url);
  const published = typeof timestamp === 'string' ? Date.parse(timestamp) : NaN;
  if (!validVersion(version) || !tag || tag[2] !== version ||
      !Number.isFinite(published) || published < firstRelease || published > Date.now() ||
      new Date(published).toISOString().replace('.000Z','Z') !== timestamp.replace('.000Z','Z')) {
    throw Error('ASVSの正式版と公開日を確認できません。');
  }
  const series = version.split('.').slice(0,2).join('.');
  return 'https://raw.githubusercontent.com/OWASP/ASVS/' + tag[1] + '/' + series +
    '/docs_en/OWASP_Application_Security_Verification_Standard_' + version + '_en.flat.json';
}

export async function fetchAsvsIndex({asvs,fetchImpl=fetch}={}) {
  const url = source(asvs);
  const response = await fetchImpl(url,{
    headers:{'User-Agent':'Site-Signal-Security-Updates',Accept:'application/json, text/plain'},
    credentials:'omit',redirect:'error',cache:'no-store',signal:AbortSignal.timeout(7000),
  });
  const type = response.headers.get('content-type')?.split(';')[0].trim().toLowerCase();
  if (response.status !== 200 || response.redirected || !response.body ||
      !['application/json','text/plain'].includes(type) ||
      Number(response.headers.get('content-length')) > maxBytes) {
    await response.body?.cancel();
    throw Error('ASVSの要件一覧を取得できません。');
  }
  const bytes = Buffer.alloc(maxBytes);
  let offset = 0;
  for await (const part of response.body) {
    if (offset + part.length > maxBytes) throw Error('ASVSの要件一覧が上限を超えています。');
    bytes.set(part,offset);
    offset += part.length;
  }
  const text = new TextDecoder('utf-8',{fatal:true}).decode(bytes.subarray(0,offset));
  const rows = JSON.parse(text)?.requirements;
  if (!Array.isArray(rows) || Math.abs(rows.length-count) > maxChanges) {
    throw Error('ASVSの形式または件数が大きく変わりました。手動で比較してください。');
  }
  const requirements = {};
  for (const row of rows) {
    const {req_id:id,req_description:body,chapter_id:chapter,section_id:section} = row ?? {};
    if (typeof id !== 'string' || !idPattern.test(id) || Object.hasOwn(requirements,id) ||
        chapter !== id.split('.')[0] || section !== id.slice(0,id.lastIndexOf('.')) ||
        typeof body !== 'string' || body.length > 4096 || !body.trim() || !body.isWellFormed()) {
      throw Error('ASVSの要件番号または本文の形式が不正です。');
    }
    const normalized = body.normalize('NFC').replace(/\s+/gu,' ').trim();
    if (/[\u0000-\u001f\u007f-\u009f]/.test(normalized)) throw Error('ASVS本文の文字列が不正です。');
    requirements[id] = createHash('sha256').update(normalized).digest('hex');
  }
  return {version:asvs.version,requirements};
}

export function diffAsvs(index) {
  const {version,requirements} = index ?? {};
  if (!validVersion(version) || !requirements || typeof requirements !== 'object' || Array.isArray(requirements)) {
    throw Error('ASVSの比較対象が不正です。');
  }
  const added=[], changed=[], removed=[];
  for (const [id,hash] of Object.entries(requirements)) {
    if (!idPattern.test(id) || typeof hash !== 'string' || !/^[a-f0-9]{64}$/.test(hash)) {
      throw Error('ASVSの比較データが不正です。');
    }
    if (!Object.hasOwn(original,id)) added.push(id);
    else if (original[id] !== hash) changed.push(id);
  }
  for (const id of Object.keys(original)) if (!Object.hasOwn(requirements,id)) removed.push(id);
  // A mass renumbering, translation or format change must not appear as a
  // long list of added and withdrawn checks. Keep the last working index.
  if (added.length + changed.length + removed.length > maxChanges) {
    throw Error('ASVSの差分が基準の25%を超えました。基準データを見直してください。');
  }
  return {added,changed,removed};
}
