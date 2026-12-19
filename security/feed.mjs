// Fixed public endpoints. Only metadata crosses into the n8n workflow. Never fetch
// a link from an advisory, an input URL or a package manifest.
const tags = 'https://registry.npmjs.org/-/package/n8n/dist-tags';
const releases = 'https://docs.n8n.io/deploy/host-n8n/install-options/install-with-docker.md';
const notices = 'https://api.github.com/repos/n8n-io/n8n/security-advisories?state=published&sort=published&direction=desc&per_page=10';
const standards = 'https://api.github.com/repos/OWASP/ASVS/releases?per_page=10';
// Independent official documents used only when the corresponding GitHub
// release or advisory API is unavailable. Never follow document links.
const project = 'https://raw.githubusercontent.com/OWASP/ASVS/master/README.md';
const atom = 'https://github.com/OWASP/ASVS/releases.atom';
const bulletins = 'https://github.com/n8n-io/n8n/security/advisories';
const textTypes = new Map([[releases,'text/markdown'],[project,'text/plain'],[atom,'application/atom+xml'],[bulletins,'text/html']]);
const versionPattern = /^(?:0|[1-9]\d{0,8})(?:\.(?:0|[1-9]\d{0,8})){2}$/;
const validVersion = value => typeof value === 'string' && versionPattern.test(value);
const major = value => Number(value.split('.')[0]);

function compare(left, right) {
  const [a,b,c] = left.split('.').map(Number);
  const [x,y,z] = right.split('.').map(Number);
  return a-x || b-y || c-z;
}

async function readSource(fetchImpl, url) {
  const textType = textTypes.get(url);
  const limit = url === tags ? 16384 : 262144;
  const response = await fetchImpl(url, {
    headers: {
      'User-Agent': 'Site-Signal-Security-Updates',
      Accept: textType || (url === tags ? 'application/json' : 'application/vnd.github+json'),
    },
    credentials: 'omit', redirect: 'error', cache: 'no-store', signal: AbortSignal.timeout(8000),
  });
  const type = response.headers.get('content-type')?.split(';')[0].trim().toLowerCase();
  if (response.status !== 200 || response.redirected || !response.body ||
      type !== (textType || 'application/json') ||
      Number(response.headers.get('content-length')) > limit) {
    await response.body?.cancel();
    throw Error('Unexpected response');
  }
  // Count decoded bytes too, including responses without a Content-Length.
  const bytes = Buffer.alloc(limit);
  let offset = 0;
  for await (const chunk of response.body) {
    if (offset + chunk.length > limit) throw Error('Oversized response');
    bytes.set(chunk, offset);
    offset += chunk.length;
  }
  const text = new TextDecoder('utf-8', {fatal: true}).decode(bytes.subarray(0, offset));
  return textType ? text : JSON.parse(text);
}

function getRelease(tags, current) {
  if (!tags || typeof tags !== 'object' || Array.isArray(tags)) return null;
  const line = major(current);
  // Do not treat a move to the next major release as a routine update.
  const key = 'release-v' + line;
  const candidate = Object.hasOwn(tags, key) ? tags[key] : tags.latest;
  return validVersion(candidate) && major(candidate) === line ? candidate : null;
}

function getStable(markdown) {
  // The npm stable dist-tag may lag the documented production release.
  const version = markdown.match(/Current\s+`stable`:\s+(\S+)/)?.[1];
  return validVersion(version) ? version : null;
}

function publication(value) {
  if (typeof value !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(value)) return null;
  const timestamp = Date.parse(value);
  if (!Number.isFinite(timestamp)) return null;
  const iso = new Date(timestamp).toISOString();
  return iso.replace('.000Z', 'Z') === value ? iso : null;
}

function advisory(row) {
  if (row?.state !== 'published' || row.withdrawn_at) return null;
  const id = row.ghsa_id;
  const publishedAt = publication(row.published_at);
  if (typeof id !== 'string' || !/^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$/.test(id) ||
      !publishedAt || typeof row.summary !== 'string') return null;
  const title = Array.from(row.summary.replace(/[<>\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069{}]/gu, ' ')
    .replace(/\s+/gu, ' ').trim()).slice(0,180).join('');
  if (!title) return null;
  const severity = ['low','medium','high','critical'].includes(row.severity) ? row.severity : 'unknown';
  return {id,title,severity,url:'https://github.com/n8n-io/n8n/security/advisories/' + id,publishedAt};
}

function getAsvs(rows) {
  if (!Array.isArray(rows)) return null;
  let newest = null;
  for (const row of rows.slice(0,10)) {
    // ASVS uses the "latest" tag for a rolling development build.
    if (row?.draft !== false || row.prerelease !== false || typeof row.tag_name !== 'string') continue;
    const version = row.tag_name.match(/^v?(\d+\.\d+\.\d+)(?:_release)?$/)?.[1];
    const publishedAt = publication(row.published_at);
    if (!validVersion(version) || !publishedAt || (newest && compare(version,newest.version) <= 0)) continue;
    newest = {version,publishedAt,url:'https://github.com/OWASP/ASVS/releases/tag/' + row.tag_name};
  }
  return newest;
}

async function backupRelease(fetchImpl) {
  const [readme,xml]=await Promise.all([project,atom].map(url=>readSource(fetchImpl,url)));
  const versions=[...readme.matchAll(/^## Latest Stable Version - (\d+\.\d+\.\d+)[ \t]*\r?$/gm)];
  if (versions.length!==1 || !validVersion(versions[0][1])) return null;
  const version=versions[0][1], tag='v'+version+'_release';
  const url='https://github.com/OWASP/ASVS/releases/tag/'+tag;
  const entries=xml.split('<entry>').slice(1).map(part=>part.split('</entry>')[0])
    .filter(part=>part.includes('<id>tag:github.com,2008:Repository/25990824/'+tag+'</id>') &&
      part.includes('<link rel="alternate" type="text/html" href="'+url+'"/>'));
  if (entries.length!==1 || !xml.trimEnd().endsWith('</feed>')) return null;
  const updatedAt=publication(entries[0].match(/<updated>([^<]+)<\/updated>/)?.[1]);
  return updatedAt?{version,url,updatedAt,source:'project-and-atom'}:null;
}

async function backupNotices(fetchImpl) {
  const html=await readSource(fetchImpl,bulletins);
  const parts=html.split('aria-label="Published advisory"').slice(1);
  if (parts.length!==10 || !html.trimEnd().endsWith('</html>')) return null;
  const rows=parts.map(part=>{
    if (!part.includes('</li>')) return null;
    const item=part.split('</li>')[0];
    const [,ghsa_id,summary]=item.match(/<a href="\/n8n-io\/n8n\/security\/advisories\/(GHSA-[a-z0-9-]+)"[^>]*>([^<]{1,1024})<\/a>/) || [];
    const published_at=item.match(/\bpublished\s+<relative-time datetime="([^"]+)"/)?.[1];
    const level=item.match(/title="Severity: (low|moderate|high|critical)"/)?.[1];
    if (!ghsa_id || !level || !published_at || /withdrawn/i.test(item)) return null;
    return {state:'published',ghsa_id,summary:summary.replaceAll('&amp;','&').replaceAll('&#39;',"'").replaceAll('&quot;','"'),
      published_at,severity:level==='moderate'?'medium':level};
  });
  if (!rows.every(row=>row && advisory(row)) || new Set(rows.map(row=>row.ghsa_id)).size!==10) return null;
  return rows;
}

export async function collectUpdates({fetchImpl = fetch, currentVersion, useBackups=false} = {}) {
  const [npm, docs, primary, owasp] = await Promise.all(
    [tags, releases, notices, standards].map(url => readSource(fetchImpl, url).catch(() => null))
  );
  const errors = [];
  const current = validVersion(currentVersion) ? currentVersion : '';
  if (!current) errors.push('稼働中のn8nのバージョンを確認できません。');
  const latestVersion = current ? getRelease(npm, current) : null;
  if (!npm || (current && !latestVersion)) errors.push('npmで同じメジャーのn8n保守版を確認できません。');
  const stableVersion = typeof docs === 'string' ? getStable(docs) : null;
  if (!stableVersion) errors.push('n8n公式ドキュメントで安定版を確認できません。');
  const release = getAsvs(owasp);
  const [asvs,github]=await Promise.all([
    !release && useBackups ? backupRelease(fetchImpl).catch(()=>null) : release,
    !Array.isArray(primary) && useBackups ? backupNotices(fetchImpl).catch(()=>null) : primary
  ]);
  const backups=[];
  if (asvs && !release) backups.push('ASVS');
  if (github && !primary) backups.push('n8n-advisories');
  if (!asvs) errors.push('OWASP ASVSの正式版を確認できません。');
  const advisories = [];
  if (!Array.isArray(github)) {
    errors.push('GitHubでn8nのセキュリティ情報を取得できません。');
  } else {
    let invalid = false;
    for (const row of github.slice(0,10)) {
      if (row?.withdrawn_at) continue;
      const parsed = advisory(row);
      if (!parsed) invalid = true;
      else if (!advisories.some(entry => entry.id === parsed.id)) advisories.push(parsed);
    }
    if (invalid) errors.push('GitHubのセキュリティ情報に読み取れない項目があります。');
  }
  return {
    checkedAt: new Date().toISOString(), currentVersion: current, latestVersion, stableVersion,
    updateAvailable: latestVersion ? compare(latestVersion, current) > 0 : null,
    majorUpgradeAvailable: current && stableVersion ? major(stableVersion) > major(current) : null,
    advisories, asvs, errors,...(backups.length?{backups}:{}),
  };
}
