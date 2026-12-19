// Fixed public endpoints. Only metadata crosses into the n8n workflow. Never fetch
// a link from an advisory, an input URL or a package manifest.
const tags = 'https://registry.npmjs.org/-/package/n8n/dist-tags';
const releases = 'https://docs.n8n.io/deploy/host-n8n/install-options/install-with-docker.md';
const notices = 'https://api.github.com/repos/n8n-io/n8n/security-advisories?state=published&sort=published&direction=desc&per_page=10';
const standards = 'https://api.github.com/repos/OWASP/ASVS/releases?per_page=10';
const versionPattern = /^(?:0|[1-9]\d{0,8})(?:\.(?:0|[1-9]\d{0,8})){2}$/;
const validVersion = value => typeof value === 'string' && versionPattern.test(value);
const major = value => Number(value.split('.')[0]);

function compare(left, right) {
  const [a,b,c] = left.split('.').map(Number);
  const [x,y,z] = right.split('.').map(Number);
  return a-x || b-y || c-z;
}

async function readSource(fetchImpl, url) {
  const markdown = url === releases;
  const limit = url === tags ? 16384 : 262144;
  const response = await fetchImpl(url, {
    headers: {
      'User-Agent': 'Site-Signal-Security-Updates',
      Accept: markdown ? 'text/markdown' : url === tags ? 'application/json' : 'application/vnd.github+json',
    },
    credentials: 'omit', redirect: 'error', cache: 'no-store', signal: AbortSignal.timeout(8000),
  });
  const type = response.headers.get('content-type')?.split(';')[0].trim().toLowerCase();
  if (response.status !== 200 || response.redirected || !response.body ||
      type !== (markdown ? 'text/markdown' : 'application/json') ||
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
  return markdown ? text : JSON.parse(text);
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

export async function collectUpdates({fetchImpl = fetch, currentVersion} = {}) {
  const [npm, docs, github, owasp] = await Promise.all(
    [tags, releases, notices, standards].map(url => readSource(fetchImpl, url).catch(() => null))
  );
  const errors = [];
  const current = validVersion(currentVersion) ? currentVersion : '';
  if (!current) errors.push('稼働中のn8nのバージョンを確認できません。');
  const latestVersion = current ? getRelease(npm, current) : null;
  if (!npm || (current && !latestVersion)) errors.push('npmで同じメジャーのn8n保守版を確認できません。');
  const stableVersion = typeof docs === 'string' ? getStable(docs) : null;
  if (!stableVersion) errors.push('n8n公式ドキュメントで安定版を確認できません。');
  const asvs = getAsvs(owasp);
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
    advisories, asvs, errors,
  };
}
