// OWASP Secure Headers Project. Only field names leave this module. A remote
// recommendation is never interpreted as code or copied into a configuration.
const source = 'https://raw.githubusercontent.com/OWASP/secure-headers-project/refs/heads/master/ci/headers_add.json';
const maxBytes = 64 * 1024;
const maxHeaders = 64;

function headerNames(data) {
  const updated = data?.last_update_utc;
  if (typeof updated !== 'string' || !/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/.test(updated))
    throw Error('Missing update date');
  const date = updated.replace(' ', 'T') + '.000Z';
  if (!Number.isFinite(Date.parse(date)) || new Date(date).toISOString() !== date ||
      !Array.isArray(data.headers) || !data.headers.length || data.headers.length > maxHeaders)
    throw Error('Unexpected header list');

  const names = new Set();
  for (const row of data.headers) {
    // Restrict identifiers to ordinary browser header names. Reject the whole
    // revision on any schema error rather than silently accepting an omission.
    if (typeof row?.name !== 'string' || row.name.length > 64 ||
        !/^[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)*$/.test(row.name) ||
        typeof row.value !== 'string' || !row.value.trim() || row.value.length > 4096 ||
        /[\x00-\x1f\x7f]/.test(row.value)) throw Error('Invalid header');
    const name = row.name.toLowerCase();
    if (names.has(name) || name === 'constructor' || name === 'prototype')
      throw Error('Invalid header key');
    names.add(name);
  }
  return [...names];
}

export async function fetchHeaderNames({fetchImpl = fetch} = {}) {
  try {
    const response = await fetchImpl(source, {
      headers: {'User-Agent':'Site-Signal-Security-Updates', Accept:'application/json, text/plain'},
      redirect:'error', credentials:'omit', cache:'no-store', signal:AbortSignal.timeout(8000),
    });
    const type = response.headers.get('content-type')?.split(';')[0].trim().toLowerCase();
    const size = response.headers.get('content-length');
    if (response.status !== 200 || response.redirected || !response.body ||
        !['text/plain','application/json'].includes(type) ||
        (size !== null && (!/^\d+$/.test(size) || Number(size) > maxBytes))) {
      await response.body?.cancel();
      throw Error('Unexpected response');
    }
    // Bound the decoded stream even when the HTTP size is missing or compressed.
    const bytes = Buffer.alloc(maxBytes);
    let offset = 0;
    for await (const chunk of response.body) {
      if (offset + chunk.byteLength > maxBytes) throw Error('Oversized response');
      bytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
    const text = new TextDecoder('utf-8', {fatal:true}).decode(bytes.subarray(0, offset));
    return headerNames(JSON.parse(text));
  } catch {
    // Exclude untrusted text and host/network-specific error messages from the ledger.
    throw Error('OWASPの推奨ヘッダー一覧を確認できません。');
  }
}
