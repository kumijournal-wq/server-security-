// This file also runs as an n8n Code node. It uses only standard JavaScript.
function evaluate(snapshot, allowPartial = false) {
  const { url, checkedAt, statusCode, headers, tls = {} } = snapshot;
  const checks = [];
  const transport = '通信と証明書';
  const content = 'コンテンツ制御';
  const response = '応答ヘッダー';
  const cookie = 'Cookie';
  const day = 86400000;

  function headerValues(name) {
    const value = headers[name];
    return value === undefined ? [] : [].concat(value);
  }

  function tokens(name) {
    return headerValues(name).flatMap(line => line.split(',').map(s => s.trim().toLowerCase()));
  }

  function record(id, category, title, priority, status, evidence, advice) {
    checks.push({ id, category, title, status, priority, evidence, advice });
  }

  const mime = headerValues('content-type')[0]?.split(';')[0].trim().toLowerCase();
  if (!allowPartial && (!(statusCode >= 200 && statusCode < 300) || !['text/html', 'application/xhtml+xml'].includes(mime))) {
    throw new Error('診断には取得に成功したHTMLページの応答が必要です。');
  }

  const verified = tls.authorized;
  record('tls-trust', transport, '証明書とホスト名の検証', 'high',
    verified === true ? 'pass' : verified === false ? 'fail' : 'unknown',
    verified === true ? '取得時に証明書の信頼チェーンとホスト名が検証を通過しました。' :
      verified === false ? '取得時に証明書の検証に失敗しました。' : '証明書の検証結果を取得できませんでした。',
    '配信ホスト名と証明書の対象名を合わせ、中間証明書を含むチェーンを配信します。');

  const remaining = Date.parse(tls.validTo) - Date.parse(checkedAt);
  const daysLeft = Math.ceil(remaining / day);
  record('tls-expiry', transport, '証明書の有効期限までの日数', 'medium',
    !Number.isFinite(remaining) ? 'unknown' : remaining <= 0 ? 'fail' : remaining <= 14 * day ? 'warn' : 'pass',
    !Number.isFinite(remaining) ? '証明書の有効期限を取得できませんでした。' :
      remaining <= 0 ? '確認日時に証明書の有効期限を過ぎています。' : '確認日時から有効期限まで残り約' + daysLeft + '日です。',
    '残り14日以内を更新確認の目安とし、短期証明書では自動更新の実行履歴を確認します。');

  const protocol = tls.protocol;
  const modern = ['TLSv1.2', 'TLSv1.3'].includes(protocol);
  const legacy = ['SSLv2', 'SSLv3', 'TLSv1', 'TLSv1.0', 'TLSv1.1'].includes(protocol);
  record('tls-protocol', transport, '今回の接続で使用したTLS', 'high', modern ? 'pass' : legacy ? 'fail' : 'unknown',
    modern || legacy ? '今回の接続は ' + protocol + ' で成立しました。' : '接続のTLSバージョンを特定できませんでした。',
    'TLS 1.2または1.3を使用します。サーバーが許可する全バージョンは配信設定で確認できます。');

  // RFC 6797 uses the first field and requires unique directive names.
  function hstsAge(field) {
    if (!field) return null;
    const names = new Set();
    let age = null;
    const directive = /^[ \t]*([!#$%&'*+.^_`|~A-Za-z0-9-]+)(?:[ \t]*=[ \t]*([!#$%&'*+.^_`|~A-Za-z0-9-]+|"(?:[^"\\\r\n]|\\[^\r\n])*"))?[ \t]*(?:;|$)/;
    let rest = field.trim();
    while (rest) {
      if (rest.startsWith(';')) {
        rest = rest.slice(1).trimStart();
        continue;
      }
      const match = directive.exec(rest);
      if (!match) return null;
      const key = match[1].toLowerCase();
      if (names.has(key)) return null;
      names.add(key);
      if (key === 'includesubdomains' && match[2] !== undefined) return null;
      if (key === 'max-age') {
        const raw = (match[2] || '').replace(/^"(.*)"$/, '$1');
        if (!/^\d+$/.test(raw)) return null;
        age = Math.min(Number(raw), Number.MAX_SAFE_INTEGER);
      }
      rest = rest.slice(match[0].length).trimStart();
    }
    return age;
  }

  const hsts = headerValues('strict-transport-security')[0];
  const age = hstsAge(hsts);
  const enabled = age !== null && age > 0;
  record('hsts', transport, 'HTTPSの利用をブラウザに記憶させる', 'high', enabled ? 'pass' : 'fail',
    enabled ? 'Strict-Transport-Security に正の max-age があります。' :
      age === 0 ? 'max-age=0 でHSTSが解除されています。' :
      hsts ? 'HSTSの書式または max-age を確認できません。' : 'Strict-Transport-Security が応答にありません。',
    'HTTPSで全ページを利用できることを確認し、Strict-Transport-Security に正の max-age を設定します。');
  record('hsts-duration', transport, 'HSTSの保持期間', 'low', !enabled ? 'na' : age >= 31536000 ? 'pass' : 'warn',
    enabled ? 'max-age は ' + age + ' 秒です（この診断の目安は1年）。' : '有効なHSTS設定があるときに保持期間を確認します。',
    '短期間での導入テストを終えたら、継続的にHTTPSを提供できる範囲で保持期間を延ばします。');

  // Each policy is enforced independently. The browser keeps the first occurrence
  // of each directive within one policy. Report-only policies impose no restriction.
  const policies = headerValues('content-security-policy').flatMap(field => field.split(',')).map(serialized => {
    const directives = new Map();
    for (const part of serialized.split(';')) {
      const [name, ...sources] = part.trim().toLowerCase().split(/\s+/);
      if (name && !directives.has(name)) directives.set(name, sources);
    }
    return directives;
  }).filter(policy => policy.size);
  function lists(...directives) {
    return policies.flatMap(policy => {
      const name = directives.find(directive => policy.has(directive));
      return name ? [policy.get(name)] : [];
    });
  }

  const hasCsp = policies.length > 0;
  const reportOnly = headerValues('content-security-policy-report-only').length > 0;
  const controls = /^(default-src|(?:script|style)-src(?:-attr|-elem)?|(?:img|connect|font|object|media|child|frame|worker|manifest)-src|base-uri|form-action|frame-ancestors|sandbox|upgrade-insecure-requests|require-trusted-types-for|trusted-types)$/;
  const hasControl = policies.some(policy => [...policy.keys()].some(name => controls.test(name)));
  record('csp-enforced', content, '強制適用するCSPヘッダー', 'high', hasControl ? 'pass' : hasCsp || reportOnly ? 'warn' : 'fail',
    hasControl ? '強制適用用のCSPヘッダーに制御ディレクティブがあります。' :
      hasCsp ? 'CSPヘッダーに、この診断で識別できる制御ディレクティブがありません。' :
      reportOnly ? 'レポート専用のCSPヘッダーだけが返りました。' : 'Content-Security-Policy ヘッダーが応答にありません。',
    'Report-Only で影響を確認し、必要な制御を Content-Security-Policy ヘッダーとして適用します。');

  const noPolicy = '強制適用するCSPヘッダーがあるときに、その内容を確認します。';
  const elementScripts = lists('script-src-elem', 'script-src', 'default-src');
  const nonceOrHash = /^'(?:nonce-|sha(?:256|384|512)-)[a-z0-9+/_-]+={0,2}'$/i;
  const limitsInline = elementScripts.some(sources =>
    !sources.includes("'unsafe-inline'") || sources.includes("'strict-dynamic'") || sources.some(s => nonceOrHash.test(s)));
  record('csp-inline', content, 'インラインのscript要素を制限', 'high', !hasCsp ? 'na' : limitsInline ? 'pass' : 'warn',
    !hasCsp ? noPolicy : limitsInline ? 'CSPに、任意のインラインscript要素の実行を制限する指定があります。' :
      'script要素のインライン実行を一律に許さない指定をヘッダーで確認できません。',
    'script-src-elem または script-src を定め、必要なインラインスクリプトだけをnonce・ハッシュで許可します。');

  const evalLists = lists('script-src', 'default-src');
  const limitsEval = evalLists.some(sources => !sources.includes("'unsafe-eval'"));
  record('csp-eval', content, '無条件の文字列評価を制限', 'medium', !hasCsp ? 'na' : limitsEval ? 'pass' : 'warn',
    !hasCsp ? noPolicy : limitsEval ? '適用される script-src または default-src に、unsafe-eval を含まない制約があります。' :
      '任意の文字列をJavaScriptとして評価する処理を制限する指定を確認できません。',
    '利用ライブラリを確認し、script-src から unsafe-eval を外せる構成にします。');

  function denyAll(sources) {
    return sources.every(source => source === "'none'");
  }
  function narrowSources(sources) {
    return sources.every(source => ["'none'", "'self'"].includes(source) ||
      /^(?:https:\/\/)?[a-z0-9-]+(?:\.[a-z0-9-]+)*(?::\d+)?(?:\/[^*\s]*)?$/.test(source));
  }

  const blocksObjects = lists('object-src', 'default-src').some(denyAll);
  record('csp-object', content, 'プラグインコンテンツの無効化', 'low', !hasCsp ? 'na' : blocksObjects ? 'pass' : 'warn',
    !hasCsp ? noPolicy : blocksObjects ? 'object-src または default-src ですべての読み込みを禁止しています。' :
      'object要素などの読み込みを一律に禁止する指定を確認できません。',
    "objectやembedを利用しないページには object-src 'none' を指定します。");

  const boundsBase = lists('base-uri').some(narrowSources);
  record('csp-base', content, 'ページの基準URLを制限', 'medium', !hasCsp ? 'na' : boundsBase ? 'pass' : 'warn',
    !hasCsp ? noPolicy : boundsBase ? 'base-uri の許可範囲が禁止・同一オリジン・個別ホストの範囲に収まっています。' :
      'base-uri による基準URLの明確な限定を確認できません。',
    "base要素が不要なら base-uri 'none' を指定し、必要なページでは許可するオリジンを絞ります。");

  const ancestors = lists('frame-ancestors');
  const xfo = tokens('x-frame-options');
  const simpleXfo = xfo.length > 0 && ['deny', 'sameorigin'].includes(xfo[0]) && xfo.every(s => s === xfo[0]);
  const boundedFrames = ancestors.length ? ancestors.some(narrowSources) : simpleXfo;
  record('frame-policy', response, '外部ページへの埋め込み制限', 'high', boundedFrames ? 'pass' : ancestors.length || xfo.length ? 'warn' : 'fail',
    ancestors.length ? boundedFrames ? 'CSPの frame-ancestors で埋め込み元が限定されています。' :
      '優先される frame-ancestors で、許可先が個別に限定されていることを確認できません。' :
      simpleXfo ? 'X-Frame-Options は ' + xfo[0].toUpperCase() + ' です。' :
      xfo.length ? 'X-Frame-Options の値を一意の DENY または SAMEORIGIN と確認できません。' :
      'frame-ancestors と X-Frame-Options が応答にありません。',
    "埋め込み不要なら frame-ancestors 'none' を指定します。埋め込みが必要なら利用元を明示します。");

  const nosniff = tokens('x-content-type-options')[0] === 'nosniff';
  record('nosniff', response, 'MIMEタイプの推測を抑える', 'medium', nosniff ? 'pass' : 'fail',
    nosniff ? 'X-Content-Type-Options の先頭の値は nosniff です。' : '応答に有効な nosniff 指定を確認できません。',
    'ファイルに正しい Content-Type を付け、X-Content-Type-Options を nosniff に設定します。');

  const known = ['no-referrer', 'same-origin', 'strict-origin', 'strict-origin-when-cross-origin', 'origin',
    'origin-when-cross-origin', 'no-referrer-when-downgrade', 'unsafe-url'];
  const referrer = tokens('referrer-policy').filter(value => known.includes(value)).pop();
  record('referrer', response, '参照元の送信ポリシーを明示', 'low',
    known.slice(0, 4).includes(referrer) ? 'pass' : referrer === 'unsafe-url' ? 'fail' : 'warn',
    referrer ? '最後に解釈できる Referrer-Policy は ' + referrer + ' です。' :
      '明示的な有効値を確認できません。最近のブラウザでは通常 strict-origin-when-cross-origin が既定です。',
    '外部サイトへURLのパスを渡す必要がなければ strict-origin-when-cross-origin などを明示します。');

  const cookies = headerValues('set-cookie').map(line => {
    const attributes = new Map();
    for (const field of line.split(';').slice(1)) {
      const [key, value = ''] = field.trim().toLowerCase().split('=');
      attributes.set(key, value);
    }
    return attributes;
  });
  function cookieCheck(id, title, priority, applicable, conforms, negativeStatus, advice) {
    const matches = applicable.filter(conforms).length;
    const status = !applicable.length ? 'na' : matches === applicable.length ? 'pass' : negativeStatus;
    const evidence = applicable.length ? 'この応答の対象Cookie ' + applicable.length + '件中、条件を満たす設定は' + matches + '件です。' :
      !cookies.length ? 'この応答では Set-Cookie を受信していません。' : 'この条件が適用されるCookieは今回の応答にありません。';
    record(id, cookie, title, priority, status, evidence, advice);
  }
  cookieCheck('cookie-secure', 'Secure属性', 'high', cookies, c => c.has('secure'), 'fail',
    'HTTPSだけで送るCookieに Secure を付け、HTTPへの送信を抑えます。');
  cookieCheck('cookie-httponly', 'HttpOnly属性', 'medium', cookies, c => c.has('httponly'), 'warn',
    '認証用などJavaScriptから読む必要がないCookieに HttpOnly を付けます。用途上読み取りが必要なCookieは個別に確認します。');
  cookieCheck('cookie-samesite', 'SameSite属性の明示', 'medium', cookies,
    c => ['lax', 'strict', 'none'].includes(c.get('samesite')), 'warn',
    'サイトをまたぐ利用の有無を確認し、各Cookieに適切な Strict・Lax・None を明示します。');
  cookieCheck('cookie-cross-site', 'SameSite=None・PartitionedとSecureの併用', 'high',
    cookies.filter(c => c.get('samesite') === 'none' || c.has('partitioned')), c => c.has('secure'), 'fail',
    'SameSite=None または Partitioned を指定するCookieには Secure を付けます。');

  const summary = { pass: 0, warn: 0, fail: 0, na: 0, unknown: 0 };
  const weights = { high: 3, medium: 2, low: 1 };
  const credit = { pass: 1, warn: 0.5, fail: 0 };
  let maximum = 0;
  let earned = 0;
  for (const check of checks) {
    summary[check.status]++;
    if (credit[check.status] === undefined) continue;
    const weight = weights[check.priority];
    maximum += weight;
    earned += weight * credit[check.status];
  }
  const score = maximum ? Math.round(100 * earned / maximum) : null;
  const grade = score === null ? null : score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 65 ? 'C' : score >= 50 ? 'D' : 'E';
  return { url, checkedAt, score, grade, checks, summary };
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { evaluate };
}
