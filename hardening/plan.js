// Also embedded in an n8n Code node. This function has no I/O or runtime dependencies.
function buildHardeningPlan(report) {
  const priorities = { high: '高', medium: '中', low: '低' };
  const ranking = ['high', 'medium', 'low'];
  const checks = report?.checks;
  if (report?.edition !== 127 || report.revision !== 5 || !Array.isArray(checks) || checks.length < 127 || checks.length > 191 ||
      (checks.length > 127 && report.catalog?.added !== checks.length-127) ||
      checks.some(row=>typeof row?.id !== "string" || !row.id || (row.number>127 ? !/^oshp:[a-z][a-z0-9-]{0,63}$/.test(row.id) : row.id.startsWith("oshp:"))) ||
      new Set(checks.map(row=>row?.id)).size!==checks.length ||
      checks.some(row => !Number.isInteger(row?.number) || row.number < 1 || row.number > checks.length ||
        !ranking.includes(row.priority) || !['pass', 'warn', 'fail', 'na', 'unknown'].includes(row.status) ||
        [row.title, row.evidence, row.advice].some(value => typeof value !== 'string' || !value.trim())) ||
      new Set(checks.map(row => row.number)).size !== checks.length) {
    throw new Error('127項目の診断結果とルールの版を確認してください。');
  }
  const rows = new Map(checks.map(row => [row.number, row]));
  const changes = checks.filter(row => row.status === 'fail' || row.status === 'warn')
    .sort((a, b) => ranking.indexOf(a.priority) - ranking.indexOf(b.priority) ||
      Number(a.status === 'warn') - Number(b.status === 'warn') || a.number - b.number);

  // Each item keeps its individual remediation from the corresponding rule.
  // Tests and recovery steps are shared only across related types of change.
  const procedures = [
    [[1,4,83], 'HTTPから正規のHTTPSページまでの転送と最終URLを確認し、転送ループや平文への逆戻りがないか調べます。',
      '直前の正常なHTTPS経路に切り替え、変更した転送規則とCDNのキャッシュを見直します。'],
    [[2,3,79,80,81,82], '対象ホスト名・証明書の期限・中間証明書・更新履歴を確認し、対応端末でHTTPS接続を試します。',
      '失効や期限切れのない証明書を使い、接続できていた安全なTLS設定に切り替えます。'],
    [[5,6,7,8,117], '短い保持期間で検証します。子ドメインへの適用や事前登録は、全対象でHTTPSと証明書の自動更新を確認してから判断します。',
      'HTTPSの提供を続けて以前の方針に戻します。端末の記憶が残るため即時には解除できません。事前登録の削除には別の手続きが必要です。'],
    [[9,10,11,12,13,14,15,84,85,86], '既存のCSPを維持し、追加分をReport-Onlyで試します。ログイン、決済、フォーム送信の違反記録を調べてから段階的に適用します。',
      '今回追加した制約だけを戻し、変更前のCSPが引き続き配信されることを確認します。'],
    [[16,118,119], '業務上必要な埋め込みだけが表示できるか、検証環境の許可済み・許可外の親画面で確認します。',
      '対象画面の埋め込み制御を以前の許可リストに戻します。'],
    [[17,34,120,121], 'ブラウザーでHTML・CSS・JavaScriptのContent-Typeを調べます。nosniffの重複や読込拒否がないことを確認します。',
      '問題のある配信経路だけ変更前のヘッダーへ戻し、ファイルとMIMEタイプの対応を直してから再度適用します。'],
    [[18], '外部リンクや決済への遷移を試し、参照元のパスとクエリが外部サイトへ送られないことを確認します。',
      '元のポリシーを復元し、参照元に依存する連携を個別に見直します。'],
    [[19], '本来使う機能を端末で試し、不要な機能だけが制限されていることを確認します。',
      '変更した機能の許可先だけを元に戻します。'],
    [[20,21,22], '別ウィンドウでの認証や決済、外部の画像とフォント、埋め込み機能を検証します。',
      '影響のある画面のオリジン分離設定を以前の組み合わせに戻します。'],
    [[23,42], '旧式プラグインや外部ポリシーファイルに依存する機能の有無を確認し、帳票や動画の表示を試します。',
      '該当機能の公開を一時停止し、安全に動作していた代替の表示方法に戻します。'],
    [[24,27,28,77,78,122], '通常画面とエラー画面の表示・ヘッダー・ブラウザーログを確認し、運用者には必要な記録が残るか確認します。',
      '詳細情報を公開しない既知の正常な表示に戻し、内部ログの出力先を復元します。'],
    [[25,26,68,110,111,112,113,114,115,116], '公開許可リストとビルド成果物を照合し、管理機能やバックアップが公開領域から分離されていることを確認します。',
      '公開を止めたまま機密情報を含まない検証済みの配布物を復元します。失効させた秘密情報は再使用しません。'],
    [[29,30,99,100,125], '検証環境で許可先と許可外の画面からの連携を試し、認証情報の有無とキャッシュの違いも確認します。',
      '直前の限定された許可リストに戻し、変更した経路のキャッシュを更新します。'],
    [[31,98], 'テスト用の会員画面とログアウト後の画面を確認し、CDNや共有端末に利用者の情報が残らないか調べます。',
      '個人情報を扱う応答の共有キャッシュを止め、対象のキャッシュを消して直前の安全な設定に戻します。'],
    [[32,33,54,55,56,57,96], 'PCとスマートフォンで初期表示、文字化け、リンク、正規URLと応答ステータスを確認します。',
      '変更前のHTMLと対応する静的ファイルを同じ版に戻し、再配信します。'],
    [[35,36,37,38,39,87,88,89,90], 'テスト用アカウントでログイン、外部認証からの復帰、ログアウトを試し、Cookieの属性と有効範囲を確認します。',
      '検証済みの発行条件に戻し、競合するCookieを失効させてセッションを再発行します。'],
    [[40,41,44,45,46,47,95], 'ブラウザーの通信記録で各資産と接続の成功を確認し、整合性や混在コンテンツのエラーを調べます。',
      '検証済みの資産と参照元HTMLを対応する版に戻し、整合性の指定も合わせて復元します。'],
    [[43,48,49,50,51], '新しいタブ、埋め込み、画面の動的更新と入力操作を試し、許可した相手とだけ連携するか確認します。',
      '影響のある部品だけ検証済みの版へ戻し、不要な外部連携は停止します。'],
    [[52,53], '新規端末と既存端末で起動、更新、オフライン表示を試し、個人情報がキャッシュされないか確認します。',
      '直前の安全な版を更新として再配信し、不要なキャッシュを削除します。'],
    [[58,59,60,104,105,106,107,108,109], 'テスト用データで入力・自動入力・送信を試し、送信先、HTTPメソッド、サーバー側の検証とURLへの混入を確認します。',
      '問題のあるフォームの受付を止め、フォームと受信処理を対応する検証済みの版に戻します。'],
    [[61,62,63,64,65,92,93,94], '正規の送受信経路でテストメールを送受信し、認証結果と配送ログ、集計先の受信を確認します。',
      '保存したDNSレコードと配信ポリシーの整合を戻し、キャッシュの期限が過ぎるまで配送状況を監視します。'],
    [[66,67], 'DNS管理者と上位ゾーンの設定を照合し、名前解決と証明書の更新が継続できることを確認します。',
      'DNS事業者の復旧手順に沿い、署名と上位の登録が整合する状態を保って以前の構成に戻します。'],
    [[69,70,91], '公開したsecurity.txtの本文、連絡先、有効期限と担当者の受領体制を確認します。',
      '有効な窓口と期限を記載した直前の文書を再配信します。'],
    [[71,72,76], '公開承認済みのページ一覧と検索向け文書を照合し、削除したページが正しい状態コードを返すか確認します。',
      '非公開ページのアクセス制限を維持し、公開確認済みの案内文書に戻します。'],
    [[73,74,75,101,102,103,123,124,126,127], '自社の検証環境で未認証・権限別の回帰テストを行い、意図した操作とデータだけを許可するか確認します。',
      '該当経路を一時停止し、検証済みの認可条件と連携設定を復元してから再開します。'],
    [[97], '複数のページ種別でCDNとアプリの応答を照合し、保護ヘッダーの抜けや重複を確認します。',
      '影響を受けたテンプレートだけ以前のヘッダー構成に戻して再確認します。'],
  ];
  const steps = new Map();
  for (const [numbers, verify, rollback] of procedures) {
    for (const number of numbers) steps.set(number, {verify, rollback});
  }
  if (steps.size !== 127) throw new Error('項目別の検証手順を確認してください。');

  for (const row of checks.filter(row=>row.number>127)) {
    const verify=row.id==='oshp:clear-site-data'
      ?'テストアカウントで通常の閲覧とログアウト時の保存状態を比較し、意図したデータだけが消えるか確認します。'
      :row.id==='oshp:x-dns-prefetch-control'
        ?'対応ブラウザでページ表示と先読みの挙動を比べます。外部リンクが引き続き使えるか確認します。'
        :'OWASPの適用条件を確認し、対象の応答と通常ページの宣言、画面表示を比較します。';
    steps.set(row.number,{verify,rollback:'変更したヘッダーを以前の設定に戻し、配信元とCDNの両方で確認します。'+(row.id==='oshp:clear-site-data'?'消去済みのデータはこの操作では復旧しません。':'')});
  }

  // Report strings are plain text only. Never interpolate any report value into a file.
  const plain = value => value.slice(0, 800).replace(/[\x00-\x1f\x7f-\x9f\u2028-\u202e\u2066-\u2069]+/g, ' ')
    .replaceAll('<', '＜').replaceAll('>', '＞').trim();
  const actions = changes.map(row => ({
    id: row.number, title: plain(row.title), priority: priorities[row.priority],
    problem: (row.status === 'fail' ? '要改善　' : '要確認　') + plain(row.evidence),
    change: plain(row.advice), ...steps.get(row.number)
  }));

  // Only export literal, root-scoped candidates after a successful root observation.
  // Invalid, duplicated or non-preferred values require editing the existing rule.
  const files = [];
  const rootPage = typeof report.url === 'string' && /^https:\/\/[a-z0-9.-]+\/$/i.test(report.url);
  if (rootPage && !report.pageFailure && report.pagesObserved > 0) {
    const candidates = [
      [17, 'nosniff', 'fail', 'X-Content-Type-Options', 'nosniff'],
      [18, 'referrer', 'warn', 'Referrer-Policy', 'strict-origin-when-cross-origin'],
      [23, 'ref-23', 'warn', 'X-Permitted-Cross-Domain-Policies', 'none']
    ].filter(([number, id, status]) => {
      const row = rows.get(number);
      return row.headerAbsent === true && row.id === id && row.status === status &&
        (number !== 17 || rows.get(34).status === 'pass');
    });
    if (candidates.length) {
      const note = '# 検証用。トップページだけが対象です。既存の同名設定を確認し、配信元は1か所に絞ってください。\n';
      files.push({
        name: '_headers',
        content: note + '# Cloudflare Pages の静的配信用です。Functions の応答には適用されません。\n/\n' +
          candidates.map(([, , , key, value]) => '  ' + key + ': ' + value + '\n').join('')
      }, {
        name: 'site-signal.nginx.conf',
        content: note + '# 既存の location = / 内でのみ使用します。新しい location は作成しません。\n' +
          '# add_header の追加で上位の設定が継承されなくなる場合があります。nginx -t と応答の比較を行ってください。\n' +
          candidates.map(([, , , key, value]) => 'add_header ' + key + ' "' + value + '" always;\n').join('')
      });
    }
  }
  const fail = changes.filter(row => row.status === 'fail').length;
  const unknown = checks.filter(row => row.status === 'unknown').length;
  const summary = (report.pageFailure ? 'ページの取得が不完全です。' : '') +
    '要改善' + fail + '件、要確認' + (changes.length - fail) + '件、判定不能' + unknown + '件。' +
    (changes.length ? '変更前に設定を保存し、検証環境で1件ずつ試してください。' : '今回の観測範囲に修正候補はありません。') +
    (files.length ? '設定案は配信環境に合う一方だけを選びます。' : '') + 'サイトへの変更は行っていません。';
  return {version: 1, actions, files, summary};
}

if (typeof module !== 'undefined' && module.exports) module.exports = {buildHardeningPlan};
