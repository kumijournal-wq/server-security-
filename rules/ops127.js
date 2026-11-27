// Embedded directly in the n8n Code node. This evaluator performs no I/O.
function ops127(snapshot) {
  const dns = 'DNS・メール';
  const files = '公開ファイル・情報露出';
  const http = 'HTTP応答・エラー処理';
  const rows = [];
  function auto(number,category,title,priority,status,evidence,advice) {
    rows.push({number,category,title,priority,status,evidence,advice,source:'auto'});
  }
  function unavailable(number,category,title,priority,evidence,advice) {
    auto(number,category,title,priority,'unknown',evidence,advice);
  }
  const children=Array.isArray(snapshot.pages) ? snapshot.pages : [];
  const pages=[snapshot,...children];
  const policy=snapshot.securityTxt || {};
  const {robots={},sitemap={}}=snapshot.publicGuidance || {};
  const sources=[
    ['security.txt',policy],['robots.txt',robots],['サイトマップ',sitemap],['Webマニフェスト',snapshot.manifest],
    ['スタイルシート',snapshot.stylesheetResponse],
    ...(snapshot.linkedPageErrors || []).map(doc=>['案内ページ',doc])
  ].filter(([,doc])=>Number.isInteger(doc?.status) && doc.status>=400 && doc.status<=599);
  const errors=sources.map(([,doc])=>doc.errorHeaders).filter(Boolean);
  const errorSources=[...new Set(sources.filter(([,doc])=>doc.errorHeaders).map(([source])=>source))].join('・');
  const debugHeader=errors.some(h=>h.debugHeader===true);
  const policyReasons={
    missing:'標準の配置場所がHTTP '+policy.status+' を返しました。',
    redirect:'標準の配置場所が転送を返し、転送先の文書は取得していません。',
    mime:'標準の配置場所の応答が text/plain ではありません。',
    limit:'セキュリティ連絡先文書を読取上限内で取得できませんでした。',
    encoding:'本文またはcharsetがUTF-8の条件を満たしません。',
    armor:'署名付き文書の本文区切りを判読できません。'
  };
  const unread=policyReasons[policy.state] || 'この実行では標準の連絡先文書を取得できませんでした。';
  const facts = snapshot.dns || {};
  const available = key => facts[key]?.state === 'ok';
  const spf = facts.spf || {}, dmarc = facts.dmarc || {}, caa = facts.caa || {};
  const rpt = facts.rpt || {}, sts = facts.sts || {};
  const noInbound = available('mx') && facts.mx.nullMx;
  const dnsUnavailable = '今回のDNS照会では応答を確定できませんでした。';
  const noDirectDmarc = '入力ホスト名に直接指定されたポリシーを確認できません。親ドメインから継承する設定は管理画面で確認してください。';

  auto(61,dns,'SPFの送信元宣言','medium',
    !available('spf') ? 'unknown' : spf.count===1 ? 'pass' : spf.count>1 ? 'fail' : 'warn',
    !available('spf') ? dnsUnavailable : '入力ホスト名のTXTに含まれるSPF宣言は'+spf.count+'件です。',
    '実際の送信サービスを洗い出し、送信に使うドメインのSPF宣言をTXTレコード1件にまとめます。');
  const endings = {
    hardfail:['pass','最初に適用される all は不一致の送信元を拒否扱いにします。'],
    softfail:['warn','一覧外の送信元を弱い失敗として扱います。'],
    neutral:['warn','一覧外の送信元について判断を保留する設定です。'],
    allow:['fail','一覧外を含むすべての送信元を許可する設定です。'],
    redirect:['unknown','終端の判定は別のSPFポリシーへ委任されています。'],
    unspecified:['warn','一覧外の送信元に対する all または委任指定が見当たりません。'],
  };
  const ending = available('spf') && spf.count===1 ? endings[spf.ending] : null;
  auto(62,dns,'SPFの許可範囲の終端','medium',ending?.[0] || 'unknown',
    ending?.[1] || (!available('spf') ? dnsUnavailable : '単一のSPF宣言を特定できず、終端を評価できません。'),
    '正規メールがすべて認証されることを送信ログで確かめ、許可リスト外を -all で扱う方針を決めます。委任先を使う場合はその終端も確認します。');

  auto(63,dns,'DMARCの直接宣言','high',
    !available('dmarc') || !dmarc.count ? 'unknown' : dmarc.count===1 && dmarc.policy ? 'pass' : 'warn',
    !available('dmarc') ? dnsUnavailable : !dmarc.count ? noDirectDmarc :
      '直接のDMARC宣言は'+dmarc.count+'件で、方針を'+(dmarc.policy ? '読み取れました。' : '一意に読み取れません。'),
    '差出人ドメインに適用されるDMARCレコードを特定し、方針を直接指定する場合は _dmarc のTXTを1件に整理します。');
  const validPolicy = available('dmarc') && dmarc.count===1 && dmarc.policy;
  const policyUnavailable = !available('dmarc') ? dnsUnavailable : !dmarc.count ? noDirectDmarc : '直接宣言が複数あるか、方針を解釈できません。';
  auto(64,dns,'DMARCによる配送方針','medium',
    !validPolicy ? 'unknown' : dmarc.policy==='none' || dmarc.testing || dmarc.partialLegacy ? 'warn' : 'pass',
    !validPolicy ? policyUnavailable :
      '直接宣言の方針は '+dmarc.policy+' です。'+(dmarc.testing ? 'テストモードが指定されています。' : '')+
      (dmarc.partialLegacy ? '従来の受信実装で部分適用となる設定があります。' : ''),
    '正規の送信経路でSPFまたはDKIMの整合を確認し、隔離または拒否へ移します。テスト指定と旧式の適用割合も移行時に見直します。');
  auto(65,dns,'DMARC集計報告の受取設定','low',
    !validPolicy ? 'unknown' : dmarc.report ? 'pass' : 'warn',
    !validPolicy ? (!available('dmarc') ? dnsUnavailable : '有効な直接宣言の集計先を判定できません。') :
      dmarc.report ? 'ruaにメール受取先の指定を確認しました。' : 'ruaに解釈可能なメール受取先がありません。',
    '担当チームが監視する集計先をruaに登録し、外部事業者を使う場合は受信側の承認と実際の受領を確認します。');
  auto(66,dns,'証明書の発行先を定めるCAA','low',
    !available('caa') || !caa.count ? 'unknown' : caa.issue ? 'pass' : 'warn',
    !available('caa') ? dnsUnavailable : !caa.count ? '入力ホスト名に直接のCAAがありません。親ドメインの発行方針が適用される場合があります。' :
      caa.issue ? '直接のCAAに通常の証明書発行を管理するissue指定があります。' :
      caa.wildcardOnly ? '直接のCAAはワイルドカード証明書向けの発行指定だけを含みます。' : '直接のCAAに通常の証明書の発行指定がありません。',
    '証明書を更新する認証局と自動更新方式を確認し、適用すべきDNS階層のCAAにissueを設定します。');
  const dnssec=snapshot.dnssec;
  const validatedAddress=['A','AAAA'].includes(dnssec?.rrType) && ['validated','unsigned'].includes(dnssec?.state);
  auto(67,dns,'DNSSECの信頼の連鎖','medium',!validatedAddress?'unknown':dnssec.state==='validated'?'pass':'warn',
    !validatedAddress?'対象ホストのアドレス応答について、DNSSEC検証器で確かめた結果を取得できませんでした。':
    dnssec.state==='validated' && dnssec.validator==='cloudflare-doh'?'設定されたCloudflareのDNS over HTTPS検証器が、対象ホストの'+dnssec.rrType+'応答（別名経由を含む）の署名検証に成功したことを確認しました。':
    dnssec.state==='validated'?'ローカルのDNSSEC検証器で、対象ホストの'+dnssec.rrType+'レコードの署名を信頼の起点まで検証できました。':
    'ローカルのDNSSEC検証器が、対象ホストの'+dnssec.rrType+'レコードを署名による保護のない応答と分類しました。',
    'ゾーン署名を有効にして対応するDSを上位に登録し、鍵更新時も名前解決が続くことを検証します。');
  const spfStatus=!available('spf') ? 'unknown' : spf.count>1 || spf.syntax==='invalid' ? 'fail' :
    spf.count===0 || spf.dnsTerms>10 ? 'warn' : spf.syntax==='simple' ? 'pass' : 'unknown';
  auto(92,dns,'SPF構文とDNS参照の上限','high',spfStatus,
    !available('spf') ? dnsUnavailable : spf.count===0 ? '対象ホストにSPF宣言がありません。' :
    spf.count>1 ? '複数のSPF宣言があり、受信側で有効なポリシーを一意に選択できません。' :
    spf.syntax==='invalid' ? '単一のSPFに解釈できない機構名または無効なIP指定があります。' :
    spf.syntax==='simple' ? '単一のSPFは直接のIP・all機構だけで評価でき、追加DNS参照は0回です。' :
    '直接宣言にはDNS参照を伴いうる要素が'+(Number.isInteger(spf.dnsTerms)?spf.dnsTerms:'不明の')+'個あります。委任先を含む実行経路全体は確定していません。',
    '送信事業者の重複指定を整理し、includeやredirectを展開した各評価経路がDNS参照10回以内に収まることを確認します。');
  auto(93,dns,'MTA-STSのDNS告知','medium',
    noInbound ? 'na' : !available('sts') ? 'unknown' : sts.count===1 && sts.versionId ? 'pass' : 'warn',
    noInbound ? 'Null MXでメールの受信を行わないドメインです。' : !available('sts') ? dnsUnavailable :
      sts.count===1 && sts.versionId ? '直接のTXTにSTSv1と有効な形式のポリシーIDがあります。HTTPS側の配信設定は別途確認してください。' : '単一のSTSv1宣言と有効なIDの組み合わせを確認できません。',
    '受信ドメインのMTA-STSポリシーに正規MXを登録し、HTTPS配信と証明書を確認してから、対応するIDをDNSに告知します。');
  auto(94,dns,'SMTPのTLS配送レポート','low',
    noInbound ? 'na' : !available('rpt') ? 'unknown' : rpt.count===1 && rpt.report ? 'pass' : 'warn',
    noInbound ? 'Null MXでSMTP受信を行わないため対象外です。' : !available('rpt') ? dnsUnavailable :
      rpt.count===1 && rpt.report ? 'TLSRPTv1宣言と受取先の形式を確認しました。' : '送付先を伴う単一のTLSRPTv1宣言を確認できません。',
    '受信ドメインの _smtp._tls にTLSRPTv1と報告先を設定し、TLS配送失敗の集計を定期的に確認します。');

  const version = snapshot.opsHeaders?.versionShown;
  auto(24,files,'応答ヘッダーの製品バージョン','low',typeof version!=='boolean' ? 'unknown' : version ? 'warn' : 'pass',
    typeof version!=='boolean' ? '製品バージョン表示の観測値がありません。' : version ? '配信元を示すヘッダーにバージョン形式の表記がありました。' : '今回のServerとX-Powered-Byには数値版の表記を認めませんでした。',
    'Webサーバーとリバースプロキシでバージョン表示を抑え、アプリが自動追加する製品情報ヘッダーを取り除きます。');
  unavailable(25,files,'公開物の秘密情報管理','high','今回集計したのは公開ページの構造・配信設定・スクリプト宣言です。配布物全体の秘密情報点検の成否を示す証跡はありません。','認証用の秘密はサーバー側の保管領域に移します。公開履歴がある値は失効・再発行し、配布物とキャッシュを更新します。');
  const mapSignal=pages.some(p=>p.opsHeaders?.mapHeader===true || p.html?.sourceMapComment===true || p.scriptAssets?.mapSignal===true);
  const allMapInputs=pages.every(p=>{
    const h=p.html, assets=p.scriptAssets;
    const completeFiles=h?.linkedScriptCount===0 || (assets?.complete===true && assets.declared===h?.linkedScriptCount &&
      assets.inspected===assets.declared && assets.mapSignal===false);
    return h?.parsed && h.inlineScriptCoverage===true && completeFiles && h.sourceMapComment===false && p.opsHeaders?.mapHeader===false;
  });
  const mapsChecked=pages.reduce((n,p)=>n+(p.scriptAssets?.inspected || 0),0);
  auto(26,files,'公開ページと直接参照されたJavaScriptのソースマップ宣言','medium',mapSignal?'warn':allMapInputs?'pass':'unknown',
    mapSignal?'観測したHTMLまたはJavaScriptの応答ヘッダー・コメントにマップ参照が明記されています。マップの本文は取得していません。':
    allMapInputs?'公開HTML '+pages.length+'ページのインラインJavaScriptと、直接のscript参照 '+mapsChecked+'件を照合しました。観測したコメント・応答ヘッダーにマップ宣言はありません。動的に追加される資産は未観測です。':
    '直接のscript参照のうち照合できたのは'+mapsChecked+'件です。観測できないヘッダー、本文または参照先があり、マップ宣言の有無を確定できません。',
    '公開用ビルドではマップへのリンク出力を止め、障害解析用のマップだけをアクセス制限されたサービスへ別送します。');
  const generator = snapshot.html?.parsed===true ? snapshot.html.generatorMeta : undefined;
  auto(27,files,'生成ツール情報のHTML出力','low',typeof generator!=='boolean' ? 'unknown' : generator ? 'warn' : 'pass',
    typeof generator!=='boolean' ? 'HTML全体からgenerator指定を判定できません。' : generator ? 'HTMLにgeneratorのメタ情報があります。' : '解析したHTMLにはgeneratorのメタ情報がありません。',
    'CMSや静的サイト生成器のテンプレートを見直し、運用に不要なgeneratorメタ要素の出力を止めます。');
  const logSignal=pages.some(p=>p.html?.inlineConsoleLog===true);
  const allInline=pages.length>0 && pages.every(p=>p.html?.parsed===true && p.html?.inlineConsoleLog===false && p.html?.linkedScriptCount===0);
  auto(28,files,'観測ページ内の開発用ログ記述','low',logSignal?'warn':allInline?'pass':'unknown',
    logSignal?'公開HTMLに含まれるインラインJavaScriptにconsole.logの呼び出し記述があります。実行内容は収集していません。':
    allInline?'観測したHTML '+pages.length+'件に外部ファイル参照のscript要素がなく、解析できたインラインJavaScriptにもconsole.log記述はありません。動的にロードするコードは範囲外です。':'リンク先のJavaScriptや未解析の本文を含めたログ記述の有無は確定できません。',
    '開発ログをビルド時に除去し、利用者の端末へ入力内容や内部状態を書き出す設定を見直します。');
  unavailable(68,files,'運用管理ファイルの配布除外','high','通常のページ応答にはデプロイ対象の全一覧と除外規則が含まれず、運用ファイルの公開範囲を確定できません。','公開可能な生成物だけを配信ディレクトリへ配置し、環境設定や管理用データは別の保護領域で管理します。');
  const policyRead=policy.state==='read';
  auto(69,files,'セキュリティ連絡窓口の公開','low',policyRead ? policy.validContacts>0 ? 'pass' : policy.unsupportedContacts>0 ? 'unknown' : 'warn' :
    ['missing','mime','encoding','armor'].includes(policy.state) ? 'warn' : 'unknown',
    policyRead ? '標準の連絡先文書に、対応できるURI書式のContactを'+policy.validContacts+'件確認しました。'+(policy.unsupportedContacts>0?'自動判定の対象外のURI方式もあります。':'')+'実際の受付や返信は観測範囲外です。' : unread,
    'security.txtに担当窓口を記載し、受領確認と担当者への引き継ぎ手順を整備します。');
  const expiryLabels={current:'Expiresは観測時刻より先に設定されています。',expired:'Expiresの日時が観測時刻を過ぎています。',
    invalid:'Expiresの日時がRFC 3339の書式で成立しません。',absent:'本文にExpiresがありません。',duplicate:'本文にExpiresが複数あります。',unknown:'Expiresの時刻比較に必要な情報を解釈できません。'};
  auto(70,files,'連絡先文書の有効期限','low',policyRead ? policy.expiry==='current'?'pass':policy.expiry==='expired'?'fail':
    ['absent','invalid','duplicate'].includes(policy.expiry)?'warn':'unknown' : policy.state==='missing'?'na':'unknown',
    policyRead ? expiryLabels[policy.expiry] || expiryLabels.unknown : unread,
    'Expiresにタイムゾーン付きの期限を設定し、期限前に担当チームへ通知する予定を登録します。');
  const readRobots=robots.state==='read' && !robots.malformed && robots.groups>0;
  auto(71,files,'robots.txtのルールに記載されたパス','medium',
    robots.state==='missing'?'na':readRobots && robots.detailed===0?'pass':'unknown',
    robots.state==='missing'?'標準のrobots.txtがHTTP '+robots.status+'を返し、評価する案内文がありません。':
    readRobots ? '公開robots.txtのAllow・Disallowは'+robots.rules+'件、全体指定や空欄以外のパス指定は'+robots.detailed+
    '件です。'+(robots.detailed?'そのパスの機密性は公開ルールから確定できません。':'各ページやディレクトリを名指しする指定はありません。') :
    'robots.txtをUTF-8のテキストとして取得し、有効なユーザーエージェントとルールを確認することができませんでした。',
    '非公開ページは認可で保護し、robots.txtには検索ロボットへの案内に必要な範囲だけを記載します。');
  const confirmedMap=sitemap.state==='read' && sitemap.entries>0 && sitemap.invalid===0 && sitemap.entries===sitemap.publicMatches;
  const mapEvidence=sitemap.state==='read' ? '広告されたサイトマップの掲載'+sitemap.entries+'件中、同じ実行で公開HTMLの正常応答を確認したURLは'+sitemap.publicMatches+'件です。'+
    (sitemap.invalid?'locの書式または個数に不備があります。':confirmedMap?'CMS上の承認手順は別途確認してください。':'未照合の掲載先の可視性は確定できません。') :
    sitemap.state==='index'?'公開された文書はサイトマップ索引です。子サイトマップにある掲載URLは観測範囲外です。':
    sitemap.state==='missing'?'robots.txtが示したサイトマップはHTTP '+sitemap.status+' を返し、掲載URLを照合できません。':
    sitemap.state==='format'?'公開されたサイトマップから対象形式のUTF-8 XMLを読み取れず、掲載URLを照合できません。':
    'robots.txtの同一オリジンの標準サイトマップ宣言と、その文書の掲載内容の両方を確認できません。';
  auto(72,files,'サイトマップ掲載URLと公開HTMLの照合','medium',confirmedMap?'pass':'unknown',mapEvidence,
    '公開承認済みの正規URLだけを出力するよう生成条件を変更し、下書きや会員向けページを対象外にします。');
  const badPolicy=['mime','encoding','armor'].includes(policy.state);
  auto(91,files,'security.txtの配信・必須フィールドの形式','low',policyRead ?
    !policy.syntax || policy.canonicalMatches===false?'warn':policy.expiry==='unknown' || (policy.canonicalListed && policy.canonicalMatches===null)?'unknown':'pass' :
    badPolicy?'warn':policy.state==='missing'?'na':'unknown',
    policyRead ? (policy.syntax ? 'UTF-8テキスト、必須の連絡URI・期限とフィールド書式を確認しました。' : '取得した連絡先文書の必須項目またはフィールド書式に不備があります。')+
    (policy.canonicalMatches===false?'Canonicalに取得元URLが含まれません。':policy.canonicalListed && policy.canonicalMatches===null?'Canonicalと取得元の一致は未確定です。':'')+'署名の信頼性は評価範囲外です。' : unread,
    '標準のwell-known配置を使い、ContactをURI形式、ExpiresをRFC 3339形式に整え、UTF-8のテキストとして配信します。');
  unavailable(110,files,'サーバーやCMSの初期同梱物','medium','導入した製品の初期同梱物と本番公開許可一覧は、公開HTMLの観測範囲外です。','初期ページやサンプルを本番用パッケージから外し、製品更新のたびに差分を確認します。');
  unavailable(111,files,'公開ディレクトリの一覧表示','medium','指定ページと通常リンクの応答からは、各配信ディレクトリの自動索引の有効範囲を確定できません。','公開用ディレクトリの自動索引を無効化し、閲覧を認める資料だけを明示したページで案内します。');
  unavailable(112,files,'バックアップ・旧版の保管場所','high','公開ページの配信応答だけでは、復旧用データの保管先とアクセス権を識別できません。','復旧用ファイルを読み取り制限のある別ストレージに移し、差分配布でも旧ファイルを取り除く手順を設定します。');
  unavailable(113,files,'ソースマップに含まれる原文','medium',mapSignal?'参照はありますが、マップ本文と原文の同梱設定を観測していません。':allMapInputs?'照合したHTMLと直接参照されたJavaScriptにマップ宣言はありません。別途配置されたマップの有無・同梱内容は観測できません。':'マップ本文や公開ビルドの原文同梱設定を観測していません。','原文を含むマップは障害監視側へ限定して配置し、公開が必要なマップは原文埋め込みを無効化します。');
  unavailable(114,files,'CMSのセットアップと管理入口','medium','通常の公開ページからは、CMSのセットアップ完了状態や管理者向けの認証設定を確認できません。','セットアップ機能を無効化し、管理入口に多要素認証と運用者向けのアクセス条件を適用します。');
  unavailable(115,files,'API仕様と開発者向け画面','medium','公開ページの観測には、API仕様書や社内用コンソールの公開許可方針と実際の権限の対応が含まれません。','公開仕様書は承認した情報に絞り、社内の仕様や対話型開発コンソールは認証のある環境に配置します。');
  unavailable(116,files,'旧サイト・検証画面の廃止管理','medium','通常の公開リンクの一部を取得した結果から、廃止済み・検証用経路の配信状態を網羅できません。','使わなくなった経路を配信設定から外し、検証サイトは独立した認証付き環境に移します。');
  const metadataSample=children.filter(p=>typeof p.opsHeaders?.versionShown==='boolean');
  const versionSignal=metadataSample.some(p=>p.opsHeaders.versionShown) || errors.some(h=>h.versionShown===true);
  auto(122,files,'下層・エラー応答の製品情報とデバッグ表示','medium',versionSignal || debugHeader?'warn':'unknown',
    '追加の公開HTML '+metadataSample.length+'件と、エラー応答 '+errors.length+'件'+(errorSources?'（'+errorSources+'）':'')+'のヘッダーを集計しました。'+
    (versionSignal?'版数形式の表記があります。':'')+(debugHeader?'エラー応答がデバッグ用の識別子またはリンクを告知しました。':'')+(!versionSignal && !debugHeader?'エラー本文の詳細表示までは確認できません。':''),
    'CDN、アプリ、エラー用テンプレートに共通の情報制御を適用し、リリース確認対象に下層ページも含めます。');

  let rootPage = false;
  // n8n Code sandbox does not always expose the WHATWG URL global.
  if (typeof snapshot.url==='string') rootPage = /^https:\/\/[^/?#]+\/?$/i.test(snapshot.url);
  const root= rootPage ? snapshot : children.find(p=>p.isHomepage===true);
  const status = root?.statusCode;
  auto(33,http,'トップページのHTTP応答','high',!Number.isInteger(status) ? 'unknown' : status>=200 && status<300 ? 'pass' : 'fail',
    !root ? '入力は下層ページで、追加の観測にもトップページの応答がありません。' : Number.isInteger(status) ? 'トップページのHTTPステータスは'+status+'です。' : '応答ステータスの観測値がありません。',
    '公開トップの配信経路とヘルスチェックを見直し、最終URLが正常なHTMLを200番台で返すことを確認します。');
  const missingDoc=sources.find(([,doc])=>[404,410].includes(doc.status));
  auto(76,http,'観測した公開資料の未検出・削除応答','medium',missingDoc?'pass':'unknown',
    missingDoc?missingDoc[0]+'への要求で HTTP '+missingDoc[1].status+' を観測しました。この判定は当該URLの状態コードだけを評価します。':'実際に取得したURLに404・410の応答がなく、未登録ページの振る舞いを確認できません。',
    '未登録・削除済みのページには適切な404または410を設定し、案内ページの本文とHTTP状態をそろえます。');
  auto(77,http,'本番エラーの利用者向け表示','high',debugHeader?'warn':'unknown',
    debugHeader?'観測したエラー応答（'+errorSources+'）の中に、デバッグ用の識別子またはリンクをヘッダーで告知する応答がありました。エラー本文は未評価です。':
    errors.length?'公開資料のエラー応答を観測しましたが、ヘッダーからはエラー本文に表示する情報を確定できません。':'観測した公開資料には評価できるエラー応答がなく、利用者向けのエラー表示を確定できません。',
    '本番で詳細エラー表示を無効化し、調査用ログはリクエスト識別子で利用者向け画面と対応付けます。');
  const rootHeaders=snapshot.headers;
  const cspHeader=[].concat(rootHeaders?.['content-security-policy']||[]).some(v=>v.trim());
  const hstsHeader=[].concat(rootHeaders?.['strict-transport-security']||[]).some(v=>/(?:^|;)\s*max-age\s*=\s*"?[1-9]\d*"?\s*(?:;|$)/i.test(v));
  const sniffHeader=[].concat(rootHeaders?.['x-content-type-options']||[]).some(v=>v.trim().toLowerCase()==='nosniff');
  const comparable=errors.filter(error=>hstsHeader || sniffHeader || (error.html && cspHeader));
  const missingHeaders=new Set();
  for (const error of comparable) {
    if (hstsHeader && !error.hsts) missingHeaders.add('HSTS');
    if (sniffHeader && !error.nosniff) missingHeaders.add('nosniff');
    if (error.html && cspHeader && !error.csp) missingHeaders.add('CSP');
  }
  auto(78,http,'観測できたエラー応答の保護ヘッダー','medium',!comparable.length?'unknown':missingHeaders.size?'warn':'pass',
    !errors.length?'今回の公開資料の取得では比較できるエラー応答ヘッダーがありません。':
    !comparable.length?'観測したエラー応答と正常HTMLで比較できる有効な保護ヘッダーがありません。':
    '正常HTMLとエラー応答'+comparable.length+'件で、種類に応じて保護ヘッダーを比較しました。エラーを観測した資料は'+errorSources+'です。'+
    (missingHeaders.size?'いずれかのエラー応答に '+[...missingHeaders].join('・')+' がありません。':'比較対象の保護ヘッダーは各応答にもあります。'),
    'アプリとCDNのエラー応答にも必要なCSP、nosniff、キャッシュ方針を適用し、状態コード別にテストします。');
  const allowExtended=pages.some(p=>p.opsHeaders?.allowExtended===true);
  const explicitReadOnly=pages.every(p=>p.opsHeaders?.allowReadOnly===true && p.opsHeaders?.allowDeclared===true);
  auto(124,http,'公開ページがAllowで告知するHTTPメソッド','medium',allowExtended?'warn':explicitReadOnly?'pass':'unknown',
    allowExtended?'通常の公開ページ応答のAllowヘッダーがTRACEまたはCONNECTを告知しています。利用の必要性を確認してください。':
    explicitReadOnly?'観測した公開HTML '+pages.length+'件すべてのAllowはGETを含み、GET・HEAD・OPTIONSの範囲内です。実際のメソッド実行や未観測ルートは評価していません。':
    pages.some(p=>p.opsHeaders?.allowDeclared)?'公開ページのAllowを観測しましたが、全観測ページで読み取り用の告知に限定されているかは確定できません。':'通常のページ取得では、サーバーが受理するメソッドの全容を示す情報は得られません。',
    'ルートごとに許すメソッドを列挙し、不要な操作を無効化したうえでAllowの内容を実装とそろえます。');
  unavailable(126,http,'転送先パラメーターの制限','high','入力URLに外部の転送先を与えていないため、任意の転送先を受理するかはこの観測から確定できません。','転送先は登録済みの識別子から決定するか、正規化した送信先を許可リストで照合し、未登録なら安全な既定画面に戻します。');
  return rows;
}
if (typeof module!=='undefined' && module.exports) module.exports = {ops127};
