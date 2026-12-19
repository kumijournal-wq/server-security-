// Runs in the n8n Code node as well as in the local tests. Only summarised inputs are used.
function transport127(snapshot, legacyReport, evaluatePage) {
  const rows = [];
  const previous = new Map(legacyReport.checks.map(check => [check.id, check]));
  const tls = snapshot.tls ?? {};
  const headers = snapshot.headers ?? {};
  const facts = snapshot.headerFacts ?? {};
  const cookies = facts.cookies;
  let category = '通信と証明書';
  const unknown = 'この観測データには判定に必要な情報がありません。';
  const noCookie = '対象となるCookieはこの応答にありません。';
  function add(number, title, priority, status, evidence, advice) {
    rows.push({number, category, title, priority, status, evidence, advice, source:'auto'});
  }
  function reuse(number,id,overrides={}) {
    rows.push({...previous.get(id),number,category,source:'auto',...overrides});
  }
  function values(name) { return [].concat(headers[name] ?? []); }
  function controlsHeader(number,title,priority,raw,accepted,advice) {
    const status = raw === undefined ? 'unknown' : accepted.includes(raw) ? 'pass' : 'warn';
    const evidence = raw === undefined ? unknown : raw === 'absent' ? '今回の応答に明示設定がありません。'
      : raw === 'invalid' ? '複数の値または未対応の設定値があり、方針を特定できません。' : '今回の設定値は '+raw+' です。';
    add(number,title,priority,status,evidence,advice);
  }
  function cookieRule(number,title,priority,applicable,issue,negativeStatus,advice) {
    const known = Number.isInteger(applicable) && Number.isInteger(issue);
    const status = !known ? 'unknown' : !applicable ? 'na' : issue ? negativeStatus : 'pass';
    const evidence = !known ? unknown : !applicable ? noCookie : '今回発行された対象Cookie '+applicable+'件中、確認が必要なものは'+issue+'件です。';
    add(number,title,priority,status,evidence,advice);
  }
  const https = snapshot.url.startsWith('https://');
  add(1,'HTMLのHTTPS配信','high',https?'pass':'fail',https?'指定ページのHTMLをHTTPSで受け取りました。':'HTML取得のURLがHTTPSではありません。','ページの公開URLをHTTPSに統一し、サイト内リンク・配信元にもHTTPSを指定します。');
  const validTo = Date.parse(tls.validTo);
  const checkedAt = Date.parse(snapshot.checkedAt);
  const knownDates = Number.isFinite(validTo) && Number.isFinite(checkedAt);
  add(2,'接続先の証明書の現在の有効性','high',tls.authorized===false || (knownDates && validTo<=checkedAt) ? 'fail' : tls.authorized===true && knownDates?'pass':'unknown',
    tls.authorized===true && knownDates && validTo>checkedAt?'TLS接続時に対象ホスト名と有効期間の検証を通過しました。':tls.authorized===false || (knownDates && validTo<=checkedAt)?'証明書の検証結果または有効期間が条件を満たしません。':unknown,
    '配信ホスト名をSANに含む有効な証明書を適用し、配信装置の時刻と証明書の切替日を確認します。');
  reuse(3,'tls-trust',{title:'証明書チェーンの信頼',advice:'サーバー証明書と発行元の中間証明書を正しい順で配信し、一般的な信頼ストアから検証できる構成を維持します。'});
  const httpEntry = snapshot.httpEntry;
  let redirectStatus = 'unknown';
  let redirectEvidence = 'HTTP入口の応答を取得できず、HTTPSへの転送を確認できませんでした。';
  if (httpEntry?.state === 'observed' && Number.isInteger(httpEntry.status)) {
    const code = httpEntry.status;
    const redirects = [301,302,303,307,308].includes(code);
    const target = httpEntry.redirect;
    redirectEvidence = '同じホストのHTTP入口 / へのHEADが '+code+' を返しました。';
    if (redirects && target === 'same-https') {
      redirectStatus = 'pass'; redirectEvidence += '転送先は同じサイトのHTTPSです。';
    } else if (redirects && target === 'other-https') {
      redirectStatus = 'warn'; redirectEvidence += '転送先は別ホストのHTTPSです。意図した正規ホストか確認してください。';
    } else if (redirects || (code >= 200 && code < 300)) {
      redirectStatus = 'fail'; redirectEvidence += 'この応答からHTTPSへの転送を確認できません。';
    } else {
      redirectEvidence += 'この応答だけでは通常のページ取得時の転送方針を確定できません。';
    }
  }
  add(4,'HTTP入口からHTTPSへの転送','high',redirectStatus,redirectEvidence,'HTTPの仮想ホストまたはCDNに、同じサイトのHTTPS正規URLへの恒久転送を設定します。');
  reuse(5,'hsts');
  reuse(6,'hsts-duration');
  const enabled = previous.get('hsts').status==='pass';
  const hsts = values('strict-transport-security')[0] ?? '';
  const hasHsts = key => hsts.split(';').some(value=>value.trim().toLowerCase()===key);
  const subdomains = enabled && hasHsts('includesubdomains');
  const preload = subdomains && hasHsts('preload') && previous.get('hsts-duration').status==='pass';
  add(7,'子ドメインへのHSTS継承','medium',!enabled?'na':subdomains?'pass':'warn',!enabled?'有効なHSTSの設定後に判定します。':subdomains?'includeSubDomains が指定されています。':'includeSubDomains の指定を確認できません。',
    '配下の全ホストのHTTPS対応を棚卸しし、移行完了後にHSTSへ includeSubDomains を追加します。');
  add(8,'HSTS事前登録に使うヘッダー条件','low',preload?'pass':'warn',preload?'取得ホストで1年以上の保持期間・子ドメイン適用・preload宣言を確認しました。登録状態は別途確認します。':'取得ホストでは1年以上の保持期間・子ドメイン適用・preload宣言がそろっていません。',
    '事前登録を運用する場合はベースドメインの全子ホストでHTTPSを維持できることを確かめ、要件を満たしてから登録状況を確認します。');
  const legacyProtocols=['SSLv2','SSLv3','TLSv1','TLSv1.0','TLSv1.1'];
  const knownProtocols=[...legacyProtocols,'TLSv1.2','TLSv1.3'];
  const pageOrigin=/^https:\/\/[^/?#]+/i.exec(snapshot.url)?.[0];
  const sameOriginPages=(snapshot.pages || []).filter(page=>pageOrigin && page.url?.startsWith(pageOrigin+'/') && page.tls?.authorized===true);
  const negotiated=[tls.protocol,...sameOriginPages.map(page=>page.tls.protocol)].filter(version=>knownProtocols.includes(version));
  const legacyVersion=negotiated.find(version=>legacyProtocols.includes(version));
  const versionEvidence=negotiated.length ?
    '取得した同一オリジンの公開HTMLで、TLSバージョンを'+negotiated.length+'接続分確認しました。観測値は '+[...new Set(negotiated)].join('、')+' です。' :
    '接続で選択されたTLSバージョンを特定できません。';
  add(79,'受け付けるTLSの最低バージョン','high',legacyVersion?'fail':'unknown',
    versionEvidence+(legacyVersion?'TLS 1.2未満で成立した接続があります。':'今回選択されたバージョンだけでは古いTLSの受付可否を確定できません。'),
    'CDNのTLSポリシーとサーバーのプロトコル設定で最小バージョンを1.2以上に引き上げ、必要な利用端末との互換性を確認します。');
  const cipher = typeof tls.cipher==='string' && /^(?:TLS_[A-Z\d_]+|(?:ECDHE|DHE|AES|DES|RC4)[A-Z\d_-]+)$/.test(tls.cipher) && tls.cipher.length<=90 ? tls.cipher : '';
  const aead = /^(?:TLS_(?:AES_(?:128|256)_GCM|CHACHA20_POLY1305)|TLS_(?:ECDHE|DHE)_(?:RSA|ECDSA)_WITH_(?:AES_(?:128|256)_GCM|CHACHA20_POLY1305)|(?:ECDHE|DHE)-(?:RSA|ECDSA)-(?:AES(?:128|256)-GCM|CHACHA20-POLY1305))/;
  add(80,'接続で選択された暗号スイート','high',!cipher?'unknown':aead.test(cipher)?'pass':'warn',cipher?'TLSで選ばれたスイートは '+cipher+' です。':unknown,'TLS 1.3または順方向秘匿性のある鍵交換とAEADを用いるTLS 1.2の構成を優先し、配信設定の許可スイートを見直します。');
  let ocspStatus='unknown', ocspEvidence='証明書の失効情報の同送状態を観測できませんでした。';
  if (tls.ocspStapled===true) {
    ocspStatus='pass';
    ocspEvidence='今回のTLS接続でOCSP応答が同送されました。応答の期限と署名はこの判定の範囲外です。';
  } else if (tls.ocspStapled===false) {
    if (tls.ocspAdvertised===true) {
      ocspStatus='warn';
      ocspEvidence='証明書がOCSP応答先を案内していますが、今回の接続にステープルはありません。';
    } else if (tls.ocspAdvertised===false) {
      ocspStatus='na';
      ocspEvidence='この証明書にはOCSP応答先の案内がなく、今回の接続にもステープルはありません。';
    } else ocspEvidence='ステープルを受け取りませんでした。証明書がOCSPを利用するかは観測できませんでした。';
  }
  add(81,'証明書のOCSPステープリング','low',ocspStatus,ocspEvidence,'認証局がOCSP応答を提供する証明書では、配信装置でステープリングの設定と応答の有効期限を監視します。');
  reuse(82,'tls-expiry');
  add(83,'指定URLからHTTPへの転送','high',snapshot.redirectDowngrade?'fail':https && snapshot.statusCode>=200 && snapshot.statusCode<300?'pass':'unknown',snapshot.redirectDowngrade?'HTTPSの応答がHTTPへの転送を指示しました。':https && snapshot.statusCode>=200 && snapshot.statusCode<300?'観測した経路はHTTPSでHTMLを返し、HTTPへの転送はありませんでした。':unknown,
    '正規URLの生成と転送先をHTTPSに固定し、リバースプロキシの外部スキーム認識も確認します。');

  category='コンテンツ制御（CSP）';
  const policies = values('content-security-policy').flatMap(line=>line.split(',')).map(serialized=>{
    const directives=new Map();
    for(const part of serialized.split(';')) {
      const [name,...sources]=part.trim().toLowerCase().split(/\s+/);
      if(name && !directives.has(name)) directives.set(name,sources);
    }
    return directives;
  }).filter(p=>p.size);
  const cspOk = previous.get('csp-enforced').status==='pass';
  const htmlParsed = snapshot.html?.parsed===true && typeof snapshot.html?.metaCsp === 'boolean';
  const meta = htmlParsed && snapshot.html.metaCsp===true;
  const policy = facts.policy;
  add(9,'ページへのCSPの導入','high',cspOk || meta?'pass':htmlParsed?'fail':'unknown',cspOk?'応答ヘッダーに強制適用用の制御ディレクティブがあります。':meta?'head内に読込元を制限するCSPのmeta宣言があります。':'強制用ヘッダーを確認できません。'+(htmlParsed?'HTMLでも有効なmeta宣言を確認できません。':'HTML側の宣言は未確認です。'),
    'ページが利用する配信元を列挙し、検証した制御をCSPとして配信します。埋め込み制限などはHTTPヘッダーに設定します。');
  reuse(10,'csp-inline');
  reuse(11,'csp-eval');
  const has = key=>policies.some(p=>p.has(key));
  const noCsp = '強制適用するCSPヘッダーがある場合に判定します。';
  function csp(number,title,priority,condition,yes,no,advice) {
    add(number,title,priority,!policies.length?'na':condition?'pass':'warn',!policies.length?noCsp:condition?yes:no,advice);
  }
  csp(12,'CSPの既定の読込元','medium',has('default-src'),'default-src が指定されています。','配信元の既定値を指定する default-src がありません。',"default-src 'self' または 'none' を基本にして、個別のリソースで必要な配信元だけを追加します。");
  const sourceLists=policies.flatMap(p=>[...p.entries()].filter(([key])=>/-src(?:-elem|-attr)?$/.test(key) || ['base-uri','form-action','frame-ancestors'].includes(key)).map(([,list])=>list));
  const sources=sourceLists.flat();
  const wide=sources.some(s=>s==='*' || ['https:','http:','wss:','ws:'].includes(s) || /^(?:(?:https?|wss?):\/\/)?\*(?::|\/|$)/.test(s));
  csp(13,'CSPの広すぎる配信元指定','high',!wide && sourceLists.length>0,'読込元などのソース指定に全ホストやウェブスキーム一括の許可は見つかりません。',wide?'少なくとも1つのポリシーに全ホストまたはウェブスキーム一括の許可があります。ポリシーの組み合わせも確認してください。':'配信元を限定するディレクティブがありません。','機能ごとの配信元を洗い出し、ワイルドカードやスキーム一括許可を必要なホストに置き換えます。');
  const cleartext=sources.some(s=>/^(?:http|ws):(?:\/\/|$)/.test(s));
  csp(14,'CSP配信元の暗号化','high',!cleartext && sourceLists.length>0,'明示された配信元にHTTPまたは平文WebSocketの指定は見つかりません。',cleartext?'配信元の指定にHTTPまたは平文WebSocketが含まれます。':'暗号化された配信元に限定するためのソース指定がありません。','対象の外部資産・接続先を先にHTTPSまたはWSSへ移し、CSPから平文の配信元指定を削除します。');
  const reporting = policy && (policy.reportGroup || policy.reportUri);
  add(15,'CSP違反の報告先設定','low',!policy?'unknown':!policies.length && !values('content-security-policy-report-only').length?'na':reporting?'pass':'warn',!policy?unknown:reporting?'HTTPS向けのreport-uri、またはReporting-Endpointsに対応するreport-toグループがあります。実際の到達は運用側で確認してください。':policy.fallbackOnly?'report-uriの設定はありますが、優先されるreport-toに対応するHTTPS報告先が見つかりません。':'対応するHTTPS報告先をヘッダーから特定できません。','Reporting-Endpoints に収集先のHTTPS URLを定義してCSPの report-to と対応させ、必要なブラウザー向けに report-uri も管理します。');
  reuse(84,'csp-enforced');
  const required=['object-src','base-uri','form-action','frame-ancestors'];
  const missing=required.filter(key=>!has(key));
  csp(85,'CSPのオブジェクト・基準URL・フォーム・埋め込み制御','high',!missing.length,'4種のディレクティブが明示されています。','未指定の制御は '+missing.join('、')+' です。',"object-src・base-uri で不要な読み込みや基準URLの変更を抑え、form-action と frame-ancestors に業務上必要なオリジンを明示します。");
  add(86,'Trusted Typesの強制','low',!policies.length?'na':!policy?'unknown':policy.trustedTypes?'pass':'warn',!policies.length?noCsp:!policy?unknown:policy.trustedTypes?"require-trusted-types-for 'script' を強制ヘッダーで確認しました。":"強制ヘッダーにスクリプト向けのTrusted Types必須化がありません。","対応ブラウザーで既存のDOM更新処理を検証し、Trusted Typesポリシーを定義してから require-trusted-types-for 'script' を有効化します。");

  category='応答ヘッダー';
  reuse(16,'frame-policy');
  // A nonconforming value must never result in a second, overlapping declaration.
  const observed = !snapshot.pageFailure && snapshot.statusCode>=200 && snapshot.statusCode<300 && Boolean(snapshot.headers);
  reuse(17,'nosniff',{headerAbsent:observed && !Object.hasOwn(headers,'x-content-type-options')});
  reuse(18,'referrer',{headerAbsent:observed && !Object.hasOwn(headers,'referrer-policy')});
  add(19,'カメラ・位置情報などの権限方針','low',facts.permissions===undefined?'unknown':facts.permissions==='restricted'?'pass':'warn',facts.permissions===undefined?unknown:facts.permissions==='restricted'?'Permissions-Policyで少なくとも1つの機密機能が明示的に無効です。':'Permissions-Policyで機密機能を明示的に無効化する指定を確認できません。','不要なカメラ・マイク・位置情報を選び、Permissions-Policy の camera=()、microphone=()、geolocation=() などで無効にします。');
  controlsHeader(20,'別ウィンドウとの参照関係（COOP）','low',facts.coop,['same-origin','same-origin-allow-popups','noopener-allow-popups'],'外部の認証・決済ポップアップとの連携を試したうえで、通常の画面に Cross-Origin-Opener-Policy: same-origin を適用します。');
  controlsHeader(21,'外部リソースの読み込み条件（COEP）','low',facts.coep,['require-corp','credentialless'],'オリジン分離を使うページでは埋め込み元のCORS・CORP対応を確認し、COEPに require-corp または credentialless を選びます。');
  controlsHeader(22,'リソースを利用できるサイトの範囲（CORP）','low',facts.corp,['same-origin','same-site'],'同一オリジン専用のリソースに Cross-Origin-Resource-Policy: same-origin を付け、外部公開する資産だけ共有範囲を調整します。');
  controlsHeader(23,'旧式プラグインのドメイン間許可','low',facts.legacyCrossDomain,['none'],'旧式のポリシーファイルを利用しない配信元では X-Permitted-Cross-Domain-Policies: none を指定します。');
  rows.at(-1).headerAbsent = observed && facts.legacyCrossDomain==='absent';
  // Reuse the single-page policy parser, including HSTS validity and CSP precedence.
  // The collector supplies only successful same-origin HTML snapshots.
  const pageSamples=[snapshot,...(snapshot.pages || [])];
  const observations=pageSamples.map((page,index)=>{
    const checks=index===0 ? legacyReport.checks : evaluatePage?.(page)?.checks || [];
    const states=Object.fromEntries(checks.map(c=>[c.id,c.status]));
    const fields=[].concat(page.headers?.['content-security-policy'] || []);
    const frameDirective=fields.some(s=>/(?:^|[;,])\s*frame-ancestors(?:\s|[;,]|$)/i.test(s));
    return {page,states,frameDirective};
  });
  const count=observations.length;
  const scopeText='取得した公開HTML '+count+'ページ';
  const missed=Number.isInteger(snapshot.coveragePages?.requested) && Number.isInteger(snapshot.coveragePages?.observed)
    ? Math.max(0,snapshot.coveragePages.requested-snapshot.coveragePages.observed) : 0;
  const coverageText=missed ? ' 別の候補'+missed+'件は取得できませんでした。':'';
  const policiesCompared=['hsts','frame-policy','csp-enforced','nosniff'];
  const allKnown=observations.every(o=>policiesCompared.every(k=>o.states[k] && o.states[k]!=='unknown'));
  const differences=policiesCompared.filter(k=>new Set(observations.map(o=>o.states[k])).size>1).length;
  const allProtected=observations.every(o=>policiesCompared.every(k=>o.states[k]==='pass'));
  let comparisonStatus='unknown', comparisonEvidence=scopeText+'。ページ間で方針を比較するには複数ページのヘッダーが必要です。';
  if(count>=2 && allKnown) {
    comparisonStatus=differences || !allProtected ? 'warn' : missed ? 'unknown' : 'pass';
    comparisonEvidence=scopeText+'のHSTS・埋め込み制限・CSP・nosniffを比較し、4項目中'+differences+'項目に判定の違いがありました。'
      +(!allProtected?'観測範囲に未設定または要確認の項目があります。':'観測した各ページで4項目とも有効でした。');
  }
  add(97,'観測ページ間の保護ヘッダーの一貫性','medium',comparisonStatus,comparisonEvidence+coverageText,'主要ページの種類を一覧にし、CDN・Webサーバー・アプリの共通設定と例外を照合して差分を解消します。');
  function across(number,title,priority,inspect,label,advice) {
    const results=observations.map(inspect);
    const good=results.filter(x=>x==='pass').length;
    const failures=results.filter(x=>x==='fail').length;
    const warnings=results.filter(x=>x==='warn').length;
    const status=failures?'fail':warnings?'warn':count<2 || good!==count || missed?'unknown':'pass';
    const evidence=scopeText+'中、'+label+'を確認できたのは'+good+'件です。'
      +(failures || warnings?'未設定・要確認は'+(failures+warnings)+'件です。':'')
      +(count===1?'比較対象となる追加ページはありません。':'')
      +'取得範囲外の応答にはこの結果を適用できません。'+coverageText;
    add(number,title,priority,status,evidence,advice);
  }
  across(117,'観測したHTTPSページのHSTS','high',o=>o.states.hsts,'有効なHSTS','HTTPS終端の共通ルールでHSTSを付与し、キャッシュ・エラー応答にも同じ設定が適用されることを確認します。');
  across(118,'観測したHTMLの埋め込み制限','high',o=>o.states['frame-policy'],'埋め込み元の限定','通常画面とエラーテンプレートの双方に埋め込み制限を適用し、外部埋め込みが必要な画面のみ個別に許可します。');
  across(119,'観測したHTMLのCSP frame-ancestors','high',o=>o.frameDirective?o.states['frame-policy']:'fail','許可元を限定するframe-ancestors','HTMLの共通レスポンス処理で frame-ancestors を含むCSPを送り、埋め込み許可リストの例外を管理します。');
  across(120,'観測した応答のMIME推測制限','medium',o=>o.states.nosniff,'nosniff','Content-Typeの配信表を整備し、CDNの静的資産とアプリのエラー応答にも nosniff を付与します。');

  category='CORS';
  const origin = facts.corsOrigin;
  const scope = {any:'全オリジン',opaque:'nullオリジン',specific:'特定のオリジン',invalid:'無効な値または複数の値',absent:'指定なし'};
  add(29,'CORSの読み取り許可元','high',origin===undefined?'unknown':origin==='absent'?'na':origin==='specific'?'pass':origin==='opaque'?'fail':'warn',origin===undefined?unknown:'Originを送らず取得した応答の許可元は「'+scope[origin]+'」です。','非公開データを返す経路では利用元を事前登録したHTTPSオリジンに限定し、公開データのワイルドカードは用途を確認します。');
  const credentials=facts.credentials;
  const conflict=credentials==='enabled' && ['any','opaque','invalid','absent'].includes(origin);
  add(30,'認証情報付きCORSの整合性','high',credentials===undefined || origin===undefined?'unknown':credentials==='absent'?'na':conflict || credentials==='invalid'?'warn':'pass',
    credentials===undefined || origin===undefined?unknown:credentials==='absent'?'今回の応答は認証情報の共有許可を返していません。':conflict?'認証情報の共有許可に対し、明示的な単一の許可元を確認できません。':credentials==='invalid'?'認証情報の共有許可に有効な単一のtrue値を確認できません。':'認証情報の共有許可と、単一の明示オリジンが組み合わされています。',
    '共有が必要な経路だけに Access-Control-Allow-Credentials: true を設定し、Allow-Originには検証済みの利用元を1件返します。');
  const corsResponses=pageSamples.map(page=>({source:'公開HTML',facts:page.headerFacts}));
  const css=snapshot.stylesheetResponse;
  if (css?.state==='observed' && css.status>=200 && css.status<300 && css.corsHeaders)
    corsResponses.push({source:'CSS参照先',facts:css.corsHeaders});
  const manifest=snapshot.manifest;
  if (manifest?.state==='valid' && manifest.status===200 && manifest.corsHeaders)
    corsResponses.push({source:'PWAマニフェスト',facts:manifest.corsHeaders});
  function sourceCounts(responses) {
    const counts=new Map();
    for (const {source} of responses) counts.set(source,(counts.get(source) || 0)+1);
    return [...counts].map(([source,n])=>source+n+'件').join('・');
  }
  const broadOrigins=corsResponses.filter(({source,facts})=>
    facts?.corsOrigin==='opaque' || (source==='公開HTML' && facts?.corsOrigin==='any'));
  add(99,'CORSで応答するOriginの選択','high',broadOrigins.length?'warn':'unknown',
    broadOrigins.length?'Originを指定しないGETで、'+sourceCounts(broadOrigins)+'の許可元に「'+[...new Set(broadOrigins.map(r=>scope[r.facts.corsOrigin]))].join('・')+'」の宣言がありました。該当する応答の共有先を確認してください。異なるOriginへの応答動作は未観測です。':
    '通常の取得はOriginを指定しません。'+(origin && scope[origin]?'応答の許可元は「'+scope[origin]+'」でした。':'')+'異なるOriginに対する動的な照合動作は観測できません。',
    '共有先を限定するページや資産では null や * の指定を見直し、登録した利用元と完全一致した場合だけCORSの許可元を返します。');
  add(100,'許可元で変化する応答のキャッシュ','medium',facts.varyOrigin===true || facts.noStore===true ? 'pass' : 'unknown',
    facts.varyOrigin===true ? 'Vary: Origin または Vary: * をこの応答で確認しました。' : facts.noStore===true ? 'Cache-Control: no-store により、この応答の保存が禁止されています。' :
    '通常の取得でOriginによるキャッシュの区別を確認できません。許可元が固定か動的かは、この応答から特定できません。',
    '許可元で内容が変わる応答ではVaryにOriginを含め、CDN側のキャッシュキーもOriginを考慮するようにします。');
  const widePreflight=corsResponses.filter(response=>response.facts?.preflight?.wide===true);
  add(125,'プリフライトで許可する操作の範囲','high',widePreflight.length?'warn':'unknown',widePreflight.length?
    sourceCounts(widePreflight)+'の通常のGET応答で、Access-Control-Allow-Methods または Access-Control-Allow-Headers に * の宣言がありました。実際のプリフライト応答やAPIの操作可否は未観測です。':
    corsResponses.some(response=>response.facts?.preflight?.declared)?'通常のGET応答に共有メソッド・ヘッダーの指定があります。プリフライトへの適用と業務上必要な許可範囲は確定できません。':
    '取得した通常のGET応答からは、APIのプリフライトで許可する操作を特定できません。',
    '該当する配信経路で共有に必要なメソッドと要求ヘッダーを確かめ、APIと静的ファイルが意図した範囲のCORS設定を使うようにします。');

  category='Cookie・セッション';
  const passwordPage=page=>page.html?.parsed===true && page.html.passwordSignals>0;
  add(31,'指定ページの機密情報のキャッシュ制御','high',facts.noStore===true?'pass':facts.noStore===false && passwordPage(snapshot)?'warn':'unknown',
    facts.noStore===true?'指定ページの応答にCache-Control: no-storeがあります。':
    passwordPage(snapshot) && facts.noStore===false?'指定ページにパスワード入力の手掛かりがあり、no-storeを確認できません。配信内容と保存方針を確認してください。':
    'この公開応答が機密情報を返すページか、認証時に保存方針が変わるかを特定できません。',
    '個人情報や認証結果を返す応答に Cache-Control: no-store を付け、CDNのキャッシュ上書き設定も確認します。');
  reuse(35,'cookie-secure'); reuse(36,'cookie-httponly'); reuse(37,'cookie-samesite');
  cookieRule(38,'SameSite=NoneのCookieの保護','high',cookies?.sameSiteNone,cookies?.noneInsecure,'fail','サイトをまたいで使うCookieに SameSite=None を指定する場合は、同じCookieに Secure を必ず付けます。');
  cookieRule(39,'Cookieの保存期限','medium',cookies?.count,cookies && cookies.overYear+cookies.invalidExpiry,'warn','認証・設定など用途別に期限を決め、必要以上に長いMax-Age・Expiresや解釈できない期限の書式を修正します。');
  if(cookies && cookies.count>0) {
    add(87,'Cookieの発行ホストと送信パス','medium',cookies.domain || (cookies.rootPathReview ?? cookies.rootPath)?'warn':'pass','発行した'+cookies.count+'件中、Domain指定は'+cookies.domain+'件、Path=/ の明示は'+cookies.rootPath+'件です。広いスコープの必要性は用途ごとに確認します。',
      '子ホストと共有する必要がないCookieではDomainを省略し、送信先パスも用途に合わせます。__Host-のCookieではPath=/を維持します。');
  } else { cookieRule(87,'Cookieの発行ホストと送信パス','medium',cookies?.count,0,'warn','発行ホスト内に限定できるCookieではDomainを省き、アプリの構成に合わせてPathを指定します。'); }
  cookieRule(88,'保護付きCookie接頭辞の発行条件','high',cookies?.prefixed,cookies?.prefixInvalid,'fail','__Secure-にはSecureを付けます。__Host-にはさらにPath=/を付けてDomainを省き、HTTPS応答から発行します。');
  cookieRule(89,'分割Cookieの送信条件','medium',cookies?.partitioned,cookies?.partitionedInsecure,'fail','Partitionedを指定するCookieには同時にSecureを指定して、HTTPS経由で再発行します。');
  cookieRule(90,'Cookie名と値のサイズ','low',cookies?.count,cookies?.oversized,'warn','名前と値の合計を4096バイト以内に収めます。大きな状態はサーバー側で管理し、Cookieには短い識別子を格納します。');
  const authPages=pageSamples.filter(passwordPage);
  const noStorePages=authPages.filter(p=>p.headerFacts?.noStore===true).length;
  const missingNoStore=authPages.filter(p=>p.headerFacts?.noStore===false).length;
  add(98,'観測した認証関連画面のキャッシュ制御','high',missingNoStore?'warn':authPages.length && noStorePages===authPages.length?'pass':'unknown',
    authPages.length ? 'パスワード入力の手掛かりがある公開HTML '+authPages.length+'件中、no-storeを確認したのは'+noStorePages+'件です。ログイン後の応答は対象外です。':
    scopeText+'では認証関連画面の保存方針を特定できません。認証後の応答は取得範囲外です。',
    '認証ルートの共通処理で Cache-Control: no-store を付け、認証後の更新・エラー時にも同じ方針が続くようにします。');
  const parameterLinks=pageSamples.reduce((sum,p)=>sum+(p.html?.sessionParameterLinks || 0),0);
  const completeUrls=!missed && pageSamples.every(p=>p.html?.parsed===true &&
    Number.isInteger(p.html.sessionUrlReferences) && p.html.sessionUrlReferences>=0 &&
    Number.isInteger(p.html.sessionParameterLinks) && p.html.sessionParameterLinks>=0 && p.html.sessionUrlUnknown===0);
  const totalUrls=pageSamples.reduce((sum,p)=>sum+(p.html?.sessionUrlReferences || 0),0);
  const cleanUrls=completeUrls && totalUrls>0;
  add(123,'公開HTMLのリンク・送信先URLに現れるセッション識別子','high',parameterLinks?'warn':cleanUrls?'pass':'unknown',parameterLinks?
    '公開HTMLにセッション用として一般的なパラメーター名を持つURL参照が'+parameterLinks+'件あります。値の用途と有効性は未確認です。':
    cleanUrls?scopeText+'に明記されたHTTP(S)リンク・フォーム送信先'+totalUrls+'件に、既知のセッション識別子名の指定はありません。フォーム送信時に組み立てる値、実行時のURL、ログイン後の経路は未観測です。':
    '静的なHTTP(S)リンク・フォーム送信先を確認するための有効な参照がないか、一部の取得・解析が完了していません。認証中の識別子送信は未観測です。',
    'セッション識別子をURLに付加する設定を無効化し、Secure・HttpOnly付きCookieなど適切な経路に統一します。');
  return rows;
}

if (typeof module !== 'undefined' && module.exports) module.exports = { transport127 };
