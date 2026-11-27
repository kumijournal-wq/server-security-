// Used both by Node and the n8n Code node. Titles describe the scope actually checked.
function page127(snapshot, includeLinked = true) {
  const h = snapshot.html || {};
  const js = 'HTML・JavaScript・外部資産', html = 'HTMLの基本衛生', form = 'フォーム・パスワード入力';
  const auth = '認証・アクセス制御', supply = '巡回範囲・サプライチェーン';
  const checks = [];
  const missing = {
    unavailable:'ページ本文の観測値がありません。', limit:'読取上限を超えたため、ページ全体を確認できません。',
    compressed:'応答が圧縮されているため、本文を解析できません。', encoding:'文字コードを確定できず、本文を解析できません。',
    format:'この文書形式はHTML構造解析の対象外です。', parser:'HTML解析ライブラリを利用できません。',
    parse:'HTMLの構造を解析できませんでした。'
  }[h.reason] || 'このページのHTML構造を取得できませんでした。';

  function add(number, category, title, priority, answer, evidence, advice, available = h.parsed === true) {
    checks.push({number,category,title,priority,status:available ? answer : 'unknown',evidence:available ? evidence : missing,advice,source:'auto'});
  }
  // Some server-side controls are deliberately unobservable in public responses.
  function unavailable(number, category, title, priority, evidence, advice) {
    checks.push({number,category,title,priority,status:'unknown',evidence,advice,source:'auto'});
  }
  function ratio(total, good) { return '対象'+total+'件中、条件を満たすものは'+good+'件です。'; }
  function all(total, good, negative='warn') { return !total ? 'na' : total === good ? 'pass' : negative; }

  add(32,html,'初期HTMLの応答サイズ','low',h.overSize || h.byteCount > 1048576 ? 'warn' : 'pass',
    h.overSize ? '読み取ったHTMLが1 MiBを超えました。全体のサイズは未確定です。' : '非圧縮のHTMLは'+h.byteCount+'バイトです。この診断の目安は1 MiBです。',
    '初期表示に不要な埋め込みデータを遅延読み込みに移し、配信前のHTMLサイズを計測します。',h.overSize === true || Number.isFinite(h.byteCount));
  add(34,html,'HTML応答のMIMEタイプと文字コード','medium',
    h.htmlType && h.httpCharset ? 'pass' : 'warn',h.htmlType ? (h.httpCharset ? 'HTTPヘッダーにHTMLのMIMEタイプとcharsetがあります。' : 'HTMLのMIMEタイプはありますが、HTTPヘッダーにcharsetがありません。') : 'HTMLのMIMEタイプを確認できません。',
    'HTMLを返す経路のContent-Typeに、文書形式と実際に使用する文字コードを指定します。',typeof h.htmlType === 'boolean');
  add(40,js,'HTMLの読込先属性でのHTTPS利用','high',h.insecureResources ? 'fail' : h.ambiguousResources ? 'unknown' : 'pass',
    '読込先属性を'+h.resources+'件確認し、HTTP参照は'+h.insecureResources+'件です。'+(h.ambiguousResources ? '別途確認が必要な候補属性が'+h.ambiguousResources+'件あります。' : 'CSSや実行時に追加される読込先は別途確認が必要です。'),
    'スクリプト・画像・埋め込み先をHTTPSで配信するURLへ変更し、CSSや動的に追加する資産も確認します。');
  // Multiple enforcing headers all apply. Within each policy only the first directive
  // of each name takes effect; fallback precedence is specific to the resource type.
  const policies=[].concat(snapshot.headers?.['content-security-policy'] || []).flatMap(v=>v.split(',')).map(text=>{
    const directives=new Map();
    for (const entry of text.split(';')) {
      const [name,...sources]=entry.trim().toLowerCase().split(/\s+/);
      if (name && !directives.has(name)) directives.set(name,sources);
    }
    return directives;
  });
  function sourceLists(...order) {
    return policies.map(policy=>policy.get(order.find(name=>policy.has(name)))).filter(Array.isArray);
  }
  const none=sources=>sources.every(source=>source==="'none'");
  const blocksElement=sourceLists('script-src-elem','script-src','default-src').some(none);
  const blocksAttribute=sourceLists('script-src-attr','script-src','default-src').some(none);
  const blocksScript=blocksElement && blocksAttribute;
  const blocksWorkers=sourceLists('worker-src','child-src','script-src','default-src').some(none);
  const blocksEval=sourceLists('script-src','default-src').some(list=>!list.includes("'unsafe-eval'") && !list.includes("'trusted-types-eval'"));
  // A conclusion about the delivered program requires accounting for every declared script.
  const assets=snapshot.scriptAssets;
  const externallyClosed=h.linkedScriptCount===0 || (Number.isInteger(h.linkedScriptCount) && h.linkedScriptCount>0 &&
    assets?.declared===h.linkedScriptCount && assets.inspected===h.linkedScriptCount && assets.complete===true && assets.allInert===true);
  const inertDocument=h.parsed===true && h.closedDocumentScripts===true && externallyClosed;
  const declaredPrograms=h.inlineScriptCount+h.linkedScriptCount;
  const programEvidence='対象文書のインラインスクリプト'+h.inlineScriptCount+'件と参照スクリプト'+h.linkedScriptCount+'件を照合しました。';
  const secureDocument=typeof snapshot.url==='string' && snapshot.url.startsWith('https://');
  const blocksInsecureWs=sourceLists('connect-src','default-src').some(list=>list.every(source=>
    source==="'none'" || secureDocument && source==="'self'" || /^(?:https|wss):(?:$|\/\/)/.test(source)));
  const directWs=Number.isInteger(h.wsInsecure);
  const wsStatus=h.wsInsecure>0?'warn':blocksInsecureWs?'pass':h.wsSecure>0 && !h.wsUnresolved && h.inlineScriptCoverage?'pass':'unknown';
  add(41,js,'WebSocketの接続先宣言とCSPによる制限','high',wsStatus,
    h.wsInsecure>0 ? 'インラインスクリプトに平文wsの接続先宣言が'+h.wsInsecure+'件あります。実際の接続は行っていません。' :
      blocksInsecureWs ? 'この応答の強制CSPがconnect-srcまたはdefault-srcで平文wsを許可していません。' :
      directWs ? 'HTML中の直接の接続先宣言はwssが'+h.wsSecure+'件、動的な指定が'+h.wsUnresolved+'件です。外部スクリプトと実行時の接続先は未観測です。' :
      '公開応答からWebSocketの接続先や平文接続を制限するCSPを確認できません。',
    'WebSocketを使う箇所の接続URLをwssに設定し、配信環境の証明書更新も管理します。',true);
  add(42,js,'旧式のブラウザープラグインの使用','high',h.legacy ? 'warn' : 'pass',
    '対象HTMLで旧式プラグインを示す要素・属性を'+h.legacy+'件確認しました。',
    '旧式プラグインに依存する表示や入力機能をHTML標準の動画・フォームなどに置き換えます。');
  add(43,js,'ウィンドウ間メッセージの相手先制限','high',
    blocksScript?'na':h.windowWildcardMessages>0?'warn':inertDocument?'na':'unknown',
    blocksScript?'観測した文書の強制CSPはscript要素とイベント属性の実行をともに禁止しています。対象はこの文書のコードです。':
    h.windowWildcardMessages>0?'インラインコードのWindow向けpostMessageに、送信先をワイルドカードで指定する記述が'+h.windowWildcardMessages+'件あります。送信内容や受信処理は観測していません。':
    inertDocument ? programEvidence+'対象文書のコードにはウィンドウ間メッセージの送受信処理がありません。' :
    '公開HTMLで読み取れたWindow向けの直接の送信宣言は'+(Number.isInteger(h.windowMessageCalls)?h.windowMessageCalls+'件':'不明')+'です。受信元の実行時照合や外部コードの挙動は確定できません。',
    'メッセージ送信時に許可オリジンを指定し、受信側で送信元とメッセージ形式の両方を照合します。',true);
  add(44,js,'読み込む外部スクリプトの件数','medium',h.unknownAssetUrls ? 'unknown' : h.scriptExternal > 10 ? 'warn' : 'pass',
    '別オリジンのscript要素は'+h.scriptExternal+'件です。10件を超えると棚卸しを提案します。',
    '読み込み目的と管理者を台帳に記録し、重複するタグや利用終了したタグを取り除きます。');
  add(45,js,'外部スクリプトのSRI指定','medium',h.unknownAssetUrls ? 'unknown' : all(h.scriptExternal,h.scriptWithIntegrity),
    ratio(h.scriptExternal,h.scriptWithIntegrity)+' integrity内のダイジェスト形式を確認しました。実体との一致は配信時に確認します。',
    '固定したスクリプトからハッシュを生成してintegrityを付け、配信先のCORSと更新手順を合わせて確認します。');
  add(46,js,'外部スクリプトの配信元数','medium',h.unknownAssetUrls ? 'unknown' : !h.scriptExternal ? 'na' : h.scriptOrigins > 3 ? 'warn' : 'pass',
    '確認した配信元は'+h.scriptOrigins+'オリジンです。4以上では個別の必要性を確認します。',
    '必要な配信元と利用目的を記録し、不要な配信元を削除してCSPのscript-srcを絞ります。');
  add(47,js,'外部スタイルシートのSRI指定','low',h.unknownAssetUrls ? 'unknown' : all(h.styleExternal,h.styleWithIntegrity),
    ratio(h.styleExternal,h.styleWithIntegrity)+' スタイルシートのintegrity属性の形式を確認しました。',
    'バージョンを固定した外部CSSにintegrityを指定し、配信元がCORSによる読み込みを許可するか確認します。');
  add(48,js,'別タブから元のページへの参照制御','low',!h.blankLinks ? 'na' : h.explicitOpener ? 'fail' : h.explicitNoOpener === h.blankLinks ? 'pass' : 'warn',
    '別タブのリンクは'+h.blankLinks+'件、参照遮断を明示したものは'+h.explicitNoOpener+'件、openerによる参照許可は'+h.explicitOpener+'件です。現行ブラウザーでは通常、暗黙のnoopenerが適用されます。',
    '別タブを開くリンクにはrel="noopener"を明示し、元ページへの参照を必要とするケースだけを個別に管理します。');
  const typed=snapshot.headerFacts?.policy?.trustedTypes===true;
  add(49,js,'DOMの動的更新と文字列からのコード実行','high',
    blocksScript?'na':typed && blocksEval?'pass':inertDocument?(declaredPrograms?'pass':'na'):'unknown',
    blocksScript?'強制CSPがscript要素とイベント属性を禁止するため、この文書のJavaScriptによる動的な更新は対象外です。':
    typed && blocksEval?'強制CSPでスクリプト用のTrusted Typesを要求し、文字列評価を禁止しています。対応ブラウザーでの制限を確認しました。アプリ独自のポリシー内の処理は未観測です。':
    inertDocument ? programEvidence+'配信されたコードにはDOMを書き換える処理や文字列を実行する処理がありません。対象は今回取得した文書とコードです。' :
    '強制CSPによる文字列評価の禁止は'+(blocksEval?'確認できました。':'確認できません。')+
      'Trusted Typesの強制は'+(typed?'確認できました。':'確認できません。')+'アプリ内部の入力値の流れやサニタイズの成否は確定できません。',
    'テキスト表示にはtextContentを使い、HTMLが必要な箇所だけに検証済みのサニタイズ処理を集約します。',true);
  add(50,js,'HTMLに直接記述されたイベント処理','medium',h.inlineEvents ? 'warn' : 'pass',
    'onで始まるイベント属性を持つHTML要素は'+h.inlineEvents+'件です。',
    'HTMLのイベント属性を外部JavaScriptのaddEventListenerに移し、CSPで許可するコードを限定します。');
  add(51,js,'外部iframeのsandbox指定','medium',all(h.externalFrames,h.sandboxedFrames),
    ratio(h.externalFrames,h.sandboxedFrames)+' sandbox属性の有無を確認しました。許可トークンは用途に合わせて精査します。',
    '外部iframeにsandboxを付け、フォーム送信やポップアップなどは機能上必要な権限だけを戻します。');
  add(52,js,'HTML内のService Worker登録宣言','low',blocksWorkers?(h.serviceWorkerCalls>0?'warn':'na'):h.serviceWorkerCalls>0?'pass':inertDocument?'na':'unknown',
    blocksWorkers ? '強制CSPがこの文書からの新規Workerスクリプト取得を禁止しています。'+(h.serviceWorkerCalls>0?'インラインコードには登録呼び出しもあり、設定が整合していません。':'以前の登録状態は未観測です。') :
    h.serviceWorkerCalls>0 ? 'インラインコードで登録呼び出しを'+h.serviceWorkerCalls+'件識別しました。登録の成功、適用範囲、キャッシュの内容は未観測です。' :
    inertDocument ? programEvidence+'対象文書のコードにはService Workerを新規登録する処理がありません。過去の登録状態は未観測です。' :
    '現在の登録内容や外部スクリプト経由の登録は、公開HTMLの取得だけでは特定できません。',
    '登録するスクリプトとスコープを記録し、機密ページのキャッシュ除外・更新・登録解除の手順を用意します。',true);
  const manifest=snapshot.manifest?.state;
  const declared=Number.isInteger(h.manifestDeclarations);
  const manifestStatus=manifest==='valid'?'pass':['invalid','missing'].includes(manifest)?'warn':
    !declared?'unknown':!h.manifestDeclarations?'na':h.manifestHttps!==h.manifestDeclarations?'warn':'unknown';
  const manifestEvidence={valid:'HTMLから宣言されたマニフェストを取得し、JSON形式のオブジェクトを確認しました。各メンバーの妥当性やインストール可否は未観測です。',invalid:'参照先の応答をマニフェストのJSONオブジェクトとして確認できません。',missing:'宣言されたマニフェストの配信先が見つかりません。',unavailable:'公開マニフェストの内容を取得・確認できません。'};
  add(53,js,'PWAマニフェストの参照と配信','low',manifestStatus,(!(declared && h.manifestDeclarations===0 && manifest==='unavailable') && manifestEvidence[manifest]) ||
    (!declared ? missing : !h.manifestDeclarations ? 'このHTMLにはマニフェストへのリンクがありません。' :
    'HTMLの宣言'+h.manifestDeclarations+'件中、HTTPSで参照するものは'+h.manifestHttps+'件です。配信内容は確認できていません。'),
    'PWAではmanifestリンクを公開JSONに向け、アプリ名・アイコン・起動先と配信時のContent-Typeを検証します。',true);
  add(54,html,'ページタイトルの設定','low',h.hasTitle ? 'pass' : 'warn',h.hasTitle ? 'headに空でないtitle要素があります。' : 'headに空でないtitle要素を確認できません。',
    '各ページの役割を識別できるタイトルをテンプレートのheadに設定します。');
  add(55,html,'UTF-8の明示','low',h.httpUtf8 || (!h.httpCharset && (h.metaUtf8 || h.bomUtf8)) ? 'pass' : 'warn',
    h.httpCharset ? (h.httpUtf8 ? 'HTTPヘッダーはUTF-8を宣言しています。' : 'HTTPヘッダーがUTF-8以外の文字コードを宣言しています。') : (h.metaUtf8 || h.bomUtf8 ? 'HTML内の宣言またはBOMでUTF-8を確認しました。' : 'UTF-8の宣言を確認できません。'),
    '実ファイルをUTF-8で保存し、配信ヘッダーとhead先頭付近のmeta charsetをUTF-8で統一します。',h.parsed === true || h.httpCharset === true);
  add(56,html,'文書の主言語の宣言','low',h.validLang ? 'pass' : 'warn',h.validLang ? 'htmlのlang属性に解釈可能な言語タグがあります。' : 'htmlのlang属性に解釈可能な言語タグを確認できません。',
    '主な言語に合わせてhtml要素にlang="ja"などを設定し、言語が切り替わる部分にもlangを指定します。');
  add(57,html,'正規URLのHTTPS指定','medium',!h.canonical ? 'na' : h.canonical > 1 ? 'warn' : h.httpsCanonical === h.canonical ? 'pass' : 'fail',
    'head内のcanonicalは'+h.canonical+'件、HTTPSのURLに解決できるものは'+h.httpsCanonical+'件です。',
    'canonicalを使用するページでは、公開用の正規HTTPS URLに一致するlink要素を1つ設定します。');
  add(58,form,'識別できるパスワード欄の表示形式','high',all(h.passwordSignals,h.passwordInputs,'fail'),
    ratio(h.passwordSignals,h.passwordInputs)+' typeまたはautocompleteがパスワード用途を示す欄を対象にしました。',
    'パスワードを入力させる欄はtype="password"にし、自動入力属性を用途に合わせて指定します。');
  add(59,form,'フォーム送信先の暗号化','high',all(h.submitTargets,h.submitTargets - h.nonHttpsTargets,'fail'),
    'フォームと送信ボタンに設定された送信候補'+h.submitTargets+'件中、HTTPSと確認できないものは'+h.nonHttpsTargets+'件です。',
    'formのactionと各送信ボタンのformactionをHTTPSへそろえ、配信環境でも送信先を照合します。');
  const csrfStatus=!h.postForms?'na':h.postFormsWithCsrfField===h.postForms?'pass':'unknown';
  add(60,form,'POSTフォームのCSRF対策を示す入力欄','high',csrfStatus,
    !h.postForms ? '静的HTMLにPOST送信の候補を持つフォームはありません。' :
    'POSTの候補を持つフォーム'+h.postForms+'件中、定型のCSRF用hidden欄を持つものは'+h.postFormsWithCsrfField+'件です。他の防御方式やサーバー側の検証は未観測です。',
    '状態を変更する処理にフレームワークのCSRF防御を適用し、トークンや送信元をサーバー側で検証します。',Number.isInteger(h.postForms));

  unavailable(73,auth,'認証状態のサーバー側検証','high','未ログインの公開応答からは、認証後にサーバーがセッションの有効性をどう照合するか分かりません。',
    '保護するリクエストごとにサーバーがセッションの有効性を検証し、ブラウザーの保存値は表示用に限ります。');
  unavailable(74,auth,'アクセス許可の判断基準','high','公開ページの応答には、Refererやセッションを認可処理のどこで使うかを示す情報がありません。',
    'Refererをアクセス権の根拠に使う処理を取り除き、本人と対象リソースに対応する権限を照合します。');
  unavailable(75,auth,'会員向けコンテンツの配信経路','high','会員専用の静的資産を置く場所と配信経路は公開ページから確定できません。',
    '会員専用ファイルを公開ディレクトリから分離し、認可付きダウンロードや期限付きURLで配信します。');
  unavailable(101,auth,'Cookieと参照元による権限拡大の防止','high','公開応答に現れるCookieの属性からは、サーバーが利用者の役割を判定する手順を確定できません。',
    'Cookie内の役割や参照元を無条件に採用せず、サーバーが管理するセッションと権限情報に結び付けます。');
  unavailable(102,auth,'保護ファイルの未認証配信の防止','high','公開ページの取得範囲には、保護ファイルに対するCDN・ストレージの認可設定は含まれません。',
    '会員用ファイルの保護ルールをCDN・オリジンにも適用し、未認証利用を拒否する自社の回帰テストを保守します。');
  unavailable(103,auth,'公開APIの応答項目の最小化','high','公開HTMLからは、APIの応答スキーマや、組織が公開を許可した項目の一覧を特定できません。',
    '未認証向けレスポンスを公開項目の許可リストから組み立て、個人情報や内部管理属性を出力から除きます。');
  add(104,form,'パスワードマネージャー用の入力ヒント','low',all(h.passwordInputs,h.passwordHints),
    ratio(h.passwordInputs,h.passwordHints)+' current-passwordまたはnew-passwordの有無を確認しました。',
    'ログインにはautocomplete="current-password"を、新規登録・変更にはnew-passwordを指定します。');
  const pasteBlocks=h.ancestorOrFieldPasteBlocks ?? h.blockedPasswordPaste;
  const editable=h.readonlyPasswords===0 && h.hiddenOrInertPasswords===0 && h.shortPasswords===0 && h.disabledPasswords===0;
  const pasteStatus=!h.passwordInputs?'na':h.readonlyPasswords>0?'warn':pasteBlocks && !blocksAttribute?'warn':
    editable && (inertDocument || blocksScript)?'pass':'unknown';
  add(105,form,'パスワード欄の貼り付け操作','medium',pasteStatus,
    !h.passwordInputs ? 'このHTMLには有効なパスワード欄がありません。' :
    h.readonlyPasswords>0 ? 'パスワード欄のうち'+h.readonlyPasswords+'件がreadonlyで配信されています。利用者が入力する欄か確認してください。' :
    pasteStatus==='pass' ? (inertDocument ? programEvidence+'貼り付けを中断する処理がありません。' :
      '強制CSPがこの文書のscript要素・イベント属性の実行を禁止しています。')+
      'パスワード欄'+h.passwordInputs+'件はHTML上で入力可能で、短いmaxlengthの指定もありません。CSSや端末上の操作性は未観測です。' :
    'パスワード欄'+h.passwordInputs+'件中、欄またはその祖先で貼り付けの中断を明示した属性が及ぶものは'+pasteBlocks+'件です。'+(blocksAttribute?'強制CSPでイベント属性は無効です。':'')+'実行時に登録するイベント処理は未観測です。',
    '貼り付けを中断する処理を取り除き、対象ブラウザーで貼り付けとパスワードマネージャーからの入力を確認します。',Number.isInteger(pasteBlocks));
  add(106,form,'パスワード欄の最大入力長','medium',all(h.passwordInputs,h.passwordInputs - h.shortPasswords),
    'パスワード欄'+h.passwordInputs+'件中、HTMLのmaxlengthが64未満のものは'+h.shortPasswords+'件です。',
    'パスワード欄のmaxlengthを64以上に設定するか制限を外し、バックエンドの許容長と一致させます。');
  add(107,form,'パスワード送信時のHTTPメソッド','high',all(h.passwordTargets,h.passwordTargets - h.nonPostPasswords,'fail'),
    'パスワード欄を持つフォームの送信候補'+h.passwordTargets+'件中、POST以外の候補は'+h.nonPostPasswords+'件です。',
    'パスワードを送るformにmethod="post"を指定し、送信ボタンのformmethodにも同じ制約を適用します。');
  add(108,form,'パスワード送信先のオリジン','high',all(h.passwordTargets,h.passwordTargets - h.untrustedPasswordTargets,'fail'),
    'パスワード送信候補'+h.passwordTargets+'件中、このページと同じHTTPSオリジンに限定されない候補は'+h.untrustedPasswordTargets+'件です。',
    '認証情報を受け取るHTTPSオリジンを明示し、同一サービス外の認証は認証提供者への正規の遷移で行います。');
  add(109,form,'機密入力欄のGET送信を避ける設定','high',!h.sensitiveTargets?'na':h.sensitiveGets?'fail':'pass',
    !h.sensitiveTargets ? '該当する名前付き入力欄の標準フォーム送信候補はありません。実行時に組み立てるURLは未観測です。' :
    'パスワード・ワンタイムコード・決済情報と識別できる入力欄の送信候補'+h.sensitiveTargets+'件中、GETで値を送る候補は'+h.sensitiveGets+'件です。入力値は集計に含みません。',
    '認証情報やセッション識別子をクエリに組み立てる処理を見直し、適切な本文・ヘッダー・Cookieで受け渡します。',Number.isInteger(h.sensitiveTargets));
  const pages = [snapshot, ...(includeLinked && Array.isArray(snapshot.pages) ? snapshot.pages : [])];
  const typeKnown=pages.filter(p=>typeof p.html?.htmlType==='boolean');
  const typesGood=typeKnown.filter(p=>p.html.htmlType && p.html.httpCharset).length;
  add(121,html,'観測したHTML応答のMIMEタイプ・文字コード','medium',
    typesGood<typeKnown.length?'warn':(typeKnown.length>1 && typeKnown.length===pages.length)?'pass':'unknown',
    '取得したHTML応答'+pages.length+'件のうち、Content-Typeとcharsetをともに確認できたものは'+typesGood+'件です。CSS、その他のテキスト応答、エラー画面は対象外です。',
    'HTML・CSS・JavaScript・テキスト出力の配信設定を棚卸しし、形式に適したContent-Typeと必要なcharsetを指定します。',typeKnown.length>0);
  const noAuthLink=inertDocument && h.hasNavigationMarkup===false && h.oauthLinks===0;
  const redirectModes = {
    'code-s256':['pass','HTTPSの認可先にコード方式とS256チャレンジ形式が宣言されています。'],
    'front-channel-token':['warn','認可先にトークンを直接返す方式が宣言されています。'],
    'plain-challenge':['warn','認可先に平文チャレンジが宣言されています。'],
    'http-endpoint':['warn','認可先としてHTTPが指定されています。'],
    'unspecified':['unknown','認可先の宣言から方式とチャレンジを一意に確定できません。']
  };
  const redirect = snapshot.pageFailure?.code==='REDIRECT' && snapshot.tls?.authorized===true &&
    [301,302,303,307,308].includes(snapshot.statusCode) && Object.hasOwn(redirectModes,snapshot.oauthRedirect)
    ? redirectModes[snapshot.oauthRedirect] : null;
  const authTitle='公開リンク・転送応答に宣言されたOAuth・OIDCの認可方式';
  const authAdvice='認可コード方式とPKCEを採用し、利用終了したImplicit・パスワードグラントをクライアント設定から除きます。';
  if (redirect) {
    add(127,auth,authTitle,'high',redirect[0],'入力URLのHTTPS転送応答のLocationに、認可リクエストの宣言がありました。'+redirect[1]+
      '転送先への接続、チャレンジの検証、認可サーバーの設定は観測していません。',authAdvice,true);
  } else {
    add(127,auth,authTitle,'high',
      h.oauthImplicit || h.oauthWeakChallenge || h.oauthInsecureEndpoint?'warn':h.oauthLinks>0 && h.oauthLinks===h.oauthCodePkce?'pass':noAuthLink?'na':'unknown',
      h.oauthLinks ? '明示された認可リンク'+h.oauthLinks+'件中、トークンを直接返す方式の指定は'+h.oauthImplicit+'件、HTTPSのコード方式とS256の形式を確認できたものは'+h.oauthCodePkce+'件です。'+(h.oauthWeakChallenge?'平文チャレンジの指定があります。':'')+(h.oauthInsecureEndpoint?'HTTPの認可先が指定されています。':'')+'認可サーバーの設定は未観測です。' :
        noAuthLink?'取得したHTMLにリンク、フォーム、自動遷移の宣言がなく、確認したスクリプトも遷移を開始しません。この文書内で認可リンクの方式を評価する対象はありません。':
        'HTML中の公開リンクから実際の認可フローやサーバー側のクライアント設定を特定できません。',authAdvice,Number.isInteger(h.oauthLinks));
  }
  add(95,supply,'外部資産URLのバージョン指定','medium',h.unknownAssetUrls ? 'unknown' : all(h.externalAssets,h.versionedAssets),
    ratio(h.externalAssets,h.versionedAssets)+' JavaScript・CSSのURLに明示された3区分の版番号を確認しました。固定コミットや内容ハッシュを使う構成は個別に確認します。',
    '外部配信のJavaScriptとCSSを具体的な版・コミット・内容ハッシュに固定し、更新時に差分と動作を検証します。');
  const coverage=snapshot.coveragePages;
  const coverageKnown=Number.isInteger(coverage?.requested) && Number.isInteger(coverage?.observed);
  add(96,supply,'公開ナビゲーションからの同一オリジン観測','low',!coverageKnown?'unknown':coverage.requested===0?'na':coverage.observed===coverage.requested?'pass':coverage.observed>0?'warn':'unknown',
    coverageKnown ? '入力ページ1件に加え、同一オリジンの公開ナビゲーションから追加取得を試みた'+coverage.requested+'件中、'+coverage.observed+'件のHTML応答を確認しました。サイト全体の網羅性はこの数に含みません。' : 'この観測データには同一オリジンの追加ページの取得件数がありません。',
    '公開ナビゲーションに主要ページを整理し、異なるテンプレートや未観測のページはURLを指定して追加診断します。',true);
  if (pages.length>1) {
    const perPage=pages.slice(1).map(p=>new Map(page127(p,false).map(row=>[row.number,row])));
    const included=new Set([40,41,42,43,44,45,46,47,48,49,50,51,52,54,55,56,57,58,59,60,95,104,105,106,107,108,109,127]);
    const rank={fail:0,warn:1,unknown:2,pass:3,na:4};
    for (const row of checks) {
      if (!included.has(row.number)) continue;
      const observations=[row,...perPage.map(rows=>rows.get(row.number))];
      const positiveRegistration=row.number===52 && !observations.some(item=>item.status==='warn') ? observations.findIndex(item=>item.status==='pass') : -1;
      const index=positiveRegistration>=0 ? positiveRegistration : observations.reduce((best,item,i)=>rank[item.status]<rank[observations[best].status]?i:best,0);
      const representative=observations[index];
      row.status=representative.status;
      row.evidence='対象HTML '+pages.length+'件。'+(index===0?'入力ページ':'追加ページ'+index)+'で確認した内容です。'+representative.evidence;
    }
  }
  return checks;
}
if (typeof module !== 'undefined' && module.exports) module.exports = {page127};
