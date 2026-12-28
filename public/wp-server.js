"use strict";

// Render only fixed literals. Neither evidence, the hostname nor upstream file
// contents become directives. Server selection always comes from the operator.
(() => {
  const known = [
    [17,"nosniff","fail","X-Content-Type-Options","nosniff","CSSやJavaScriptが正しい種類で配信され、表示と操作に問題がないか確認します。"],
    [18,"referrer","warn","Referrer-Policy","strict-origin-when-cross-origin","外部認証や決済を試し、参照元の扱いを確認します。"],
    [23,"ref-23","warn","X-Permitted-Cross-Domain-Policies","none","既存の帳票・動画などが旧来の許可設定に依存していないか確認します。"]
  ];
  const directive = ([,,,key,value]) => 'add_header '+key+' "'+value+'" always;';
  function headerChoices(report) {
    if (!/^https:\/\/[a-z0-9.-]+\/$/i.test(report.url) || report.hardening?.version!==1 ||
        !Array.isArray(report.hardening.files)) return [];
    const templates=report.hardening.files.filter(f=>f?.name==="site-signal.nginx.conf");
    if (templates.length!==1 || typeof templates[0].content!=="string") return [];
    const lines=templates[0].content.split(/\r?\n/).filter(s=>s && !s.startsWith("#"));
    if (new Set(lines).size!==lines.length || lines.some(s=>!known.some(k=>s===directive(k)))) return [];
    return known.filter(([n,id,status])=>{
      const check=report.checks[n-1], mime=report.checks[33];
      return check.id===id && check.status===status && check.headerAbsent===true &&
        (n!==17 || mime.id==="ref-34" && mime.status==="pass");
    }).filter(row=>lines.includes(directive(row)));
  }

  function choices(report,server) {
    if (!["apache","nginx","managed"].includes(server)) throw Error("配信環境を選んでください。");
    if (report?.edition!==127 || report.revision!==5 || report.mode!=="url-only" || report.pageFailure ||
        !Number.isInteger(report.pagesObserved) || report.pagesObserved<1 || !Number.isInteger(report.score) ||
        report.score<0 || report.score>100 || typeof report.url!=="string" ||
        !Array.isArray(report.checks) || report.checks.length<127 || report.checks.length>191 ||
        Array.from(report.checks).some((c,i)=>c?.number!==i+1 || typeof c.id!=="string" || !c.id) ||
        new Set(report.checks.map(c=>c.id)).size!==report.checks.length) return [];
    const issue=n=>{
      const row=report.checks[n-1];
      return row.id==="ref-"+n && ["warn","fail"].includes(row.status);
    };
    const items=[
      {id:"wp-editor",title:"管理画面からのファイル編集を停止",numbers:[],recommended:false,
        description:"テーマやプラグインを直接書き換える機能を止めます。別の更新経路を用意してください。",
        verify:"ファイル編集画面が無効になり、通常の更新・記事編集が使えることを確認します。"},
      {id:"wp-debug",title:"本番のWordPressデバッグ表示を停止",numbers:[77],recommended:issue(77),
        description:"wp-config.php のデバッグ定数を見直します。エラー応答の診断だけでは原因を特定できません。PHP設定とデバッグ用ヘッダーの発行元も確認してください。",
        verify:"表示と非公開ログを照合し、必要な記録が継続するか確認します。"},
      {id:"php-errors",title:"PHPのエラー表示を停止",numbers:[77],recommended:issue(77),
        description:"php.ini の通常エラーと起動時のエラー表示を無効にします。開発用の応答ヘッダーは別途確認が必要です。",
        verify:"検証用のエラー画面に内部情報が出ず、非公開ログが残ることを確認します。"},
      {id:"php-version",title:"PHPのバージョン表示を抑制",numbers:[24],recommended:issue(24),
        description:"PHPが付ける製品情報を抑えます。php.ini の変更権限と、他のサイトへの影響を確認してください。",
        verify:"PHP以外の配信元も含め、応答ヘッダーの製品情報と実際の更新状況を確認します。"}
    ];
    if (server==="managed") return items;
    const apache=server==="apache";
    if (apache || /^https:\/\/[a-z0-9.-]+\/$/i.test(report.url)) {
      items.push({id:"wp-protect",title:"wp-config.php の直接配信を拒否",numbers:[],recommended:false,
        description:apache?"Apache 2.4のアクセス制御を使用します。設置ディレクトリと上書き権限を確認してください。":
          "サイト直下にWordPressがある場合のみ。既存の同じパスの設定と重複させないでください。",
        verify:"検証環境の配信設定で拒否範囲を照合し、サイト表示・管理画面・ログインを確認します。"});
    }
    if (!apache) items.push({id:"nginx-version",title:"NGINXのバージョン表示を抑制",numbers:[24],recommended:issue(24),
      description:"NGINXが発行する応答の版数を抑えます。既存の server_tokens と重複させないでください。",
      verify:"通常画面とエラー画面で版数の表示を確認し、サーバーの更新も継続します。"});
    for (const [n,,,key,value,verify] of headerChoices(report)) {
      items.push({id:"head-"+n,title:key+" を追加",numbers:[n],recommended:true,verify,
        description:"HTTPSトップページに "+value+" を指定します。"+(apache?"mod_headers と上書き権限":"上位からのヘッダー継承と各 location の設定")+"、CDNやアプリとの重複を確認してください。"});
    }
    return items;
  }

  function render(report,server,selectedIds) {
    const offered=choices(report,server);
    if (!Array.isArray(selectedIds) || new Set(selectedIds).size!==selectedIds.length ||
        Array.from(selectedIds).some(id=>!offered.some(c=>c.id===id)))
      throw Error("診断結果と配信環境に合う設定を選び直してください。");
    const has=id=>selectedIds.includes(id);
    const files=[];
    const output=(name,comments,lines)=>{
      if (lines.length) files.push({name,content:[...comments,...lines,""].join("\n")});
    };

    const wp=[];
    if (has("wp-editor")) wp.push("define( 'DISALLOW_FILE_EDIT', true );");
    if (has("wp-debug")) wp.push("define( 'WP_DEBUG', false );","define( 'WP_DEBUG_DISPLAY', false );");
    output("wp-config.settings.txt",[
      "// wp-config.php の変更箇所のみ。単独で公開したりファイル全体を置き換えたりしないでください。",
      "// 既存の同名定数は値を確認して編集します。未定義なら wp-settings.php の読み込み前に追加します。",
      "// 退避した原本を保持し、検証環境で php -l と管理画面の確認を行います。"
    ],wp);

    const php=[];
    if (has("php-errors")) php.push("display_errors = Off","display_startup_errors = Off");
    if (has("php-version")) php.push("expose_php = Off");
    output("php-settings.ini",[
      "; php.ini の該当箇所のみ。公開ディレクトリには配置しません。共用環境では事業者へ相談します。",
      "; Web用PHPの設定範囲と非公開ログの保存先を確認します。既存設定を退避し、検証後に反映します。"
    ],php);

    const headers=known.filter(([n])=>has("head-"+n));
    const rules=[];
    if (server==="apache") {
      if (has("wp-protect")) rules.push('<Files "wp-config.php">',"    Require all denied","</Files>");
      if (headers.length) {
        rules.push("# mod_headers が必要です。HTTPS終端でトップページの成功応答だけに追加します。");
        for (const [,,,key,value] of headers) {
          rules.push(`Header always setifempty ${key} "${value}" "expr=%{HTTPS} == 'on' && %{REQUEST_STATUS} == 200 && %{THE_REQUEST} =~ m#^(?:GET|HEAD) / HTTP/# && -z resp('${key}')"`);
        }
      }
      output("site-signal.htaccess.example",[
        "# Apache 2.4の .htaccess 用抜粋。ディレクティブが許可されているか管理者に確認してください。",
        "# WordPressの自動生成区間の外で、同名設定が他の配信元にもない場合だけ統合します。",
        "# 公開前に検証環境で実際の表示と応答を確認します。問題があれば保存した設定に戻します。"
      ],rules);
    }
    if (server==="nginx") {
      if (has("nginx-version")) rules.push("server_tokens off;");
      if (has("wp-protect")) rules.push("# WordPressがサイト直下にある場合のみ。","location = /wp-config.php {","    return 404;","}");
      if (headers.length) {
        // Keep the original HTTPS path even across WordPress internal redirects.
        // A variable with an empty value suppresses output on unrelated requests.
        rules.push("# 上位の add_header が継承されなくなる場合があります。既存設定の維持を確認して統合します。",
          "# 下位の location に add_header がある場合も実際の応答で確認してください。");
        for (const [n] of headers) rules.push('set $site_signal_header_'+n+' "";');
        rules.push('set $site_signal_request "$https:$request_method:$request_uri";',
          'if ($site_signal_request ~ "^on:(?:GET|HEAD):/$") {');
        for (const [n,,,,value] of headers) rules.push('    set $site_signal_header_'+n+' "'+value+'";');
        rules.push("}");
        for (const [n,,,key] of headers) rules.push('add_header '+key+' $site_signal_header_'+n+' always;');
      }
      output("site-signal.nginx.conf",[
        "# NGINXの対象HTTPS server ブロック用抜粋。公開ディレクトリには配置しません。",
        "# 同名の設定やアプリ・CDNとの重複がない場合のみ統合し、nginx -t と応答を検証します。",
        "# 問題があれば保存した設定を復元し、再度構文確認してから読み込み直します。"
      ],rules);
    }
    return files;
  }
  const api=Object.freeze({choices,render});
  if (typeof module!=="undefined" && module.exports) module.exports=api;
  else globalThis.SiteWpServer=api;
})();
