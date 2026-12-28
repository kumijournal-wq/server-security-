"use strict";

// The n8n hardening plan supplies issues and verification steps. Server type and
// selections stay local. Only allowlisted blocks can enter a configuration file.
(() => {
  const node=typeof module!=="undefined" && module.exports;
  const wp=node ? require("./wp-plugin.js") : globalThis.SiteWpPlugin;
  const config=node ? require("./wp-server.js") : globalThis.SiteWpServer;
  const kit=node ? require("./workbench.js") : globalThis.SiteWorkbench;
  const archive=node ? require("./local-zip.js") : globalThis.SiteArchive;
  const hosts={managed:"不明・管理会社に依頼",apache:"Apache 2.4",nginx:"NGINX"};
  const issue=c=>c && (c.status==="warn" || c.status==="fail");
  const clean=s=>String(s??"").replace(/[\x00-\x1f\x7f-\x9f\u2028-\u202e\u2066-\u2069]/g," ").slice(0,850);
  const wpVersion="WordPress 6.5以上・PHP 7.4以上。WordPressがHTTPSと認識する公開ページで機能します。";
  const plugpath="site-signal-wp/site-signal-wp.php";
  function options(report,server) {
    if(!Object.hasOwn(hosts,server) || report?.mode!=="url-only" || report.hardening?.version!==1 ||
       !Array.isArray(report.hardening.actions) || !Number.isInteger(report.score) || report.score<0 || report.score>100 ||
       report.pageFailure || !Array.isArray(report.checks)) return [];
    const settings=config.choices(report,server);
    if(!settings.length) return [];
    const listed=new Set(report.hardening.actions.map(a=>a.id));
    // WordPress runs these output filters only when it sees an HTTPS request.
    const features=(typeof report.url==="string" && /^https:\/\/[a-z0-9.-]+\//i.test(report.url) ? wp.features : []).map(f=>({...f,plugin:true,recommended:f.numbers.some(n=>{
      const c=report.checks[n-1];
      return c?.id==="ref-"+n && issue(c) && listed.has(n);
    })}));
    return [...features,...settings];
  }

  function instruction(n) {
    if (n>=5 && n<=8) return "サーバーとCDNのHTTPS配信・更新体制を確認し、HSTSは対象範囲と保持期間を段階的に検討します。";
    if ((n>=9 && n<=16) || (n>=84 && n<=86)) return "テーマ、プラグイン、解析・決済の読込先を整理します。CSPは検証用の報告モードで影響を確認してから調整します。";
    if (n>=35 && n<=39 || n>=87 && n<=90) return "Cookieを発行するプラグインやアプリを特定し、ログインと決済を検証しながら発行元で属性を調整します。";
    if (n>=61 && n<=67 || n>=92 && n<=94) return "DNS・メール管理者に確認し、他の配信元と既存レコードを照合します。";
    if (n===40 || n===48 || n===57 || n===27) return "テーマの直書きや独自出力が残る場合は、子テーマまたは出力元プラグインの設定を確認します。";
    if (n===24 || n===77) return "配信元をログで特定し、WordPress以外のアプリとCDNの設定も確認します。";
    if (n===17 || n===18 || n===23) return "HTTPSのトップを診断し、配信元・CDNの同名設定と実際の応答を確認します。";
    return "";
  }

  // This is explicitly a what-if calculation. A generic setting or an unknown
  // item gets no credit. Multiple controls for the same issue count only once.
  function plan({report,demo,scoredValue},server,ids) {
    const all=options(report,server);
    if (!all.length || !Array.isArray(ids) || new Set(ids).size!==ids.length ||
        !ids.every(id=>all.some(row=>row.id===id))) throw Error("診断結果と修正項目を確認してください。");
    const chosen=all.filter(f=>ids.includes(f.id));
    const selected=chosen.filter(f=>f.plugin).map(f=>f.id);
    const plugin=selected.length ? wp.render(selected) : "";
    const files=config.render(report,server,chosen.filter(f=>!f.plugin).map(f=>f.id));
    const direct=new Set(chosen.filter(f=>f.recommended && (f.plugin || f.id.startsWith("head-")))
      .flatMap(f=>f.numbers).filter(n=>issue(report.checks[n-1])));
    const projected=report.checks.map(c=>direct.has(c.number)?{...c,status:"pass"}:c);
    const estimate=scoredValue(projected);
    if (estimate==null || scoredValue(report.checks)!==report.score) throw Error("採点条件が異なるため、もう一度診断してください。");
    const remaining=kit.targetPlan({...report,checks:projected,score:estimate},scoredValue);
    const pending=remaining.choices.filter(row=>remaining.goal.has(row.number));
    const priority=kit.targetPlan(report,scoredValue);
    const lines=[
      "Site Signal ｜ WordPressとサーバーの修正案（未反映）",
      demo?"架空のサンプルです。実サイトでは診断し直してください。":"対象　"+clean(report.url),
      "確認日時　"+clean(report.checkedAt),"サーバー　"+hosts[server],
      "診断時 "+report.score+"点　A評価は90点以上　判定不能 "+report.checks.filter(c=>c.status==="unknown").length+"件",
      direct.size ? "選択した対策に関連する "+direct.size+"項目がすべて良好なら "+estimate+"点（試算）" : "個別の設定や補足対策は試算に加えません。",
      "試算は他の判定と採点範囲が変わらない場合の目安です。実際の評価は反映後の再診断で確認してください。"
    ];
    if (direct.size) lines.push("試算対象　"+[...direct].sort((a,b)=>a-b).map(n=>"No."+n).join("、"));
    if(pending.length) lines.push("試算後もA評価に向けて優先する項目　"+pending.map(c=>"No."+c.number).join("、"));
    lines.push("","■ 作業前に","サイト管理者の許可を確認し、ファイル・設定・データベースの復元可能なバックアップを保存します。",
      "WordPress本体、テーマ、プラグイン、PHPの更新状況と互換性を確認し、検証用コピーで一つずつ試します。",
      "一式ZIPや手順書をサイトに公開しないでください。以下は今回選んだ変更だけです。");
    if (plugin) lines.push("","■ site-signal-wp.zip",wpVersion,
      "一式ZIPを展開し、検証用サイトの「プラグイン」→「新規プラグインを追加」→「プラグインのアップロード」で内側の site-signal-wp.zip をインストールし、有効化します。",
      "同名プラグインは同時に使わず、更新時は既存のプラグインファイルも保存します。テーマの直書きや別のプラグインの独自出力は対象外です。");
    for (const file of files) lines.push("","■ settings/"+file.name,{
      "site-signal.nginx.conf":"対象のHTTPS server ブロックに統合し、上位の保護設定が維持されるか、nginx -t と実際の応答で確認します。",
      "site-signal.htaccess.example":"Apache 2.4の有効なモジュールと許可範囲を確認し、WordPress自動生成区間の外に統合します。検証環境で表示と応答を確認します。",
      "wp-config.settings.txt":"wp-config.php 全体を上書きしないでください。既存の定数を照合し、二重定義を避けて編集し、PHP構文を確認します。",
      "php-settings.ini":"公開フォルダに置かず、Web用PHPの有効な設定と影響範囲を管理者に確認して統合します。"
    }[file.name]);
    if (server==="managed") lines.push("","サーバーの種類や変更権限が不明です。管理会社に配信設定と適用可否を確認してください。");
    for (const item of chosen) lines.push("","● "+item.title,item.description,"確認　"+item.verify);
    lines.push("","■ 診断結果に基づく個別対策　優先順");
    for (const c of priority.choices) {
      const step=report.hardening.actions.find(a=>a.id===c.number);
      const directLabel=direct.has(c.number)?"試算対象":pending.some(p=>p.number===c.number)?"優先・別途対応":"個別確認";
      lines.push("","No."+c.number+"　"+clean(c.title)+"　"+directLabel,
        "対策　"+clean(step?.change||c.advice));
      if(instruction(c.number)) lines.push(instruction(c.number));
      if(step) lines.push("検証　"+clean(step.verify),"復旧　"+clean(step.rollback));
    }
    const unknown=report.checks.filter(c=>c.status==="unknown");
    if(unknown.length) lines.push("","■ 判定不能のため管理者が確認する項目",...unknown.map(c=>"No."+c.number+"　"+clean(c.title)+"　"+clean(c.advice)));
    lines.push("","■ 反映と復旧",
      "表示、投稿、ログイン、フォーム、会員ページ、決済、既存ヘッダーとエラー記録を確認してから、管理者の承認を得て反映します。",
      "不具合があれば対象プラグインを無効化し、変更した設定だけを退避版に戻します。構文を確認して再読込し、キャッシュを更新します。",
      "最初と同じブラウザで同じURLを再診断し、点差、判定不能の件数と実際の動作を確認してください。");
    return {plugin,files,direct:[...direct],estimate,pending,review:lines.join("\r\n")};
  }
  function build(context) {
    const {dom,report,demo,openCheck}=context;
    const box=dom("details","wp-kit");
    box.id="wordpress";
    box.append(dom("summary","","WordPress・サーバーの修正案を作る"));
    if(!options(report,"managed").length) {
      box.append(dom("p","","診断が完了していません。URLや取得状況を確認してから再診断してください。"));
      return box;
    }
    const label=dom("label","wp-host","配信サーバー");
    const select=dom("select");
    for(const [value,name] of Object.entries(hosts)) {
      const option=dom("option","",name);
      option.value=value;
      select.append(option);
    }
    const example=demo && context.wpDemo;
    select.value=example?"apache":"managed";
    label.append(select);
    const head=dom("div","wp-intro");
    head.append(dom("h4","",example?"WordPressの修正例":"WordPressサイト向けの修正案"),
      dom("p","",demo?"架空のサンプルです。ご自身のサイトではURLを診断してから作成してください。":
        "対象　"+report.url+"　WordPressを使用している場合に選んでください。"),
      dom("p","","管理者パスワードやサイトデータの送信は不要です。変更の候補をこのブラウザで作成します。"));
    const lead=dom("div","wp-lead");
    lead.append(head,label);
    const meter=dom("div","wp-meter");
    meter.setAttribute("role","status");
    const guidance=dom("div","wp-guidance");
    const actions=dom("div","wp-toolbar");
    const reset=dom("button","wp-plain","診断に合う候補を選び直す");
    const clear=dom("button","wp-plain","すべての選択を外す");
    reset.type=clear.type="button";
    actions.append(reset,clear);
    const columns=dom("div","wp-columns");
    const previews=dom("section","wp-previews");
    const next=dom("div","wp-next");
    const controls=dom("div","wp-export");
    const download=dom("button","primary","修正一式をZIPで保存");
    const install=dom("button","outline","プラグインZIPのみ保存");
    download.type=install.type="button";
    controls.append(download,install);
    const notice=dom("p","wp-result");
    notice.setAttribute("role","status");
    const summary=dom("p","wp-caption");
    box.append(lead,meter,summary,guidance,actions,columns,next,previews,controls,notice,
      dom("p","wp-hint","プラグインを選んだ場合は、一式の中の site-signal-wp.zip だけをWordPressにインストールします。設定ファイルは既存設定に統合するための抜粋です。検証用コピーで動作を確認し、承認を得て反映後に再診断してください。"));
    let current=null;
    const selected=()=>Array.from(columns.querySelectorAll("input:checked"),c=>c.value);
    function preview() {
      const opened=new Set([...previews.querySelectorAll("details[open]")].map(d=>d.dataset.file));
      const ids=selected();
      notice.textContent="";
      next.replaceChildren();
      previews.replaceChildren();
      meter.replaceChildren();
      summary.textContent="";
      current=null;
      download.disabled=install.disabled=true;
      try {
        const result=plan(context,select.value,ids);
        const {estimate,direct,pending,plugin,files,review}=result;
        const stat=(label,value)=>{
          const part=dom("div");
          part.append(dom("span","",label),dom("strong","",value));
          meter.append(part);
        };
        stat("今回の診断",report.score+"点");
        stat("選択後の試算",estimate+"点");
        stat("A評価の目安",estimate>=90?"90点以上":"あと"+(90-estimate)+"点");
        summary.textContent=direct.length ?
          "選択した修正に関係する"+direct.length+"項目がすべて良好になり、他の判定は同じと仮定した点数です。実際の評価は再診断で確認します。" :
          "選択中の対策による加点は見込んでいません。実際の評価は再診断で確認します。";
        if (pending.length) {
          const more=dom("details","goal-list");
          more.append(dom("summary","","A評価に向けて、ほかに優先する "+pending.length+" 件"));
          for (const row of pending) {
            const change=dom("button","change-row","No."+row.number+"　"+row.title);
            change.type="button";
            change.append(dom("span","","対策を見る ↓"));
            change.addEventListener("click",()=>openCheck(row));
            more.append(change);
            const note=instruction(row.number);
            if(note) more.append(dom("p","",note));
          }
          next.append(more);
        }
        function showFile(key,title,content) {
          const entry=dom("details","wp-file");
          entry.dataset.file=key;
          entry.open=opened.has(key);
          entry.append(dom("summary","",title),dom("pre","",content));
          previews.append(entry);
        }
        previews.append(dom("h4","","変更内容の確認"));
        if(plugin)showFile(plugpath,"WordPressプラグイン　site-signal-wp.zip",plugin);
        for(const file of files) showFile(file.name,file.name,file.content);
        showFile("notes","修正案・検証・復旧手順　SITE-SIGNAL-REVIEW.txt",review);
        download.textContent=plugin || files.length ? "修正一式をZIPで保存" : "手順書のみZIPで保存";
        download.disabled=false;
        install.disabled=!plugin;
        install.hidden=!plugin;
        current=result;
      } catch {
        notice.textContent="設定案を作れませんでした。ページを更新して、もう一度診断してください。";
      }
    }

    function draw() {
      const host=select.value;
      const all=options(report,host);
      columns.replaceChildren();
      const hints=host==="managed"?"サーバーが不明な場合、ApacheやNGINXの設定は含めません。設定権限は管理会社に確認してください。":
        host==="apache"?"Apache 2.4用です。.htaccess の使用許可と有効なモジュールを確認してください。":"NGINXのHTTPS用 server 設定です。既存のヘッダー継承と競合を確認してください。";
      guidance.replaceChildren(dom("p","",hints+" 環境を切り替えると選択は初期状態に戻ります。"));
      function column(group,title,explain) {
        const part=dom("fieldset","wp-group");
        part.append(dom("legend","",title),dom("p","",explain));
        const items=all.filter(c=>!!c.plugin===group).sort((a,b)=>Number(b.recommended)-Number(a.recommended));
        for (const item of items) {
          const label=dom("label","wp-option");
          const input=dom("input");
          input.type="checkbox";
          input.value=item.id;
          input.autocomplete="off";
          input.checked=item.recommended;
          const info=dom("span","wp-item");
          const direct=item.plugin||item.id.startsWith("head-");
          const why=item.recommended?(direct?"診断に該当":"関連設定・試算外"):"任意";
          info.append(dom("span","wp-tag"+(item.recommended?" wp-match":""),why+(item.numbers.length?"　No."+item.numbers.join("、"):"")),
            dom("strong","",item.title),dom("span","",item.description));
          label.append(input,info);
          part.append(label);
        }
        columns.append(part);
      }
      column(true,"WordPressプラグイン",all.some(f=>f.plugin)?wpVersion:"HTTPSで表示できるようにしてから、HTTPSのURLで再診断するとプラグインの候補が表示されます。");
      column(false,"サーバー・PHP・WordPress設定","設定の競合や適用範囲は個別に確認します。診断の原因を特定できない関連設定は試算に含めません。");
      preview();
    }
    function save(pluginOnly) {
      if(!current) return;
      try {
        const output=archive.wordpress(current);
        const bytes=pluginOnly?output.plugin:output.bundle;
        if(!bytes) return;
        const url=URL.createObjectURL(new Blob([bytes],{type:"application/zip"}));
        const a=dom("a");
        a.href=url;
        a.download=pluginOnly?"site-signal-wp.zip":"site-signal-"+(demo?"sample-":"")+"wordpress-review.zip";
        a.click();
        setTimeout(()=>URL.revokeObjectURL(url),30000);
        notice.textContent="ZIPを作成しました。サイトへの変更はまだありません。";
      } catch {
        notice.textContent="ZIPを作成できませんでした。選択した内容を確認してください。";
      }
    }
    columns.addEventListener("change",preview);
    select.addEventListener("change",draw);
    reset.addEventListener("click",draw);
    clear.addEventListener("click",()=>{
      columns.querySelectorAll("input").forEach(c=>{c.checked=false;});
      preview();
    });
    download.addEventListener("click",()=>save(false));
    install.addEventListener("click",()=>save(true));
    box.addEventListener("toggle",()=>{if(box.open&&!columns.childElementCount)draw();});
    return box;
  }
  const api=Object.freeze({build,plan,options});
  if(node)module.exports=api;
  else globalThis.SiteWordPress=api;
})();
