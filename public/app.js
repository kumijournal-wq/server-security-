"use strict";

(() => {
  const find = (id) => document.getElementById(id);
  const form = find("check-form");
  const input = find("target");
  const run = find("run");
  const sample = find("sample");
  const progress = find("progress");
  const error = find("error");
  const results = find("results");
  const statusNames = { pass: "良好", warn: "要確認", fail: "要改善", na: "対象外", unknown: "判定不能" };
  const filterOrder = ["all", "fail", "warn", "pass", "unknown", "na"];
  if (location.protocol === "file:") {
    find("target-hint").textContent = "「サンプル結果を見る」で、架空サイトの127項目を確認できます。URLを入力して診断するときは診断サービスを開いてください。";
  } else if (["localhost", "127.0.0.1", "[::1]"].includes(location.hostname)) {
    find("target-hint").textContent = "このローカル版では、管理しているサイトのURLを入力すると、下層ページ・関連資料・公開DNSを含む詳細診断を行います。";
  }
  let busy = false;
  let previouslyOpen = [];
  const dom = (tag, className, content) => {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (content !== undefined) node.textContent = content;
    return node;
  };

  function setBusy(active, demo = false) {
    busy = active;
    form.setAttribute("aria-busy", String(active));
    run.disabled = sample.disabled = input.disabled = active;
    run.textContent = active && !demo ? "診断中…" : "診断を開始";
    progress.textContent = active ? (demo ? "サンプル結果を読み込んでいます。" : "指定したページの応答を確認しています。") : "";
  }

  function showError(message, field = false) {
    error.hidden = false;
    error.textContent = message;
    if (field) {
      input.setAttribute("aria-invalid", "true");
      input.setAttribute("aria-describedby", "target-hint error");
      input.focus();
    }
  }
  function clearError() {
    error.hidden = true;
    error.textContent = "";
    input.removeAttribute("aria-invalid");
    input.setAttribute("aria-describedby", "target-hint");
  }
  function readTarget(value) {
    const text = value.trim();
    if (!text) throw new Error("診断するページのURLを入力してください。");
    let url;
    try {
      const isBare = !/^[a-z][a-z\d+.\-]*:/i.test(text);
      url = new URL(isBare ? "https://" + text : text);
    } catch {
      throw new Error("URLを読み取れませんでした。公開ページのドメイン名またはURLを入力してください。");
    }
    if (!["http:","https:"].includes(url.protocol) || url.port || !url.hostname || url.username || url.password || /[?#]/.test(text)) {
      throw new Error("ログイン情報・クエリ・フラグメントを除き、標準ポートのHTTPまたはHTTPSのURLを入力してください。");
    }
    return url.href;
  }

  class ReportError extends Error {}
  async function requestJson(path, options, timeoutMs) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await fetch(path, { ...options, signal: controller.signal, cache: "no-store" });
      const data = await response.json();
      if (!response.ok || data?.ok === false) {
        const message = typeof data?.error?.message === "string" ? data.error.message : "";
        throw new ReportError(message || "診断サービスから結果を取得できませんでした。時間をおいて再度お試しください。");
      }
      return data;
    } finally {
      clearTimeout(timer);
    }
  }
  function jsonPost(value) {
    return { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(value) };
  }

  function validReport(payload) {
    const report = payload?.report ?? payload;
    if (!report || !Array.isArray(report.checks) || report.mode !== "url-only" || report.edition !== 127 || report.checks.length !== 127 || typeof report.url !== "string" ||
        !report.checks.every(check => check && Object.hasOwn(statusNames, check.status) &&
          ["title", "category", "evidence", "advice"].every(key => typeof check[key] === "string")) ||
        !(report.score === null || (typeof report.score === "number" && report.score >= 0 && report.score <= 100)) ||
        !(report.grade === null || /^[A-E]$/.test(report.grade))) {
      throw new ReportError("結果の形式を読み取れませんでした。n8nに最新のワークフローが設定されているか確認してください。");
    }
    return report;
  }
  async function readLocalSample() {
    if (!window.SITE_CHECK_SAMPLE) {
      await new Promise((resolve, reject) => {
        const script = document.createElement("script");
        script.src = "./sample-data.js";
        script.onload = resolve;
        script.onerror = () => { script.remove(); reject(new ReportError("サンプルを読み込めませんでした。publicフォルダーのファイル一式を同じ場所に置いてください。")); };
        document.head.append(script);
      });
    }
    return validReport(window.SITE_CHECK_SAMPLE);
  }
  async function readSample() {
    if (location.protocol !== "file:") {
      try {
        return validReport(await requestJson("/api/sample", jsonPost({}), 4500));
      } catch {
        try {
          return validReport(await requestJson("./sample.json", {}, 4500));
        } catch {
          return readLocalSample();
        }
      }
    }
    return readLocalSample();
  }

  function formatDate(value) {
    const date = new Date(value);
    return value && Number.isFinite(date.getTime()) ?
      new Intl.DateTimeFormat("ja-JP", { dateStyle: "medium", timeStyle: "short", timeZone: "Asia/Tokyo" }).format(date) + "（日本時間）" : "";
  }
  function badge(status) {
    return dom("span", "status status-" + status, statusNames[status]);
  }
  function buildSummary(report, demo) {
    const header = dom("div", "report-hero");
    const score = dom("div", "score-box");
    score.setAttribute("aria-label", report.grade ? "設定評価 " + report.grade + "、" + report.score + "点" : "スコア算出対象外");
    score.append(dom("b", "", report.grade ?? "―"), dom("small", "", report.score == null ? "算出対象外" : report.score + " / 100"));
    const meta = dom("div", "report-meta");
    if (demo) meta.append(dom("span", "sample-tag", "サンプルデータ"));
    meta.append(dom("p", "report-url", report.url));
    const date = formatDate(report.checkedAt);
    if (date) meta.append(dom("p", "report-date", "診断日時　" + date));
    if (report.scope === "entry") {
      meta.append(dom("p", "scope-result score-hint", "入口診断　指定した1ページと、そこから直接参照する同一オリジンのCSS最大1件が対象です。CSSはHTTPステータスとヘッダーを確認します。"));
    } else if (report.scope === "full") {
      meta.append(dom("p", "scope-result score-hint", "詳細診断　指定ページ、リンクされた案内ページ、関連資料、公開DNSを対象にしています。"));
    }
    const scored = report.checks.filter(check => ["pass", "warn", "fail"].includes(check.status)).length;
    meta.append(dom("p", "score-hint", "採点対象 " + scored + " / " + report.checks.length + " 項目"));
    meta.append(dom("p","score-hint","観測したHTML "+report.pagesObserved+"ページ　／　判定不能 "+report.summary.unknown+"項目　／　対象外 "+report.summary.na+"項目"));
    if (report.requestedUrl && report.url!==report.requestedUrl) meta.append(dom("p","report-date","入力URL　"+report.requestedUrl));
    if (report.pageFailure) meta.append(dom("p","score-hint","一部の観測結果を表示しています。"+report.pageFailure.message+" 総合評価は算出できません。"));
    const guide = dom("details", "score-guide");
    guide.append(dom("summary", "", "採点基準"),
      dom("p", "", "重要度に応じて3・2・1点を配分します。良好は満点、要確認は半分、要改善は0点として100点満点に換算します。対象外と判定不能は採点から除きます。"),
      dom("p", "", "Aは90点以上、Bは80点以上、Cは65点以上、Dは50点以上、Eは50点未満です。"));
    meta.append(guide);
    header.append(score, meta);
    return header;
  }

  function buildDetail(check) {
    const details = dom("details", "check");
    details.dataset.number = check.number;
    const heading = dom("summary");
    heading.append(badge(check.status), dom("span", "", "No." + check.number + "　" + check.title));
    details.append(heading);
    const body = dom("dl");
    const add = (label, content) => body.append(dom("dt", "", label), dom("dd", "", content));
    add("判定根拠",check.evidence);
    add(check.status === "pass" ? "維持する設定" : check.status === "na" ? "該当する場合の対策" : "対策", check.advice);
    details.append(body);
    return details;
  }

  // The first URL-only sample's unknowns are fixed so later samples can be compared.
  const previousSampleUnknown = new Set([25,26,41,43,49,52,67,68,71,72,73,74,75,76,77,78,79,99,101,102,103,105,110,111,112,113,114,115,116,122,123,124,125,126,127]);

  const remainingSampleUnknown = new Set([25,26,43,49,52,67,68,73,74,75,76,77,78,79,99,101,102,103,105,110,111,112,113,114,115,116,122,125,126,127]);
  const prior25 = new Set([25,67,68,73,74,75,76,77,78,79,99,101,102,103,110,111,112,113,114,115,116,122,125,126,127]);
  const comparisonItems = new Map([["review25",prior25],["review30",remainingSampleUnknown],["review",previousSampleUnknown]]);

  function buildChecks(checks, state, sampleRevision) {
    const section = dom("section", "report-section");
    section.id = "item-list";
    section.append(dom("h3", "", "127項目の判定と対策"));
    const controls = dom("div","list-tools");
    const makeSelect = (name,options,initial) => {
      const label = dom("label","tool-label",name);
      const select = dom("select");
      for (const [value,title] of options) select.add(new Option(title,value));
      select.value=initial;
      label.append(select);
      controls.append(label);
      return select;
    };
    const categories = [...new Set(checks.map(check => check.category))];
    const category = makeSelect("分類",[["all","すべての分類"],...categories.map(c=>[c,c])],state.category);
    const ranges=[["all","全127項目"]];
    if (sampleRevision>=4) ranges.push(["review25","前回判定不能だった25項目"]);
    if (sampleRevision>=3) ranges.push(["review30",sampleRevision>=4 ? "v2で判定不能だった30項目" : "前回判定不能だった30項目"]);
    ranges.push(["review","初版で判定不能だった35項目"]);
    const comparison = sampleRevision>=2 ? makeSelect("表示する項目",ranges,"all") : null;
    const searchLabel=dom("label","tool-label","番号・項目名で検索");
    const search=dom("input"); search.type="search"; search.placeholder="例　61、Cookie"; search.value=state.query; searchLabel.append(search);
    const expand=dom("button","outline","表示中の対策をすべて開く"); expand.type="button";
    controls.append(searchLabel,expand);
    const filters=dom("div","filters");
    filters.setAttribute("role","group"); filters.setAttribute("aria-label","判定で絞り込む");
    const buttons=new Map();
    const rows=new Map(), groups=new Map();
    const counts={all:checks.length,pass:0,warn:0,fail:0,na:0,unknown:0};

    section.append(controls,filters);
    const announcement=dom("p","visible-count");
    announcement.setAttribute("role","status");
    announcement.tabIndex = -1;
    section.append(announcement);
    for (const check of checks) {
      counts[check.status]++;
      if (!groups.has(check.category)) {
        const group=dom("section","check-group");
        group.append(dom("h4","",check.category)); groups.set(check.category,group); section.append(group);
      }
      const row=buildDetail(check);
      groups.get(check.category).append(row); rows.set(check,row);
    }
    function refresh() {
      const shown=new Set(); let total=0;
      const selection=comparisonItems.get(comparison?.value);
      const currentCounts={all:0,pass:0,warn:0,fail:0,na:0,unknown:0};
      const query=state.query.trim().toLowerCase().normalize("NFKC");
      rows.forEach((row,c)=>{
        const searchOk = /^\d+$/.test(query) ? Number(query)===c.number : (c.title+" "+c.category+" "+c.advice).toLowerCase().normalize("NFKC").includes(query);
        const included = !selection || selection.has(c.number);
        if (included) {currentCounts.all++; currentCounts[c.status]++;}
        row.hidden = !(included && searchOk && (state.status==="all" || c.status===state.status) && (state.category==="all" || c.category===state.category));
        if(!row.hidden) {shown.add(c.category); total++;}
      });
      groups.forEach((group,key)=>{group.hidden=!shown.has(key);});
      buttons.forEach((button,key)=>{
        button.setAttribute("aria-pressed",String(state.status===key));
        button.textContent=(statusNames[key] || "すべて")+" "+currentCounts[key];
      });
      expand.disabled=total===0;
      expand.textContent=[...rows.values()].some(row=>!row.hidden && !row.open) ? "表示中の対策をすべて開く" : "表示中の対策を閉じる";
      announcement.textContent=total+" / "+currentCounts.all+"項目を表示";
    }
    for(const key of filterOrder) {
      const button=dom("button","filter",(statusNames[key] || "すべて")+" "+counts[key]); button.type="button";
      button.addEventListener("click",()=>{state.status=key;refresh();}); buttons.set(key,button);filters.append(button);
    }
    comparison?.addEventListener("change",refresh);
    category.addEventListener("change",()=>{state.category=category.value;refresh();});
    search.addEventListener("input",()=>{state.query=search.value;refresh();});
    expand.addEventListener("click",()=>{
      const visible=[...rows.values()].filter(row=>!row.hidden);
      const opening=visible.some(row=>!row.open);
      visible.forEach(row=>{row.open=opening;}); refresh();
    });
    section.addEventListener("toggle",()=>{expand.textContent=[...rows.values()].some(row=>!row.hidden && !row.open)?"表示中の対策をすべて開く":"表示中の対策を閉じる";},true);
    refresh();
    function openCheck(check) {
      Object.assign(state,{status:"all",category:"all",query:""});
      category.value="all"; if (comparison) comparison.value="all"; search.value="";refresh();
      const row=rows.get(check); row.open=true;row.querySelector("summary").focus({preventScroll:true});row.scrollIntoView({block:"center"});
    }
    return {section,openCheck};
  }

  function buildPriorities(checks, openCheck) {
    const section = dom("section", "report-section priorities");
    section.append(dom("h3", "", "優先して確認する項目"));
    const rank = { high: 0, medium: 1, low: 2 };
    const work = checks.filter(check => check.status === "fail" || check.status === "warn")
      .sort((a, b) => (rank[a.priority] ?? 3) - (rank[b.priority] ?? 3) ||
        Number(a.status !== "fail") - Number(b.status !== "fail")).slice(0, 3);
    if (!work.length) {
      section.append(dom("p", "empty", "要改善・要確認に該当する項目はありません。"));
      return section;
    }
    const list = dom("ul", "priority-list");
    for (const check of work) {
      const item = dom("li");
      const button = dom("button", "priority-link", check.title);
      button.type = "button";
      button.addEventListener("click", () => openCheck(check));
      item.append(badge(check.status), button);
      if (check.advice) item.append(dom("p", "", check.advice));
      list.append(item);
    }
    section.append(list);
    return section;
  }
  function showReport(report, demo) {
    const state = {status:"all",category:"all",query:""};
    const details=buildChecks(report.checks,state,demo ? report.revision : 0);
    const note=dom("p","review-note","採点対象は、公開情報から判定できた項目です。「判定不能」の項目を開くと、確認できなかった理由と対策を表示します。");
    find("report-body").replaceChildren(buildSummary(report,demo),buildPriorities(report.checks,details.openCheck),note,details.section);
    find("result-title").textContent = demo ? "サンプル診断結果" : "診断結果";
    document.title = (demo ? "サンプル診断結果" : "診断結果") + " | Site Signal";
    results.hidden = false;
    find("result-title").focus({ preventScroll: true });
    results.scrollIntoView({ block: "start" });
  }
  async function execute(demo, url) {
    if (busy) return;
    clearError();
    results.hidden = true;
    document.title = "Site Signal | Webサイトのセキュリティ設定診断";
    setBusy(true, demo);
    let report;
    try {
      report = demo ? await readSample() : validReport(await requestJson("/api/check", jsonPost({ url }), 40000));
    } catch (cause) {
      const message = cause instanceof ReportError ? cause.message : cause?.name === "AbortError" ?
        "診断の応答がタイムアウトしました。時間をおいてもう一度お試しください。" :
        "診断サービスに接続できませんでした。n8nと診断サービスの起動状態を確認して、もう一度お試しください。";
      showError(message);
    } finally {
      setBusy(false);
    }
    if (report) showReport(report, demo);
  }

  form.addEventListener("submit", event => {
    event.preventDefault();
    if (busy) return;
    clearError();
    let url;
    try { url = readTarget(input.value); } catch (cause) { showError(cause.message, true); return; }
    input.value = url;
    if (location.protocol === "file:") {
      showError("実際のURLを診断するには、同梱のREADMEに沿ってローカルサービスを起動し、診断画面を開いてください。このファイルではサンプル結果を確認できます。");
      return;
    }
    execute(false, url);
  });
  sample.addEventListener("click", () => execute(true));
  input.addEventListener("input", clearError);
  find("print").addEventListener("click", () => window.print());
  window.addEventListener("beforeprint", () => {
    previouslyOpen = [...results.querySelectorAll("details")].map(row => [row, row.open]);
    previouslyOpen.forEach(([row]) => { row.open = true; });
  });
  window.addEventListener("afterprint", () => { previouslyOpen.forEach(([row, open]) => { row.open = open; }); });
})();
