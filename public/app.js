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
  const csvLink = find("export-csv");
  const baseCount = 127;
  const statusNames = { pass: "良好", warn: "要確認", fail: "要改善", na: "対象外", unknown: "判定不能" };
  const filterOrder = ["all", "fail", "warn", "pass", "unknown", "na"];
  if (location.protocol === "file:") {
    find("catalog-scope").textContent = "公開設定の基本127項目";
    find("target-hint").textContent = "「サンプル結果を見る」で、架空サイトの127項目を確認できます。URLを入力して診断するときは診断サービスを開いてください。";
  } else if (["localhost", "127.0.0.1", "[::1]"].includes(location.hostname)) {
    const ledger=document.createElement("a");
    ledger.href="/maintenance"; ledger.textContent="更新管理";
    const vulnerability=document.createElement("a");
    vulnerability.href="/vulnerabilities"; vulnerability.textContent="登録資産・脆弱性情報";
    document.querySelector(".footer-inner").append(ledger, vulnerability);
    find("target-hint").textContent = "このローカル版では、管理しているサイトのURLを入力すると、下層ページ・関連資料・公開DNSを含む詳細診断を行います。";
  } else if(location.origin==="https://site-signal-127.onrender.com"){
    const account=document.createElement("a");
    account.href="/vulnerabilities";account.textContent="登録資産のレポート";
    document.querySelector(".footer-inner").append(account);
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
    run.disabled = sample.disabled = input.disabled = find("wp-example").disabled = active;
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

  // The live catalog can grow while the sample stays at its published size.
  // A delayed metadata request must never overwrite a newer diagnosis.
  let catalogRequest = 0;
  let lastCatalogRequest = 0;
  function displayCatalog({base, total, added, categories}) {
    if (base !== baseCount || !Number.isSafeInteger(total) || total < base ||
        added !== total - base || !Number.isInteger(categories) || categories < 1 || categories > total) return;
    find("catalog-scope").textContent = added ? "基本" + base + "項目と追加" + added + "項目" : "公開設定の" + total + "項目";
    find("catalog-total").textContent = total;
    find("catalog-total-label").textContent = "診断項目";
    find("catalog-categories").textContent = categories;
    find("catalog-category-label").textContent = "分類";
  }
  async function refreshCatalog() {
    if (lastCatalogRequest && (document.hidden || Date.now() - lastCatalogRequest < 15 * 60 * 1000)) return;
    lastCatalogRequest = Date.now();
    const request = ++catalogRequest;
    try {
      const catalog = await requestJson("/api/catalog", {}, 4500);
      if (request === catalogRequest) displayCatalog(catalog);
    } catch { /* Keep the base counts or the last live totals. Diagnosis remains available. */ }
  }
  function validReport(payload) {
    const report = payload?.report ?? payload;
    if (!report || !Array.isArray(report.checks) || report.mode !== "url-only" || report.edition !== baseCount || report.checks.length < baseCount || typeof report.url !== "string" ||
        (report.catalog && report.catalog.added !== report.checks.length - baseCount) ||
        !report.checks.every((check,index) => check && check.number === index + 1 && typeof check.id === "string" && check.id &&
          (index < baseCount ? !check.id.startsWith("oshp:") : check.id.startsWith("oshp:")) && Object.hasOwn(statusNames, check.status) &&
          ["title", "category", "evidence", "advice"].every(key => typeof check[key] === "string")) ||
        new Set(report.checks.map(check => check.id)).size !== report.checks.length ||
        !(report.score === null || (typeof report.score === "number" && report.score >= 0 && report.score <= 100)) ||
        !(report.grade === null || /^[A-E]$/.test(report.grade))) {
      throw new ReportError("結果の形式を読み取れませんでした。n8nに最新のワークフローが設定されているか確認してください。");
    }
    return {...report,hardening:payload?.hardening};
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
  async function readWpSample() {
    if(!window.SITE_WP_SAMPLE) {
      await new Promise((resolve,reject)=>{
        const script=dom("script");
        script.src="./wp-sample.js";
        script.onload=resolve;
        script.onerror=()=>{script.remove();reject(new ReportError("WordPressの修正例を開けません。ページを更新してください。"));};
        document.head.append(script);
      });
    }
    return validReport(window.SITE_WP_SAMPLE);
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
  function csvRow(cells) {
    return cells.map(value => {
      let text = String(value ?? "");
      // A spreadsheet can interpret even a quoted CSV field as a formula.
      if (/^[\t\r\n]|^[\s\u0000-\u001f]*[=+@＝＋＠－-]/u.test(text)) text = "'" + text;
      return '"' + text.replaceAll('"', '""') + '"';
    }).join(",");
  }
  function prepareCsv(report, demo) {
    const priorities = {high:"高", medium:"中", low:"低"};
    const scopes = {entry:"入口診断", full:"詳細診断"};
    const date = new Date(report.checkedAt);
    const timestamp = report.checkedAt && Number.isFinite(date.getTime()) ? date.toISOString() : "";
    const metadata = [report.requestedUrl || report.url, report.url, timestamp, demo ? "サンプル" : "実測",
      scopes[report.scope], report.score, report.grade, report.pageFailure?.message];
    const rows = [csvRow(["項目番号","分類","項目名","判定","重要度","判定根拠","対策",
      "入力URL","診断対象URL","診断日時（UTC）","診断種別","診断範囲","総合スコア","総合評価","取得エラー"])];
    for (const check of report.checks) {
      rows.push(csvRow([check.number, check.category, check.title, statusNames[check.status],
        priorities[check.priority], check.evidence, check.advice, ...metadata]));
    }
    if (csvLink.hasAttribute("href")) URL.revokeObjectURL(csvLink.href);
    const csv = new Blob(["\uFEFF", rows.join("\r\n"), "\r\n"], {type:"text/csv;charset=utf-8"});
    let host = "";
    try { host = new URL(report.url).hostname.replace(/[^a-z0-9.-]/gi, "_").slice(0, 100); } catch { /* Optional filename component. */ }
    const stamp = timestamp.replace(/[-:]/g, "").replace(/\.\d{3}Z$/, "Z");
    csvLink.textContent = "CSV出力（全" + report.checks.length + "項目）";
    csvLink.download = ["site-signal", demo ? "sample" : "report", host, stamp].filter(Boolean).join("-") + ".csv";
    csvLink.href = URL.createObjectURL(csv);
  }
  // One grouped view over the original rows. Never average category scores.
  const fields = [
    ["通信・証明書", ["通信と証明書"]],
    ["HTTP応答", ["応答ヘッダー", "HTTP応答・エラー処理", "追加項目（OWASP）"]],
    ["ブラウザ保護", ["コンテンツ制御（CSP）", "CORS"]],
    ["ページ構成", ["HTMLの基本衛生", "HTML・JavaScript・外部資産", "巡回範囲・サプライチェーン"]],
    ["認証・入力", ["Cookie・セッション", "フォーム・パスワード入力", "認証・アクセス制御"]],
    ["公開・DNS", ["公開ファイル・情報露出", "DNS・メール"]]
  ];
  function scoreFields(report) {
    // Keep parity with rules/score127.js, including partial page failures.
    return fields.map(([label,categories],index) => {
      const rows = report.checks.filter(c => categories.includes(c.category));
      const counts = {pass:0, warn:0, fail:0, unknown:0, na:0};
      for (const row of rows) counts[row.status]++;
      const score = report.pageFailure ? null : scoredValue(rows);
      return {label, categories, key:"field-" + index, rows, counts, score};
    });
  }

  function delta(previous, current) {
    if (previous == null || current == null) return dom("span","delta neutral","比較外");
    const change = current - previous;
    return dom("span","delta " + (change > 0 ? "gain" : change < 0 ? "loss" : "neutral"),
      change === 0 ? "±0" : (change > 0 ? "+" : "−") + Math.abs(change));
  }
  function changesPanel(rows,comparison,openCheck) {
    const {diff,previous} = comparison;
    const box = dom("div","field-changes");
    for (const [label,key,kind] of [["改善","improved","gain"],["悪化","worse","loss"],["再確認できず","unconfirmed","neutral"]]) {
      const list = rows.filter(row=>diff[key].includes(row.number));
      if (!list.length) continue;
      const group = dom("details","");
      group.append(dom("summary",kind,label+" "+list.length+"件"));
      for (const row of list) {
        const jump=dom("button","change-row","No."+row.number+"　"+row.title);
        jump.type="button";
        jump.append(dom("span","",statusNames[previous.get(row.id)]+" → "+statusNames[row.status]));
        jump.addEventListener("click",()=>openCheck(row));
        group.append(jump);
      }
      box.append(group);
    }
    return box;
  }

  function comparisonHeader(report,comparison,demo,openCheck) {
    const {before,diff} = comparison;
    const summary = dom("div","comparison-head");
    const score = dom("div","score-shift");
    score.append(dom("span","",demo ? "比較例" : "総合スコア"),
      dom("b","",before.score+" → "+report.score+"点"),delta(before.score,report.score));
    const totals = dom("div","comparison-counts");
    totals.append(dom("strong","gain","改善 "+diff.improved.length+"件"),dom("strong","loss","悪化 "+diff.worse.length+"件"));
    if (diff.unconfirmed.length) totals.append(dom("span","","再確認できず "+diff.unconfirmed.length+"件"));
    score.append(totals);
    summary.append(score);
    const stamps=dom("div","chart-legend");
    stamps.append(dom("span","key-before","前回　"+formatDate(before.checkedAt)),
      dom("span","key-now","今回　"+formatDate(report.checkedAt)));
    summary.append(stamps);
    if (demo) summary.append(dom("p","compare-note","架空サイトの比較例です。前回の判定は説明用に設定しています。"));
    if (diff.changedCoverage) summary.append(dom("p","compare-note",
      "診断範囲または採点対象が変わりました。"+(diff.added.length || diff.removed ? "項目の追加 "+diff.added.length+"件、除外 "+diff.removed+"件。" : "")+"点差にはその影響も含まれます。"));
    if (diff.improved.length || diff.worse.length || diff.unconfirmed.length) {
      const all=dom("details","compare-all");
      all.append(dom("summary","","全分野の変化を見る"),changesPanel(report.checks,comparison,openCheck));
      summary.append(all);
    }
    return summary;
  }

  function scoredValue(rows) {
    const weights={high:3,medium:2,low:1},credit={pass:1,warn:0.5,fail:0};
    let earned=0,possible=0;
    for (const row of rows) {
      if (!Object.hasOwn(credit,row.status)) continue;
      earned+=weights[row.priority]*credit[row.status];
      possible+=weights[row.priority];
    }
    return possible ? Math.round(100*earned/possible) : null;
  }

  // Only the explicitly labeled demonstration can create a fictional baseline.
  function sampleBaseline(report) {
    const priorFailures = new Set([4,5,9,11,13,16,17,18,19,31,37,40,48,55,59,61,62,84,85,108]);
    const checks = report.checks.map(({id,number,category,priority,status})=>({
      id,number,category,priority,status:priorFailures.has(number) ? "fail" : number===64 ? "pass" : status
    }));
    return {checks,revision:report.revision,edition:report.edition,mode:report.mode,pagesObserved:report.pagesObserved,scope:report.scope,
      requestedUrl:report.requestedUrl,url:report.url,checkedAt:"2026-11-20T04:00:00Z",score:scoredValue(checks)};
  }
  function prepareComparison(report,baseline) {
    if (!baseline || !window.SiteHistory) return null;
    const diff=window.SiteHistory.compare(baseline,report);
    if (!diff.eligible) return null;
    return {before:baseline,diff,axes:scoreFields(baseline),previous:new Map(baseline.checks.map(r=>[r.id,r.status]))};
  }

  function buildRadar(report, axes, {showField,openCheck}, comparison, demo) {
    const panel = dom("section","analysis");
    panel.id = "field-scores";
    panel.tabIndex = -1;
    panel.setAttribute("aria-labelledby","field-title");
    if (comparison) {
      panel.classList.add("has-comparison");
      panel.append(comparisonHeader(report,comparison,demo,openCheck));
    }
    const figure = dom("figure","radar-figure");
    const title = dom("h3","score-title","分野別スコア");
    title.id = "field-title";
    const hint = dom("p","radar-help","外側ほど高得点。分野を選ぶと内訳がわかります。");
    const chart = dom("div","radar-chart");
    chart.setAttribute("role","group");
    chart.setAttribute("aria-label","分野別のレーダーチャート（100点満点）");
    figure.append(title,hint,chart);
    const svg = (tag, attrs, parent) => {
      const node = document.createElementNS("http://www.w3.org/2000/svg",tag);
      for (const [key,value] of Object.entries(attrs)) node.setAttribute(key,String(value));
      parent.append(node);
      return node;
    };
    // Native buttons around the plot also serve as the accessible data labels.
    const plot = svg("svg",{viewBox:"0 0 200 200","aria-hidden":"true"},chart);
    const gradient = svg("linearGradient",{id:"radar-tint",x1:0,y1:0,x2:0,y2:1},svg("defs",{},plot));
    svg("stop",{offset:0,"stop-color":"#61e9cf","stop-opacity":0.34},gradient);
    svg("stop",{offset:1,"stop-color":"#479ff6","stop-opacity":0.12},gradient);
    function point(i,score) {
      const angle = 2 * Math.PI * i / axes.length;
      return [100 + 0.94 * score * Math.sin(angle), 100 - 0.94 * score * Math.cos(angle)];
    }
    const ring = value => axes.map((_,i) => point(i,value)).join(" ");
    for (const level of [25,50,75,100]) {
      svg("polygon",{class:"radar-grid",points:ring(level)},plot);
    }
    axes.forEach((axis,i) => {
      const [x2,y2] = point(i,100);
      svg("line",{class:"radar-spoke",x1:100,y1:100,x2,y2},plot);
    });
    const missing = axes.some(a => a.score === null);
    if (!missing) {
      svg("polygon",{class:"radar-area",points:axes.map((a,i) => point(i,a.score)).join(" "),fill:"url(#radar-tint)"},plot);
    } else {
      // A missing axis is a gap. Connecting it to the centre would imply a zero.
      axes.forEach((a,i) => {
        const next = (i + 1) % axes.length;
        if (a.score === null || axes[next].score === null) return;
        svg("polyline",{class:"radar-edge",points:[point(i,a.score),point(next,axes[next].score)].join(" ")},plot);
      });
      figure.append(dom("figcaption","radar-help",report.pageFailure
        ? "ページの取得が完了しなかったため、分野別スコアは算出していません。"
        : "「—」は採点できる項目がない分野です。"));
    }
    if (comparison) {
      // Each dashed segment needs two real scores. A missing score never becomes a zero.
      const prior = comparison.axes;
      const trace=svg("g",{class:"radar-before"},plot);
      if (prior.every(a=>a.score!==null)) {
        svg("polygon",{points:prior.map((a,i)=>point(i,a.score)).join(" ")},trace);
      } else {
        prior.forEach((a,i)=>{
          const next=(i+1)%prior.length;
          if(a.score!==null && prior[next].score!==null)
            svg("polyline",{points:[point(i,a.score),point(next,prior[next].score)].join(" ")},trace);
        });
      }
      prior.forEach((a,i)=>{
        if (a.score===null) return;
        const [cx,cy]=point(i,a.score);
        svg("circle",{cx,cy,r:2.6},trace);
      });
    }
    for (const tick of [25,50,75]) {
      svg("text",{class:"radar-tick",x:95,y:103 - tick * 0.94,"text-anchor":"end"},plot).textContent = tick;
    }
    const side = dom("div","radar-side");
    const detail = dom("div","radar-detail");
    detail.id = "field-breakdown";
    detail.setAttribute("aria-live","polite");
    detail.setAttribute("aria-atomic","true");
    side.append(buildSummary(report),detail);
    panel.append(figure,side);

    const dots = axes.map((axis,i) => {
      if (axis.score === null) return null;
      const [cx,cy] = point(i,axis.score);
      const dot = svg("g",{class:"radar-dot"},plot);
      svg("circle",{cx,cy,r:8,class:"radar-hit"},dot);
      svg("circle",{cx,cy,r:2.7,class:"radar-node"},dot);
      dot.addEventListener("click",() => choose(axis));
      return dot;
    });
    const buttons = axes.map((axis,index) => {
      const button = dom("button","radar-axis");
      button.type = "button";
      button.dataset.score = axis.score ?? "";
      button.setAttribute("aria-controls",detail.id);
      button.setAttribute("aria-label",axis.label + (axis.score === null ? "　算出対象外" : "　" + axis.score + "点"));
      const name = dom("span","",axis.label);
      if (axis.label === "ブラウザ保護") {
        name.replaceChildren(dom("span","","ブラウザ"),dom("span","","保護"));
      }
      button.append(name,dom("b","",axis.score ?? "—"));
      if (comparison) {
        const old=comparison.axes[index].score, badge=delta(old,axis.score);
        button.append(badge);
        button.setAttribute("aria-label",button.getAttribute("aria-label")+"　前回"+(old==null?"算出対象外":old+"点")+"　"+badge.textContent);
      }
      button.addEventListener("click",() => choose(axis));
      chart.append(button);
      return button;
    });

    function choose(selection) {
      axes.forEach((axis,i) => {
        buttons[i].setAttribute("aria-pressed",String(axis === selection));
        dots[i]?.classList.toggle("selected",axis === selection);
      });
      const {label,rows,counts,score} = selection;
      const heading = dom("h4","radar-heading",label);
      heading.append(dom("span","",score === null ? "算出対象外" : score + " 点"));
      const assessed = counts.pass + counts.warn + counts.fail;
      const scope = dom("p","radar-scope", [...new Set(rows.map(c=>c.category))].join(" ／ "));
      const stats = dom("dl","radar-stats");
      for (const status of ["fail","warn","pass","unknown","na"]) {
        const cell = dom("div","radar-" + status);
        cell.append(dom("dt","",statusNames[status]),dom("dd","",counts[status]));
        stats.append(cell);
      }
      const actions = dom("div","radar-actions");
      const link = dom("button","radar-show","この分野の" + rows.length + "項目を見る");
      link.type = "button";
      link.disabled = !rows.length;
      link.addEventListener("click",() => showField(selection));
      actions.append(dom("span","", "採点対象 " + assessed + " / " + rows.length + " 項目"),link);
      detail.replaceChildren(heading,scope,stats,actions);
      if (comparison) {
        const prior=comparison.axes[axes.indexOf(selection)];
        const value=n=>n==null?"—":n+"点";
        heading.lastChild.textContent=value(prior.score)+" → "+value(score);
        heading.lastChild.append(delta(prior.score,score));
        const updates=changesPanel(rows,comparison,openCheck);
        if (updates.children.length) detail.insertBefore(updates,actions);
      }
    }
    const scored = axes.filter(a => a.score !== null).sort((a,b) => a.score-b.score || b.counts.fail-a.counts.fail);
    if (comparison) {
      const change = a => {
        const old=comparison.axes[axes.indexOf(a)].score;
        return old===null ? 0 : Math.abs(a.score-old);
      };
      scored.sort((a,b)=>change(b)-change(a));
    }
    choose(scored[0] ?? axes[0]);
    return panel;
  }

  function buildSummary(report) {
    const header = dom("section", "report-hero");
    const score = dom("div", "score-box");
    score.setAttribute("aria-label", report.grade ? "設定評価 " + report.grade + "、" + report.score + "点" : "スコア算出対象外");
    score.append(dom("b", "", report.grade ?? "―"), dom("small", "", report.score == null ? "算出対象外" : report.score + " / 100"));
    const meta = dom("div", "report-meta");
    meta.append(dom("h3", "score-title", "総合評価"));
    const date = formatDate(report.checkedAt);
    if (date) {
      const stamp = dom("p", "report-date", "診断日時　");
      stamp.append(dom("span", "", date));
      meta.append(stamp);
    }
    const guide = dom("details", "score-guide");
    guide.append(dom("summary", "", "診断範囲と採点基準"));
    if (report.catalog || report.checks.length > baseCount) {
      const added = report.checks.length - baseCount;
      const categories = new Set(report.checks.map(check => check.category)).size;
      const updated = formatDate(report.catalog?.checkedAt);
      guide.append(dom("p", "score-hint", "診断範囲　" + categories + "分類　基本" + baseCount + "項目 ＋ 追加" + added + "項目"));
      if (updated) guide.append(dom("p", "score-hint", "追加項目の最終確認　" + updated));
    }
    if (report.scope === "entry") {
      guide.append(dom("p", "scope-result score-hint", "入口診断　入力ページと、そこから直接参照する同一オリジンのCSS・Webマニフェスト各1件までが対象です。DNSSECの確認結果はNo.67に表示します。"));
    } else if (report.scope === "full") {
      guide.append(dom("p", "scope-result score-hint", "詳細診断　指定ページ、リンクされた案内ページ、関連資料、公開DNSを対象にしています。"));
    }
    const scored = report.checks.filter(check => ["pass", "warn", "fail"].includes(check.status)).length;
    meta.append(dom("p", "score-hint", "採点対象 " + scored + " / " + report.checks.length + " 項目"));
    meta.append(dom("p","score-hint","判定不能 "+report.summary.unknown+"項目　／　対象外 "+report.summary.na+"項目"));
    guide.append(dom("p","score-hint","観測したHTML "+report.pagesObserved+"ページ"));
    if (report.requestedUrl && report.url!==report.requestedUrl) meta.append(dom("p","report-date","入力URL　"+report.requestedUrl));
    if (report.pageFailure) meta.append(dom("p","score-hint","一部の観測結果を表示しています。"+report.pageFailure.message+" 総合評価は算出できません。"));
    guide.append(dom("p","","総合評価と各分野の点数は、それぞれの採点対象をもとに算出します。"),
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
    const title = dom("span", "", "No." + check.number + "　" + check.title);
    if (check.number > baseCount) title.prepend(dom("span", "added-label", "追加"));
    heading.append(badge(check.status), title);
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
  const prior21 = new Set([25,67,68,73,74,75,79,99,101,102,103,110,111,112,113,114,115,116,125,126,127]);
  const comparisonItems = new Map([["review21",prior21],["review25",prior25],["review30",remainingSampleUnknown],["review",previousSampleUnknown]]);

  function buildChecks(checks, state, sampleRevision, axes) {
    const section = dom("section", "report-section");
    section.id = "item-list";
    section.append(dom("h3", "", checks.length + "項目の判定と対策"));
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
    const grouped = dom("optgroup");
    grouped.label = "レーダーチャートの分野";
    const fieldByKey = new Map(axes.map(axis=>[axis.key,axis]));
    for (const axis of axes) grouped.append(new Option("分野　" + axis.label,axis.key));
    category.append(grouped);
    const ranges=[["all","全"+checks.length+"項目"]];
    if (checks.length > baseCount) ranges.push(["added","追加項目のみ（"+(checks.length-baseCount)+"件）"]);
    if (sampleRevision>=5) ranges.push(["review21","前回判定不能だった21項目"]);
    if (sampleRevision>=4) ranges.push(["review25",sampleRevision>=5 ? "v3で判定不能だった25項目" : "前回判定不能だった25項目"]);
    if (sampleRevision>=3) ranges.push(["review30",sampleRevision>=4 ? "v2で判定不能だった30項目" : "前回判定不能だった30項目"]);
    if (sampleRevision>=2) ranges.push(["review","初版で判定不能だった35項目"]);
    const comparison = ranges.length>1 ? makeSelect("表示する項目",ranges,"all") : null;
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
      const field=fieldByKey.get(state.category);
      const currentCounts={all:0,pass:0,warn:0,fail:0,na:0,unknown:0};
      const query=state.query.trim().toLowerCase().normalize("NFKC");
      rows.forEach((row,c)=>{
        const searchOk = /^\d+$/.test(query) ? Number(query)===c.number : (c.title+" "+c.category+" "+c.advice).toLowerCase().normalize("NFKC").includes(query);
        const inRange = comparison?.value==="added" ? c.number>baseCount : !selection || selection.has(c.number);
        const included = inRange && (field ? field.categories.includes(c.category) : state.category==="all" || c.category===state.category);
        if (included) {currentCounts.all++; currentCounts[c.status]++;}
        row.hidden = !(included && searchOk && (state.status==="all" || c.status===state.status));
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
    function resetFilters(value) {
      Object.assign(state,{status:"all",category:value,query:""});
      category.value=value; if (comparison) comparison.value="all"; search.value="";refresh();
    }
    function showField(field) {
      resetFilters(field.key);
      category.focus({preventScroll:true});
      section.scrollIntoView({block:"start"});
    }
    function openCheck(check) {
      resetFilters("all");
      const row=rows.get(check); row.open=true;row.querySelector("summary").focus({preventScroll:true});row.scrollIntoView({block:"center"});
    }
    return {section,openCheck,showField};
  }

  function buildPriorities(report, openCheck) {
    const section = dom("section", "report-section priorities");
    const heading = dom("div", "priority-heading");
    heading.append(dom("h3", "", "優先対策"));
    section.append(heading);

    const rank = { high: 0, medium: 1, low: 2 };
    const findings = report.checks.filter(check => check.status === "fail" || check.status === "warn")
      .sort((a, b) => (rank[a.priority] ?? 3) - (rank[b.priority] ?? 3) ||
        Number(a.status !== "fail") - Number(b.status !== "fail"));
    if (!findings.length) {
      const message = report.pageFailure
        ? "ページの取得が完了せず、優先対策を特定できませんでした。総合評価の欄で取得状況を確認してください。"
        : "今回判定できた範囲では、要改善・要確認の項目はありません。";
      section.append(dom("p", "priority-empty", message));
      return section;
    }

    const work = findings.slice(0, 3);
    heading.append(dom("p", "priority-count", findings.length > work.length
      ? "要改善・要確認 " + findings.length + "件のうち上位" + work.length + "件"
      : "要改善・要確認 " + findings.length + "件"));
    const list = dom("ul", "priority-list");
    for (const check of work) {
      const item = dom("li", "priority-card");
      const label = dom("div", "priority-meta");
      label.append(badge(check.status), dom("span", "check-reference", "項目 " + check.number));
      const button = dom("button", "priority-link", check.title);
      button.type = "button";
      button.addEventListener("click", () => openCheck(check));
      item.append(label, button, dom("p", "priority-advice", check.advice));
      list.append(item);
    }
    section.append(list);
    return section;
  }
  const downloads = [];
  function textFile(name, contents, label) {
    const link=dom("a","outline",label);
    const href=URL.createObjectURL(new Blob([contents],{type:name==="_headers"?"application/octet-stream":"text/plain;charset=utf-8"}));
    downloads.push(href);
    link.download=name;
    link.href=href;
    return link;
  }

  function buildAgent(report, demo) {
    const plan=report.hardening;
    const section=dom("section","agent-panel");
    const header=dom("div","agent-header");
    header.append(dom("h3",null,"ホームページ強化エージェント"),dom("span","agent-state","未反映"));
    section.append(header);
    if (!plan || plan.version!==1 || !Array.isArray(plan.actions) || !Array.isArray(plan.files)) {
      section.append(dom("p",null,"この診断には修正案がありません。最新版で再診断してください。"));
      return section;
    }
    section.append(dom("p",null,plan.summary));
    const buttons=dom("div","agent-buttons");
    const lines=[demo?"Site Signal　サンプル修正案":"Site Signal　修正案（未反映）",report.url,formatDate(report.checkedAt),plan.summary,""];
    const details=dom("details","agent-tasks");
    details.append(dom("summary",null,"項目別の修正案・検証・復旧手順　"+plan.actions.length+"件"));
    const fields=[["problem","根拠"],["change","修正案"],["verify","検証"],["rollback","元に戻す方法"]];
    for (const action of plan.actions) {
      const row=dom("details","agent-task");
      const title="項目 "+action.id+"　"+action.title+"（優先度 "+action.priority+"）";
      lines.push(title);
      row.append(dom("summary",null,title));
      const list=dom("dl");
      for (const [key,label] of fields) {
        list.append(dom("dt",null,label),dom("dd",null,action[key]));
        lines.push(label+"　"+action[key]);
      }
      lines.push("");
      row.append(list);
      details.append(row);
    }
    if (plan.actions.length) {
      buttons.append(textFile("site-signal-"+(demo?"sample-":"")+"plan.txt",lines.join("\n"),"修正案を保存（TXT）"));
    }
    if (!demo) {
      const repeat=dom("button","outline","同じURLを再診断");
      repeat.type="button";
      repeat.addEventListener("click",()=>{
        const target=report.requestedUrl||report.url;
        if (busy) return;
        input.value=target;
        execute(false,target,true);
      });
      buttons.append(repeat);
    }
    section.append(buttons);
    if (plan.files.length) {
      const templates=dom("details","agent-files");
      templates.append(dom("summary",null,"配信環境別の設定案を確認する"));
      templates.append(dom("p",null,"トップページ専用の案です。設定の重複と継承を確認し、検証環境で試してください。Cloudflare Pages ではファイル名を拡張子なしの _headers にします。保存しても公開サイトは変わりません。"));
      for(const file of plan.files) {
        if (!["_headers","site-signal.nginx.conf"].includes(file.name) || typeof file.content!=="string") continue;
        const kind=file.name==="_headers"?"Cloudflare Pages":"NGINX";
        templates.append(dom("h4",null,kind),dom("pre",null,file.content),textFile(file.name,file.content,file.name+" を保存"));
      }
      section.append(templates);
    } else {
      section.append(dom("p","agent-empty","設定ファイルの作成対象はありません。HTTPSのトップページで未設定を確認したヘッダーだけが対象です。"));
    }
    if (plan.actions.length) section.append(details);
    return section;
  }

  function showReport(report, demo, engine, history, jumpToChart, wpDemo) {
    for(const href of downloads.splice(0)) URL.revokeObjectURL(href);
    const state = {status:"all",category:"all",query:""};
    const axes=scoreFields(report);
    const details=buildChecks(report.checks,state,demo && !wpDemo ? report.revision : 0,axes);
    const note=dom("p","review-note","採点対象は、公開情報から判定できた項目です。「判定不能」の項目を開くと、確認できなかった理由と対策を表示します。");
    if (!demo) {
      catalogRequest++;
      displayCatalog({base:baseCount,total:report.checks.length,added:report.checks.length-baseCount,
        categories:new Set(report.checks.map(check => check.category)).size});
    }
    if (engine === "shared") {
      note.prepend("n8nの起動中に、同じ判定ルールで"+report.checks.length+"項目を診断しました。");
    }
    find("result-target").textContent = report.url;
    const analysis = dom("div","comparison-view");
    function display(previous) {
      const comparison=prepareComparison(report,previous);
      const chart=buildRadar(report,axes,details,comparison,demo);
      const controls=dom("div","history-footer");
      if (demo && !wpDemo && window.SiteHistory) {
        const toggle=dom("button","outline",comparison?"今回の結果だけを見る":"前回との比較例を見る");
        toggle.type="button";
        toggle.addEventListener("click",()=>{
          display(comparison ? null : sampleBaseline(report));
          const fresh=find("field-scores");
          fresh.focus({preventScroll:true});
          fresh.scrollIntoView({block:"start"});
        });
        controls.append(toggle);
      } else if (!demo) {
        const status = history.reason || (comparison
          ? "直近の診断と比較しています。"
          : "同じURLを再診断すると、前回と今回の結果を重ねて表示します。");
        const save = history.storage==="local" ? "このブラウザに最大20件・30日間保存します。" : "比較履歴はこのページを開いている間のみ有効です。";
        controls.append(dom("p","",status+" "+save));
        const jump=dom("a","","履歴の管理");
        jump.href="#history-settings";
        jump.addEventListener("click",()=>{find("history-settings").open=true;});
        controls.append(jump);
      }
      if (window.SiteWordPress) {
        const jump=dom("button","outline wp-jump","WordPress・サーバー設定");
        jump.type="button";
        jump.addEventListener("click",openWp);
        controls.append(jump);
      }
      if (window.SiteWorkbench && !wpDemo) {
        const revise=dom("button","outline repair-jump",demo?"修正例を試す":"サイトの修正版を作る");
        revise.type="button";
        revise.addEventListener("click",()=>{
          const editor=agent.querySelector(".repair-editor");
          editor.open=true;
          editor.querySelector("summary").focus({preventScroll:true});
          editor.parentElement.scrollIntoView({block:"start"});
        });
        controls.append(revise);
      }
      analysis.replaceChildren(chart,controls);
    }
    const agent=buildAgent(report,demo);
    const context={report,demo,wpDemo,openCheck:details.openCheck,dom,scoredValue};
    function openWp() {
      const group=agent.querySelector(".wp-kit");
      if(!group)return;
      group.open=true;
      group.querySelector("summary").focus({preventScroll:true});
      group.scrollIntoView({block:"start"});
    }
    display(history.before);
    if (window.SiteWordPress) agent.append(window.SiteWordPress.build(context));
    if (window.SiteWorkbench && !wpDemo) agent.append(window.SiteWorkbench.build(context));
    find("report-body").replaceChildren(buildPriorities(report, details.openCheck), analysis, agent, note, details.section);
    find("result-title").textContent = demo ? "サンプル診断結果（"+report.checks.length+"項目）" : "診断結果";
    document.title = (demo ? "サンプル診断結果" : "診断結果") + " | Site Signal";
    prepareCsv(report, demo);
    results.hidden = false;
    if(wpDemo && window.SiteWordPress) {
      find("result-title").textContent="WordPressのサンプル診断結果";
      openWp();
      return;
    }
    const chart = jumpToChart ? find("field-scores") : null;
    (chart || find("result-title")).focus({ preventScroll: true });
    (chart || results).scrollIntoView({ block: "start" });
  }
  async function execute(demo, url, repeat=false, jumpToChart=false, example=false) {
    if (busy) return;
    clearError();
    if (!repeat) results.hidden = true;
    if (!repeat && csvLink.hasAttribute("href")) {
      URL.revokeObjectURL(csvLink.href);
      csvLink.removeAttribute("href");
    }
    document.title = "Site Signal | Webサイトのセキュリティ設定診断";
    setBusy(true, demo);
    let report;
    let engine;
    let history={before:null};
    find("clear-history").disabled=true;
    try {
      if (demo) {
        report = example==="wordpress" ? await readWpSample() : await readSample();
        if (example===true) history.before=sampleBaseline(report);
      } else {
        const result = await requestJson("/api/check", jsonPost({ url }), 40000);
        engine = result.engine;
        report = validReport(result);
        try {
          history = await window.SiteHistory.record(report);
        } catch {
          history = {before:null,reason:"この診断の比較履歴は保存できませんでした。"};
        }
      }
    } catch (cause) {
      const message = cause instanceof ReportError ? cause.message : cause?.name === "AbortError" ?
        "診断の応答がタイムアウトしました。時間をおいてもう一度お試しください。" :
        "診断サービスに接続できませんでした。少し待ってから、もう一度「診断を開始」を押してください。";
      showError(message);
    } finally {
      setBusy(false);
      find("clear-history").disabled=false;
    }
    if (report) showReport(report, demo, engine, history, jumpToChart || !!history.before, demo && example==="wordpress");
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
  const wpExample=()=>execute(true,null,false,false,"wordpress");
  find("wp-example").addEventListener("click",wpExample);
  input.addEventListener("input", clearError);
  // Only accept clicks after the form can submit the URL through the diagnostic API.
  setBusy(false);
  if (location.protocol !== "file:") {
    refreshCatalog();
    document.addEventListener("visibilitychange", refreshCatalog);
  }
  find("clear-history").addEventListener("click",()=>{
    if (busy || !window.SiteHistory) return;
    const ok=window.SiteHistory.clear();
    find("history-state").textContent=ok?"比較履歴を消去しました。":"ブラウザの履歴保存設定を確認してください。";
    if (ok) {
      results.hidden=true;
      find("report-body").replaceChildren();
      if (csvLink.hasAttribute("href")) URL.revokeObjectURL(csvLink.href);
      csvLink.removeAttribute("href");
      for (const href of downloads.splice(0)) URL.revokeObjectURL(href);
      find("result-target").textContent="";
      input.value="";
      document.title = "Site Signal | Webサイトのセキュリティ設定診断";
    }
  });
  if (location.hash === "#sample-wordpress") wpExample();
  else if (location.hash === "#sample-radar" || location.hash === "#sample-compare") {
    execute(true,null,false,true,location.hash === "#sample-compare");
  }
  find("print").addEventListener("click", () => window.print());
  window.addEventListener("beforeprint", () => {
    previouslyOpen = [...results.querySelectorAll("details")].filter(row=>!row.closest(".repair-editor,.wp-kit")).map(row => [row, row.open]);
    previouslyOpen.forEach(([row]) => { row.open = true; });
  });
  window.addEventListener("afterprint", () => { previouslyOpen.splice(0).forEach(([row, open]) => { row.open = open; }); });
})();

// This static illustration redraws only when its display size changes.
(() => {
  const canvas = document.getElementById("signal-wave");
  const context = canvas?.getContext("2d");
  if (!context) return;

  function heightAt(u, v) {
    const center = 0.38 + 0.14 * Math.sin(3.5 * v - 0.65);
    const ridge = (u - center) / (0.139 + 0.018 * Math.cos(4 * v));
    const shoulder = (u - 0.65 - 0.045 * Math.sin(5 * v)) / 0.24;
    return Math.exp(-ridge * ridge) * (0.69 + 0.26 * Math.cos(2.35 * v + 0.3))
      + Math.exp(-shoulder * shoulder) * (0.28 + 0.16 * Math.cos(5 * v - 0.35))
      + 0.04 * (1 + Math.sin(7 * u - 2.8 * v)) * Math.sin(Math.PI * v);
  }

  function paint() {
    const width = canvas.clientWidth;
    const height = canvas.clientHeight;
    if (!width || !height) return;
    const scale = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.round(width * scale);
    canvas.height = Math.round(height * scale);
    context.setTransform(scale, 0, 0, scale, 0, 0);
    context.fillStyle = "#0c1829";
    context.fillRect(0, 0, width, height);
    const glow = context.createRadialGradient(width * 0.65, height * 0.6, 0, width * 0.65, height * 0.6, width * 0.65);
    glow.addColorStop(0, "rgba(20,78,82,.23)");
    glow.addColorStop(1, "rgba(7,21,38,0)");
    context.fillStyle = glow;
    context.fillRect(0, 0, width, height);

    const strips = 55;
    const steps = 122;
    for (let strip = strips; strip >= 0; strip--) {
      const v = strip / strips;
      const tint = 1 - v;
      context.beginPath();
      for (let step = 0; step <= steps; step++) {
        const u = step / steps;
        const x = width * (0.04 + 0.73 * u + 0.22 * v);
        const y = height * (0.57 + 0.24 * u - 0.33 * v - 0.44 * heightAt(u, v));
        if (step === 0) context.moveTo(x, y);
        else context.lineTo(x, y);
      }
      context.lineWidth = 0.69 + tint * 0.47;
      context.strokeStyle = "hsla(" + (180 + v * 34) + ",78%," + (46 + tint * 23) + "%," + (0.65 + tint * 0.33) + ")";
      context.stroke();
    }

    context.strokeStyle = "rgba(121,195,212,.24)";
    context.lineWidth = 0.65;
    for (const x of [15, width - 15]) {
      for (const y of [15, height - 15]) {
        context.beginPath();
        context.moveTo(x - 3, y);
        context.lineTo(x + 3, y);
        context.moveTo(x, y - 3);
        context.lineTo(x, y + 3);
        context.stroke();
      }
    }
  }

  paint();
  if ("ResizeObserver" in window) new ResizeObserver(paint).observe(canvas);
  else window.addEventListener("resize", paint);
})();
