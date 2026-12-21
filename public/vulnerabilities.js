"use strict";

(() => {
  const $ = id => document.getElementById(id);
  const date = new Intl.DateTimeFormat("ja-JP", {dateStyle:"medium", timeStyle:"short", timeZone:"Asia/Tokyo"});
  const stamp = (value, empty="未確認") => value && Number.isFinite(Date.parse(value)) ? date.format(new Date(value)) : empty;
  const severity = {critical:"Critical",high:"High",medium:"Medium",low:"Low",unknown:"情報不足"};
  const status = {pending:"承認待ち",approved:"承認済み",rejected:"却下"};
  const sourceStatus = {ok:"取得成功",error:"取得失敗",pending:"未同期",running:"同期中",lagging:"差分取得中"};
  const priority = ["最優先","緊急","高","中","低","要確認"];
  const editFields = {title:"名称",summaryJa:"日本語要約",impact:"想定される影響",priority:"優先度の説明",remediation:"推奨対応",plain:"初めての方向けの解説"};
  const actions = {approve:"承認",reject:"却下",enable:"有効化",disable:"無効化",edit:"編集",rollback:"復元",ai:"AI生成"};
  const panel = $("content");
  let session = null;
  let beforePrint = null;

  function el(name, className, text) {
    const node = document.createElement(name);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }
  function button(label, fn, cls="outline") {
    const btn = el("button",cls,label);
    btn.type = "button";
    btn.onclick = fn;
    return btn;
  }
  const note = text => el("p","v-help",text);
  const badge = (text,kind) => el("span","status status-"+kind,text);
  function level(item) {
    const key = Object.hasOwn(severity,item.severity) ? item.severity : "unknown";
    const kind = {critical:"fail",high:"warn",medium:"unknown",low:"na",unknown:"na"}[key];
    return badge(severity[key]+(item.cvss == null ? "" : " "+item.cvss),kind);
  }
  function fields(rows) {
    const list = el("dl","v-fields");
    for (const [title,text] of rows) {
      const dd = el("dd");
      if (text instanceof Node) dd.append(text);
      else dd.textContent = text === 0 ? "0" : text || "記載なし";
      list.append(el("dt",null,title),dd);
    }
    return list;
  }
  function group(title,...children) {
    const section = el("section","v-block");
    section.append(el("h3",null,title),...children);
    return section;
  }
  function safeURL(raw) {
    try {
      const u = new URL(raw);
      const hosts = ["nvd.nist.gov","www.cisa.gov","cisa.gov","jvn.jp","jvndb.jvn.jp","www.jpcert.or.jp","www.ipa.go.jp","www.cve.org"];
      if (u.protocol === "https:" && !u.username && !u.password && !u.port && hosts.includes(u.hostname)) return u;
    } catch { /* Ignore invalid URLs. */ }
    return null;
  }
  function refs(item) {
    const container = el("div","v-refs");
    for (const value of item.refs || []) {
      const url = safeURL(value);
      if (!url) continue;
      const link = el("a",null,url.host + url.pathname);
      link.href = url.href;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      container.append(link);
    }
    if (!container.childElementCount) container.textContent = "記載なし";
    return container;
  }
  function banner(text="",isError=false) {
    $("message").textContent = isError ? "" : text;
    $("warning").textContent = isError ? text : "";
    $("warning").hidden = !isError;
    if (isError) $("warning").scrollIntoView({block:"nearest"});
  }
  function logout() {
    const state = session;
    session = null;
    beforePrint = null;
    if (state) {
      clearTimeout(state.poll);
      state.token = "";
      state.controller.abort();
      state.data = null;
      for (const url of state.downloads) URL.revokeObjectURL(url);
    }
    for (const id of ["dashboard","logout","maintenance","sync","csv","print"]) $(id).hidden = true;
    for (const id of ["account","heading","summary","navigation","content"]) $(id).replaceChildren();
    $("gate").hidden = false;
    $("enter").disabled = $("access").disabled = false;
    $("access").value = "";
    document.title = "登録資産・脆弱性情報 | Site Signal";
    document.body.classList.remove("administrator");
    banner();
  }
  class ServiceError extends Error {}
  async function api(state,path,body) {
    const headers = {Authorization:"Bearer "+state.token};
    const options = {headers,mode:"same-origin",credentials:"omit",cache:"no-store",redirect:"error",
      signal:AbortSignal.any([state.controller.signal,AbortSignal.timeout(body ? 180000 : 30000)])};
    if (body) {
      headers["Content-Type"] = "application/json";
      options.method = "POST";
      options.body = JSON.stringify(body);
    }
    const response = await fetch("/api/vulnerability/"+path,options);
    if (session !== state) throw new Error();
    if (response.status === 401 || response.status === 403) {
      logout();
      $("access").focus();
      banner("認証できませんでした。トークンとアクセス権を確認してください。",true);
      throw new Error();
    }
    const result = await response.json();
    if (session !== state) throw new Error();
    if (!response.ok || result?.ok === false)
      throw new ServiceError(result?.error?.message || "処理できませんでした。最新の状態を確認してください。");
    return result;
  }
  async function run(state,work) {
    if (session !== state || state.busy) return;
    state.busy = true;
    const previousDetail = state.open;
    clearTimeout(state.poll);
    $("enter").disabled = $("access").disabled = $("refresh").disabled = $("sync").disabled = true;
    panel.inert = $("navigation").inert = true;
    banner("確認しています…");
    try {
      const message = await work();
      if (session === state) banner(message);
    } catch (error) {
      if (session === state) {
        if (!state.data) logout();
        banner(error instanceof ServiceError ? error.message :
          "通信を完了できませんでした。再度操作する前に、最新の状態を確認してください。",true);
      }
    } finally {
      if (session === state) {
        state.busy = false;
        panel.inert = $("navigation").inert = false;
        if (previousDetail !== state.open && (previousDetail || state.open)) {
          panel.focus({preventScroll:true});
          (state.open ? panel : $("heading")).scrollIntoView({block:"start"});
        }
        $("refresh").disabled = false;
        $("sync").disabled = !!state.data.running;
        if (state.data.running && !state.open) state.poll = setTimeout(()=>run(state,()=>refresh(state)),6000);
      }
    }
  }
  async function refresh(state, message="") {
    const previous = state.data;
    const data = await api(state,"dashboard");
    if (!["customer","admin"].includes(data.role) ||
        (previous && (previous.role !== data.role || previous.name !== data.name)) ||
        !Array.isArray(data.sources) || !Array.isArray(data.notifications) ||
        (data.role === "admin" ? !Array.isArray(data.items) : !Array.isArray(data.findings))) {
      logout();
      banner("データを確認できません。もう一度ログインしてください。",true);
      return;
    }
    state.data = data;
    state.open = null;
    const admin = data.role === "admin";
    $("gate").hidden = true;
    $("dashboard").hidden = $("logout").hidden = false;
    $("maintenance").hidden = !admin||data.hosted===true;
    $("sync").hidden = !admin;
    $("sync").textContent = data.running ? "同期中" : "手動同期";
    $("print").hidden = $("csv").hidden = admin;
    $("account").textContent = data.name;
    $("heading").textContent = admin ? "脆弱性情報管理" : "登録資産のレポート";
    document.title = $("heading").textContent+" | Site Signal";
    document.body.classList.toggle("administrator",admin);
    render(state);
    if (!previous) $("heading").focus();
    if (data.running) return "同期しています。完了後に一覧を更新します。";
    if (previous?.running) return data.sources.some(s=>s.status === "error")
      ? "同期を終了しました。取得に失敗した情報源があります。" : "同期が完了しました。";
    return message;
  }
  $("login").onsubmit = event=>{
    event.preventDefault();
    const token = $("access").value.trim();
    $("access").value = "";
    if (session) return;
    if (!token || !/^[\x21-\x7e]+$/.test(token)) return banner("アクセストークンの形式を確認してください。",true);
    const state = session = {token,controller:new AbortController(),downloads:new Set(),tab:"main",
      filters:{view:"all",severity:"",product:"",search:""},page:0};
    run(state,()=>refresh(state));
  };
  $("logout").onclick = ()=>{logout();$("access").focus();};
  window.addEventListener("pagehide",logout);
  $("refresh").onclick = ()=>{const state=session;if (discardAllowed(state)) run(state,()=>refresh(state,"最新の情報を表示しました。"));};
  $("sync").onclick = ()=>{
    const state = session;
    if (!discardAllowed(state)) return;
    run(state,async()=>{
      await api(state,"sync",{});
      return refresh(state,"同期を受け付けました。同期状況をご確認ください。");
    });
  };

  function sources(data) {
    const section = el("section","v-sources");
    section.append(el("h2",null,"データソース別の同期状況"));
    const grid = el("div","v-grid");
    for (const source of data.sources) {
      const box = el("article","v-card");
      const line = el("div","v-line");
      line.append(el("h3",null,source.name),badge(sourceStatus[source.status] || "未確認",
        source.status==="ok"?"pass":source.status==="error"?"fail":"unknown"));
      box.append(line,note("最終成功　"+stamp(source.lastSuccessAt,"なし")),
        note("最終試行　"+stamp(source.lastAttemptAt,"なし")));
      if (source.cursor) box.append(note("取得済み範囲の末尾　"+stamp(source.cursor)));
      if (source.count != null) box.append(note("取得件数　"+source.count+"件"));
      if (source.error && data.role === "admin") box.append(el("p","v-alert",source.error));
      grid.append(box);
    }
    section.append(grid);
    return section;
  }
  function overview(data) {
    const admin = data.role === "admin";
    const list = admin ? data.items : data.findings;
    const summary = $("summary");
    const boxes = el("div","v-metrics");
    const unresolved = admin ? list.filter(x=>x.status==="pending").length :
      list.filter(x=>x.priority==="要確認").length+data.unknown.length;
    const entries = admin ? [["登録件数",list.length],["承認待ち",unresolved],
      ["KEV掲載",list.filter(x=>x.kev).length],["承認済み・有効",list.filter(x=>x.status==="approved" && x.active).length]] :
      [["参照した脆弱性情報",data.references],["対象資産",data.assets.length],
        ["KEV該当",list.filter(x=>x.kev && x.priority!=="要確認").length],["要確認",unresolved]];
    for (const [label,value] of entries) {
      const box = el("div");
      box.append(el("span",null,label),el("strong",null,value??"―"));
      boxes.append(box);
    }
    const levels = el("div","v-line");
    levels.append(el("span","v-help",admin?"危険度別件数":"危険度別件数（資産ごと・要確認を含む）"));
    for (const [key,label] of Object.entries(severity)) {
      levels.append(el("span","v-level",label+" "+list.filter(x=>(x.severity || "unknown")===key).length));
    }
    const metadata = el("div","v-meta");
    metadata.append(note("参照データベース　"+(data.sources.map(row=>row.name).join(" ／ ") || "未設定")),
      note("最終確認　"+stamp(data.checkedAt)),note("最終同期成功　"+stamp(data.lastSuccessAt,"なし")+"　日本時間"));
    const lag = !Number.isFinite(Date.parse(data.lastSuccessAt)) || Date.now()-Date.parse(data.lastSuccessAt)>36*3600000;
    const fresh = !lag && data.sources.length && data.sources.every(row=>row.status==="ok");
    const status = data.running?"同期中":fresh?"同期済み":"更新状況の確認が必要です";
    metadata.prepend(badge(status,fresh?"pass":"warn"));
    summary.replaceChildren(metadata,boxes,levels);
    if (!fresh) summary.append(el("p","v-alert","未同期、更新中、または情報が古いデータソースがあります。表示される内容が最新ではない可能性があります。"));
  }

  function render(state) {
    const data = state.data;
    const admin = data.role === "admin";
    overview(data);
    const unread = data.notifications.filter(row=>!row.readAt).length;
    const sections = [["main",admin?"脆弱性一覧":"対応レポート"],["messages","お知らせ"+(unread?"（未読 "+unread+"件）":"")]];
    if (admin) sections.push(["sources","同期状況"],["audit","操作履歴"]);
    const menu = $("navigation");
    menu.replaceChildren();
    for (const [id,label] of sections) {
      const btn = button(label,()=>{
        if (!discardAllowed(state)) return;
        state.tab=id;
        state.open=null;
        render(state);
        panel.focus({preventScroll:true});
      },"v-tab");
      btn.setAttribute("aria-pressed",String(id===state.tab));
      menu.append(btn);
    }
    panel.replaceChildren();
    if (state.tab==="messages") messages(state);
    else if (state.tab==="audit" && admin) audit(data);
    else if (state.tab==="sources" && admin) {
      panel.append(note("n8nが毎日午前3時（日本時間）に同期します。取得に失敗したときは最後に保存した情報を使用します。"), sources(data));
    } else if (admin) adminList(state);
    else customerReport(data);
  }

  function messages(state) {
    panel.append(el("h2",null,"お知らせ"));
    if (!state.data.notifications.length) panel.append(note("お知らせはありません。"));
    for (const row of state.data.notifications) {
      const article = el("article","v-card");
      const line = el("div","v-line");
      line.append(badge(row.readAt?"既読":"未読",row.readAt?"na":"unknown"),note(stamp(row.createdAt)));
      article.append(line,el("h3",null,row.title),el("p","v-plain",row.body));
      if (!row.readAt) article.append(button("既読にする",()=>run(state,async()=>{
        await api(state,"read",{id:row.id});
        return refresh(state,"既読にしました。");
      })));
      panel.append(article);
    }
  }
  function audit(data) {
    panel.append(el("h2",null,"操作履歴"));
    const list = el("ol","v-log");
    for (const row of data.audit) {
      const entry = el("li");
      entry.append(el("time",null,stamp(row.at)),el("b",null,row.actor),el("span",null,actions[row.action]||row.action),el("span",null,[row.subject,row.reason].filter(Boolean).join(" ／ ")));
      list.append(entry);
    }
    panel.append(list.childElementCount?list:note("まだ記録はありません。"));
  }
  function range(rule) {
    if (rule.exact) return rule.exact;
    return [rule.from && rule.from+" 以上",rule.fromExclusive && rule.fromExclusive+" より後",
      rule.to && rule.to+" 未満",rule.toInclusive && rule.toInclusive+" 以下"].filter(Boolean).join(" ") || "条件不明";
  }
  function products(item) {
    return item.products.map(p=>[p.vendor,p.name].filter(Boolean).join(" ")+"　"+
      (p.versions?.map(range).join(" ／ ") || "対象バージョン未確認")+(p.conditional?"（他の適用条件あり）":"")).join("\n");
  }
  function control(parent,title,options,selected) {
    const label = el("label","tool-label",title);
    const select = el("select");
    for (const [value,text] of options) select.add(new Option(text,value));
    select.value = selected;
    label.append(select);
    parent.append(label);
    return select;
  }
  function adminList(state) {
    const {items} = state.data;
    const filter = state.filters;
    state.open=null;
    const byView = {
      all:["すべて",()=>true],
      recent:["新着（7日間）",x=>Date.now()-Date.parse(x.createdAt)<7*86400000],
      pending:["承認待ち",x=>x.status==="pending"],
      kev:["KEV掲載",x=>x.kev],
      approved:["承認済み",x=>x.status==="approved"],
      rejected:["却下",x=>x.status==="rejected"],
      inactive:["無効",x=>x.status==="approved" && !x.active]
    };
    const views = el("div","v-line v-views");
    const viewButtons = new Map();
    for (const [id,[label,accept]] of Object.entries(byView)) {
      const btn = button(label+" "+items.filter(accept).length,()=>{
        filter.view=id; state.page=0; draw();
      },"filter");
      viewButtons.set(id,btn);
      views.append(btn);
    }
    const controls = el("div","list-tools");
    const levels = control(controls,"危険度",[["","すべて"],...Object.entries(severity)],filter.severity);
    const names = [...new Set(items.flatMap(x=>x.products.map(p=>p.name)).filter(Boolean))].sort((a,b)=>a.localeCompare(b,"ja"));
    if (!names.includes(filter.product)) filter.product="";
    const product = control(controls,"対象製品",[["","すべての製品"],...names.map(n=>[n,n])],filter.product);
    const searchLabel = el("label","tool-label","検索");
    const search = el("input");
    search.type="search";
    search.placeholder="CVE番号、名称、製品など";
    search.value = filter.search;
    searchLabel.append(search);
    controls.append(searchLabel,button("条件を解除",()=>{
      levels.value=product.value=search.value="";
      filter.view="all";
      update();
    }));
    const count = el("p","v-help");
    count.setAttribute("role","status");
    const rows = el("div","v-list");
    const pager = el("div","v-line v-pager");
    const normalize = value => value.trim().normalize("NFKC").toLowerCase();
    const updated = item => Date.parse(item.modifiedAt || item.createdAt) || 0;
    function update() {
      Object.assign(filter,{severity:levels.value,product:product.value,search:search.value});
      state.page=0;
      draw();
    }
    function draw() {
      for (const [id,btn] of viewButtons) btn.setAttribute("aria-pressed",String(filter.view===id));
      const term = normalize(filter.search);
      const selected = items.filter(x=>byView[filter.view][1](x) &&
        (!filter.severity || x.severity===filter.severity) &&
        (!filter.product || x.products.some(p=>p.name===filter.product)) &&
        (!term || normalize([x.id,x.cve,x.title,x.summaryJa,x.summary,x.editorial?.title,x.editorial?.summaryJa,products(x)].join(" ")).includes(term)));
      selected.sort((a,b)=>Number(b.kev)-Number(a.kev) || updated(b)-updated(a) || b.id-a.id);
      const size=25;
      const pages = Math.max(1,Math.ceil(selected.length/size));
      state.page=Math.min(state.page,pages-1);
      const first=state.page*size;
      const last=Math.min(selected.length,first+size);
      count.textContent = selected.length ? selected.length+"件中 "+(first+1)+"〜"+last+"件　KEV掲載を優先し、更新の新しい順に表示" : "該当する情報はありません。";
      rows.replaceChildren();
      for (const item of selected.slice(first,last)) {
        const card = button("",()=>openItem(state,item.id),"v-row");
        const left = el("span","v-id");
        left.append(el("span","v-mono",item.cve || "管理ID "+item.id),level(item));
        if (item.kev) left.append(badge("KEV","fail"));
        if (item.withdrawn) left.append(badge("撤回済み","warn"));
        const title = el("span","v-title");
        title.append(el("b",null,item.editorial?.title||item.title||item.cve),
          el("span","v-help",item.products.map(p=>p.name).join(" ／ ") || "製品未確認"));
        const meta = el("span","v-row-info");
        meta.append(badge(status[item.status],item.status==="approved" && item.active?"pass":item.status==="pending"?"warn":"na"));
        if (item.status==="approved") meta.append(el("span","v-help",item.active?"有効":"無効"));
        meta.append(el("span","v-help",stamp(item.modifiedAt||item.createdAt)));
        card.append(left,title,meta);
        rows.append(card);
      }
      pager.replaceChildren();
      const go=offset=>{ state.page+=offset;draw();count.scrollIntoView({block:"start"}); };
      if (pages>1) {
        if (first) pager.append(button("前へ",()=>go(-1)));
        pager.append(note(state.page+1+" / "+pages));
        if (last<selected.length) pager.append(button("次へ",()=>go(1)));
      }
    }
    levels.onchange = product.onchange = search.oninput = update;
    panel.replaceChildren(views,controls,count,rows,pager);
    draw();
  }
  function openItem(state,id) {
    run(state,async()=>{
      const result = await api(state,"items/"+encodeURIComponent(id));
      if (result.item?.id!==id) throw new ServiceError("詳細を表示できませんでした。");
      state.open = {id,dirty:false};
      detail(state,result);
    });
  }
  function discardAllowed(state) {
    return !state.open?.dirty || window.confirm("保存していない編集内容を破棄しますか？");
  }
  function aiRows(item) {
    const ai = item.ai || {};
    return {summaryJa:ai.summary,impact:ai.impact,priority:ai.priority,remediation:ai.action,plain:ai.plain};
  }
  function customerCopy(item) {
    const generated = aiRows(item);
    const official = {title:item.customerTitle||item.cve,remediation:item.remediation};
    const defaults = {summaryJa:"日本語概要は未確認です。",remediation:"公式の更新情報と対象条件を確認してください。",impact:"影響の詳細は公式情報で確認してください。"};
    return Object.entries(editFields).map(([key,name])=>{
      const edited = item.editorial?.[key];
      const value = edited || generated[key] || official[key] || defaults[key];
      const source = !value ? "" : edited ? "　管理者編集" : generated[key] ? (item.ai?.model==="rules-ja-v1"?"　定型文":item.ai?.model==="readability-nb-ja-v1"?"　AIで表現選択":"　AI生成") : official[key] ? "　公式" : "　定型文";
      return [name+source,value];
    });
  }
  function official(item) {
    const block = el("div");
    block.append(fields([
      ["名称",item.title],...(item.jvnId?[["JVN番号",item.jvnId]]:[]),...(item.relatedCves?.length?[["関連CVE",item.relatedCves.join(" ／ ")]]:[]),["対象製品・バージョン",products(item)],["CVSS",item.cvss],["危険度",severity[item.severity]],
      ["悪用の確認",item.kev?"KEV掲載あり":"掲載未確認"],...(item.kevAddedAt?[["KEV掲載日",stamp(item.kevAddedAt)]]:[]),["日本語概要",item.summaryJa],["概要",item.summary],
      ["推奨対策",item.remediation],["情報源",item.sources?.join(" ／ ")],["公式参照",refs(item)],
      ["公開日時",stamp(item.publishedAt)],["最終更新",stamp(item.modifiedAt)],["最終取得",stamp(item.fetchedAt)]
    ]));
    for(const row of item.sourceRecords||[]){
      const part=el("details","v-extras");
      part.append(el("summary",null,row.source+" の取得内容"),fields([
        ["名称",row.title],["対象製品・バージョン",products(row)],["CVSS",row.cvss],
        ["危険度",severity[row.severity]],["日本語概要",row.summaryJa],["概要",row.summary],
        ["推奨対策",row.remediation],["公式参照",refs(row)],["最終更新",stamp(row.modifiedAt)]
      ]));
      block.append(part);
    }
    return block;
  }
  function detail(state,{item,history}) {
    const pending=item.status==="pending";
    const title=el("h2",null,item.editorial?.title || item.title || item.cve);
    const meta = el("div","v-line");
    meta.append(el("span","v-mono",item.cve||"CVE記載なし"),level(item),badge(status[item.status],pending?"warn":"na"),
      note("管理ID "+item.id+" ／ 第"+item.revision+"版 ／ "+(item.active?"有効":"無効")));
    if (item.kev) meta.append(badge("KEV掲載","fail"));
    const back = button("← 一覧に戻る",()=>{
      if (!discardAllowed(state)) return;
      state.open=null;
      if (state.data.running) run(state,()=>refresh(state));
      else {render(state);panel.focus();}
    });
    panel.replaceChildren(back,title,meta);
    if (item.withdrawn) panel.append(el("p","v-alert","公式情報が撤回されたため、この内容は承認できません。"));
    panel.append(group("公式情報",note("JVNの原文は管理者の確認用です。転載や顧客への共有前に掲載条件を確認してください。"),official(item)));
    const aiLabels = {pending:"生成待ち",ready:"生成済み",failed:"生成失敗",off:"未設定"};
    const method=item.ai?.model==="readability-nb-ja-v1"?"公式情報に沿う候補から、軽量AIが日本語表現を選択":item.ai?.model==="rules-ja-v1"?"公式情報に基づく定型文":item.ai?.model;
    const ai = group(state.data.hosted?"日本語の解説案":"AIによる整理",note([aiLabels[item.aiStatus]||"未生成",method].filter(Boolean).join(" ／ ")));
    if (item.ai) ai.append(fields(Object.entries(aiRows(item)).map(([k,v])=>[editFields[k],v])));
    const extras = el("details","v-extras");
    extras.append(el("summary",null,"編集する"));
    const form = el("form","v-edit");
    form.append(note("空欄には日本語の解説案や、利用可能な公式情報・定型文を使用します。編集すると再承認が必要です。"));
    const inputs = {};
    for (const [key,label] of Object.entries(editFields)) {
      const field = el("label","tool-label",label);
      const input = inputs[key] = el(key==="title"?"input":"textarea");
      input.value = item.editorial?.[key] || "";
      input.maxLength=key==="title"?200:2000;
      input.autocomplete="off";
      input.oninput=()=>{state.open.dirty=true;};
      field.append(input);
      form.append(field);
    }
    const save = el("button","primary","編集を保存");
    save.type="submit";
    form.append(save);
    form.onsubmit = event=>{
      event.preventDefault();
      const editorial=Object.fromEntries(Object.entries(inputs).map(([key,value])=>[key,value.value.trim()]));
      change("edit",{editorial});
    };
    extras.append(form);
    const preview = group("顧客向けの表示内容",fields(customerCopy(item)),extras);
    const decision = group("承認と公開状態",note(item.approvedAt ?
      "承認者　"+item.approvedBy+" ／ "+stamp(item.approvedAt) : "未承認"));
    const reasonLabel = el("label","tool-label","操作理由");
    const reason = el("input");
    reason.maxLength=300;
    reason.placeholder="判断の理由や確認事項";
    reasonLabel.append(reason);
    const tools = el("div","v-line");
    function change(action,extra={}) {
      if (action!=="edit" && !discardAllowed(state)) return;
      const conf = {approve:"承認すると有効になり、対象の登録資産への通知に使われます。",
        enable:"再び顧客への表示と通知の対象になります。",disable:"顧客への表示を停止します。",
        reject:"この版を却下します。",edit:"編集を保存し、再承認まで顧客への表示を停止します。",
        rollback:"第"+extra.targetRevision+"版の編集内容だけを復元します。公式情報とAI案は現在のものを維持します。復元後は再承認が必要です。",
        ai:"公式情報に基づき日本語案を作成します。"};
      if (!window.confirm((item.cve || "管理ID "+item.id)+"　第"+item.revision+"版\n"+conf[action]+"\n続けますか？")) return;
      run(state,async()=>{
        await api(state,"items/"+item.id,{action,revision:item.revision,...extra,...(reason.value.trim()?{reason:reason.value.trim()}: {})});
        return refresh(state,actions[action]+"を受け付けました。");
      });
    }
    if (pending) {
      if (!item.withdrawn) ai.append(button(state.data.hosted?"日本語案を作成":item.ai?"AI案を再生成":"AI案を生成",()=>change("ai")));
      if (!item.withdrawn) tools.append(button("承認して有効化",()=>change("approve"),"primary"));
      tools.append(button("却下",()=>change("reject")));
    }
    if (item.status==="approved" && (!item.withdrawn || item.active)) tools.append(item.active?button("無効化",()=>change("disable")):button("有効化",()=>change("enable")));
    decision.append(reasonLabel,tools);
    const changes = group("変更履歴");
    if (!history.length) changes.append(note("履歴はありません。"));
    for (const event of history) {
      const row = el("details","v-extras");
      row.append(el("summary",null,["第"+event.revision+"版",actions[event.action]||event.action,event.actor,stamp(event.at)].join("　")));
      if (event.reason) row.append(note(event.reason));
      if (event.item) {
        row.append(official(event.item),fields(customerCopy(event.item)));
        if (event.revision<item.revision) row.append(button("この版の編集内容のみ復元",()=>change("rollback",{targetRevision:event.revision})));
      }
      changes.append(row);
    }
    panel.append(ai,preview,decision,changes);
  }

  function orderedFindings(data) {
    const rank = item=>priority.includes(item.priority)?priority.indexOf(item.priority):priority.length;
    return [...data.findings].sort((a,b)=>rank(a)-rank(b) || Number(b.kev)-Number(a.kev));
  }
  function customerReport(data) {
    const list = orderedFindings(data);
    const known = list.filter(x=>x.priority!=="要確認");
    const uncertain = list.filter(x=>x.priority==="要確認");
    const issues = group("対応推奨事項　"+known.length+"件");
    if (!known.length) issues.append(note("登録内容から影響条件への該当を確認できた情報はありません。登録資産、未判定項目、更新状況もご確認ください。"));
    const unknown = group("判定できなかった項目　"+(data.unknown.length+uncertain.length)+"件");
    for (const row of data.unknown) {
      const card = el("article","v-card");
      card.append(badge("要確認","warn"),el("h4",null,row.asset),el("p",null,row.reason));
      unknown.append(card);
    }
    if (!data.unknown.length && !uncertain.length) unknown.append(note("未判定の項目はありません。"));
    for (const row of list) {
      const unresolved = row.priority==="要確認";
      const card = el("article","v-card");
      const tags = el("div","v-line");
      tags.append(badge(row.priority,["最優先","緊急"].includes(row.priority)?"fail":"warn"),level(row));
      if (row.kev) tags.append(badge("KEV掲載","fail"));
      if (row.cve) tags.append(el("span","v-mono",row.cve));
      card.append(tags,el("h4",null,row.title),fields([
        ["対象資産",row.asset],["製品・バージョン",[row.product,row.version||"未確認"].join("　")],
        ["推奨対応",row.remediation || "公式情報を参照し、製品のバージョンと適用条件を確認してください。"],
        [unresolved?"判定できない理由":"照合の根拠",row.reason],
        ["悪用の確認",row.kev?"KEV掲載あり":"掲載未確認"],["日本語要約",row.summaryJa],
        ["想定される影響",row.impact],["優先度の説明",row.priorityNote],["補足説明",row.plain],
        ["解説の作成元",row.explanationBy],["公式参照",refs(row)],["確認日時",stamp(row.checkedAt)]
      ]));
      (unresolved?unknown:issues).append(card);
    }
    const assets = group("照合した登録資産");
    const names = el("ul","v-assets");
    for (const row of data.assets) names.append(el("li",null,[row.name,row.product,row.version||"バージョン未確認"].join("　")));
    assets.append(data.assets.length?names:note("照合できる登録資産がありません。契約状況と資産の管理権限を管理者にご確認ください。"));
    panel.append(note("管理権限を確認した登録資産と、承認済みの情報を照合します。KEVは実際の悪用が確認された脆弱性の一覧です。掲載されていない場合も悪用の可能性は残ります。"),
      issues,unknown,assets,sources(data));
  }

  function csvCell(value) {
    let text=String(value ?? "");
    if (/^[\t\r\n]|^[\s\u0000-\u001f]*[=+@＝＋＠－-]/u.test(text)) text="'"+text;
    return '"'+text.replaceAll('"','""')+'"';
  }
  function customerCsv(data) {
    const notice=document.querySelector(".service-note").textContent;
    const sources = data.sources.map(x=>x.name+"（"+(sourceStatus[x.status]||"未確認")+"）").join(" ／ ");
    const rows = [["資産","製品","バージョン","CVE番号","脆弱性名称","危険度","CVSS","KEV掲載","対応優先度","照合理由",
      "日本語要約","想定される影響","推奨対応","優先度の説明","補足説明","公式参照URL","確認日時","参照データベースと同期状況","最終同期成功日時","参照件数","解説の作成元","注意事項"]];
    for (const item of orderedFindings(data)) {
      rows.push([item.asset,item.product,item.version||"未確認",item.cve,item.title,severity[item.severity]||"情報不足",item.cvss,
        item.kev?"掲載あり":"掲載未確認",item.priority,item.reason,item.summaryJa,item.impact,item.remediation,item.priorityNote,item.plain,
        item.refs?.map(safeURL).filter(Boolean).join(" "),item.checkedAt||data.checkedAt,sources,data.lastSuccessAt,data.references,item.explanationBy,notice]);
    }
    function noResult(name,product,version,reason) {
      rows.push([name,product,version,"","","","","","要確認",reason,"","","","","","",data.checkedAt,sources,data.lastSuccessAt,data.references,"",notice]);
    }
    for (const row of data.unknown) noResult(row.asset,row.product,row.version||"未確認",row.reason);
    if (rows.length===1) noResult("","","","影響を確認できた情報はありません。登録内容と同期状況を確認してください。");
    return new Blob(["\uFEFF",rows.map(r=>r.map(csvCell).join(",")).join("\r\n"),"\r\n"],{type:"text/csv;charset=utf-8"});
  }
  $("csv").onclick = ()=>{
    const state=session;
    if (state?.data?.role!=="customer") return;
    const link = el("a");
    const url=URL.createObjectURL(customerCsv(state.data));
    state.downloads.add(url);
    link.href=url;
    link.download="site-signal-assets-"+new Date().toISOString().slice(0,10)+".csv";
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(()=>{ if (state.downloads.delete(url)) URL.revokeObjectURL(url); },30000);
  };
  $("print").onclick=()=>{if (session?.data?.role==="customer") window.print();};
  window.addEventListener("beforeprint",()=>{
    if (session?.data?.role==="customer" && session.tab!=="main") {
      beforePrint=session.tab;
      session.tab="main";
      render(session);
    }
  });
  window.addEventListener("afterprint",()=>{
    if (beforePrint && session?.data?.role==="customer") {
      session.tab=beforePrint;
      beforePrint=null;
      render(session);
    }
  });
})();
