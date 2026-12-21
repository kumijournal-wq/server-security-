"use strict";

// One successful baseline per requested URL, on this browser only.
// The v1 format retains no URL, path, title, evidence, HTML or repair material.
(() => {
  const key = "site-signal:comparison:v1";
  const ttl = 30 * 86400000;
  const limit = 20;
  const base = 127;
  const extraCategory = "追加項目（OWASP）";
  const statuses = ["fail","warn","pass","unknown","na"];
  const different = "取得先や診断条件が変わったため、前回との比較を保留しました。";
  const incomplete = "診断が完了しなかったため、前回の成功結果を保持しています。";
  const stale = "より新しい診断結果が保存されているため、比較と上書きを見送りました。";
  let memory = [], generation = 0;
  let hashing = typeof globalThis.crypto?.subtle?.digest === "function" && typeof TextEncoder === "function";
  let local = hashing;

  function address(value) {
    if (typeof value !== "string" || value.length > 8192 || /[?#]/.test(value)) return null;
    try {
      const url = new URL(value);
      return ["http:","https:"].includes(url.protocol) && !url.username && !url.password && !url.port ? url.href : null;
    } catch { return null; }
  }

  function compare(before, after) {
    const result = {eligible:false,reason:different,improved:[],worse:[],unconfirmed:[],added:[],removed:0,changedCoverage:false};
    if (!before || !after || before.pageFailure || after.pageFailure || before.score == null || after.score == null) {
      result.reason = incomplete;
      return result;
    }
    const target = address(after.requestedUrl || after.url);
    const final = address(after.url);
    if (!target || !final || address(before.requestedUrl || before.url) !== target || address(before.url) !== final ||
        before.scope !== after.scope || before.revision !== after.revision || before.edition !== after.edition ||
        before.mode !== after.mode || !Array.isArray(before.checks) || !Array.isArray(after.checks)) return result;
    if (!Number.isFinite(Date.parse(before.checkedAt)) || !Number.isFinite(Date.parse(after.checkedAt))) return result;
    if (Date.parse(before.checkedAt) > Date.parse(after.checkedAt)) return {...result,reason:stale};

    // Catalog additions can change row numbers. Only shared, scored IDs can improve.
    const prior = new Map(before.checks.map(row => [row.id,row]));
    if (before.checks.length < base || after.checks.length < base ||
        before.checks.slice(0,base).some((row,i) => after.checks[i].id !== row.id) ||
        prior.size !== before.checks.length ||
        new Set(after.checks.map(row => row.id)).size !== after.checks.length ||
        after.checks.some(row => {
          const old = prior.get(row.id);
          return old && (old.priority !== row.priority || old.category !== row.category);
        })) return result;
    for (const row of after.checks) {
      const old = prior.get(row.id);
      if (!old) {
        result.added.push(row.number);
        continue;
      }
      prior.delete(row.id);
      const from = statuses.indexOf(old.status), to = statuses.indexOf(row.status);
      const wasScored = from >= 0 && from < 3, scored = to >= 0 && to < 3;
      if (wasScored !== scored) result.changedCoverage = true;
      if (wasScored && !scored) result.unconfirmed.push(row.number);
      if (!wasScored || !scored) continue;
      if (to > from) result.improved.push(row.number);
      if (to < from) result.worse.push(row.number);
    }
    result.removed = prior.size;
    if (result.removed || result.added.length || before.pagesObserved !== after.pagesObserved) result.changedCoverage = true;
    return {...result,eligible:true,reason:""};
  }

  const hashPattern = /^[a-f0-9]{64}$/;
  const idPattern = /^oshp:[a-z][a-z0-9-]{0,63}$/;
  const priority = s => ["high","medium","low"].includes(s);
  async function digest(value) {
    const bytes = await globalThis.crypto.subtle.digest("SHA-256",new TextEncoder().encode(value));
    return Array.from(new Uint8Array(bytes),n => n.toString(16).padStart(2,"0")).join("");
  }

  // Reconstruct base labels from the current rules only after their digest matches.
  // Only dynamic IDs and priorities need to be retained for reordered/retired items.
  function valid(entry, now) {
    return entry && Object.keys(entry).length === 8 && Number.isSafeInteger(entry.saved) && entry.saved <= now && now - entry.saved < ttl &&
      ["request","final","rules"].every(k => typeof entry[k] === "string" && hashPattern.test(entry[k])) &&
      Number.isSafeInteger(entry.at) && entry.at > 0 && entry.at < 8.64e15 &&
      Number.isSafeInteger(entry.pages) && entry.pages > 0 &&
      Array.isArray(entry.extra) && entry.extra.length <= 64 &&
      entry.extra.every(pair => Array.isArray(pair) && pair.length === 2 && typeof pair[0] === "string" &&
          idPattern.test(pair[0]) && priority(pair[1])) &&
      new Set(entry.extra.map(pair => pair[0])).size === entry.extra.length &&
      typeof entry.values === "string" && entry.values.length === base + entry.extra.length && /^[0-4]+$/.test(entry.values);
  }

  function load(now) {
    if (local) {
      try {
        const raw = globalThis.localStorage.getItem(key);
        const list = raw && raw.length <= 180000 ? JSON.parse(raw) : null;
        memory = Array.isArray(list) && list.length <= limit ? list.filter(item => valid(item,now)) : [];
      } catch (error) {
        if (error instanceof SyntaxError) memory = [];
        else local = false;
      }
    }
    return memory.filter(item => item.saved <= now && now - item.saved < ttl);
  }

  function restore(entry, report) {
    const checks = report.checks.slice(0,base).map(({id,category,priority}) => ({id,category,priority}));
    for (const [id,priority] of entry.extra) checks.push({id,priority,category:extraCategory});
    let earned = 0, possible = 0;
    checks.forEach((row,i) => {
      row.number = i+1;
      row.status = statuses[entry.values[i]];
      const level = Number(entry.values[i]);
      if (level >= 3) return;
      const weight = {high:3,medium:2,low:1}[row.priority];
      possible += weight;
      earned += weight * level / 2;
    });
    if (!possible) return null;
    const score = Math.round(earned * 100 / possible);
    const grade = score >= 90 ? "A" : score >= 80 ? "B" : score >= 65 ? "C" : score >= 50 ? "D" : "E";
    const {edition,mode,revision,scope,url,requestedUrl} = report;
    return {edition,mode,revision,scope,url,requestedUrl,checkedAt:new Date(entry.at).toISOString(),
      pagesObserved:entry.pages,checks,score,grade,pageFailure:null};
  }

  async function record(report) {
    const answer = (before,reason = "") => ({before,reason,storage:local ? "local" : "memory"});
    const target = address(report?.requestedUrl || report?.url), destination = address(report?.url);
    const at = Date.parse(report?.checkedAt);
    if (!target || !destination || !Number.isFinite(at) || at <= 0 || report.pageFailure ||
        !Number.isInteger(report.score) || report.score < 0 || report.score > 100 ||
        !Number.isSafeInteger(report.pagesObserved) || report.pagesObserved < 1 ||
        report.mode !== "url-only" || report.edition !== base || !["entry","full"].includes(report.scope) ||
        !Number.isSafeInteger(report.revision) || !Array.isArray(report.checks) ||
        report.checks.length < base || report.checks.length > base+64 ||
        !report.checks.every((row,i) => row && row.number === i+1 && statuses.includes(row.status) &&
          priority(row.priority) && typeof row.id === "string" && typeof row.category === "string" &&
          (i < base ? !row.id.startsWith("oshp:") : idPattern.test(row.id) && row.category === extraCategory)) ||
        new Set(report.checks.map(c=>c.id)).size !== report.checks.length ||
        !report.checks.some(c=>statuses.indexOf(c.status)<3)) return answer(null,incomplete);

    const token = generation;
    const schema = JSON.stringify([report.scope,report.revision,report.checks.slice(0,base).map(c=>[c.id,c.category,c.priority])]);
    // Without Web Crypto these strings must never reach persistent storage.
    let [request,final,rules] = [target,destination,schema];
    if (hashing) {
      try { [request,final,rules] = await Promise.all([target,destination,schema].map(digest)); }
      catch { hashing = local = false; }
    }
    if (generation !== token) return answer(null,"比較履歴は削除されました。");
    const saved = Date.now();
    const previous = load(saved);
    const old = previous.find(entry => entry.request === request);
    if (old && old.at > at) return answer(null,stale);
    const eligible = old && old.final === final && old.rules === rules;
    const before = eligible ? restore(old,report) : null;
    const current = {request,final,rules,saved,at,pages:report.pagesObserved,
      values:report.checks.map(row=>statuses.indexOf(row.status)).join(""),
      extra:report.checks.slice(base).map(row=>[row.id,row.priority])};
    memory = [current,...previous.filter(entry=>entry.request !== request)].slice(0,limit);
    if (local) {
      try { globalThis.localStorage.setItem(key,JSON.stringify(memory)); }
      catch { local = false; }
    }
    if (old && (!before || !compare(before,report).eligible)) return answer(null,different);
    return answer(before);
  }

  function clear() {
    generation++;
    memory = [];
    try { globalThis.localStorage?.removeItem(key); return true; }
    catch { local = false; return false; }
  }

  const api = Object.freeze({record,clear,compare});
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else globalThis.SiteHistory = api;
})();
