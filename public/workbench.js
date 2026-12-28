"use strict";

// This workspace receives file bytes only from an explicit local file selection.
// Never send them to a diagnostic endpoint, render them as markup, or persist them.
(() => {
  const MiB=1024*1024;
  const sourceName=name=>/\.html?$/i.test(name) || name==="_headers";
  const blocked="UTF-8の静的HTML、ルートの _headers、またはこれらを含むZIPを選んでください。";

  function targetPlan(report, scoredValue) {
    if (report.pageFailure || report.score==null) return null;
    const weight={high:3,medium:2,low:1};
    const impact=row=>weight[row.priority]*(row.status==="fail"?2:1);
    const choices=report.checks.filter(c=>["warn","fail"].includes(c.status))
      .sort((a,b)=>weight[b.priority]-weight[a.priority] || impact(b)-impact(a) || a.number-b.number);
    const goal=new Set();
    let estimate=report.score;
    for (const check of choices) {
      if (estimate>=90) break;
      goal.add(check.number);
      estimate=scoredValue(report.checks.map(row=>goal.has(row.number)?{...row,status:"pass"}:row));
    }
    return {choices,goal,estimate};
  }
  function gradePanel({report,openCheck,dom,scoredValue}) {
    const el=dom("section","grade-path");
    const plan=targetPlan(report,scoredValue);
    el.append(dom("h4","","A評価までの対策"));
    if (!plan) {
      el.append(dom("p","","総合点を算出できませんでした。取得状況を確認してから再診断してください。"));
      return el;
    }
    const {choices,goal,estimate}=plan;
    const met=report.score>=90;
    el.append(dom("strong","goal-result",met?"現在 "+report.score+" 点　A評価":"現在 "+report.score+" 点　あと "+(90-report.score)+" 点でA評価"));
    if (met) {
      el.append(dom("p","","今回の診断はA評価の基準（90点以上）を満たしています。要改善・要確認・判定不能の項目も個別に確認してください。"));
    } else {
      el.append(dom("p","","重要度が高い順に、下の"+goal.size+"件がすべて良好になった場合の試算は "+estimate+" 点です。ほかの判定と採点対象が変わらない場合の目安です。"));
      const details=dom("details","goal-list");
      details.append(dom("summary","","優先して確認する "+goal.size+" 件"));
      for (const row of choices.filter(c=>goal.has(c.number))) {
        const jump=dom("button","change-row","No."+row.number+"　"+row.title);
        jump.type="button";
        jump.append(dom("span","",row.status==="fail"?"要改善":"要確認"));
        jump.addEventListener("click",()=>openCheck(row));
        details.append(jump);
      }
      el.append(details);
    }
    return el;
  }

  async function sourceFiles(files) {
    const selected=Array.from(files);
    if (!selected.length || selected.length>100) throw Error("一度に選択できるファイルは1〜100件です。");
    if (selected.length===1 && /\.zip$/i.test(selected[0].name)) {
      if (selected[0].size>25*MiB) throw Error("ZIPは25 MiB以下にしてください。");
      const archive=await SiteArchive.read(await selected[0].arrayBuffer());
      return archive.filter(f=>sourceName(f.name));
    }
    if (selected.some(f=>!sourceName(f.name) || /[\\/]/.test(f.name))) throw Error(blocked+" ZIPは1件ずつ選択してください。");
    if (selected.some(f=>f.size>2*MiB) || selected.reduce((n,f)=>n+f.size,0)>8*MiB)
      throw Error("各ファイル2 MiB、合計8 MiB以内にしてください。");
    const rows=await Promise.all(selected.map(async file=>({name:file.name,bytes:new Uint8Array(await file.arrayBuffer())})));
    // Run the same path, UTF-8, and duplicate checks used for ZIP exports.
    SiteArchive.write(rows);
    return rows;
  }

  function applyEdits(text,changes) {
    const pieces=[];
    let cursor=0;
    for (const {start,end,value} of changes.flatMap(c=>c.edits).sort((a,b)=>a.start-b.start || a.end-b.end)) {
      if (!Number.isSafeInteger(start)||!Number.isSafeInteger(end)||start<cursor||end<start||end>text.length||typeof value!=="string")
        throw Error("変更箇所が重なるため、安全に書き出せません。個別に確認してください。");
      pieces.push(text.slice(cursor,start),value);
      cursor=end;
    }
    pieces.push(text.slice(cursor));
    return pieces.join("");
  }

  function makeBundle(records, report) {
    const encoder=new TextEncoder(), entries=[];
    const log=["Site Signal　修正候補（未反映）","元のサイト一式を保存し、検証用コピーで対象ファイルだけを差し替えてください。",
      "このZIPには変更したファイルだけが入っています。公開用一式としてアップロードしないでください。",""];
    for (const rec of records) {
      const chosen=rec.changes.filter(change=>change.box.checked);
      if (!chosen.length) continue;
      const patched=applyEdits(rec.text,chosen);
      entries.push({name:rec.name,bytes:encoder.encode(patched)});
      log.push(rec.name);
      for (const change of chosen) {
        log.push("・"+change.title+"（項目 "+change.numbers.join("、")+"） "+change.edits.length+"か所",change.description);
        for (const id of change.numbers) {
          const step=report.hardening?.actions?.find(row=>row.id===id);
          if (step) log.push("確認　"+step.verify,"戻し方　"+step.rollback);
        }
      }
      log.push("");
    }
    if (!entries.length) throw Error("変更する箇所を選んでください。");
    log.push("表示崩れ・リンク・外部連携・フォーム・ログインの動作と応答設定を確認してください。",
      "問題があれば差し替えたファイルを元のコピーに戻してください。",
      "サイト管理者の承認を得て反映後、元と同じURLを再診断し、点数と未判定項目を確認してください。");
    entries.push({name:"SITE-SIGNAL-REVIEW.txt",bytes:encoder.encode(log.join("\r\n"))});
    return SiteArchive.write(entries);
  }

  function build(context) {
    const {report,demo,dom}=context;
    const group=dom("div","repair-workspace");
    group.append(gradePanel(context));
    const editor=dom("details","repair-editor");
    editor.append(dom("summary","","サイトデータを読み込んで修正版を作る"));
    editor.append(dom("p","",demo?"サンプルでは架空のHTMLで変更内容と書き出しを試せます。実際のデータには対象サイトのURL診断を使ってください。":
      "対象サイト　"+report.url+"　管理者から変更の許可を得たファイルだけを選んでください。"));
    editor.append(dom("p","","ファイルはこのブラウザ内で処理します。元のファイルや公開サイトは変わりません。秘密情報・個人情報を含むファイルは除いてください。"));
    const controls=dom("div","repair-controls"), clear=dom("button","outline","読み込みを解除");
    clear.type="button";clear.hidden=true;
    const message=dom("p","repair-status");
    message.setAttribute("role","status");
    const output=dom("div","repair-output");
    let generation=0;
    function reset() {
      generation++;
      output.onchange=null;
      output.replaceChildren();
      clear.hidden=true;
      message.textContent="";
    }
    clear.addEventListener("click",reset);
    async function review(files) {
      reset();
      const id=generation;
      message.textContent="変更できる箇所を確認しています。";
      try {
        const sources=files ? await sourceFiles(files) : [{
          name:"index.html",
          bytes:new TextEncoder().encode('<!doctype html>\n<html lang="ja">\n<head><title>海辺の図書室</title></head>\n<body><a href="/books/" target="_blank">本を探す</a></body>\n</html>\n')
        }];
        if (id!==generation || !group.isConnected) return;
        if (!sources.length) throw Error(blocked);
        const records=[];
        let count=0;
        const decoder=new TextDecoder("utf-8",{fatal:true,ignoreBOM:true});
        for (const {name,bytes} of sources) {
          const text=decoder.decode(bytes);
          const plan=SiteRepair.plan({name,text,url:report.url,checks:report.checks,templates:report.hardening?.files||[]});
          if (!plan.changes.length && !plan.notes.length) continue;
          const section=dom("section","repair-source");
          section.append(dom("h5","",name));
          for (const note of plan.notes) section.append(dom("p","",note));
          for (const change of plan.changes) {
            const label=dom("label","edit-choice");
            const box=dom("input");
            box.type="checkbox";
            box.autocomplete="off";
            change.box=box;
            const affected=change.numbers.map(n=>"No."+n).join("、");
            label.append(box,dom("strong","",change.title+"　"+affected+" · "+change.edits.length+"か所"));
            const preview=dom("details","edit-diff");
            preview.append(dom("summary","","変更前と変更後を確認"));
            // Only literal text snippets, never innerHTML or a live site preview.
            const fragment=value=>value.length>220?value.slice(0,220)+"…":value;
            let shown=0;
            const more=dom("button","outline");
            more.type="button";
            function next() {
              const batch=change.edits.slice(shown,shown+10);
              for (const edit of batch) {
                const left=text.slice(Math.max(0,edit.start-25),edit.start).split(/\r?\n/).at(-1);
                const right=text.slice(edit.end,edit.end+25).split(/\r?\n/)[0];
                preview.append(dom("pre","loss","− "+left+fragment(text.slice(edit.start,edit.end))+right),
                  dom("pre","gain","+ "+left+fragment(edit.value)+right));
              }
              shown+=batch.length;
              if (shown<change.edits.length) {
                more.textContent="続きを表示（"+shown+" / "+change.edits.length+"か所）";
                preview.append(more);
              } else if (more.parentElement) more.remove();
            }
            if (change.edits.length>1) preview.append(dom("p","","選択すると、このファイルの同じ種類の変更を全箇所に適用します。"));
            more.addEventListener("click",next);
            next();
            section.append(label,dom("p","",change.description),preview);
            count++;
          }
          records.push({name,text,changes:plan.changes});
          output.append(section);
        }
        clear.hidden=false;
        message.textContent=sources.length+"ファイルを確認しました。"+(count ? "修正候補 "+count+"件。確認して変更を選択してください。" : "自動で変更できる箇所はありません。診断の個別対策を確認してください。");
        if (!count) return;
        const save=dom("button","outline","選んだ修正版をZIPで保存");
        save.type="button";
        save.disabled=true;
        output.append(dom("p","","選択したファイルの全文と確認手順だけを書き出します。検証用コピーで動作を確認し、承認を得て反映した後、同じURLを再診断してください。"),save);
        output.onchange=()=>{ save.disabled=!records.some(r=>r.changes.some(c=>c.box.checked)); };
        save.addEventListener("click",()=>{
          try {
            const archive=makeBundle(records,report);
            const link=dom("a");
            link.href=URL.createObjectURL(new Blob([archive],{type:"application/zip"}));
            link.download="site-signal-"+(demo?"sample-":"")+"revisions.zip";
            link.click();
            setTimeout(()=>URL.revokeObjectURL(link.href),30000);
            message.textContent="修正版ZIPを作成しました。元ファイルと公開サイトには未反映です。";
          } catch(error) { message.textContent=error.message; }
        });
      } catch(error) {
        if (generation!==id) return;
        reset();
        message.textContent=error instanceof TypeError ? blocked : error.message;
      }
    }
    if (demo) {
      const trial=dom("button","outline","サンプルHTMLで試す");
      trial.type="button";
      trial.addEventListener("click",()=>review(null));
      controls.append(trial);
    } else {
      const label=dom("label","repair-input","静的HTML・Cloudflare Pagesの _headers・ZIP");
      const file=dom("input");
      file.type="file"; file.multiple=true;
      file.addEventListener("change",()=>{
        const selected=Array.from(file.files);
        file.value="";
        if (selected.length) review(selected);
      });
      label.append(file);controls.append(label);
      editor.append(dom("p","","UTF-8の .html / .htm と直下の _headers に対応。ZIPは25 MiBまで、対象は100ファイル、各2 MiB、合計8 MiBまで。WordPressやサーバー設定は上の専用メニューから修正案を作成できます。"));
    }
    controls.append(clear);
    editor.append(controls,message,output);
    group.append(editor);
    return group;
  }

  const api=Object.freeze({build,targetPlan,sourceFiles,applyEdits,makeBundle});
  if (typeof module!=="undefined" && module.exports) module.exports=api;
  else globalThis.SiteWorkbench=api;
})();
