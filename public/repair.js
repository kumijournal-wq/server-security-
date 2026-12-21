// Offline proposal engine. Offsets refer to the original UTF-16 string. Never
// interpret uploaded files as documents, scripts, CSS, or network addresses.
(() => {
  "use strict";

  const skip = message => ({changes:[], notes:[message]});
  const unsupported = () => { throw new Error("unsupported markup"); };
  const space = ch => ch === " " || ch === "\t" || ch === "\n" || ch === "\r" || ch === "\f";
  const tokens = value => (value || "").toLowerCase().split(/[ \t\n\r\f]+/).filter(Boolean);
  const raw = new Set(["script","style","title","textarea","iframe","noscript","noembed","noframes","xmp"]);
  const blocks = new Set(["template","svg","math"]);
  const relevant = new Set(["head","meta","a","area","link","img","source","script","audio","video",
    "track","input","button","form","iframe"]);
  const voidTags = new Set(["meta","area","link","img","source","track","input","br","hr","wbr","col","base","embed","param"]);

  // Deliberately accept a subset of static HTML. Unsupported quoting, duplicate
  // attributes or unterminated constructs cancel the entire proposal. Parsing
  // never serializes the page, so unrelated bytes and line endings survive.
  function markup(src) {
    const tags = [], stack = [];
    let i=0, inHead=false, count=0;
    const word = /[a-zA-Z][a-zA-Z0-9:_.-]*/y;
    const attr = /[a-zA-Z_:][a-zA-Z0-9:_.-]*/y;
    const ws = () => { while (space(src[i])) i++; };
    function read(re) {
      re.lastIndex=i;
      const value=re.exec(src);
      if (!value) unsupported();
      i=re.lastIndex;
      return value[0].toLowerCase();
    }
    function skipBody(tag) {
      for (;;) {
        const pos=src.indexOf("<",i);
        if (pos<0) unsupported();
        i=pos+1;
        // Legacy escaped script states and nested fallback sections require a
        // full HTML parser, so never assume a closing tag in one is the end.
        if (((tag==="script" || tag==="noscript") && src.startsWith("!--",i)) ||
            (tag==="noscript" && src.slice(i,i+8).toLowerCase()==="noscript") || src.startsWith("![CDATA[",i)) unsupported();
        if (src[i]!=="/" || src.slice(i+1,i+1+tag.length).toLowerCase()!==tag) continue;
        const next=i+1+tag.length;
        if (!space(src[next]) && src[next]!==">" && src[next]!=="/") continue;
        i=next;
        ws();
        if (src[i++]!==">") unsupported();
        return;
      }
    }
    while (i<src.length) {
      const start=src.indexOf("<",i);
      if (start<0) break;
      if (++count>30000) unsupported();
      if (src.startsWith("<!--",start)) {
        const end=src.indexOf("-->",start+4);
        if (end<0 || src[start+4]===">" || src.startsWith("->",start+4) || src.slice(start+4,end).includes("--!>")) unsupported();
        i=end+3;
        continue;
      }
      if (src.slice(start,start+9).toLowerCase()==="<!doctype") {
        const end=src.indexOf(">",start+9);
        if (end<0 || src.slice(start+9,end).trim().toLowerCase()!=="html") unsupported();
        i=end+1;
        continue;
      }
      i=start+1;
      const closing=src[i]==="/";
      if (closing) i++;
      const tag=read(word);
      if (closing) {
        ws();
        if (src[i++]!==">") unsupported();
        if (blocks.has(tag) && stack.pop()!==tag) unsupported();
        if (!stack.length && tag==="head") inHead=false;
        continue;
      }
      const attrs=Object.create(null);
      let number=0;
      while (i<src.length) {
        const previous=i;
        ws();
        if (src[i]===">" || src.startsWith("/>",i)) break;
        if (i===previous || ++number>200) unsupported();
        const key=read(attr);
        if (key in attrs) unsupported();
        const endKey=i;
        ws();
        if (src[i]!=="=") {
          attrs[key]={value:"",boolean:true};
          i=endKey;
          continue;
        }
        i++;
        ws();
        const quote=src[i]==="'" || src[i]==='"' ? src[i++] : "";
        const begin=i;
        if (quote) {
          i=src.indexOf(quote,i);
          if (i<0) unsupported();
        } else {
          while (i<src.length && !space(src[i]) && src[i]!==">") {
            if ("\"'<\`=".includes(src[i])) unsupported();
            i++;
          }
          if (i===begin) unsupported();
        }
        attrs[key]={start:begin,end:i,value:src.slice(begin,i),quote};
        if (quote) i++;
      }
      const slash=src[i]==="/";
      if (slash) i++;
      if (src[i++]!==">" || tag==="plaintext") unsupported();
      if (slash && (tag==="template" || raw.has(tag) ||
          (!stack.length && !voidTags.has(tag) && tag!=="svg" && tag!=="math"))) unsupported();
      if (blocks.has(tag)) {
        if (!slash) stack.push(tag);
        continue;
      }
      if (!stack.length) {
        if (tag==="head") inHead=true;
        if (tag==="body") inHead=false;
        if (relevant.has(tag)) tags.push({tag,attrs,start,end:i,inHead,slash});
      }
      if (raw.has(tag) && !slash) skipBody(tag);
    }
    if (stack.length || inHead) unsupported();
    return tags;
  }

  function html(src,host) {
    if (["<?","<%","{{","{%","{#","<!--#"].some(part=>src.includes(part))) {
      return skip("テンプレートやサーバー処理を含む場合は、静的HTMLに書き出した検証用コピーを使用してください。");
    }
    const tags=markup(src);
    const changes=new Map(), notes=new Set();
    function suggest(id,number,title,description,start,end,value) {
      if (!changes.has(id)) changes.set(id,{id,title,description,numbers:[number],edits:[]});
      changes.get(id).edits.push({start,end,value});
    }
    const heads=tags.filter(el=>el.tag==="head");
    const encoding=tags.filter(({tag,attrs:a})=>tag==="meta" &&
      (a.charset || a["http-equiv"]?.value.trim().toLowerCase()==="content-type"));
    if (heads.length>1 || encoding.length>1) return skip("headや文字コードの宣言が複数あります。構造を確認してください。");
    if (encoding.some(({attrs:a})=>!a.charset || !/^utf-?8$/i.test(a.charset.value.trim()))) {
      return skip("文字コードの指定を確認し、ファイルと配信設定をUTF-8にそろえてください。");
    }
    if (!encoding.length && heads.length===1 && !src.startsWith("\uFEFF")) {
      const at=heads[0].end;
      const insert='<meta charset="utf-8">';
      if (at<1024 && new TextEncoder().encode(src.slice(0,at)+insert).length<=1024) {
        suggest("charset",55,"UTF-8を明示","headの先頭に文字コードを追加します。配信元の文字コードと表示を確認してください。",at-1,at,">"+insert);
      } else notes.add("headの位置が遅いため、HTMLの先頭付近でUTF-8を宣言してください。");
    }

    const canonicals=tags.filter(el=>el.inHead && el.tag==="link" && tokens(el.attrs.rel?.value).includes("canonical"));
    if (canonicals.length>1) notes.add("canonicalが複数あります。正規URLを確認し、1つに整理してください。");
    function secure(attribute,kind) {
      const value=attribute?.value;
      if (!value || !/^http:\/\//i.test(value)) return;
      const found=/^http:\/\/([a-z0-9.-]+)(?:[/?#]|$)/i.exec(value);
      if (!host || !found || found[1].toLowerCase()!==host || /[\x00-\x20\\]/.test(value)) {
        notes.add("診断先と同じホストであることを確認できないHTTP参照は、運営者が個別に確認してください。");
        return;
      }
      const [number,title,description]={
        canonical:[57,"正規URLをHTTPSに変更","診断先と同じホストのcanonicalを変更します。公開する正規URLと一致するか確認してください。"],
        asset:[40,"読込先をHTTPSに変更","同じホストのHTTP参照を変更します。画像やスクリプト等の配信と表示を検証してください。"],
        form:[59,"フォーム送信先をHTTPSに変更","同じホストの送信先を変更します。検証環境で送信処理の動作を確認してください。"]
      }[kind];
      suggest(kind,number,title,description,attribute.start,attribute.start+5,"https:");
    }

    for (const {tag,attrs:a,start,end,inHead,slash} of tags) {
      const rel=tokens(a.rel?.value);
      if (tag==="meta" && inHead && a.name?.value.trim().toLowerCase()==="generator" &&
          a.content?.value.trim() && Object.keys(a).length===2) {
        suggest("generator",27,"生成ツール情報を削除","generatorメタ要素を削除します。CMSや連携機能がこの情報を必要としないことを確認してください。",start,end,"");
      }
      if ((tag==="a" || tag==="area") && a.href && a.target?.value.toLowerCase()==="_blank" &&
          !rel.includes("noopener") && !rel.includes("noreferrer")) {
        const label="別タブからの元ページ参照を制限";
        const detail="relにnoopenerを追加します。別タブを使う認証や決済の動作を確認してください。";
        if (!a.rel) {
          const at=end-(slash?2:1);
          suggest("noopener",48,label,detail,at,at,' rel="noopener"');
        } else if (a.rel.boolean || a.rel.value.includes("&") || rel.includes("opener")) {
          notes.add("openerを明示したリンクやrelの解釈が曖昧なリンクは、別タブとの連携を個別に確認してください。");
        } else {
          const value=(a.rel.value ? a.rel.value+" " : "")+"noopener";
          suggest("noopener",48,label,detail,a.rel.start,a.rel.end,a.rel.quote ? value : '"'+value+'"');
        }
      }
      if (tag==="link") {
        if (rel.includes("canonical")) {
          if (inHead && canonicals.length===1 && rel.length===1) secure(a.href,"canonical");
        } else if (rel.some(r=>["stylesheet","icon","preload","modulepreload","manifest"].includes(r))) secure(a.href,"asset");
      }
      if (["img","source","audio","video","script","track","input"].includes(tag) || (tag==="iframe" && !a.srcdoc)) secure(a.src,"asset");
      if (tag==="video") secure(a.poster,"asset");
      if (tag==="form") secure(a.action,"form");
      if (tag==="button" || tag==="input") secure(a.formaction,"form");
    }
    return {changes:[...changes.values()],notes:[...notes]};
  }

  // Accept only root-scoped literals already proposed by the hardening agent.
  // Neither the template text nor a report value is copied into the result.
  function headers(src,url,checks,templates) {
    const candidates=templates.filter(f=>f?.name==="_headers");
    if (url?.pathname!=="/" || candidates.length!==1 || typeof candidates[0].content!=="string") {
      return skip("HTTPSトップページを診断し、Cloudflare Pagesの設定案がある場合に利用できます。");
    }
    const lines=src.split(/\r?\n/);
    const rules=lines.filter(line=>line.trim() && !line.startsWith("#"));
    const roots=rules.filter(line=>line==="/");
    if (/\r(?!\n)/.test(src) || roots.length>1 ||
        (rules.length && (rules[0]!=="/" || rules.slice(1).some(line=>!/^  [a-z0-9-]+: [^\r\n]+$/i.test(line))))) {
      return skip("複数の配信先や複雑な設定があるため、既存の _headers と設定案を個別に照合してください。");
    }
    const proposed=candidates[0].content.split(/\r?\n/).filter(line=>line.trim() && !line.startsWith("#"));
    const known=[
      [17,"nosniff","fail","X-Content-Type-Options: nosniff"],
      [18,"referrer","warn","Referrer-Policy: strict-origin-when-cross-origin"],
      [23,"ref-23","warn","X-Permitted-Cross-Domain-Policies: none"]
    ];
    if (proposed[0]!=="/" || proposed.slice(1).some(line=>!known.some(row=>line==="  "+row[3]))) {
      return skip("設定案の形式を確認できません。配信設定を手動で確認してください。");
    }
    const additions=known.filter(([n,id,status,line])=>{
      const key=line.split(":")[0].toLowerCase();
      return checks.some(c=>c?.number===n && c.id===id && c.status===status && c.headerAbsent===true) &&
        (n!==17 || checks.some(c=>c?.number===34 && c.status==="pass")) &&
        proposed.includes("  "+line) && !rules.some(s=>s.trim().toLowerCase().startsWith(key+":"));
    });
    if (!additions.length) return skip("追加できる未設定のヘッダーはありません。既存の値は保持します。");
    const nl=src.includes("\r\n")?"\r\n":"\n";
    const value=(src && !src.endsWith("\n") ? nl : "") + (roots.length ? "" : "/"+nl) +
      additions.map(row=>"  "+row[3]+nl).join("");
    return {changes:[{id:"headers",numbers:additions.map(row=>row[0]),title:"トップページの保護ヘッダーを追加",
      description:"Cloudflare Pagesの静的配信用です。既存設定との重複とテスト環境での応答を確認してください。",
      edits:[{start:src.length,end:src.length,value}]}], notes:[]};
  }

  function plan({name,text,url,checks=[],templates=[]}={}) {
    if (typeof name!=="string" || typeof text!=="string" || text.length>2*1024*1024 ||
        text.includes("\0") || text.includes("\uFFFD")) return skip("UTF-8形式とファイルサイズを確認してください。");
    let page;
    try {
      const parsed=new URL(url);
      if (parsed.protocol==="https:" && !parsed.username && !parsed.password && !parsed.port &&
          !parsed.search && !parsed.hash) page=parsed;
    } catch { /* Host-specific changes stay disabled. */ }
    try {
      if (/\.html?$/i.test(name)) return html(text,page?.hostname);
      if (name==="_headers" && Array.isArray(checks) && Array.isArray(templates)) return headers(text,page,checks,templates);
      return skip("静的なHTML（.html・.htm）またはCloudflare Pagesの _headers を選んでください。");
    } catch {
      return skip("HTMLの構造を確定できません。テンプレートやタグの重複、閉じ忘れを確認してください。");
    }
  }
  const api=Object.freeze({plan});
  if (typeof module!=="undefined" && module.exports) module.exports=api;
  else globalThis.SiteRepair=api;
})();
