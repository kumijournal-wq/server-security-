"use strict";

// In-memory ZIP subset for the review screen. No paths are written to disk.
// Read only selected text sources. Build exports from the approved list alone.
(() => {
  const MiB = 1024 * 1024;
  const invalid = "ZIPの構造またはデータが正しくありません。元のファイルを確認してください。";
  const unsupported = "通常のZIP（圧縮なし・Deflate、暗号化なし、分割なし、ZIP64なし）を選んでください。";
  const unsafe = "安全に扱えないファイル名、重複またはリンクが含まれています。必要なファイルだけでZIPを作り直してください。";
  const limit = "ZIPは25 MiB・2,000項目まで、対象ファイルは100件・各2 MiB・合計8 MiBまでです。";
  const utf8 = "ファイル名と対象ファイルの内容はUTF-8のテキストにしてください。";
  function check(ok, message = invalid) {
    if (!ok) throw Error(message);
  }

  function decode(bytes) {
    try { return new TextDecoder("utf-8",{fatal:true,ignoreBOM:true}).decode(bytes); }
    catch { throw Error(utf8); }
  }
  function validateText(bytes) {
    const value = decode(bytes);
    check(!/[\x00-\x08\x0b\x0e-\x1f]/.test(value), utf8);
    return value;
  }
  const table = Uint32Array.from({length:256}, (_,n) => {
    for (let i=0;i<8;i++) n = (n >>> 1) ^ ((n & 1) ? 0xedb88320 : 0);
    return n;
  });
  function crc32(bytes) {
    let value = 0xffffffff;
    for (const b of bytes) value = table[(value ^ b) & 255] ^ (value >>> 8);
    return (value ^ 0xffffffff) >>> 0;
  }

  function pathRegistry() {
    const seen = new Set(), files = new Set(), parents = new Set();
    return (name, directory) => {
      const raw = directory ? name.slice(0,-1) : name;
      const parts = raw.split("/");
      check(parts.length <= 40,unsafe);
      const normalized = parts.map(part => {
        const p = part.normalize("NFKC").toLowerCase();
        check(p && !/[\\/:*?"<>|\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(p) &&
          !/^\s|[.\s]$/u.test(p) && !/^(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$)/.test(p) &&
          new TextEncoder().encode(part).length <= 255,unsafe);
        return p;
      });
      const key = normalized.join("/");
      check(!seen.has(key) && (directory || !parents.has(key)),unsafe);
      seen.add(key);
      if (!directory) files.add(key);
      for (let i=1;i<normalized.length;i++) {
        const parent = normalized.slice(0,i).join("/");
        check(!files.has(parent),unsafe);
        parents.add(parent);
      }
      if (directory || normalized.slice(0,-1).some(p =>
        p.startsWith(".") || ["__macosx","node_modules","vendor","__pycache__"].includes(p))) return "";
      const leaf = parts.at(-1);
      if (leaf === "_headers" && parts.length === 1) return "site";
      if (normalized.at(-1).startsWith(".")) return "";
      if (/\.html?$/i.test(leaf)) return "site";
      return /\.txt$/i.test(leaf) ? "note" : "";
    };
  }

  async function inflate(bytes, expected) {
    check(typeof DecompressionStream === "function" && typeof ReadableStream === "function", unsupported);
    let transform;
    try { transform = new DecompressionStream("deflate-raw"); }
    catch { throw Error("このブラウザでは圧縮データを開けません。圧縮なしのZIPを選んでください。"); }
    // Constrain input chunks as well as the total decoded size. Never accumulate
    // the full decompressed stream before checking its actual length.
    let offset = 0;
    const source = new ReadableStream({
      pull(controller) {
        if (offset >= bytes.length) return controller.close();
        controller.enqueue(bytes.subarray(offset,offset+4096));
        offset += 4096;
      }
    });
    const reader = source.pipeThrough(transform).getReader();
    const output = new Uint8Array(expected);
    let size = 0;
    try {
      while (true) {
        const {done,value} = await reader.read();
        if (done) break;
        check(size + value.length <= expected);
        output.set(value,size);
        size += value.length;
      }
      check(size === expected);
      return output;
    } catch {
      await reader.cancel().catch(()=>{});
      throw Error(invalid);
    } finally { reader.releaseLock(); }
  }

  async function read(input) {
    const type = Object.prototype.toString.call(input);
    check(type === "[object ArrayBuffer]" || type === "[object Uint8Array]");
    check(input.byteLength <= 25*MiB,limit);
    const bytes = new Uint8Array(input);
    const view = new DataView(bytes.buffer);
    const u16 = i => view.getUint16(i,true), u32 = i => view.getUint32(i,true);
    const floor = Math.max(0,bytes.length-22-65535);
    let end = bytes.length-22;
    while (end >= floor && (u32(end) !== 0x06054b50 || end+22+u16(end+20) !== bytes.length)) end--;
    check(end >= floor);
    const count = u16(end+10), central = u32(end+16);
    check(!u16(end+4) && !u16(end+6) && u16(end+8) === count && count !== 65535,unsupported);
    check(count <= 2000,limit);
    check(central + u32(end+12) === end);
    const register = pathRegistry(), blocks = [], sources = [];
    function extra(start,length) {
      const stop = start+length;
      while (start < stop) {
        check(start+4 <= stop);
        // Disallow ZIP64 and alternative filenames that might rename an export.
        check(![1,0x7075,0x9901].includes(u16(start)),unsupported);
        start += 4+u16(start+2);
      }
      check(start === stop);
    }
    let pos = central, total = 0;
    for (let i=0;i<count;i++) {
      check(pos+46 <= end && u32(pos) === 0x02014b50);
      const flags = u16(pos+8), method = u16(pos+10), crc = u32(pos+16);
      const packed = u32(pos+20), size = u32(pos+24), len = u16(pos+28);
      const meta = u16(pos+30), attr = u32(pos+38), local = u32(pos+42);
      const next = pos+46+len+meta+u16(pos+32);
      check(len > 0 && len <= 1024 && next <= end);
      check((flags & ~0x080e) === 0 && (method === 8 || method === 0) &&
        !u16(pos+34) && packed !== 0xffffffff && size !== 0xffffffff,unsupported);
      check(method !== 0 || packed === size);
      const raw = bytes.subarray(pos+46,pos+46+len);
      const name = decode(raw), directory = name.endsWith("/");
      const mode = attr >>> 28;
      check(!mode || mode === (directory ? 4 : 8),unsafe);
      check(!(attr & 0x400) && (!(attr & 16) || directory),unsafe);
      if (directory) check(!size && !crc);
      const kind = register(name,directory);
      extra(pos+46+len,meta);
      check(local+30 <= central && u32(local) === 0x04034b50);
      check(u16(local+6) === flags && u16(local+8) === method && u16(local+26) === len);
      const data = local+30+len+u16(local+28);
      let stop = data+packed;
      check(stop <= central && raw.every((v,n)=>bytes[local+30+n] === v));
      extra(local+30+len,u16(local+28));
      const sizesMatch = (offset,optional) => [crc,packed,size].every((v,j)=>{
        const stored = u32(offset+4*j);
        return stored === v || (optional && stored === 0);
      });
      check(sizesMatch(local+14,flags & 8));
      if (flags & 8) {
        check(stop+12 <= central);
        if (stop+16 <= central && u32(stop) === 0x08074b50 && sizesMatch(stop+4,false)) stop+=4;
        check(sizesMatch(stop,false));
        stop+=12;
      }
      blocks.push([local,stop]);
      if (kind === "site") {
        total+=size;
        check(sources.length < 100 && size <= 2*MiB && total <= 8*MiB,limit);
        sources.push({name,crc,size,method,compressed:bytes.subarray(data,data+packed)});
      }
      pos=next;
    }
    check(pos === end);
    let cursor = 0;
    for (const [start,stop] of blocks.sort((a,b)=>a[0]-b[0])) {
      check(start === cursor);
      cursor = stop;
    }
    check(cursor === central);
    const result = [];
    for (const source of sources) {
      const content = source.method === 8 ? await inflate(source.compressed,source.size) : source.compressed.slice();
      check(crc32(content) === source.crc);
      validateText(content);
      result.push({name:source.name,bytes:content});
    }
    return result;
  }

  function write(entries) {
    check(Array.isArray(entries) && entries.length > 0 && entries.length <= 101,limit);
    const encoder = new TextEncoder(), register = pathRegistry();
    let total = 0, notes = 0;
    const checked = entries.map(entry => {
      check(entry && typeof entry.name === "string" && entry.name.length <= 1024,unsafe);
      const {name,bytes} = entry;
      const path = encoder.encode(name);
      check(path.length <= 1024 && decode(path) === name,unsafe);
      const kind = register(name,false);
      check(kind === "site" || kind === "note",unsafe);
      if (kind === "note") notes++;
      check(Object.prototype.toString.call(bytes) === "[object Uint8Array]");
      if (kind === "site") total+=bytes.length;
      check(notes <= 1 && bytes.length <= 2*MiB && total <= 8*MiB,limit);
      validateText(bytes);
      return {path,bytes};
    });
    check(checked.length-notes <= 100,limit);
    return storedZip(checked);
  }

  // Separate from uploaded site files. The only non-text entry is a ZIP built
  // here from the plugin renderer, and all output paths are fixed.
  function wordpress({plugin,files,review}) {
    const presets = new Set(["site-signal.nginx.conf","site-signal.htaccess.example"]);
    const allowed = new Set([...presets,"wp-config.settings.txt","php-settings.ini"]);
    const bad = "WordPressの出力内容を確認してください。設定ファイルの重複や異なるサーバー設定の混在はできません。";
    check(typeof plugin === "string" && Array.isArray(files) && files.length <= 3,bad);
    const encoder = new TextEncoder();
    let total = 0;
    function text(value) {
      check(typeof value === "string",bad);
      check(value.length <= 2*MiB,limit);
      check(value.trim(),bad);
      const bytes = encoder.encode(value);
      total += bytes.length;
      check(bytes.length <= 2*MiB && total <= 8*MiB,limit);
      check(validateText(bytes) === value,utf8);
      return bytes;
    }
    const entry = (name,bytes) => ({path:encoder.encode(name),bytes});
    const entries = [entry("SITE-SIGNAL-REVIEW.txt",text(review))];
    let install = null;
    if (plugin) {
      const bytes = text(plugin);
      const header = new TextDecoder().decode(bytes.subarray(0,8192));
      check(/^<\?php\s/.test(plugin) &&
        /(?:^|\n)[ \t/*#@]*Plugin Name:[ \t]*\S/i.test(header),bad);
      install = storedZip([entry("site-signal-wp/site-signal-wp.php",bytes)]);
      entries.push(entry("site-signal-wp.zip",install));
    }
    for (const file of files) {
      const {name,content} = file || {};
      check(allowed.delete(name),bad);
      if (presets.has(name)) for (const preset of presets) allowed.delete(preset);
      entries.push(entry("settings/"+name,text(content)));
    }
    return {bundle:storedZip(entries),plugin:install};
  }

  // Keep the binary writer private. Both callers validate their own paths,
  // file counts and content before reaching this point.
  function storedZip(entries) {
    let size = 0;
    const items = entries.map(({path,bytes}) => {
      const offset = size;
      size += 30+path.length+bytes.length;
      return {path,bytes,offset,crc:crc32(bytes)};
    });
    const central = size;
    for (const item of items) size+=46+item.path.length;
    const out = new Uint8Array(size+22), view = new DataView(out.buffer);
    const u16 = (pos,v)=>view.setUint16(pos,v,true), u32 = (pos,v)=>view.setUint32(pos,v,true);
    let pos = central;
    for (const {path,bytes,offset,crc} of items) {
      u32(offset,0x04034b50);
      u32(pos,0x02014b50);
      u16(pos+4,0x0314);
      for (const header of [offset+4,pos+6]) {
        u16(header,20);
        u16(header+2,0x0800); // UTF-8, stored
        u16(header+8,33); // 1980-01-01
        u32(header+10,crc);
        u32(header+14,bytes.length);
        u32(header+18,bytes.length);
        u16(header+22,path.length);
      }
      out.set(path,offset+30);
      out.set(bytes,offset+30+path.length);
      u32(pos+38,0o100644 << 16);
      u32(pos+42,offset);
      out.set(path,pos+46);
      pos+=46+path.length;
    }
    u32(pos,0x06054b50);
    u16(pos+8,items.length);
    u16(pos+10,items.length);
    u32(pos+12,pos-central);
    u32(pos+16,central);
    return out;
  }

  const api = Object.freeze({read,write,wordpress});
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else globalThis.SiteArchive = api;
})();
