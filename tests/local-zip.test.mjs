import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {crc32,deflateRawSync} from 'node:zlib';
import archive from '../public/local-zip.js';

const item = (name,value='abc') => ({name,bytes:Buffer.from(value)});

// Independent central-directory writer to cover descriptor and compression
// variants the stored-only export deliberately never produces.
function fixture(files) {
  const entries = [], index = [];
  let position = 0;
  for (const row of files) {
    const {
      name,bytes=Buffer.from('日本語'),method=8,flags=0x800,descriptor=0,
      mode=0o100644,declared=bytes.length,extra=Buffer.alloc(0)
    } = row;
    const path = Buffer.from(name), crc = crc32(bytes);
    const compressed = method === 8 ? deflateRawSync(bytes) : bytes;
    const header = Buffer.alloc(30), central = Buffer.alloc(46);
    header.writeUInt32LE(0x04034b50);
    header.writeUInt16LE(20,4);
    header.writeUInt16LE(flags | (descriptor ? 8 : 0),6);
    header.writeUInt16LE(method,8);
    header.writeUInt32LE(crc,14);
    header.writeUInt32LE(compressed.length,18);
    header.writeUInt32LE(declared,22);
    header.writeUInt16LE(path.length,26);
    header.writeUInt16LE(extra.length,28);
    central.writeUInt32LE(0x02014b50);
    central.writeUInt16LE(0x0314,4);
    header.copy(central,6,4);
    central.writeUInt32LE((mode << 16) >>> 0,38);
    central.writeUInt32LE(position,42);
    index.push(central,path,extra);
    const trailer = Buffer.alloc(descriptor);
    if (descriptor) {
      if (descriptor === 16) trailer.writeUInt32LE(0x08074b50);
      header.copy(trailer,descriptor-12,14,26);
      header.fill(0,14,26);
    }
    entries.push(header,path,extra,compressed,trailer);
    position+=header.length+path.length+extra.length+compressed.length+trailer.length;
  }
  const directory = Buffer.concat(index), end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50);
  end.writeUInt16LE(files.length,8);
  end.writeUInt16LE(files.length,10);
  end.writeUInt32LE(directory.length,12);
  end.writeUInt32LE(position,16);
  return Buffer.concat([...entries,directory,end]);
}

test('ZIP reads common stored and Deflate layouts and skips unrelated binary, hidden and metadata entries',async ()=>{
  const values=[
    {name:'日本語/',mode:0o040755,bytes:Buffer.alloc(0),method:0},
    {...item('日本語/index.html','<p>見本</p>'),descriptor:16,extra:Buffer.from([0x55,0x54,1,0,0])},
    {...item('folder/Page.HTM'),descriptor:12},
    {...item('_headers'),method:0},
    item('.htaccess',[0xff]),
    item('folder/_headers',[0xff]),
    item('__MACOSX/._index.html',[0,1,2]),
    item('.git/data.html',[0,1,2]),
    item('page.js',[0xff,0x80]),
    item('assets/image.webp',[1,2]),
    item('config.txt',[0xff]),
    item('.env',[0,0]),
  ];
  const result=await archive.read(fixture(values));
  assert.deepEqual(result.map(r=>r.name),values.slice(1,4).map(f=>f.name));
  for (const [idx,file] of result.entries()) {
    assert.deepEqual(Buffer.from(file.bytes),values[idx+1].bytes);
  }
  assert.deepEqual(await archive.read(fixture([item('unrelated.bin')])),[]);
});

test('ZIP export includes exactly the requested list and works with a frozen browser global',async ()=>{
  const context={};
  runInNewContext(readFileSync(new URL('../public/local-zip.js',import.meta.url),'utf8'),context);
  assert.ok(Object.isFrozen(context.SiteArchive));
  const values=[item('対象/テスト.html','\ufeff<!doctype html>'),item('_headers','X: ✓'),item('確認.txt','確認')];
  const file=archive.write(values), buf=Buffer.from(file);
  const central=buf.readUInt32LE(buf.length-6);
  assert.equal(buf.readUInt16LE(buf.length-12),3);
  assert.equal(buf.readUInt32LE(central),0x02014b50);
  assert.equal(buf.readUInt16LE(central+8),0x800);
  assert.equal(buf.readUInt32LE(central+16),crc32(values[0].bytes));
  assert.ok(buf.includes(Buffer.from('確認.txt')));
  assert.deepEqual((await archive.read(file.buffer)).map(e=>({...e,bytes:Buffer.from(e.bytes)})),values.slice(0,2));
  assert.deepEqual(archive.write(values),file);
});

test('ZIP input and output reject untrusted paths, name collisions, reserved names and duplicate directories',async ()=>{
  for (const name of ['/evil.html','a/../evil.htm','./index.html','././a.htm','C:\\a.html',
      'a//b.html','bad\u202e.html','bad\n.html','a:b.htm','a\\b.htm','AUX.html',
      'path./sub.htm','safe/．．/x.html','safe/／x.html']) {
    await assert.rejects(archive.read(fixture([{name}])),/ファイル名/);
    assert.throws(()=>archive.write([item(name)]),/ファイル名/);
  }
  for (const names of [['a.html','A.HTML'],['x.html','x.html/y.html'],['x.htm/y.html','x.htm'],['é.html','e\u0301.html']]) {
    const list=names.map(n=>item(n));
    await assert.rejects(archive.read(fixture(list)),/重複/);
    assert.throws(()=>archive.write(list),/重複/);
  }
  assert.throws(()=>archive.write([item('not-allowed.js')]),/安全/);
  assert.throws(()=>archive.write([item('.env')]),/安全/);
  await assert.rejects(archive.read(fixture([{name:'link.html',mode:0o120755}])),/リンク/);
});

test('ZIP encryption, unsupported methods and oversized entries cannot be read',async ()=>{
  const name='page.html';
  await assert.rejects(archive.read(fixture([{name,flags:1}])),/暗号化/);
  await assert.rejects(archive.read(fixture([{name,method:12}])),/Deflate/);
  await assert.rejects(archive.read(fixture([{name,declared:2*1024*1024+1}])),/2 MiB/);
  await assert.rejects(archive.read(fixture([{name,declared:1,bytes:Buffer.alloc(100000)}])),/データ/);
  await assert.rejects(archive.read(fixture(Array.from({length:101},(_,i)=>({name:i+'.html'})))),/100件/);
  await assert.rejects(archive.read(fixture(Array.from({length:5},(_,i)=>({name:i+'.htm',declared:2*1024*1024})))),/合計/);
  assert.throws(()=>archive.write([item(name,Buffer.alloc(2*1024*1024+1))]),/2 MiB/);
  await assert.rejects(archive.read(fixture([item(name,[0,255])])),/UTF-8/);
});

test('ZIPs with corrupt contents, conflicting names, bad descriptors or missing records are rejected',async ()=>{
  const buf=fixture([{name:'index.html',method:0,descriptor:16}]);
  for (const pos of [0,30,40,buf.readUInt32LE(buf.length-6)-4,buf.length-6]) {
    const bad=Buffer.from(buf);
    bad[pos]^=1;
    await assert.rejects(archive.read(bad),/ZIP/);
  }
  for (const invalid of [buf.subarray(0,-5),Buffer.alloc(1),Buffer.alloc(33),null]) {
    await assert.rejects(archive.read(invalid),/ZIP/);
  }
});
