import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {crc32} from 'node:zlib';
import archive from '../public/local-zip.js';

// Decode the two levels independently of the site's HTML-only importer.
function unpack(input) {
  const data=Buffer.from(input);
  const end=data.length-22;
  assert.equal(data.readUInt32LE(end),0x06054b50);
  const count=data.readUInt16LE(end+10);
  const central=data.readUInt32LE(end+16);
  assert.equal(count,data.readUInt16LE(end+8));
  assert.equal(end,central+data.readUInt32LE(end+12));
  const files=new Map();
  let dir=central, pos=0;
  for (let i=0;i<count;i++) {
    assert.equal(data.readUInt32LE(dir),0x02014b50);
    assert.equal(data.readUInt32LE(dir+42),pos);
    assert.equal(data.readUInt32LE(dir+38)>>>16,0o100644);
    assert.equal(data.readUInt32LE(pos),0x04034b50);
    assert.equal(data.readUInt16LE(pos+6),0x800);
    assert.equal(data.readUInt16LE(pos+8),0);
    assert.deepEqual(data.subarray(pos+4,pos+30),data.subarray(dir+6,dir+32));
    const len=data.readUInt16LE(pos+26);
    const name=data.toString('utf8',pos+30,pos+30+len);
    assert.equal(data.toString('utf8',dir+46,dir+46+len),name);
    const size=data.readUInt32LE(pos+22);
    assert.equal(size,data.readUInt32LE(pos+18));
    const bytes=data.subarray(pos+30+len,pos+30+len+size);
    assert.equal(data.readUInt32LE(pos+14),crc32(bytes));
    assert.ok(!files.has(name));
    files.set(name,bytes);
    dir+=46+len;
    pos+=30+len+size;
  }
  assert.equal(dir,end);
  assert.equal(pos,central);
  return files;
}

const plugin='<?php\n/**\n * Plugin Name: Site Signal テスト\n */\n';
const review='反映前に確認してください。\r\n';
const config=(name,content='# 設定例\n')=>({name,content});
const apache=config('site-signal.htaccess.example');
const nginx=config('site-signal.nginx.conf');
const common=[config('wp-config.settings.txt'),config('php-settings.ini')];
const make=(files,source=plugin,notes=review)=>archive.wordpress({plugin:source,files,review:notes});

test('WordPress installer is separate from server files and is nested unchanged in the review archive',async()=>{
  for (const preset of [apache,nginx]) {
    const files=[preset,...common];
    const out=make(files);
    assert.ok(out.plugin instanceof Uint8Array && out.bundle instanceof Uint8Array);
    assert.deepEqual(make(files),out);
    const all=unpack(out.bundle);
    assert.deepEqual([...all.keys()],['SITE-SIGNAL-REVIEW.txt','site-signal-wp.zip',...files.map(f=>'settings/'+f.name)]);
    assert.equal(all.get('SITE-SIGNAL-REVIEW.txt').toString(),review);
    for (const {name,content} of files) assert.equal(all.get('settings/'+name).toString(),content);
    const nested=all.get('site-signal-wp.zip');
    assert.deepEqual(nested,Buffer.from(out.plugin));
    assert.deepEqual(unpack(nested),new Map([['site-signal-wp/site-signal-wp.php',Buffer.from(plugin)]]));
    assert.deepEqual(await archive.read(out.plugin),[]);
    assert.deepEqual(await archive.read(out.bundle),[]);
  }
});

test('WordPress export also works in a browser without PHP or a server selection',()=>{
  const scope={TextEncoder,TextDecoder};
  runInNewContext(readFileSync(new URL('../public/local-zip.js',import.meta.url),'utf8'),scope);
  assert.ok(Object.isFrozen(scope.SiteArchive));
  for (const files of [[],common,[apache],[nginx]]) {
    const out=scope.SiteArchive.wordpress({plugin:'',files,review});
    assert.equal(out.plugin,null);
    assert.deepEqual([...unpack(out.bundle).keys()],['SITE-SIGNAL-REVIEW.txt',...files.map(f=>'settings/'+f.name)]);
  }
  assert.deepEqual([...unpack(make([]).bundle).keys()],['SITE-SIGNAL-REVIEW.txt','site-signal-wp.zip']);
});

test('WordPress export allows exactly one server preset and no caller-defined filenames',()=>{
  for (const name of ['../php-settings.ini','settings/php-settings.ini','wp-config.php','site-signal-wp.zip',
    'SITE-SIGNAL-REVIEW.txt','.htaccess','site-signal.NGINX.conf','site-signal.nginx.conf\0',
    'php-settings.ini/','php-settings.ini\n','__proto__',null,['php-settings.ini']]) {
    assert.throws(()=>make([config(name)]));
  }
  for (const files of [null,[null],{},[nginx,apache],[apache,common[0],nginx],[apache,apache],
    [common[1],common[1]],Array(2),[...common,nginx,nginx]]) assert.throws(()=>make(files));
  for (const name of ['site-signal-wp/site-signal-wp.php','site-signal-wp.zip',nginx.name,apache.name,common[1].name]) {
    assert.throws(()=>archive.write([{name,bytes:Buffer.from('text')}]));
  }
});

test('WordPress export rejects empty, binary, oversized or malformed sources',()=>{
  for (const source of [null,'  ','\0','\ud800',Buffer.from('data'),'x'.repeat(2*1024*1024+1),'大'.repeat(710000)]) {
    assert.throws(()=>make([],source));
    assert.throws(()=>make([],'',source));
    assert.throws(()=>make([config(nginx.name,source)]));
  }
  for (const source of ['<?php\n','<?php\n// Plugin Name:  \n','Plugin Name: Site Signal','<?php\n'+' '.repeat(8192)+'Plugin Name: Test']) {
    assert.throws(()=>make([],source));
  }
});
