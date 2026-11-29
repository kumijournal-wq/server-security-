import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { request } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { matchesAdopted, readCreationBanner, runQuickPublication } from '../scripts/quick-publication.mjs';

const oldOrigin = 'https://first-test.trycloudflare.com';
const newOrigin = 'https://second-test.trycloudflare.com';
const endpoint = 'http://127.0.0.1:17844';
const oldProcess = {pid:3417, startedAt:'Sun Nov 29 12:00:00 2026', origin:oldOrigin};
const banner = '|  Your quick Tunnel has been created! Visit it at (it may take some time to be reachable):  |';
const box = value => '|  '+value+'  |';
const json = message => JSON.stringify({level:'info',message});

function status(port, host, {method='GET', path='/', origin} = {}) {
  return new Promise((resolve,reject) => {
    const outgoing = request({host:'127.0.0.1',port,path,method,
      headers:{host,...(origin?{origin}:{})}}, res => {res.resume();resolve(res.statusCode);});
    outgoing.on('error',reject);
    outgoing.end();
  });
}

async function waitFor(read) {
  for (let attempt=0;attempt<250;attempt++) {
    try { if (read()) return; } catch (error) { if (error.code!=='ENOENT') throw error; }
    await sleep(10);
  }
  throw Error('状態が更新されませんでした。');
}

test('an adopted process must have the recorded start time, name, tunnel subcommand and a single exact loopback target',()=>{
  const exe='/a folder/cf/cloudflared';
  const cmd=exe+' tunnel --no-autoupdate --protocol http2 --url '+endpoint;
  const match=(record,fields)=>matchesAdopted(record,pid=>{assert.equal(pid,oldProcess.pid);return fields;});
  assert.equal(match(oldProcess,[oldProcess.startedAt,exe,cmd]),true);
  for (const fields of [
    ['a different time',exe,cmd],[oldProcess.startedAt,'/bin/sh',cmd],
    [oldProcess.startedAt,exe,cmd.replace(' tunnel ',' access ')],
    [oldProcess.startedAt,exe,cmd.replace(':17844',':17845')],
    [oldProcess.startedAt,exe,cmd+' --url=http://elsewhere'],
    [oldProcess.startedAt,exe,cmd.replace('--url ','--another-url ')],
  ]) assert.equal(match(oldProcess,fields),false);
  for (const record of [null,{...oldProcess,pid:0},{...oldProcess,origin:oldOrigin+'/login'},
    {...oldProcess,origin:oldOrigin+'.example.net'},{...oldProcess,origin:'https://a.b.trycloudflare.com'}]) {
    assert.equal(matchesAdopted(record,()=>{throw Error('invalid records must be rejected before ps');}),false);
  }
});

test('only the announced single-subdomain URL is parsed once, in both cloudflared log formats',()=>{
  for (const format of [json,msg=>'2026-11-29T03:08:00Z INF '+msg]) {
    const read=readCreationBanner();
    assert.equal(read(format(box(oldOrigin))),null);
    for (const bad of [oldOrigin+'/', oldOrigin+'?token=ignored', 'http://foo.trycloudflare.com',
      'https://x.y.trycloudflare.com', 'https://a.trycloudflare.com.example.org', oldOrigin+' '+newOrigin]) {
      assert.equal(read(format(banner)),null); assert.equal(read(format(box(bad))),null);
    }
    assert.equal(read(format(banner)),null);
    assert.equal(read('irrelevant line'),null); assert.equal(read(format(box(oldOrigin))),null);
    assert.equal(read(format(banner)),null);assert.equal(read(format(box(newOrigin))),newOrigin);
    assert.equal(read(format(banner)),null);assert.equal(read(format(box(oldOrigin))),null);
  }
});

function fakePublication(t) {
  const directory = mkdtempSync(join(tmpdir(),'site-signal-publication-'));
  const binary=join(directory,'cloudflared');
  const controller=new AbortController();
  const file=join(directory,'public-url.txt');
  const adoptionFile=join(directory,'adopted.json');
  writeFileSync(adoptionFile,JSON.stringify(oldProcess));
  writeFileSync(binary,`#!${process.execPath}\nconst fs=require('node:fs'), path=require('node:path');
const dir=__dirname; fs.writeFileSync(path.join(dir,'args'),JSON.stringify(process.argv.slice(2)));
const announce=url=>{console.error(${JSON.stringify(json(banner))});console.error(JSON.stringify({level:'info',message:'|  '+url+'  |'}));};
if(!fs.existsSync(path.join(dir,'no-banner'))) {announce('${newOrigin}'); announce('${oldOrigin}');}
fs.writeFileSync(path.join(dir,'started'),String(process.pid));
process.on('SIGTERM',()=>{fs.writeFileSync(path.join(dir,'stopped'),'yes');process.exit(0);});
setInterval(()=>{if(fs.existsSync(path.join(dir,'exit')))process.exit(0);},10);`,{mode:0o700});
  let port, alive=true;
  const start = (options={})=>runQuickPublication({directory,binary,signal:controller.signal,port:0,pollMs:20,
    originTimeoutMs:5000, verifyAdopted:record=>alive&&record?.pid===oldProcess.pid,
    approvedTargets:'example.org',onListening:value=>{port=value;},...options});
  const text=path=>readFileSync(path,'utf8').trim();
  t.after(()=>{controller.abort();rmSync(directory,{recursive:true,force:true});});
  return {file,adoptionFile,directory,controller,start,text,port:()=>port,loseAdopted:()=>{alive=false;}};
}

test('shutdown leaves the adopted tunnel intact and hands it back for the next launch',async t=>{
  const f=fakePublication(t);
  const running=f.start();
  try {
    await waitFor(()=>f.text(f.file)===oldOrigin);
    assert.equal(statSync(f.file).mode & 0o777,0o600);
    assert.equal(await status(f.port(),'first-test.trycloudflare.com'),200);
    assert.equal(await status(f.port(),'second-test.trycloudflare.com'),403);
  } finally {f.controller.abort();await running;}
  assert.deepEqual(JSON.parse(f.text(f.adoptionFile)),oldProcess);
  assert.ok(!readdirSync(f.directory).includes('started'));
  assert.ok(!readdirSync(f.directory).includes('public-url.txt'));
});

test('lost adoption starts a mock tunnel, changes the accepted host and signals only the owned child',async t=>{
  const f=fakePublication(t);
  const running=f.start();
  try {
    await waitFor(()=>f.text(f.file)===oldOrigin);
    f.loseAdopted();
    await waitFor(()=>f.text(f.file)===newOrigin);
    assert.deepEqual(JSON.parse(f.text(join(f.directory,'args'))),['tunnel','--no-autoupdate','--protocol','http2','--url',endpoint]);
    assert.equal(statSync(f.file).mode & 0o777,0o600);
    assert.ok(!readdirSync(f.directory).includes('adopted.json'));
    assert.equal(await status(f.port(),'first-test.trycloudflare.com'),403);
    assert.equal(await status(f.port(),'second-test.trycloudflare.com'),200);
    assert.equal(await status(f.port(),'second-test.trycloudflare.com',{method:'POST',path:'/api/sample',origin:oldOrigin}),403);
  } finally {f.controller.abort();await running;}
  assert.equal(f.text(join(f.directory,'stopped')),'yes');
  assert.ok(!readdirSync(f.directory).includes('public-url.txt'));
});

test('child exit without a signal and a missing creation banner both release the gateway for a supervisor restart',async t=>{
  for (const timeout of [false,true]) {
    const f=fakePublication(t);f.loseAdopted();
    if(timeout) writeFileSync(join(f.directory,'no-banner'),'');
    const outcome=assert.rejects(f.start({originTimeoutMs:timeout?1000:5000}),timeout?/通知/:/終了/);
    await waitFor(()=>f.text(join(f.directory,'started')));
    if(!timeout) writeFileSync(join(f.directory,'exit'),'');
    await outcome;
    assert.ok(!readdirSync(f.directory).includes('public-url.txt'));
    if(timeout) assert.equal(f.text(join(f.directory,'stopped')),'yes');
  }
});
