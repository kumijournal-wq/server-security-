import test from 'node:test';
import assert from 'node:assert/strict';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {mkdtemp,mkdir,readFile,writeFile,readdir,rm,stat,chmod,symlink,unlink} from 'node:fs/promises';
import {randomBytes} from 'node:crypto';
import {backupWhenDue,runRenderBackup} from '../scripts/render-backup.mjs';

const max=12*1024*1024;
const image=(n=0)=>Buffer.concat([Buffer.from('SSV1'),Buffer.alloc(80,n)]);
const binary=(data=image(),version='generation-A')=>new Response(data,{headers:{
  'Content-Type':'application/octet-stream',...(version?{'X-Site-Signal-Version':version}:{})
}});
const restore=file=>['restore',file,'--confirm-empty-only'];
async function setup(t){
  const directory=await mkdtemp(join(tmpdir(),'site-signal-test-backup-'));
  t.after(()=>rm(directory,{recursive:true,force:true}));
  const folder=join(directory,'render-backups'),token=join(directory,'render-admin.token');
  const marker=join(directory,'render-backup.enabled');
  const key=randomBytes(32).toString('base64url');
  const requests=[];
  let clock=Date.parse('2026-12-21T03:10:00Z'),response=()=>binary();
  const run=(args=[],automatic=false)=>runRenderBackup(args,{
    directory,automatic,now:()=>clock,
    fetchImpl:async(url,options)=>{requests.push({url,...options});return response();}
  });
  const writeToken=()=>writeFile(token,key+'\n',{mode:0o600});
  const enable=()=>writeFile(marker,'',{mode:0o600});
  return {run,automatic:()=>run([],true),token,folder,directory,marker,enable,writeToken,requests,key,
    files:async()=>(await readdir(folder)).filter(f=>f.endsWith('.ssv')),
    advance:n=>{clock+=n;},respond:f=>{response=f;}};
}

test('automatic backup requires explicit private opt-in and a separate owner token',async t=>{
  assert.equal(typeof backupWhenDue,'function');
  const x=await setup(t);
  await x.writeToken();
  assert.ok((await x.automatic()).skipped);
  await x.enable();
  await chmod(x.marker,0o644);
  await assert.rejects(x.automatic());
  await chmod(x.marker,0o600);
  await chmod(x.token,0o644);
  await assert.rejects(x.automatic());
  await unlink(x.token);
  assert.ok((await x.automatic()).skipped);
  await symlink(x.marker,x.token);
  await assert.rejects(x.automatic());
  assert.equal(x.requests.length,0);
});

test('private append-only snapshots deduplicate generation or identical bytes and skip 18 hours after success',async t=>{
  const x=await setup(t);
  await x.writeToken();await x.enable();
  const {file}=await x.automatic();
  assert.equal((await stat(x.folder)).mode&0o777,0o700);
  for(const f of [file,file+'.sha256',join(x.folder,'.last-verified')])
    assert.equal((await stat(f)).mode&0o777,0o600);
  const request=x.requests[0];
  assert.equal(request.url,'https://site-signal-127.onrender.com/api/vulnerability/backup');
  assert.equal(request.method,'GET');
  assert.equal(request.headers.Authorization,'Bearer '+x.key);
  assert.equal(request.redirect,'error');
  assert.equal(request.credentials,'omit');
  assert.ok(request.signal);
  x.advance(18*3600_000-1);
  assert.ok((await x.automatic()).skipped);
  assert.equal(x.requests.length,1);
  x.advance(1);x.respond(()=>binary(image(1)));
  assert.ok((await x.automatic()).reused);
  assert.equal(x.requests.length,2);
  assert.deepEqual(await readFile(file),image());
  assert.ok((await x.automatic()).skipped);
  x.respond(()=>binary(image(2),null));
  assert.equal((await x.run()).reused,false);
  assert.equal((await x.run()).reused,true);
  assert.equal((await x.files()).length,2);
});

test('refused, malformed, oversized or interrupted exports preserve earlier snapshots and do not leak response details',async t=>{
  const x=await setup(t);
  await x.writeToken();await x.enable();
  const {file}=await x.run();
  x.advance(19*3600_000);
  for(const make of [
    ()=>new Response(x.key,{status:409}),
    ()=>new Response(image()),
    ()=>binary(Buffer.alloc(60)),
    ()=>binary(Buffer.from('SSV1')),
    ()=>new Response(image(),{headers:{'Content-Type':'application/octet-stream','Content-Length':String(max+1)}}),
    ()=>binary(Buffer.alloc(max+1)),
    ()=>{throw Error(x.key);}
  ]){
    x.respond(make);
    await assert.rejects(x.automatic(),error=>!error.message.includes(x.key));
    assert.deepEqual(await readFile(file),image());
  }
  assert.equal((await x.files()).length,1);
  x.respond(()=>binary(image(3),'generation-B'));
  assert.equal((await x.automatic()).reused,false);
});

test('manual restore requires the exact confirmation, verified private file and server acceptance',async t=>{
  const x=await setup(t);
  await x.writeToken();
  const {file}=await x.run();
  await assert.rejects(x.run(['restore',file]));
  await assert.rejects(x.run(restore(x.token)));
  await assert.rejects(x.run(restore(file),true));
  assert.equal(x.requests.length,1);
  x.respond(()=>new Response(null,{status:409}));
  await assert.rejects(x.run(restore(file)),/拒否/);
  assert.deepEqual(await readFile(file),image());
  x.respond(()=>Response.json({ok:false}));
  await assert.rejects(x.run(restore(file)));
  x.respond(()=>Response.json({ok:true}));
  assert.ok((await x.run(restore(file))).restored);
  const request=x.requests.at(-1);
  assert.equal(request.url,'https://site-signal-127.onrender.com/api/vulnerability/restore');
  assert.equal(request.method,'POST');
  assert.equal(request.headers['Content-Type'],'application/octet-stream');
  assert.equal(request.headers.Authorization,'Bearer '+x.key);
  assert.equal(request.redirect,'error');
  assert.deepEqual(request.body,image());
  await writeFile(file,image(3));
  await assert.rejects(x.run(restore(file)));
  assert.equal(x.requests.length,4);
});

test('a linked backup directory or snapshot cannot cause a read, upload or overwrite',async t=>{
  const x=await setup(t);
  await x.writeToken();
  const other=join(x.directory,'other');
  await mkdir(other,{mode:0o700});
  await symlink(other,x.folder);
  await assert.rejects(x.run());
  assert.equal(x.requests.length,0);
  await unlink(x.folder);
  const {file}=await x.run();
  await unlink(file);
  await symlink(x.token,file);
  await assert.rejects(x.run(restore(file)));
  assert.equal(x.requests.length,1);
  await assert.rejects(x.run());
  assert.equal((await readFile(x.token,'utf8')).trim(),x.key);
});
