// The owner Mac keeps only encrypted Render snapshots. No credentials in argv,
// backups, console output or error details. Restore is always an explicit action.
import {createHash,randomUUID} from 'node:crypto';
import {constants} from 'node:fs';
import {link,lstat,mkdir,open,rename,unlink} from 'node:fs/promises';
import {homedir} from 'node:os';
import {dirname,basename,join,resolve} from 'node:path';

const base='https://site-signal-127.onrender.com/api/vulnerability/';
const max=12*1024*1024;
const format=Buffer.from('SSV1');
const delay=18*3600_000;
const hash=bytes=>createHash('sha256').update(bytes).digest('hex');
const fail=()=>{throw Error('バックアップの形式、アクセス権と公開版の状態を確認してください。');};
const owner=(s,mode)=>s.uid===process.getuid()&&(s.mode&0o7777)===mode;

async function ensureDirectory(path){
  const stat=await lstat(path);
  if(!stat.isDirectory()||!owner(stat,0o700))fail();
}

async function readPrivate(file,limit){
  const handle=await open(file,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try{
    const stat=await handle.stat();
    if(!stat.isFile()||!owner(stat,0o600)||stat.nlink!==1||stat.size>limit)fail();
    const data=await handle.readFile();
    if(data.length!==stat.size)fail();
    return data;
  }finally{await handle.close();}
}

async function publish(file,data,replace=false){
  const temporary=join(dirname(file),'.tmp-'+randomUUID());
  const target=await open(temporary,'wx',0o600);
  try{
    try{await target.writeFile(data);await target.sync();}
    finally{await target.close();}
    // Only the last-success receipt is mutable. Never truncate a snapshot.
    if(replace)await rename(temporary,file);
    else await link(temporary,file);
  }finally{await unlink(temporary).catch(()=>{});}
}

function checkImage(data){
  if(data.length<=32||data.length>max||!data.subarray(0,4).equals(format))fail();
}

async function verified(file){
  const data=await readPrivate(file,max);
  checkImage(data);
  if(hash(data)!==(await readPrivate(file+'.sha256',64)).toString('utf8'))fail();
  return data;
}

async function request(fetchImpl,token,data){
  const headers={Authorization:'Bearer '+token};
  if(data)headers['Content-Type']='application/octet-stream';
  const response=await fetchImpl(base+(data?'restore':'backup'),{
    method:data?'POST':'GET',headers,body:data,redirect:'error',credentials:'omit',
    cache:'no-store',signal:AbortSignal.timeout(90_000)
  });
  const type=response.headers.get('content-type')?.split(';')[0].toLowerCase();
  const limit=data?4096:max;
  const length=response.headers.get('content-length');
  if(response.status!==200||response.redirected||!response.body||
     type!==(data?'application/json':'application/octet-stream')||
     (length!=null&&(!/^\d+$/.test(length)||Number(length)>limit))){
    await response.body?.cancel();
    if(response.status===409)throw Error('conflict');
    fail();
  }
  let total=0;
  const chunks=[];
  for await(const chunk of response.body){
    total+=chunk.length;
    if(total>limit)fail();
    chunks.push(chunk);
  }
  if(length!=null&&Number(length)!==total)fail();
  const bytes=Buffer.concat(chunks,total);
  if(data){
    if(JSON.parse(bytes.toString('utf8'))?.ok!==true)fail();
    return {restored:true};
  }
  checkImage(bytes);
  return {bytes,version:response.headers.get('x-site-signal-version')};
}

async function run(args,{directory=join(homedir(),'.sitesignal'),fetchImpl=fetch,now=Date.now,automatic=false}={}){
  const restore=args.length===3&&args[0]==='restore'&&args[2]==='--confirm-empty-only';
  if(args.length&&(!restore||automatic))fail();
  const folder=join(directory,'render-backups');
  let token;
  try{
    await ensureDirectory(directory);
    if(automatic)await readPrivate(join(directory,'render-backup.enabled'),256);
    token=(await readPrivate(join(directory,'render-admin.token'),256)).toString('utf8').trim();
    if(!/^[A-Za-z0-9_-]{32,128}$/.test(token))fail();
  }catch(error){
    if(automatic&&error.code==='ENOENT')return {skipped:true};
    throw error;
  }
  await mkdir(folder,{mode:0o700,recursive:true});
  await ensureDirectory(folder);
  if(restore){
    const file=resolve(args[1]);
    if(dirname(file)!==folder||!/^([0-9a-f]{64})\.ssv$/.test(basename(file)))fail();
    return request(fetchImpl,token,await verified(file));
  }
  const receipt=join(folder,'.last-verified');
  if(automatic){
    try{
      const last=JSON.parse((await readPrivate(receipt,256)).toString('utf8'));
      const age=now()-last.at;
      if(age>=0&&age<delay&&/^[a-f0-9]{64}$/.test(last.id)){
        await verified(join(folder,last.id+'.ssv'));
        return {skipped:true};
      }
    }catch(error){if(error.code!=='ENOENT')throw error;}
  }
  const {bytes,version}=await request(fetchImpl,token);
  // A fresh nonce may make two exports of one generation differ. Index by
  // opaque generation when available, otherwise by verified ciphertext hash.
  const digest=hash(bytes);
  const id=version?hash('generation:'+version):digest;
  const file=join(folder,id+'.ssv');
  let reused=false;
  try{
    await publish(file,bytes);
    await publish(file+'.sha256',digest);
  }catch(error){
    if(error.code!=='EEXIST')throw error;
    reused=true;
  }
  const saved=await verified(file);
  if((!reused||!version)&&hash(saved)!==digest)fail();
  await publish(receipt,JSON.stringify({id,at:now()}),true);
  return {file,reused};
}

export async function runRenderBackup(args,options){
  try{return await run(args,options);}
  catch(error){
    if(error.message==='conflict')throw Error('公開版が操作を拒否しました。既存のバックアップは保持しています。');
    fail();
  }
}

export async function backupWhenDue(){
  return runRenderBackup([],{automatic:true});
}

if(import.meta.main){
  runRenderBackup(process.argv.slice(2)).then(result=>{
    if(result.restored)console.log('復元を完了しました。管理画面で状態を確認してください。');
    else console.log(result.reused?'同じ世代を保存済みです。':'暗号化バックアップを保存しました。',basename(result.file));
  }).catch(error=>{console.error(error.message);process.exitCode=1;});
}
