// Owner-side CLI. Neither the administrator key nor customer secrets belong
// in command arguments. Only the customer's hash is sent for storage.
import {closeSync,constants,fstatSync,lstatSync,openSync,readFileSync,renameSync,unlinkSync,writeFileSync} from 'node:fs';
import {homedir} from 'node:os';
import {join} from 'node:path';
import {newKey} from '../vulnerability/access.mjs';
import {digest} from '../vulnerability/policy.mjs';
import {privateDir} from '../vulnerability/store.mjs';
import {validateInventoryInput} from '../vulnerability/tenants.mjs';

const endpoint='https://site-signal-127.onrender.com/api/vulnerability/inventory';
const usage=`node scripts/render-inventory.mjs customer ID NAME --contracted [YYYY-MM-DD]
node scripts/render-inventory.mjs renew ID NAME --contracted [YYYY-MM-DD]
node scripts/render-inventory.mjs suspend ID
node scripts/render-inventory.mjs rotate ID
node scripts/render-inventory.mjs asset ID ASSET PRODUCT VENDOR VERSION --rights-verified
node scripts/render-inventory.mjs revoke ID ASSET PRODUCT VENDOR`;
class OwnerError extends Error {}
function parse(args,token){
  const [action,id,name,product,vendor,version,flag]=args.map(value=>value.normalize('NFC'));
  const input={action,id};
  if(action==='customer'||action==='renew'){
    if(product!=='--contracted'||![4,5].includes(args.length))throw new OwnerError(usage);
    Object.assign(input,{name,contracted:true});
    if(args.length===5)input.endsOn=vendor;
  }else if(action==='asset'||action==='revoke'){
    Object.assign(input,{name,product,vendor});
    if(action==='asset'){
      if(flag!=='--rights-verified'||args.length!==7)throw new OwnerError(usage);
      Object.assign(input,{version,rightsVerified:true});
    }else if(args.length!==5)throw new OwnerError(usage);
  }else if(!['suspend','rotate'].includes(action)||args.length!==2)throw new OwnerError(usage);
  if(token)input.tokenHash=digest(token);
  try{validateInventoryInput(input);}catch{throw new OwnerError(usage);}
  return input;
}
const privateFile=stat=>stat.isFile()&&stat.nlink===1&&stat.uid===process.getuid()&&(stat.mode&0o7777)===0o600;
function readOwner(root){
  let fd;
  try{
    fd=openSync(join(privateDir(root),'render-admin.token'),constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
    const stat=fstatSync(fd);
    if(!privateFile(stat)||stat.size>130)throw Error();
    const key=readFileSync(fd,'utf8').replace(/\r?\n$/,'');
    if(!/^[a-zA-Z0-9_-]{32,128}$/.test(key))throw Error();
    return key;
  }catch{throw new OwnerError('公開版の管理者キーと所有者、アクセス権（600）を確認してください。');}
  finally{if(fd!==undefined)closeSync(fd);}
}

async function acknowledgement(response){
  const limit=4096;
  if(response.redirected||!response.body||response.headers.get('content-type')?.split(';')[0]!=='application/json'||
      Number(response.headers.get('content-length'))>limit){
    await response.body?.cancel();
    throw Error();
  }
  const chunks=[];let bytes=0;
  for await(const chunk of response.body){
    bytes+=chunk.length;
    if(bytes>limit)throw Error();
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks,bytes).toString('utf8'));
}

export async function runInventory(args,{directory=join(homedir(),'.sitesignal'),fetchImpl=fetch}={}){
  const token=['customer','rotate'].includes(args[0])?newKey():null;
  const input=parse(args,token);
  const key=readOwner(directory);
  let path,pending;
  if(token){
    path=join(privateDir(join(directory,'render-customers')),input.id+'.token');
    pending=path+'.pending';
    const existing=lstatSync(path,{throwIfNoEntry:false});
    if(existing&&(input.action==='customer'||!privateFile(existing)))
      throw new OwnerError('顧客キーの保存先が使用中です。既存の顧客IDやファイルは上書きできません。');
    try{writeFileSync(pending,token+'\n',{mode:0o600,flag:'wx',flush:true});}
    catch{throw new OwnerError('キー候補を保存できません。保存先の権限と前回の未確認ファイルを確認してください。');}
  }
  // A lost acknowledgement may mean the data was already committed. Never
  // retry writes or discard either key in that case.
  try{
    const response=await fetchImpl(endpoint,{method:'POST',redirect:'error',credentials:'omit',cache:'no-store',
      headers:{Authorization:'Bearer '+key,'Content-Type':'application/json',Accept:'application/json'},
      signal:AbortSignal.timeout(90000),body:JSON.stringify(input)});
    const ack=await acknowledgement(response);
    if(ack?.ok===false&&([400,401,403,404,409,415,429].includes(response.status)||
      response.status===503&&['STARTING','STORAGE'].includes(ack.error?.code))){
      if(pending)unlinkSync(pending);
      throw new OwnerError('公開版で受け付けられませんでした。認証、契約、入力内容と起動状態を確認してください（HTTP '+response.status+'）。');
    }
    if(response.status!==200||ack?.ok!==true||ack.id!==input.id||ack.action!==input.action)throw Error();
    if(pending)renameSync(pending,path);
    return path?'顧客専用トークンの保存先　'+path:'公開版の登録内容を更新しました。';
  }catch(e){
    if(e instanceof OwnerError)throw e;
    throw new OwnerError('更新の成否を確認できません。再実行前に公開版の操作履歴を確認してください。'+
      (pending?'新しいキーの候補を '+pending+' に保持しました。':''));
  }
}
if(import.meta.main)runInventory(process.argv.slice(2)).then(message=>console.log(message)).catch(error=>{
  console.error(error instanceof OwnerError?error.message:'登録できません。権限と設定を確認してください。');
  process.exitCode=1;
});
