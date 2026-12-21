import {test} from 'node:test';
import assert from 'node:assert/strict';
import {EventEmitter} from 'node:events';
import {randomBytes} from 'node:crypto';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {mkdtempSync,readdirSync,statSync,rmSync,writeFileSync} from 'node:fs';
import {createCheckpoint} from '../vulnerability/checkpoint.mjs';
import {openStore} from '../vulnerability/store.mjs';

const url='redis://red-123abc456def:6379';
const wrong={code:'CHECKPOINT_INVALID'};
const credential=()=>randomBytes(32).toString('base64url');

// Minimal RESP peer: the same framing, auth, fragmented replies and optimistic
// writes as production, with no DNS, secrets or real storage service.
function unpack(frame){
  let at=0;
  function line(){
    const stop=frame.indexOf('\r\n',at);
    assert.ok(stop>=at);
    const result=frame.toString('ascii',at,stop);
    at=stop+2;
    return result;
  }
  const args=Array.from({length:Number(line().slice(1))},()=>{
    const len=Number(line().slice(1)),arg=frame.subarray(at,at+len);
    at+=len;assert.equal(line(),'');
    return arg;
  });
  assert.equal(at,frame.length);
  return args;
}
function memory(){
  const data=new Map(),commands=[];
  const peer={commands,data};
  peer.connect=({host,tls,user,password})=>{
    const socket=new EventEmitter();
    let chunks=[],authenticated=!password;
    socket.destroy=()=>{socket.closed=true;};
    socket.cork=()=>{chunks=[];};
    socket.write=value=>chunks.push(Buffer.from(value));
    socket.uncork=()=>{
      const args=unpack(Buffer.concat(chunks));
      queueMicrotask(()=>{
        if(socket.closed)return;
        const [cmd,id,num,key,prev,expected,payload]=args;
        commands.push(cmd.toString());
        function respond(raw){
          const packet=Buffer.from(raw);
          for(let i=0;i<packet.length;i+=5)socket.emit('data',packet.subarray(i,i+5));
        }
        if(cmd.toString()==='AUTH'){
          assert.equal(args.at(-1).toString(),password);
          if(user)assert.equal(id.toString(),user);
          authenticated=true;
          return respond('+OK\r\n');
        }
        assert.ok(authenticated);
        assert.equal(host,'red-123abc456def');
        if(peer.error)return respond(peer.error);
        if(cmd.toString()==='GET'){
          const found=data.get(id.toString());
          return respond(!found?'$-1\r\n':Buffer.concat([Buffer.from('$'+found.length+'\r\n'),found,Buffer.from('\r\n')]));
        }
        assert.equal(cmd.toString(),'EVAL');
        assert.match(id.toString(),/GETRANGE/);
        assert.equal(num.toString(),'2');
        const name=key.toString(),old=data.get(name);
        if(old?.subarray(0,16).equals(payload.subarray(0,16)))return respond(':1\r\n');
        if(!(old?.subarray(0,16)??Buffer.alloc(0)).equals(expected))return respond(':0\r\n');
        if(old)data.set(prev.toString(),old);
        data.set(name,payload);
        if(peer.disconnect){peer.disconnect=false;return socket.emit('end');}
        return respond(':1\r\n');
      });
    };
    queueMicrotask(()=>socket.emit(tls?'secureConnect':'connect'));
    return socket;
  };
  return peer;
}
function setup(t){
  const peer=memory(),secret=credential(),root=mkdtempSync(join(tmpdir(),'site-signal-checkpoint-'));
  const stores=[];
  t.after(()=>{
    for(const s of stores)s.close();
    rmSync(root,{force:true,recursive:true});
  });
  const instance=(slot,opts={})=>{
    const directory=join(root,slot);
    return {directory,cp:createCheckpoint({directory,url,secret,connect:peer.connect,...opts}),
      open:()=>{const s=openStore(directory);stores.push(s);return s;}};
  };
  return {peer,instance};
}

test('restore a WAL-consistent snapshot from authenticated storage and preserve one previous generation',async t=>{
  const {instance,peer}=setup(t);
  const protectedURL='rediss://default:'+encodeURIComponent(credential()+'/!')+'@red-123abc456def:6379/0';
  const first=instance('first',{url:protectedURL});
  assert.equal(await first.cp.restore(),false);
  assert.deepEqual(peer.commands,['AUTH','GET','AUTH','GET']);
  const s=first.open();
  s.audit('operator','test','private fixture');
  await first.cp.save(s.db);
  assert.equal(peer.data.size,1);
  const data=Buffer.from([...peer.data.values()][0]);
  assert.equal(data.includes('private fixture'),false);
  assert.equal(data.includes('SQLite format'),false);
  assert.equal(await first.cp.previousBackup(),null);
  s.audit('operator','another change','fixture 2');
  await first.cp.save(s.db);
  assert.deepEqual(await first.cp.previousBackup(),data);
  const second=instance('second');
  assert.equal(await second.cp.restore(),true);
  assert.equal(statSync(join(second.directory,'advisories.sqlite')).mode&0o777,0o600);
  assert.deepEqual(readdirSync(second.directory),['advisories.sqlite']);
  assert.equal(second.open().get('SELECT count(*) AS n FROM audit').n,2);
  const previous=instance('offline',{url:undefined});
  await previous.cp.importBackup(data);
  assert.equal(previous.open().get('SELECT count(*) AS n FROM audit').n,1);
});

test('atomic CAS bars stale containers and retries a lost reply without creating a second version',async t=>{
  const {instance,peer}=setup(t);
  const a=instance('a'),b=instance('b');
  await Promise.all([a.cp.restore(),b.cp.restore()]);
  const x=a.open(),y=b.open();
  peer.disconnect=true;
  await a.cp.save(x.db);
  assert.equal(peer.data.size,1);
  assert.equal(peer.commands.filter(c=>c==='EVAL').length,2);
  await assert.rejects(b.cp.save(y.db),{code:'CHECKPOINT_CONFLICT'});
  const c=instance('c');
  assert.equal(await c.cp.restore(),true);
  const z=c.open();
  z.audit('operator','owner edit','accepted');
  await c.cp.save(z.db);
  await assert.rejects(a.cp.save(x.db),{code:'CHECKPOINT_CONFLICT'});
  const d=instance('d');
  await d.cp.restore();
  assert.equal(d.open().get('SELECT subject FROM audit').subject,'accepted');
});

test('wrong key, damaged archive, missing primary and unsafe restore destination all fail closed',async t=>{
  const {instance,peer}=setup(t);
  const a=instance('a');
  await assert.rejects(a.cp.save(null),{code:'CHECKPOINT_STATE'});
  await a.cp.restore();const x=a.open();
  await a.cp.save(x.db);
  await a.cp.save(x.db);
  const b=instance('b',{secret:credential()});
  await assert.rejects(b.cp.restore(),wrong);
  assert.deepEqual(readdirSync(b.directory),[]);
  const [key,image]=[...peer.data.entries()].find(([k])=>k.endsWith(':current'));
  image[80]^=1;
  const c=instance('c');
  await assert.rejects(c.cp.restore(),wrong);
  assert.deepEqual(readdirSync(c.directory),[]);
  peer.data.delete(key);
  await assert.rejects(c.cp.restore(),{code:'CHECKPOINT_MISSING'});
  writeFileSync(join(c.directory,'advisories.sqlite-wal'),'untouched');
  await assert.rejects(c.cp.importBackup(await a.cp.exportBackup(x.db)),{code:'CHECKPOINT_DIRECTORY'});
  assert.deepEqual(readdirSync(c.directory),['advisories.sqlite-wal']);
});

test('offline export can seed a fresh store but cannot overwrite another generation',async t=>{
  const {instance}=setup(t);
  const source=instance('source',{url:undefined});
  const s=source.open();
  s.audit('operator','action','recoverable');
  const p=source.cp.exportBackup(s.db);
  await assert.rejects(source.cp.exportBackup(s.db),{code:'CHECKPOINT_BUSY'});
  const archived=await p;
  const next=instance('next');
  assert.equal(await next.cp.restore(),false);
  await next.cp.importBackup(archived);
  const recovered=next.open();
  assert.equal(recovered.get('SELECT subject FROM audit').subject,'recoverable');
  await next.cp.save(recovered.db);
  await assert.rejects(next.cp.importBackup(archived),{code:'CHECKPOINT_STATE'});
  const old=instance('old');
  await old.cp.importBackup(archived);
  await assert.rejects(old.cp.save(old.open().db),{code:'CHECKPOINT_CONFLICT'});
});

test('no external hosts, oversized frames, protocol errors, weak secrets or secret disclosure',async t=>{
  const {instance,peer}=setup(t);
  for(const bad of ['red-123abc456def.example:6379','https://red-123abc456def:6379','redis://localhost:6379',
    'redis://red-123abc456def:6379?debug=1','redis://red-123abc456def:6379/1','redis://red-123abc456def:6380',
    'redis://a%0d%0a:b@red-123abc456def:6379','redis://x:x@evil.invalid:6379','redis://red-123abc456def:6379/..'])
    assert.throws(()=>instance('x',{url:bad}),{code:'CHECKPOINT_CONFIG'});
  assert.throws(()=>instance('x',{secret:'unsafe'}),{code:'CHECKPOINT_CONFIG'});
  const a=instance('a',{url:'red-123abc456def:6379'});
  peer.error='$12582913\r\n';
  await assert.rejects(a.cp.restore(),{code:'CHECKPOINT_SIZE'});
  peer.error='-server text that must never be echoed\r\n';
  await assert.rejects(a.cp.restore(),e=>e.code==='CHECKPOINT_IO'&&!e.message.includes('echoed'));
  peer.error='$-1\r\n';
  assert.equal(await a.cp.restore(),false);
});
