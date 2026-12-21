import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {webcrypto} from 'node:crypto';
import history from '../public/history.js';
import {score127} from '../rules/score127.js';

const read = file => readFileSync(new URL('../public/'+file,import.meta.url),'utf8');
const code = read('history.js');
const sample = JSON.parse(read('sample.json')).report;
const key = 'site-signal:comparison:v1';
const site = 'https://private.example/path/customer';
const source = { ...sample, url:site, requestedUrl:site };
const plain = input => JSON.parse(JSON.stringify(input));
function context({disk=new Map(), crypto=webcrypto, storage, clock=Date}={}) {
  const localStorage = storage ?? {
    getItem:name => disk.get(name) ?? null,
    setItem:(name,value) => disk.set(name,value),
    removeItem:name => disk.delete(name)
  };
  const window = {URL,TextEncoder,crypto,localStorage,Date:clock};
  runInNewContext(code,window);
  return window.SiteHistory;
}
function statusReport(statuses, extras=[]) {
  const checks = source.checks.map((row,i)=>({...row,status:statuses[i] ?? row.status}));
  for (const [name,status] of extras) checks.push({
    id:'oshp:'+name,priority:'low',category:'追加項目（OWASP）',number:checks.length+1,status
  });
  return score127({...source,checks});
}

test('history survives reload without persisting URLs, page details or uploaded material',async()=>{
  const disk = new Map([['other-service','untouched']]);
  const tab = context({disk});
  assert.ok(Object.isFrozen(tab));
  const input = structuredClone(source);
  Object.assign(input.checks[2],{title:'PRIVATE',evidence:'PRIVATE',advice:'PRIVATE'});
  input.hardening = {files:['PRIVATE']};
  const first = await tab.record(input);
  assert.deepEqual(plain(first),{before:null,storage:'local',reason:''});
  assert.doesNotMatch(disk.get(key),/private|path|customer|evidence|advice|files|https?:/i);
  const next = context({disk});
  const after = {...source,requestedUrl:'https://PRIVATE.Example:443/path/customer'};
  const {before,reason} = await next.record(after);
  assert.equal(reason,'');
  assert.equal(before.requestedUrl,after.requestedUrl);
  assert.equal(before.score,source.score);
  assert.equal(before.grade,source.grade);
  assert.deepEqual(plain(before.checks),source.checks.map(({id,number,priority,status,category})=>
    ({id,number,priority,status,category})));
  assert.equal(before.hardening,undefined);
  assert.equal(next.compare(before,after).eligible,true);
  assert.equal(next.clear(),true);
  assert.deepEqual([...disk],[['other-service','untouched']]);
  assert.equal((await tab.record(input)).before,null);
});

test('different path, final URL, scope and rules cannot reuse another baseline',async()=>{
  const tab = context();
  await tab.record(source);
  const other = {...source,requestedUrl:site+'-other'};
  assert.equal((await tab.record(other)).before,null);
  assert.equal((await tab.record(source)).before.score,source.score);
  for (const variant of [{url:site+'/'},{scope:'entry'},{revision:99},
    {checks:source.checks.map((row,i)=>i===0 ? {...row,priority:'changed'} : row)}]) {
    const after = {...source,...variant};
    const result = await tab.record(after);
    assert.equal(result.before,null);
    assert.ok(result.reason);
    assert.equal(tab.compare(source,after).eligible,false);
    await tab.record(source);
  }
  const edit = {...source,checks:source.checks.map((row,i)=>i===0 ? {...row,id:'different-rule'} : row)};
  assert.equal((await tab.record(edit)).before,null);
  assert.equal(tab.compare(source,edit).eligible,false);
});

test('failed, malformed or out-of-order requests preserve the last successful baseline',async()=>{
  const tab = context();
  const good = statusReport(['pass','warn','pass']);
  await tab.record(good);
  for (const patch of [{pageFailure:{code:'TIMEOUT'}},{score:null},{checkedAt:'2000-01-01T00:00:00.000Z'},
    {checks:[]},{pagesObserved:0},{url:'https://example.invalid/?x=1'}]) {
    const result = await tab.record({...source,...patch});
    assert.equal(result.before,null);
    assert.ok(result.reason);
  }
  const second = statusReport(['fail','pass','unknown']);
  assert.equal((await tab.record(second)).before.checks[0].status,'pass');
  assert.equal((await tab.record(source)).before.checks[0].status,'fail');
});

test('compare stable IDs, not numbers, and never count missing evidence as an improvement',async()=>{
  const a = statusReport(['fail','warn','fail','pass','warn','unknown','na','pass','fail'],
    [['old','warn'],['x-example','fail']]);
  const b = statusReport(['warn','pass','pass','warn','fail','pass','pass','unknown','na'],
    [['x-example','pass'],['new','pass']]);
  const tab = context();
  await tab.record(a);
  const {before} = await tab.record(b);
  assert.equal(before.score,a.score);
  assert.deepEqual(history.compare(plain(before),b),{eligible:true,reason:'',
    improved:[1,2,3,128],worse:[4,5],unconfirmed:[8,9],added:[129],removed:1,changedCoverage:true});
  assert.equal(history.compare(b,b).changedCoverage,false);
  assert.equal(history.compare(b,{...b,pageFailure:{code:'TIMEOUT'}}).eligible,false);
});

test('malformed, expired and excess local histories are dropped and only 20 are retained',async()=>{
  let now = Date.now();
  class Clock extends Date { static now(){return now;} }
  const disk = new Map();
  const tab = context({disk,clock:Clock});
  for(let i=0;i<21;i++)await tab.record({...source,requestedUrl:site+i});
  assert.equal(JSON.parse(disk.get(key)).length,20);
  assert.equal((await tab.record({...source,requestedUrl:site+0})).before,null);
  now+=30*86400000;
  assert.equal((await tab.record({...source,requestedUrl:site+0})).before,null);
  assert.equal(JSON.parse(disk.get(key)).length,1);
  await tab.record(source);
  const damaged=JSON.parse(disk.get(key))[0];
  for (const invalid of ['{','{}',JSON.stringify([{...damaged,values:'9'.repeat(127)}]),
    JSON.stringify([{...damaged,extra:[['<html>','low']]}]), JSON.stringify([{...damaged,text:'private'}])]) {
    disk.set(key,invalid);
    assert.equal((await tab.record(source)).before,null);
    assert.doesNotMatch(disk.get(key),/private/);
  }
});

test('blocked reads, quota failures and absent Web Crypto retain comparisons in memory only',async()=>{
  const unavailable = ()=>{throw Error('blocked');};
  for(const options of [{crypto:null},{storage:{getItem:unavailable}},
    {storage:{getItem:()=>null,setItem:unavailable}}, {crypto:{subtle:{digest:unavailable}}}]) {
    const disk = new Map();
    const tab = context({...options,disk});
    assert.equal((await tab.record(source)).storage,'memory');
    assert.equal((await tab.record(source)).before.score,source.score);
    assert.equal(disk.size,0);
    tab.clear();
    assert.equal((await tab.record(source)).before,null);
  }
});

test('clearing during URL hashing cannot resurrect saved history',async()=>{
  const disk=new Map();
  const tab=context({disk});
  const pending=tab.record(source);
  tab.clear();
  assert.equal((await pending).before,null);
  assert.equal(disk.size,0);
});
