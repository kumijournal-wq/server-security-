import assert from 'node:assert/strict';
import test from 'node:test';
import {fetchHeaderNames} from '../security/header-source.mjs';

const row = {name:'X-Example',value:'never pass this text to the workflow'};
const data = {last_update_utc:'2026-11-23 13:15:25',headers:[row]};
const failed = {message:'OWASPの推奨ヘッダー一覧を確認できません。'};
const read = response => fetchHeaderNames({fetchImpl:async()=>response});

test('uses only the fixed OWASP source and returns names without values, links or metadata', async () => {
  const calls = [];
  const result = await fetchHeaderNames({fetchImpl:async(url,options)=>{
    calls.push({url,options});
    return new Response(JSON.stringify({...data,headers:[
      row,{name:'X-Example-2',value:'https://unused.invalid/',url:'https://unused.invalid/'},
    ]}),{headers:{'Content-Type':'text/plain; charset=utf-8'}});
  }});
  assert.deepEqual(result,['x-example','x-example-2']);
  assert.equal(calls.length,1);
  const [{url,options}] = calls;
  assert.equal(url,'https://raw.githubusercontent.com/OWASP/secure-headers-project/refs/heads/master/ci/headers_add.json');
  assert.equal(options.redirect,'error');
  assert.equal(options.credentials,'omit');
  assert.equal(options.cache,'no-store');
  assert.ok(options.signal instanceof AbortSignal);
  assert.equal(options.body,undefined);
  assert.doesNotMatch(JSON.stringify(options.headers),/authorization|cookie/i);
  assert.deepEqual(await read(Response.json(data)),['x-example']);
});

test('rejects a malformed, empty, duplicated or excessive revision as a whole', async () => {
  for (const entry of [
    null, {}, {...data,last_update_utc:'2026-02-29 15:45:15'}, {...data,headers:[]},
    {...data,headers:[row,null]}, {...data,headers:[row,{name:'Other'}]},
    {...data,headers:[row,{...row,name:'x-EXAMPLE'}]},
    {...data,headers:Array.from({length:65},(_,i)=>({...row,name:'H-'+i}))},
  ]) await assert.rejects(read(Response.json(entry)),failed);
});

test('invalid names and values never yield a partial set of checks', async () => {
  for (const name of [' __proto__','constructor','PROTOTYPE','A--B','a-','X: Y','x\r\nY','X Y','X/Y','X-値','',3,'A'.repeat(65)])
    await assert.rejects(read(Response.json({...data,headers:[row,{...row,name}]})),failed);
  for (const value of [true,{},'',' \t','x\r\nY','A'.repeat(4097)])
    await assert.rejects(read(Response.json({...data,headers:[{...row,value}]})),failed);
});

test('rejects redirects, server errors, HTML, malformed UTF-8 and invalid JSON', async () => {
  for (const response of [
    Response.redirect('https://example.invalid/'), Response.json(data,{status:503}),
    new Response(JSON.stringify(data),{headers:{'Content-Type':'text/html'}}),
    new Response(new Uint8Array([0xff]),{headers:{'Content-Type':'text/plain'}}),
    new Response('private network error'),
    Object.defineProperty(Response.json(data),'redirected',{value:true}),
  ]) await assert.rejects(read(response),failed);
  await assert.rejects(fetchHeaderNames({fetchImpl:async()=>{throw new Error('private network error');}}),failed);
});

test('bounds HTTP and decoded sizes separately, canceling an oversized stream', async () => {
  await assert.rejects(read(Response.json(data,{headers:{'Content-Length':'65537'}})),failed);
  let cancelled = false;
  const stream = new ReadableStream({
    start(controller) {
      controller.enqueue(new TextEncoder().encode(JSON.stringify(data)));
      controller.enqueue(new Uint8Array(65536).fill(32));
    },
    cancel() { cancelled = true; },
  });
  await assert.rejects(read(new Response(stream,{headers:{'Content-Type':'application/json'}})),failed);
  assert.equal(cancelled,true);
});
