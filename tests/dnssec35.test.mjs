import test from 'node:test';
import assert from 'node:assert/strict';
import { observeDnssec, summarizeDelv } from '../collector/dnssec35.mjs';
import { ops127 } from '../rules/ops127.js';

const host='unit.example';
const time=AbortSignal.timeout(8000);
const record=(owner=host,address='192.0.2.40')=>owner+'. 300 IN A '+address;
const authenticated='; fully validated\n'+record()+'\n'+record(host,'192.0.2.42')+'\n';
const getRow=dnssec=>ops127({url:'https://unit.example/',dnssec}).find(x=>x.number===67);

test('DNSSEC needs a local positive exact-name address verdict and discards address values',()=>{
  const facts=summarizeDelv(host,'A',authenticated);
  assert.deepEqual(facts,{state:'validated',rrType:'A'});
  assert.equal(getRow(facts).status,'pass');
  const unsigned=summarizeDelv(host,'AAAA','; unsigned answer\nunit.example. 299 IN AAAA 2001:db8::1\n');
  assert.deepEqual(unsigned,{state:'unsigned',rrType:'AAAA'});
  assert.equal(getRow(unsigned).status,'warn');
  for(const input of ['', '; fully validated\n', record(), '; fully validated\n'+record('elsewhere.example'),
    '; fully validated\nunit.example. 320 IN CNAME elsewhere.example.\n'+record('elsewhere.example'),
    '; unsigned answer\n'+record(host,'broken'), authenticated+'; unsigned answer\n'+record(),
    '; fully validated\nunit.example. 300 IN A 192.0.2.25 untrusted']) {
    assert.equal(summarizeDelv(host,'A',input).state,'unavailable');
  }
  for(const facts of [null,undefined,{rrType:'SOA',state:'validated'},{rrType:'A',state:'unavailable'}]) {
    assert.equal(getRow(facts).status,'unknown');
  }
});

const observeLocal=(hostname,signal,options)=>observeDnssec(hostname,signal,{...options,resolver:'local'});

test('the local DNSSEC helper only runs a bounded fixed query using a trusted executable path',async()=>{
  let calls=0;
  const execute=async(bin,args,options)=>{
    calls++;
    assert.match(bin,/^\/(?:usr|opt)\/.*\/delv$/);
    assert.deepEqual(args.slice(0,6),['-q',host+'.','-t','A','+trust','+nodnssec']);
    assert.equal(options.env.LC_ALL,'C');
    assert.equal(options.signal,time);
    assert.ok(options.timeout>0 && options.timeout<=3500 && options.maxBuffer<=32768);
    return {stdout:authenticated,stderr:''};
  };
  assert.equal((await observeLocal(host,time,{execute})).state,'validated');
  for (const input of ['x','-example.com','evil.example @resolver','server.local\n','127.0.0.1',{}]) {
    assert.equal((await observeLocal(input,time,{execute})).state,'unavailable');
  }
  assert.equal(calls,1);
  assert.equal((await observeLocal(host,AbortSignal.abort(),{execute})).state,'unavailable');
  for(const err of ['ENOENT','EACCES','ABORT_ERR']) {
    assert.equal((await observeLocal(host,time,{execute:async()=>{throw Object.assign(Error(),{code:err});}})).state,'unavailable');
  }
  assert.equal((await observeLocal(host,time,{execute:async()=>({stdout:authenticated,stderr:'validation error'})})).state,'unavailable');
});

test('opt-in DoH accepts only an authenticated positive answer for the actual address question',async()=>{
  const cname={name:host+'.',type:5,data:'alias.example.'};
  const address={name:'alias.example.',type:1,data:'192.0.2.40'};
  const yes={Status:0,TC:false,CD:false,AD:true,Question:[{name:host+'.',type:1}],Answer:[cname,address]};
  const incorrect=[
    {...yes,Status:3},{...yes,AD:false},{...yes,CD:true},{...yes,TC:true},
    {...yes,Question:[]},{...yes,Question:[{name:'another.example.',type:1}]},{...yes,Question:[{name:host+'.',type:28}]},
    {...yes,Answer:[]},{...yes,Answer:[address]},{...yes,Answer:[cname,{...address,type:28}]},
    {...yes,Answer:[cname,{...address,name:'unrelated.example.'}]},{...yes,Answer:[{...cname,data:host+'.'},address]},
    {...yes,Answer:[cname,{...address,data:'no address'}]},
  ];
  const payloads=[
    ...[yes,...incorrect].map(json=>({text:JSON.stringify(json),type:'application/dns-json',status:200})),
    {text:JSON.stringify(yes),type:'text/html',status:200},
    {text:JSON.stringify(yes),type:'application/dns-json',status:503},
    {text:' '.repeat(65536)+JSON.stringify(yes),type:'application/dns-json',status:200},
  ];
  for (const [i,item] of payloads.entries()) {
    const request=async (url,options)=>{
      assert.equal(url.origin,'https://cloudflare-dns.com');
      assert.equal(url.pathname,'/dns-query');
      assert.deepEqual(Object.fromEntries(url.searchParams),{name:host+'.',type:'A',do:'1',cd:'0'});
      assert.equal(options.redirect,'error');
      assert.equal(options.credentials,'omit');
      assert.equal(options.headers.Accept,'application/dns-json');
      return new Response(item.text,{headers:{'Content-Type':item.type},status:item.status});
    };
    const facts=await observeDnssec(host,time,{resolver:'cloudflare',request});
    assert.deepEqual(facts,i===0?{state:'validated',rrType:'A',validator:'cloudflare-doh'}:{state:'unavailable',rrType:'A'});
    assert.equal(getRow(facts).status,i===0?'pass':'unknown');
    if (i===0) assert.match(getRow(facts).evidence,/Cloudflare/);
  }
  const never=()=>{assert.fail('unconfigured upstream');};
  const facts=await observeDnssec(host,time,{resolver:'local',request:never,execute:async()=>({stdout:authenticated,stderr:''})});
  assert.deepEqual(facts,{state:'validated',rrType:'A'});
});
