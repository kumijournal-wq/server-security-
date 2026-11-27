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
  assert.equal((await observeDnssec(host,time,{execute})).state,'validated');
  for (const input of ['x','-example.com','evil.example @resolver','server.local\n','127.0.0.1',{}]) {
    assert.equal((await observeDnssec(input,time,{execute})).state,'unavailable');
  }
  assert.equal(calls,1);
  assert.equal((await observeDnssec(host,AbortSignal.abort(),{execute})).state,'unavailable');
  for(const err of ['ENOENT','EACCES','ABORT_ERR']) {
    assert.equal((await observeDnssec(host,time,{execute:async()=>{throw Object.assign(Error(),{code:err});}})).state,'unavailable');
  }
  assert.equal((await observeDnssec(host,time,{execute:async()=>({stdout:authenticated,stderr:'validation error'})})).state,'unavailable');
});
