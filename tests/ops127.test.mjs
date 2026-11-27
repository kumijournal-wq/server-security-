import assert from 'node:assert/strict';
import test from 'node:test';
import {observeDns,summarizeOpsHeaders} from '../collector/dns127.mjs';
import rules from '../rules/ops127.js';

const host = 'www.unit.invalid';
const parent = 'private-provider.invalid';
const mail = 'team@private.invalid';
const nd = code => Promise.reject(Object.assign(Error('DNS'),{code}));
const signal = () => new AbortController().signal;
function resolver({spf=[],dmarc=[],caa=[],mx=[],sts=[],rpt=[]}={}) {
  const calls = [];
  const zone = {[host+'.']:spf,['_dmarc.'+host+'.']:dmarc,['_mta-sts.'+host+'.']:sts,['_smtp._tls.'+host+'.']:rpt};
  function answer(type,name,value) {
    calls.push([type,name]);
    return typeof value === 'string' ? nd(value) : Promise.resolve(value);
  }
  return {calls,cancel(){},resolveTxt(name){return answer('txt',name,zone[name]);},resolveCaa(name){return answer('caa',name,caa);},resolveMx(name){return answer('mx',name,mx);}};
}
const find = (state,n) => rules.ops127(state).find(c=>c.number===n);

test('the 35 numbered release, mail and HTTP items return automatic results and independent remedies',()=>{
  const all=rules.ops127({});
  assert.deepEqual(all.map(c=>c.number).sort((a,b)=>a-b),[24,25,26,27,28,33,61,62,63,64,65,66,67,68,69,70,71,72,76,77,78,91,92,93,94,110,111,112,113,114,115,116,122,124,126]);
  assert.equal(new Set(all.map(c=>c.advice)).size,35);
  assert.ok(all.every(c=>c.source==='auto' && !('question' in c)));
  for (const n of [25,68,71,72,76,77,110,111,112,113,114,115,116,126]) assert.equal(find({},n).status,'unknown');
});

test('observe six exact queries with a shared budget, join TXT chunks and return only summaries',async()=>{
  const fake=resolver({spf:[['v=spf1 include:',parent,' -all']],dmarc:[['V = DMARC1 ; P=reject;t=y; rua=mailto:',mail]],sts:[['v=STSv1; id=Nov2026']],rpt:[['v=TLSRPTv1; rua=https://'+parent+'/reports']],mx:[{priority:10,exchange:parent}],caa:[{critical:0,issue:parent}]});
  const dns=await observeDns(host,signal(),{resolver:fake});
  assert.equal(fake.calls.length,6);
  assert.ok(fake.calls.every(([,n])=>n===host+'.'||n.endsWith('.'+host+'.')));
  const serialized=JSON.stringify(dns);
  for (const needle of [parent,mail,'mailto:', 'Nov2026', 'v=']) assert.ok(!serialized.includes(needle));
  assert.deepEqual(dns.spf,{state:'ok',count:1,syntax:'complex',ending:'hardfail',dnsTerms:1});
  assert.equal(find({dns},63).status,'pass');
  assert.equal(find({dns},64).status,'warn'); // testing mode
  for (const n of [61,62,65,66,93,94]) assert.equal(find({dns},n).status,'pass');
  assert.equal(find({dns},92).status,'unknown'); // no recursive include evaluation
});

test('negative DNS answers and inaccessible resolvers remain distinct; inherited policies stay unconfirmed',async()=>{
  const a=await observeDns(host,signal(),{resolver:resolver({spf:'ENODATA',dmarc:'ENOTFOUND',caa:'ENODATA',sts:'ESERVFAIL',rpt:'ETIMEOUT'})});
  assert.equal(find({dns:a},61).status,'warn');
  for (const n of [63,66,93,94]) assert.equal(find({dns:a},n).status,'unknown');
  const b=await observeDns(host,signal(),{resolver:resolver({spf:'ETIMEOUT',sts:'ENODATA',rpt:'ENOTFOUND'})});
  assert.equal(find({dns:b},61).status,'unknown');
  for (const n of [93,94]) assert.equal(find({dns:b},n).status,'warn');
});

test('duplicate, catch-all and delegated SPF records produce distinct results',async()=>{
  for (const [spf,registration,ending] of [
    [[['v=spf1 -all'],['v=spf1 ~all']],'fail','unknown'],
    [[['v=spf1 all -all']],'pass','fail'],
    [[['v=spf1 redirect='+parent]],'pass','unknown'],
  ]) {
    const dns=await observeDns(host,signal(),{resolver:resolver({spf})});
    assert.equal(find({dns},61).status,registration);
    assert.equal(find({dns},62).status,ending);
  }
});

test('DMARC defaults and malformed declarations, recipient opt-out, invalid reporting URI',async()=>{
  const a=await observeDns(host,signal(),{resolver:resolver({dmarc:[['v=DMARC1; rua=mailto:'+mail]],rpt:[['v=TLSRPTv1; rua=relative/path']],caa:[{issuewild:parent}]})});
  assert.equal(find({dns:a},63).status,'pass');
  assert.equal(find({dns:a},64).status,'warn');
  assert.equal(find({dns:a},94).status,'warn');
  assert.equal(find({dns:a},66).status,'warn');
  const b=await observeDns(host,signal(),{resolver:resolver({dmarc:[['v=DMARC1; p=none; p=reject']],mx:[{priority:0,exchange:'.'}]})});
  assert.equal(find({dns:b},63).status,'warn');
  assert.equal(find({dns:b},64).status,'unknown');
  for (const n of [93,94]) assert.equal(find({dns:b},n).status,'na');
});

test('aborting outstanding DNS requests keeps completed summaries',async()=>{
  const ac = new AbortController();
  const fake=resolver({spf:[['v=spf1 -all']]});
  let cancels=0;
  fake.resolveCaa=()=>new Promise(()=>{});
  fake.cancel=()=>{cancels++;};
  setImmediate(()=>ac.abort());
  const dns=await observeDns(host,ac.signal,{resolver:fake});
  assert.equal(cancels,1);
  assert.equal(dns.spf.ending,'hardfail');
  assert.deepEqual(dns.caa,{state:'unavailable'});
});

test('application, markup and root response findings require actual facts and never expose version strings',()=>{
  const opsHeaders=summarizeOpsHeaders({server:['WebFoo/8.4.1'],'x-powered-by':['Private Product']});
  assert.deepEqual(opsHeaders,{versionShown:true,mapHeader:false,allowReadOnly:false,allowDeclared:false,allowExtended:false});
  assert.equal(find({opsHeaders},24).status,'warn');
  assert.equal(find({opsHeaders:summarizeOpsHeaders({})},24).status,'pass');
  assert.equal(find({html:{parsed:false,generatorMeta:false}},27).status,'unknown');
  assert.equal(find({html:{parsed:true,generatorMeta:true}},27).status,'warn');
  assert.equal(find({url:'https://www.unit.invalid/',statusCode:200},33).status,'pass');
  assert.equal(find({url:'https://www.unit.invalid/page',statusCode:200},33).status,'unknown');
});

test('SPF validity can be proven for fixed policies; duplicate or malformed statements can fail without recursion',async()=>{
  for(const [records,expected] of [
    [['v=spf1 -all'],'pass'],[['v=spf1 ip4:192.0.2.1/24 ip6:2001:db8::/32 -all'],'pass'],
    [['v=spf1 ip4:192.0.2.3/96 -all'],'fail'],[['v=spf1 unknownthing -all'],'fail'],
    [['v=spf1 -all','v=spf1 ~all'],'fail'],[['v=spf1 redirect='+parent],'unknown'],
    [['v=spf1 future-modifier=on -all'],'unknown'],[['v=spf1 '+Array(11).fill('mx').join(' ')+' -all'],'warn']
  ]) {
    const dns=await observeDns(host,signal(),{resolver:resolver({spf:records.map(s=>[s])})});
    assert.equal(find({dns},92).status,expected);
  }
});
test('normal published page metadata may support warnings, without fetching external files or testing unusual methods',()=>{
  const headers=summarizeOpsHeaders({allow:['GET, HEAD, TRACE'],sourcemap:['https://private.invalid/path'],server:['n/1']});
  const candidate={opsHeaders:headers,html:{inlineConsoleLog:true},isHomepage:true,statusCode:200};
  const snapshot={pages:[candidate],url:'https://www.unit.invalid/about'};
  for(const n of [26,28,122,124]) assert.equal(find(snapshot,n).status,'warn');
  assert.equal(find(snapshot,33).status,'pass');
  assert.equal(find({html:{parsed:true,linkedScriptCount:0,inlineConsoleLog:false}},28).status,'pass');
  assert.doesNotMatch(JSON.stringify(headers),/private|path|TRACE|n\/1/);
  assert.equal(find({pages:[{opsHeaders:summarizeOpsHeaders({allow:['GET, HEAD']})}]},124).status,'unknown');
});

test('error checks accept observed manifest and stylesheet statuses without inferring error body content',()=>{
  const headers={'content-security-policy':"default-src 'self'",'x-content-type-options':'nosniff'};
  const errorHeaders={csp:false,html:true,nosniff:true,hsts:false,debugHeader:false,versionShown:false};
  for (const key of ['manifest','stylesheetResponse']) {
    const snapshot={headers,[key]:{status:404,state:'observed',errorHeaders}};
    for (const [num,status] of [[76,'pass'],[77,'unknown'],[78,'warn'],[122,'unknown']]) assert.equal(find(snapshot,num).status,status,'No.'+num);
    const debug={...snapshot,[key]:{status:503,state:'observed',errorHeaders:{...errorHeaders,debugHeader:true}}};
    for (const [num,status] of [[76,'unknown'],[77,'warn'],[78,'warn'],[122,'warn']]) assert.equal(find(debug,num).status,status,'No.'+num);
    const ok={headers,[key]:{state:'observed',status:200,errorHeaders:{...errorHeaders,debugHeader:true,versionShown:true}}};
    for (const n of [76,77,78,122]) assert.equal(find(ok,n).status,'unknown');
  }
});
