import assert from 'node:assert/strict';
import {mkdtemp,readFile,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import test from 'node:test';
import {runInNewContext} from 'node:vm';
import {builtIn,covered,currentCatalog,validateRecommendations,catalogSummary,readCatalog,observeCatalog,chooseHeaders} from '../security/catalog.mjs';
import {createMaintenance,renderLedger} from '../security/ledger.mjs';
import {evaluate127,withHardening} from '../scripts/engine.mjs';

const read=async path=>JSON.parse(await readFile(new URL('../'+path,import.meta.url),'utf8'));
const fixture=await read('fixtures/sample.json');
const maintenance=await read('workflows/security-maintenance.json');
const diagnostic=await read('workflows/site-check.json');
const run=(node,input)=>JSON.parse(JSON.stringify(runInNewContext('(function(){\n'+node.parameters.jsCode+'\n})()',{
  $input:{first:()=>({json:structuredClone(input)})}
},{timeout:2000})[0].json));
const code=flow=>flow.nodes.filter(n=>n.type==='n8n-nodes-base.code');
const previous=[...covered,...builtIn];

test('the offline sample stays pinned while live checks distinguish absent, invalid and missing observations',()=>{
  const saved=currentCatalog();
  assert.equal(catalogSummary(saved).total,129);
  assert.equal(evaluate127(fixture).checks.length,127);
  const diagnose=headers=>evaluate127({...fixture,extensions:observeCatalog(saved,headers)});
  assert.deepEqual(diagnose({}).checks.slice(127).map(r=>r.status),['na','na']);
  assert.deepEqual(diagnose(null).checks.slice(127).map(r=>r.status),['unknown','unknown']);
  assert.deepEqual(diagnose({'clear-site-data':['"cookies"'],'x-dns-prefetch-control':['OFF']}).checks.slice(127).map(r=>r.status),['warn','pass']);
  const report=diagnose({'clear-site-data':['"*"'],'x-dns-prefetch-control':['off','on']});
  const {hardening}=withHardening(report);
  assert.equal(hardening.files.length,0);
  assert.match(hardening.actions.find(row=>row.id===128).rollback,/消去済み/);
  assert.doesNotMatch(hardening.actions.find(row=>row.id===129).rollback,/消去済み/);
  report.checks.reverse();
  assert.deepEqual(withHardening(report).hardening,hardening);
});

test('new recommendation flows through both n8n workflows and survives a restart, reordering and outage',async t=>{
  const directory=await mkdtemp(join(tmpdir(),'catalog-'));
  t.after(()=>rm(directory,{recursive:true,force:true}));
  const file=join(directory,'security-updates.json');
  let now=Date.parse('2026-12-19T01:15:00Z'), recommended=previous;
  const options={directory,currentVersion:'2.50.16',now:()=>now,collect:async({currentVersion})=>({
    currentVersion,checkedAt:new Date(now).toISOString(),recommended,advisories:[],
    requirements:recommended?{version:'5.0.1',count:346,added:['17.9.1'],changed:[],removed:[]}:null,
    errors:recommended?[]:['outage']
  })};
  let ledger=await createMaintenance(options);
  const cycle=async()=>{
    now+=3600000;
    const input=await ledger.begin();
    const result=run(code(maintenance)[0],input);
    const changed=structuredClone(result);
    changed.review.catalog?.names.push('x-visitor');
    if(recommended) assert.equal(await ledger.commit(changed),null);
    assert.ok((await ledger.commit(result)).ok);
    assert.equal(await ledger.commit(result),null);
    return readCatalog(file);
  };
  const initial=await cycle();
  assert.deepEqual(initial.names,builtIn);
  recommended=['x-demo',...previous];
  const added=await cycle();
  assert.equal(catalogSummary(added).total,130);
  assert.notEqual(catalogSummary(initial).version,catalogSummary(added).version);
  assert.deepEqual(ledger.read().history[0].added,['x-demo']);
  const extensions=observeCatalog(added,{'x-demo':['private-value'],'cookie':['private-value']});
  assert.doesNotMatch(JSON.stringify(extensions),/private-value|cookie/);
  const snapshot={...fixture,extensions};
  const [,grade,plan]=code(diagnostic);
  const result=run(plan,run(grade,{ok:true,snapshot}));
  assert.deepEqual(result,JSON.parse(JSON.stringify(withHardening(evaluate127(snapshot)))));
  const row=result.report.checks[129];
  assert.equal(row.id,'oshp:x-demo');
  assert.equal(row.number,130);
  assert.equal(row.status,'unknown');
  assert.match(row.evidence,/宣言があります/);
  assert.match(row.advice,/x-demo/);
  assert.deepEqual(result.hardening.files,[]);
  ledger=await createMaintenance(options);
  recommended=[...previous,'x-demo'].reverse();
  const reordered=await cycle();
  assert.deepEqual(reordered.names,added.names);
  recommended=null;
  assert.deepEqual(await cycle(),reordered);
  assert.equal(ledger.read().summary.state,'partial');
  assert.match(renderLedger(ledger.read()),/17\.9\.1/);
  recommended=previous;
  assert.deepEqual((await cycle()).names,added.names);
  assert.deepEqual(ledger.read().latest.review.catalog.removed,['x-demo']);
  recommended=[...previous,...Array.from({length:9},(_,i)=>'x-hold-'+i)];
  assert.deepEqual((await cycle()).names,added.names);
  assert.equal(ledger.read().latest.review.catalog.hold,true);
  assert.match(renderLedger(ledger.read()),/追加保留/);
});

test('rejected catalogs and unexpected changes never insert code or duplicate the baseline',()=>{
  for(const name of ['a\nb','set-cookie','authorization','constructor','x-<svg>','a'.repeat(65),'cache-control']){
    assert.throws(()=>validateRecommendations([...previous,name]));
    assert.deepEqual(currentCatalog({names:[...builtIn,name]}).names,builtIn);
  }
  assert.throws(()=>validateRecommendations(['x-fake']));
  const result=chooseHeaders({active:builtIn,covered,recommended:['x-demo']});
  assert.ok(result.hold);
  assert.deepEqual(result.names,builtIn);
});
