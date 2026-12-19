import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import baseline from '../security/asvs-baseline.json' with {type:'json'};
import { diffAsvs, fetchAsvsIndex } from '../security/asvs.mjs';

const asvs = {
  version:'5.0.0',publishedAt:'2025-05-30T09:35:31.000Z',
  url:'https://github.com/OWASP/ASVS/releases/tag/v5.0.0_release',
};
const ids = Object.keys(baseline.requirements);
const digest = text => createHash('sha256').update(text).digest('hex');
const fixture = () => ids.map(id => ({
  chapter_id:id.split('.')[0],section_id:id.slice(0,id.lastIndexOf('.')),req_id:id,
  req_description:'  An invented   check\n\tfor '+id+'  ',L:'2',
}));
const parse = rows => fetchAsvsIndex({asvs,fetchImpl:async()=>Response.json({requirements:rows})});

test('the ASVS 5.0.0 baseline contains only version, requirement numbers and text fingerprints', () => {
  assert.deepEqual(Object.keys(baseline),['version','requirements']);
  assert.equal(baseline.version,asvs.version);
  assert.equal(ids.length,345);
  assert.equal(new Set(ids.map(id=>id.split('.')[0])).size,17);
  assert.deepEqual(diffAsvs(baseline),{added:[],changed:[],removed:[]});
});

test('new, revised and removed requirements remain separate and visible until the baseline is reviewed', () => {
  const items = {...baseline.requirements};
  delete items['V1.1.1'];
  items['V1.1.2'] = digest('Updated test condition');
  items['V18.1.1'] = digest('New test condition');
  const index = {version:'5.1.0',requirements:items};
  for (let i=0;i<2;i++) {
    assert.deepEqual(diffAsvs(index),{added:['V18.1.1'],changed:['V1.1.2'],removed:['V1.1.1']});
  }
  assert.deepEqual(diffAsvs(baseline),{added:[],changed:[],removed:[]});
});

test('invalid, truncated and substantially renumbered data cannot create a mass change', () => {
  const requirements = baseline.requirements;
  for (const candidate of [null,{version:'4.0.3',requirements},{version:'5.0.0-beta',requirements},
    {...baseline,requirements:{}},{...baseline,requirements:[]},
    {...baseline,requirements:{...requirements,'V1.1.1':'invalid'}},
    {...baseline,requirements:{...requirements,'bad-id':digest('bad id')}},
    {...baseline,requirements:Object.fromEntries(ids.map(id=>[id,digest(id)]))}]) {
    assert.throws(()=>diffAsvs(candidate),/ASVS/);
  }
});

test('only the English release-tag JSON is requested, external text and extra fields do not survive', async () => {
  const rows=fixture();
  rows[0].extra='not returned';
  const actual=await fetchAsvsIndex({asvs,fetchImpl:async (url,options)=>{
    assert.equal(url,'https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0_release/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.flat.json');
    assert.equal(options.redirect,'error');
    assert.equal(options.credentials,'omit');
    assert.ok(options.signal instanceof AbortSignal);
    return new Response(JSON.stringify({requirements:rows}),{headers:{'content-type':'text/plain; charset=utf-8'}});
  }});
  assert.equal(actual.version,'5.0.0');
  assert.equal(Object.keys(actual.requirements).length,345);
  assert.equal(actual.requirements['V1.1.1'],digest('An invented check for V1.1.1'));
  assert.doesNotMatch(JSON.stringify(actual),/invented|not returned/);
  rows[0].req_description='An invented check for V1.1.1';
  assert.deepEqual(await parse(rows),actual);
});

test('the metadata must identify the same formal release and a plausible UTC publication date before fetching', async () => {
  let calls=0;
  const fetchImpl=async()=>{calls++;throw Error('unexpected network access');};
  for (const changes of [
    {url:'https://example.com/releases/tag/v5.0.0_release'},
    {url:asvs.url+'/../../master'},{url:asvs.url+'?x=1'},{url:asvs.url+'-preview'},
    {url:asvs.url.replace('v5.0.0_release','latest')},{version:'5.0.1'},
    {publishedAt:'2100-01-01T00:00:00Z'},{publishedAt:'2025-02-31T00:00:00Z'},
    {publishedAt:'2024-01-01T00:00:00Z'},{publishedAt:null},{version:null},
  ]) await assert.rejects(fetchAsvsIndex({asvs:{...asvs,...changes},fetchImpl}),/正式版/);
  assert.equal(calls,0);
});

test('network and decoding failures stay errors instead of appearing as deletions', async () => {
  for (const body of [
    new Response('missing',{status:404}),Response.redirect('https://example.com/'),
    new Response('{}',{headers:{'content-type':'text/html'}}),
    new Response('{}',{headers:{'content-length':'9999999'}}),
    new Response('x'.repeat(512*1024+1)),
    new Response(Uint8Array.of(0xff),{headers:{'content-type':'application/json'}}),
    new Response('not JSON'),Response.json({requirements:[]}),
  ]) await assert.rejects(fetchAsvsIndex({asvs,fetchImpl:async()=>body}));
  await assert.rejects(fetchAsvsIndex({asvs,fetchImpl:async()=>{throw Error('network failure');}}));
});

test('bad rows, repeated IDs and truncated lists are rejected as a whole', async () => {
  await assert.rejects(parse(fixture().slice(0,100)),/件数/);
  for (const input of [
    {req_id:'V1.1.2'},{chapter_id:'V2'},{section_id:'V1.3'},{req_id:'V01.1.1'},
    {req_description:'   '},{req_description:null},{req_description:'a\u0000b'},
    {req_description:'z'.repeat(4097)},
  ]) {
    const rows=fixture();
    Object.assign(rows[0],input);
    await assert.rejects(parse(rows),/ASVS/);
  }
});
