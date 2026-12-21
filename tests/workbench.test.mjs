import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,realpathSync} from 'node:fs';
import {createRequire} from 'node:module';
import {fileURLToPath} from 'node:url';
import {score127} from '../rules/score127.js';
import archive from '../public/local-zip.js';
import workbench from '../public/workbench.js';
import {withHardening} from '../scripts/engine.mjs';

const read = path => readFileSync(new URL('../public/'+path,import.meta.url),'utf8');
const sample = JSON.parse(read('sample.json')).report;
const score = checks => score127({checks}).score;
function baseline() {
  const report = score127({...sample,checks:sample.checks.map(c =>
    [1,3,17,40,48,55].includes(c.number) ? {...c,status:'fail'} : c)});
  report.hardening = withHardening(report).hardening;
  return report;
}
const original = '<!doctype html><html lang="ja"><head><title>資料</title></head><body>'+
  '<script>window.untrustedRan=true</script><a href="/" target="_blank">お知らせ</a></body></html>';
const tick = ()=>new Promise(resolve=>setImmediate(resolve));
const input = (name,source)=>new File([source],name);

// Only depend on the already installed n8n DOM environment.
function getDOM() {
  const local=createRequire(import.meta.url);
  try { return local('jsdom').JSDOM; } catch {}
  for(const path of [process.env.SITE_CHECK_N8N_BIN,fileURLToPath(new URL('../../../n8n/node_modules/n8n/bin/n8n',import.meta.url))].filter(Boolean)){
    try {
      const cli=createRequire(realpathSync(path));
      return createRequire(cli.resolve('n8n-nodes-base'))('jsdom').JSDOM;
    } catch {}
  }
}
const JSDOM=getDOM();
const settings={skip:JSDOM?false:'Set SITE_CHECK_N8N_BIN to test the workbench with the n8n DOM dependency.'};

function setup(t,report=baseline(),demo=false) {
  const {window:w}=new JSDOM('<!doctype html><body></body>',{runScripts:'outside-only',url:'https://diagnosis.example/'});
  t.after(()=>w.close());
  const d=w.document, $=s=>d.querySelector(s), all=s=>[...d.querySelectorAll(s)];
  const events=[], downloads=[], jumps=[], blobs=new Map();
  w.addEventListener('error',event=>events.push(event.message));
  const forbidden=()=>{events.push('unexpected request'); throw Error('unexpected request');};
  Object.assign(w,{TextEncoder,TextDecoder,Blob,fetch:forbidden,XMLHttpRequest:forbidden,WebSocket:forbidden});
  w.navigator.sendBeacon=forbidden;
  w.URL.createObjectURL=blob=>{
    const href='blob:local-'+blobs.size;
    blobs.set(href,blob);
    return href;
  };
  w.URL.revokeObjectURL=href=>blobs.delete(href);
  w.HTMLAnchorElement.prototype.click=function(){downloads.push({name:this.download,blob:blobs.get(this.href)});};
  for(const script of ['local-zip.js','repair.js','workbench.js'])w.eval(read(script));
  const dom=(tag,cls,text)=>{
    const node=d.createElement(tag);
    if(cls)node.className=cls;
    if(text!==undefined)node.textContent=text;
    return node;
  };
  const widget=w.SiteWorkbench.build({report,demo,dom,scoredValue:score,openCheck:row=>jumps.push(row.number)});
  d.body.append(widget);
  $('.repair-editor').open=true;
  async function choose(...files){
    const field=$('input[type=file]');
    Object.defineProperty(field,'files',{configurable:true,value:files});
    field.dispatchEvent(new w.Event('change',{bubbles:true}));
    await tick();
  }
  const checkPrivacy=()=>{
    assert.deepEqual(events,[]);
    assert.equal(w.localStorage.length,0);
    assert.equal(w.sessionStorage.length,0);
    assert.equal(w.untrustedRan,undefined);
    assert.equal($('script,iframe,object,img,form,link,meta,a'),null);
  };
  return {$,all,choose,events,downloads,jumps,checkPrivacy};
}

// The production archive reader deliberately ignores review notes. Check the
// stored ZIP's local entries independently to verify the full download.
async function unpack({blob}){
  assert.equal(blob.type,'application/zip');
  const data=Buffer.from(await blob.arrayBuffer());
  const result=new Map();
  let pos=0;
  while(data.readUInt32LE(pos)===0x04034b50){
    assert.equal(data.readUInt16LE(pos+8),0);
    const length=data.readUInt32LE(pos+18), nameSize=data.readUInt16LE(pos+26);
    const start=pos+30+nameSize+data.readUInt16LE(pos+28);
    const name=data.toString('utf8',pos+30,pos+30+nameSize);
    assert.ok(!result.has(name));
    result.set(name,data.toString('utf8',start,start+length));
    pos=start+length;
  }
  assert.equal(data.readUInt32LE(pos),0x02014b50);
  assert.equal(data.readUInt16LE(data.length-12),result.size);
  return result;
}

test('the A projection uses the existing scoring rules and leaves the actual grade and evidence untouched',()=>{
  const report=baseline(), snapshot=structuredClone(report);
  const {goal,choices,estimate}=workbench.targetPlan(report,score);
  assert.ok(report.score<90 && estimate>=90 && goal.size>0);
  const projected=count=>score(report.checks.map(c=>choices.slice(0,count).includes(c)?{...c,status:'pass'}:c));
  assert.equal(projected(goal.size),estimate);
  assert.ok(projected(goal.size-1)<90);
  assert.deepEqual([...goal],choices.slice(0,goal.size).map(c=>c.number));
  assert.ok(choices.every(c=>['warn','fail'].includes(c.status)));
  assert.deepEqual(report,snapshot);
  assert.equal(workbench.targetPlan(sample,score).goal.size,0);
  assert.equal(workbench.targetPlan({...report,pageFailure:{code:'TIMEOUT'}},score),null);
  assert.equal(workbench.targetPlan({...report,score:null},score),null);
});

test('local edits require opt-in, HTML stays inert, and the ZIP contains only selected changes plus review notes',settings,async t=>{
  const report=baseline(), snapshot=structuredClone(report);
  const {$,all,choose,downloads,jumps,checkPrivacy}=setup(t,report);
  const plan=workbench.targetPlan(report,score);
  assert.ok($('.goal-result').textContent.includes('あと '+(90-report.score)+' 点'));
  assert.ok($('.grade-path').textContent.includes('試算は '+plan.estimate+' 点'));
  assert.equal(all('.goal-list .change-row').length,plan.goal.size);
  $('.goal-list .change-row').click();
  assert.deepEqual(jumps,[[...plan.goal][0]]);
  const file=input('index.html',original);
  await choose(file,input('未選択.html','<head></head><p>PRIVATE</p>'));
  assert.equal(all('.repair-source').length,2);
  assert.match($('.edit-diff .gain').textContent,/<meta charset="utf-8">/);
  assert.ok(all('.edit-choice input').every(box=>!box.checked));
  const save=$('.repair-output button');
  assert.equal(save.disabled,true);
  save.click();
  assert.equal(downloads.length,0);
  const box=all('.edit-choice').find(label=>label.textContent.includes('No.48')).querySelector('input');
  box.click();
  assert.equal(save.disabled,false);
  box.click();
  assert.equal(save.disabled,true);
  box.click();
  save.click();
  assert.equal(downloads.length,1);
  assert.equal(downloads[0].name,'site-signal-revisions.zip');
  const files=await unpack(downloads[0]);
  assert.deepEqual([...files.keys()],['index.html','SITE-SIGNAL-REVIEW.txt']);
  assert.equal(files.get('index.html'),original.replace('target="_blank"','target="_blank" rel="noopener"'));
  assert.doesNotMatch(files.get('index.html'),/<meta charset/);
  const note=files.get('SITE-SIGNAL-REVIEW.txt');
  assert.match(note,/項目 48/);
  assert.doesNotMatch(note,/PRIVATE|未選択|項目 55|untrustedRan/);
  const action=report.hardening.actions.find(row=>row.id===48);
  assert.ok(note.includes(action.verify) && note.includes(action.rollback));
  assert.equal(await file.text(),original);
  assert.deepEqual(report,snapshot);
  assert.match($('.repair-status').textContent,/未反映/);
  checkPrivacy();
  $('.repair-controls button').click();
  assert.equal($('.repair-output').childElementCount,0);
  assert.equal($('.repair-status').textContent,'');
  assert.equal($('.repair-controls button').hidden,true);
  assert.equal($('input[type=file]').value,'');
  checkPrivacy();
});

test('ZIP input keeps reviewed subpaths, and invalid replacements discard the previous export',settings,async t=>{
  const {$,choose,downloads,checkPrivacy}=setup(t);
  const fixture=archive.write([
    {name:'pages/お知らせ.html',bytes:Buffer.from(original)},
    {name:'unrelated.txt',bytes:Buffer.from('PRIVATE')}
  ]);
  await choose(input('site.zip',fixture));
  assert.equal($('.repair-source h5').textContent,'pages/お知らせ.html');
  $('.edit-choice input').click();
  $('.repair-output button').click();
  const files=await unpack(downloads[0]);
  assert.deepEqual([...files.keys()],['pages/お知らせ.html','SITE-SIGNAL-REVIEW.txt']);
  assert.ok(files.get('pages/お知らせ.html').includes('<meta charset="utf-8">'));
  await choose(input('wrong.php',original));
  assert.equal($('.repair-output').childElementCount,0);
  assert.match($('.repair-status').textContent,/UTF-8/);
  await choose(input('invalid.zip','not a zip'));
  assert.match($('.repair-status').textContent,/ZIP/);
  assert.equal($('.repair-output button'),null);
  checkPrivacy();
});

test('every change can be reviewed before exporting a group with over ten edits',settings,async t=>{
  const {$,all,choose,checkPrivacy}=setup(t);
  const many=Array.from({length:13},(_,i)=>'<a href="/'+i+'" target="_blank">click</a>').join('');
  await choose(input('links.html',original.replace('</body>',many+'</body>')));
  const more=$('.edit-diff button');
  assert.match(more.textContent,/10 \/ 14/);
  more.click();
  assert.equal($('.edit-diff button'),null);
  assert.equal(all('.edit-diff pre.gain').length,15);
  assert.ok(all('.edit-choice input').every(box=>!box.checked));
  checkPrivacy();
});

test('slow reads cannot repopulate cleared controls or overwrite newer selections',settings,async t=>{
  const {$,choose,downloads,checkPrivacy}=setup(t);
  let resolve;
  const slow={name:'slow.html',size:16,arrayBuffer:()=>new Promise(done=>{resolve=done;})};
  await choose(slow);
  await choose(input('replacement.html',original));
  assert.equal($('.repair-source h5').textContent,'replacement.html');
  $('.repair-controls button').click();
  resolve(new TextEncoder().encode(original).buffer);
  await tick();
  assert.equal($('.repair-output').childElementCount,0);
  assert.equal($('.repair-status').textContent,'');
  assert.equal(downloads.length,0);
  checkPrivacy();
});

test('demo uses built-in content only, and a failed page cannot display an A estimate',settings,async t=>{
  const {$,downloads,checkPrivacy}=setup(t,sample,true);
  assert.equal($('input[type=file]'),null);
  assert.equal($('.goal-list'),null);
  assert.match($('.goal-result').textContent,/A評価/);
  $('.repair-controls button').click();
  await tick();
  $('.edit-choice input').click();
  $('.repair-output button').click();
  assert.equal(downloads[0].name,'site-signal-sample-revisions.zip');
  assert.ok((await unpack(downloads[0])).has('index.html'));
  checkPrivacy();
  const failed=setup(t,{...sample,pageFailure:{code:'TIMEOUT'},score:null});
  assert.equal(failed.$('.goal-result'),null);
  assert.equal(failed.$('.goal-list'),null);
  assert.match(failed.$('.grade-path').textContent,/算出できません/);
});
