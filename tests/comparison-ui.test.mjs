import {test} from 'node:test';
import assert from 'node:assert/strict';
import {webcrypto} from 'node:crypto';
import {readFileSync, realpathSync} from 'node:fs';
import {createRequire} from 'node:module';
import {fileURLToPath} from 'node:url';
import {setImmediate as tick} from 'node:timers/promises';
import {score127} from '../rules/score127.js';
import {buildHardeningPlan} from '../hardening/plan.js';

// Match the existing DOM tests and reuse the installed n8n dependency.
function getDOM() {
  const local = createRequire(import.meta.url);
  try { return local('jsdom').JSDOM; } catch {}
  for (const path of [process.env.SITE_CHECK_N8N_BIN, fileURLToPath(new URL('../../../n8n/node_modules/n8n/bin/n8n',import.meta.url))].filter(Boolean)) {
    try {
      const cli = createRequire(realpathSync(path));
      return createRequire(cli.resolve('n8n-nodes-base'))('jsdom').JSDOM;
    } catch {}
  }
}
const JSDOM=getDOM();
const options={skip:JSDOM ? false : 'Set SITE_CHECK_N8N_BIN to run with the installed n8n DOM dependency.'};
const read=name=>readFileSync(new URL('../public/'+name,import.meta.url),'utf8');
const sample=JSON.parse(read('sample.json'));
const site='https://client.example/home/';
const key='site-signal:comparison:v1';
function report(minute,changes={},url=site,patch={}) {
  const checks=sample.report.checks.map(c=>({...c,status:changes[c.number]??c.status}));
  const checkedAt=new Date(Date.UTC(2026,11,1,1,minute)).toISOString();
  return score127({...sample.report,requestedUrl:url,url,checks,checkedAt,...patch});
}

function browser(t,{offline=false,hash='',stored}={}) {
  const url=(offline?'file:///sample/index.html':'https://diagnostic.example/')+hash;
  const {window:w}=new JSDOM(read('index.html'),{url,runScripts:'outside-only'});
  t.after(()=>w.close());
  const d=w.document, $=s=>d.querySelector(s), all=s=>[...d.querySelectorAll(s)];
  const errors=[], submitted=[];
  let response,csv;
  w.addEventListener('error',e=>errors.push(e.error));
  w.HTMLElement.prototype.scrollIntoView=()=>{};
  w.HTMLCanvasElement.prototype.getContext=()=>null;
  w.URL.createObjectURL=blob=>{if(blob.type.startsWith('text/csv'))csv=blob;return 'blob:sample';};
  w.URL.revokeObjectURL=()=>{};
  w.Blob=Blob;
  w.TextEncoder=TextEncoder;
  Object.defineProperty(w.crypto,'subtle',{value:webcrypto.subtle});
  if (stored) w.localStorage.setItem(key,stored);
  w.fetch=async (path,init)=>{
    if (!offline && path==='/api/catalog') return Response.json({base:127,total:127,added:0,categories:13});
    if (!offline && path==='/api/sample') return Response.json(sample);
    if (!offline && path==='/api/check' && response) {
      submitted.push(JSON.parse(init.body));
      return Response.json({ok:true,engine:'n8n',report:response,hardening:buildHardeningPlan(response)});
    }
    errors.push(new Error('Unexpected request '+path));
    throw errors.at(-1);
  };
  if (offline) w.eval(read('sample-data.js'));
  w.eval(read('history.js'));
  w.eval(read('app.js'));
  async function settled() {
    const until=Date.now()+3000;
    do { await tick(); } while ($('#run').disabled && Date.now()<until);
    assert.deepEqual(errors,[]);
    assert.equal($('#run').disabled,false);
    assert.equal($('#results').hidden,false,$('#error').textContent);
    assert.equal(all('.radar-chart').length,1);
    assert.equal(all('#item-list .check').length,127);
    assert.doesNotMatch($('#report-body').textContent,/NaN|Infinity|undefined/);
  }
  async function submit(next,repeat=false) {
    response=next;
    const count=submitted.length;
    if (repeat) {
      const button=all('.agent-panel button').find(b=>b.textContent==='同じURLを再診断');
      assert.ok(button);
      button.click();
    } else {
      $('#target').value=next.requestedUrl;
      $('#run').click();
    }
    await settled();
    assert.equal(submitted.length,count+1);
    assert.deepEqual(submitted.at(-1),{url:next.requestedUrl});
  }
  return {w,$,all,submit,settled,submitted,csv:()=>csv.text(),saved:()=>w.localStorage.getItem(key)};
}

test('same-URL button overlays the actual baseline, lists gains and losses and opens existing report rows',options,async t=>{
  const {w,$,all,submit,csv}=browser(t);
  const old=report(1,{1:'fail',2:'fail',4:'warn',5:'fail',17:'fail',18:'warn'});
  const next=report(2,{9:'warn',18:'unknown'});
  await submit(old);
  assert.equal($('.radar-before'),null);
  const original=$('.radar-area').getAttribute('points');
  const oldField=Number($('.radar-axis').dataset.score);
  $('#target').value='https://different.example/';
  await submit(next,true);
  assert.equal($('#target').value,site);
  assert.equal(w.document.activeElement.id,'field-scores');
  assert.equal($('.radar-before polygon').getAttribute('points'),original);
  assert.notEqual($('.radar-area').getAttribute('points'),original);
  assert.equal(all('.radar-before circle').length,6);
  assert.equal($('.score-shift b').textContent,old.score+' → '+next.score+'点');
  assert.equal($('.comparison-counts .gain').textContent,'改善 5件');
  assert.equal($('.comparison-counts .loss').textContent,'悪化 1件');
  assert.match($('.comparison-counts').textContent,/再確認できず 1件/);
  assert.match($('.compare-note').textContent,/採点/);
  const axis=$('.radar-axis');
  assert.equal(axis.getAttribute('aria-pressed'),'true');
  assert.equal(axis.querySelector('.delta.gain').textContent,'+'+(Number(axis.dataset.score)-oldField));
  assert.match(axis.getAttribute('aria-label'),new RegExp('前回'+oldField+'点'));
  assert.match(all('.radar-axis')[2].querySelector('.delta.loss').textContent,/^−\d+$/);
  const changed=$('.radar-detail .change-row');
  assert.match(changed.textContent,/No\.1　.*要改善 → 良好/);
  changed.closest('details').open=true;
  changed.click();
  assert.equal(w.document.activeElement.closest('.check[open]').dataset.number,'1');
  $('.radar-show').click();
  assert.ok(all('.check[hidden]').length);
  const priority=$('.priority-link');
  priority.click();
  const row=w.document.activeElement.closest('.check[open]');
  assert.ok(row.textContent.includes(priority.textContent));
  assert.equal(all('.check[hidden]').length,0);
  assert.equal((await csv()).split('\r\n').filter(Boolean).length,128);
});

test('form history survives a reload, keeps different paths separate and can be cleared',options,async t=>{
  const first=browser(t);
  await first.submit(report(1,{1:'fail'}));
  const polygon=first.$('.radar-area').getAttribute('points');
  const saved=first.saved();
  assert.ok(saved && !saved.includes('client.example'));
  const {$,submit,saved:readBack}=browser(t,{stored:saved});
  await submit(report(2,{},site+'other'));
  assert.equal($('.radar-before'),null);
  await submit(report(3));
  assert.equal($('.radar-before polygon').getAttribute('points'),polygon);
  const latest=$('.radar-area').getAttribute('points');
  await submit(report(4));
  assert.equal($('.radar-before polygon').getAttribute('points'),latest);
  assert.equal($('.score-shift .neutral').textContent,'±0');
  $('.history-footer a').click();
  assert.ok($('#history-settings').open);
  $('#clear-history').click();
  assert.equal(readBack(),null);
  assert.equal($('#results').hidden,true);
  assert.equal($('#export-csv').hasAttribute('href'),false);
  assert.equal($('#target').value,'');
  assert.equal($('.radar-before'),null);
  await submit(report(5));
  assert.equal($('.radar-before'),null);
});

test('scope changes suppress the overlay, failed pages retain the last successful comparison',options,async t=>{
  const {$,submit,saved}=browser(t);
  await submit(report(1));
  const entry={scope:'entry',pagesObserved:1};
  await submit(report(2,{1:'fail'},site,entry));
  assert.equal($('.radar-before'),null);
  assert.match($('.history-footer').textContent,/条件|保留/);
  const previous=saved(), polygon=$('.radar-area').getAttribute('points');
  await submit(report(3,{},site,{...entry,pageFailure:{message:'取得中断'},pagesObserved:0}),true);
  assert.equal($('.radar-before'),null);
  assert.equal(saved(),previous);
  await submit(report(4,{},site,entry));
  assert.equal($('.radar-before polygon').getAttribute('points'),polygon);
  assert.equal($('.comparison-counts .gain').textContent,'改善 1件');
});

test('the comparison demo can be toggled offline and never replaces real stored results',options,async t=>{
  const initial=browser(t);
  await initial.submit(report(1,{17:'fail'},sample.report.url));
  const stored=initial.saved(), original=initial.$('.radar-area').getAttribute('points');
  for(const offline of [true,false]) {
    const {w,$,settled,submitted,saved,submit}=browser(t,{hash:'#sample-compare',offline,stored:offline?null:stored});
    await settled();
    assert.equal(w.document.activeElement.id,'field-scores');
    assert.match($('.compare-note').textContent,/架空|比較例/);
    assert.notEqual($('.radar-before polygon').getAttribute('points'),original);
    $('.history-footer button').click();
    assert.equal($('.radar-before'),null);
    $('.history-footer button').click();
    assert.ok($('.radar-before polygon'));
    assert.deepEqual(submitted,[]);
    if (!offline) {
      assert.equal(saved(),stored);
      await submit(report(2,{},sample.report.url));
      assert.equal($('.radar-before polygon').getAttribute('points'),original);
    }
  }
});
