import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync, realpathSync} from 'node:fs';
import {createRequire} from 'node:module';
import {fileURLToPath} from 'node:url';
import {score127} from '../rules/score127.js';

// Use the same installed DOM dependency as vuln-ui.test.mjs.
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
const JSDOM = getDOM();
const settings = {skip:JSDOM ? false : 'Set SITE_CHECK_N8N_BIN to use the installed n8n DOM dependency.'};
const read = name => readFileSync(new URL('../public/'+name,import.meta.url),'utf8');
const sample = JSON.parse(read('sample.json')).report;
const groups = [
  ['通信と証明書'],
  ['応答ヘッダー','HTTP応答・エラー処理','追加項目（OWASP）'],
  ['コンテンツ制御（CSP）','CORS'],
  ['HTMLの基本衛生','HTML・JavaScript・外部資産','巡回範囲・サプライチェーン'],
  ['Cookie・セッション','フォーム・パスワード入力','認証・アクセス制御'],
  ['公開ファイル・情報露出','DNS・メール']
];
const members = (report,index) => report.checks.filter(c=>groups[index].includes(c.category));
const scores = report => groups.map((_,i)=>String(score127({...report,checks:members(report,i)}).score ?? ''));

function browser(t, offline=false, hash="") {
  const url = offline ? 'file:///demo/index.html' : 'https://diagnosis.example/';
  const {window:w} = new JSDOM(read('index.html'),{runScripts:'outside-only',url:url+hash});
  t.after(()=>w.close());
  const d=w.document, $=s=>d.querySelector(s), all=s=>[...d.querySelectorAll(s)];
  const axes=()=>all('button.radar-axis');
  const visible=()=>all('#item-list .check:not([hidden])').map(e=>Number(e.dataset.number)).sort((a,b)=>a-b);
  const errors=[];
  let report=sample, csv;
  w.addEventListener('error',e=>errors.push(e.error));
  w.HTMLElement.prototype.scrollIntoView=()=>{};
  w.HTMLCanvasElement.prototype.getContext=()=>null;
  w.Blob=Blob;
  w.URL.createObjectURL=blob=>{if(blob.type.startsWith('text/csv'))csv=blob;return 'blob:fixture';};
  w.URL.revokeObjectURL=()=>{};
  w.fetch=async path=>{
    if(!offline && path==='/api/catalog')return Response.json({base:127,total:127,added:0,categories:13});
    if(!offline && path==='/api/check')return Response.json({ok:true,report,engine:'n8n'});
    errors.push(new Error('Unexpected request '+path));
    throw errors.at(-1);
  };
  if(offline)w.eval(read('sample-data.js'));
  w.eval(read('app.js'));
  async function render(next=sample){
    report=next;
    $('#target').value=next.url;
    $(offline?'#sample':'#run').click();
    await new Promise(resolve=>setImmediate(resolve));
    assert.deepEqual(errors,[]);
    assert.equal($('#results').hidden,false,$('#error').textContent);
    assert.equal(all('.check').length,next.checks.length);
    assert.doesNotMatch($('#report-body').innerHTML,/NaN|Infinity/);
  }
  function verify(){
    const expected=scores(report);
    assert.equal(all('.radar-chart').length,1);
    assert.ok($('.radar-chart svg'));
    assert.deepEqual(axes().map(el=>el.dataset.score),expected);
    const lowest=Math.min(...expected.filter(Boolean).map(Number));
    assert.equal(all('button.radar-axis[aria-pressed="true"]').length,1);
    assert.equal(axes()[expected.indexOf(String(lowest))].getAttribute('aria-pressed'),'true');
    assert.equal(all('polygon.radar-area').length,expected.every(Boolean)?1:0);
  }
  function activate(button){
    assert.equal(button.type,'button');
    button.focus();
    assert.equal(d.activeElement,button);
    // jsdom does not synthesize the native keyboard click on Enter.
    button.dispatchEvent(new w.MouseEvent('click',{bubbles:true,detail:0}));
    assert.deepEqual(errors,[]);
  }
  return {w,$,all,render,verify,axes,visible,activate,csv:()=>csv.text()};
}

test('the shared sample link opens directly at the chart, without an external target',settings,async t=>{
  const {w,verify}=browser(t,true,'#sample-radar');
  await new Promise(resolve=>setImmediate(resolve));
  verify();
  assert.equal(w.document.activeElement.id,'field-scores');
});

test('offline sample uses rule weights, keyboard controls and a single chart on rerender',settings,async t=>{
  const {w,$,all,render,verify,axes,activate,visible,csv}=browser(t,true);
  await render();
  verify();
  const [category,range]=all('#item-list select'), search=$('#item-list input[type=search]');
  range.value='review21';
  range.dispatchEvent(new w.Event('change'));
  search.value='no such item';
  search.dispatchEvent(new w.Event('input'));
  all('#item-list .filter')[1].click();
  assert.deepEqual(visible(),[]);
  for(const i of groups.keys()){
    activate(axes()[i]);
    assert.equal(axes()[i].getAttribute('aria-pressed'),'true');
    assert.equal(all('button.radar-axis[aria-pressed="true"]').length,1);
    activate($('.radar-detail .radar-show'));
    assert.equal(range.value,'all');
    assert.equal(search.value,'');
    assert.deepEqual(visible(),members(sample,i).map(c=>c.number));
  }
  assert.equal((await csv()).split('\r\n').filter(Boolean).length,128);
  $('.priority-link').click();
  assert.equal(category.value,'all');
  assert.equal(visible().length,127);
  assert.ok($('#item-list .check[open]'));
  await render();
  verify();
});

test('catalog additions change the header score, drill down and remain in the complete CSV',settings,async t=>{
  const {render,verify,axes,activate,$,visible,csv}=browser(t);
  const checks=[...sample.checks,...['warn','unknown','na','warn'].map((status,i)=>({
    ...sample.checks[0],number:128+i,id:'oshp:demo-'+i,category:'追加項目（OWASP）',priority:'low',status
  }))];
  const report=score127({...sample,checks,catalog:{added:4}});
  assert.notEqual(scores(report)[1],scores(sample)[1]);
  await render(report);
  verify();
  activate(axes()[1]);
  activate($('.radar-detail .radar-show'));
  assert.deepEqual(visible(),members(report,1).map(c=>c.number));
  assert.equal((await csv()).split('\r\n').filter(Boolean).length,132);
});

test('zero is a score, unassessed axes stay blank and failed fetches cannot show stale scores',settings,async t=>{
  const {render,verify,axes,$}=browser(t);
  const checks=sample.checks.map(c=>{
    if(groups[0].includes(c.category))return {...c,status:c.number%2?'unknown':'na'};
    if(groups[3].includes(c.category))return {...c,status:'fail'};
    return c;
  });
  await render(score127({...sample,checks}));
  verify();
  assert.equal(axes()[0].dataset.score,'');
  assert.equal(axes()[3].dataset.score,'0');
  await render(sample);
  verify();
  await render(score127({...sample,pageFailure:{message:'取得中断'},pagesObserved:0}));
  assert.equal($('polygon.radar-area'),null);
  assert.ok(axes().every(button=>button.dataset.score===''));
  await render(score127({...sample,checks:sample.checks.map(c=>({...c,status:'unknown'}))}));
  assert.equal($('polygon.radar-area'),null);
  assert.ok(axes().every(button=>button.dataset.score===''));
});
