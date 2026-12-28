import {test} from 'node:test';
import assert from 'node:assert/strict';
import {webcrypto} from 'node:crypto';
import {readFileSync,realpathSync} from 'node:fs';
import {createRequire} from 'node:module';
import {fileURLToPath} from 'node:url';
import {setTimeout as tick} from 'node:timers/promises';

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
const settings={skip:JSDOM?false:'Set SITE_CHECK_N8N_BIN to test with the installed n8n DOM dependency.'};
const read=name=>readFileSync(new URL('../public/'+name,import.meta.url),'utf8');
const key='site-signal:comparison:v1';

async function setup(t,{demo=true,offline=false}={}) {
  const base=offline?'file:///sample/index.html':'https://review.example/';
  const {window:w}=new JSDOM(read('index.html'),{url:base+(demo?'#sample-wordpress':''),runScripts:'outside-only'});
  t.after(()=>w.close());
  const d=w.document,$=s=>d.querySelector(s),all=s=>[...d.querySelectorAll(s)];
  const urls=new Map(), downloads=[],requests=[],errors=[];
  let answer;
  w.addEventListener('error',e=>errors.push(e.error));
  w.HTMLElement.prototype.scrollIntoView=()=>{};
  w.HTMLCanvasElement.prototype.getContext=()=>null;
  w.URL.createObjectURL=blob=>{
    const href='blob:test-'+urls.size;
    urls.set(href,blob);
    return href;
  };
  w.URL.revokeObjectURL=href=>urls.delete(href);
  w.HTMLAnchorElement.prototype.click=function(){
    downloads.push({name:this.download,blob:urls.get(this.href)});
  };
  Object.assign(w,{Blob,TextEncoder,TextDecoder});
  Object.defineProperty(w.crypto,'subtle',{value:webcrypto.subtle});
  w.fetch=async (path,init)=>{
    requests.push([path,init.body]);
    if(!offline && path==='/api/catalog') return Response.json({base:127,total:127,added:0,categories:13});
    if(!offline && path==='/api/check' && answer) return Response.json(answer);
    errors.push(new Error('Unexpected request '+path));
    throw errors.at(-1);
  };
  async function until(check) {
    const end=Date.now()+3000;
    do {
      await tick(2);
      assert.deepEqual(errors,[]);
      if(check()) return;
    }while(Date.now()<end);
    assert.fail('UI did not settle. '+$('#error').textContent+' '+$('.wp-result')?.textContent);
  }
  w.eval(read('wp-sample.js'));
  const fixture=JSON.parse(JSON.stringify(w.SITE_WP_SAMPLE));
  for(const script of all('script[src]')) w.eval(read(script.getAttribute('src').replace(/^\.\//,'')));
  if(demo) await until(()=>$('.wp-columns .wp-option'));
  async function submit(payload) {
    const url='https://wp-demo.example/';
    answer={...payload,engine:'n8n',report:{...payload.report,requestedUrl:url,url}};
    $('#target').value=url;
    $('#run').click();
    await until(()=>!$('#run').disabled && !$('#results').hidden);
    assert.deepEqual(requests.at(-1),['/api/check',JSON.stringify({url})]);
    $('.wp-jump').click();
    await until(()=>$('.wp-kit').open && (!$('.wp-columns') || $('.wp-option')));
  }
  function host(value) {
    const select=$('.wp-host select');
    select.value=value;
    select.dispatchEvent(new w.Event('change',{bubbles:true}));
    assert.deepEqual(errors,[]);
  }
  const csv=()=>urls.get($('#export-csv').href).text();
  const scores=()=>all('.wp-meter strong').map(el=>el.textContent);
  return {w,$,all,fixture,submit,host,csv,scores,downloads,requests,until};
}

test('WordPress example shows an estimate separately from the original radar, CSV and browser history',settings,async t=>{
  const {w,$,all,csv,scores,requests,fixture}=await setup(t);
  assert.equal($('#result-title').textContent,'WordPressのサンプル診断結果');
  assert.ok($('.wp-kit').open);
  assert.equal(w.document.activeElement,$('.wp-kit>summary'));
  assert.equal($('.repair-jump'),null);
  assert.equal($('.wp-host select').value,'apache');
  assert.deepEqual(scores(),['86点','91点','90点以上']);
  assert.match($('.wp-caption').textContent,/7項目/);
  assert.equal(all('#item-list .check').length,127);
  const points=$('.radar-area').getAttribute('points');
  const original=await csv();
  const rows=original.trim().split('\r\n');
  assert.equal(rows.length,128);
  assert.ok(rows.slice(1).every(row=>row.includes('"サンプル"') && row.includes('"86","B"')));
  $('.wp-option input[value="assets"]').click();
  assert.match($('.wp-caption').textContent,/6項目/);
  assert.doesNotMatch($('.wp-file pre').textContent,/script_loader_src/);
  assert.equal($('.radar-area').getAttribute('points'),points);
  assert.equal(await csv(),original);
  assert.equal(w.localStorage.getItem(key),null);
  assert.deepEqual(JSON.parse(JSON.stringify(w.SITE_WP_SAMPLE)),fixture);
  assert.deepEqual(requests.map(([path])=>path),['/api/catalog']);
});

test('server choice changes only local previews and ZIP contents, and managed hosting omits server directives',settings,async t=>{
  const {$,all,host,scores,downloads,requests}=await setup(t,{offline:true});
  const files=()=>all('.wp-file').map(el=>el.dataset.file);
  assert.ok(files().includes('site-signal.htaccess.example'));
  host('nginx');
  assert.ok(files().includes('site-signal.nginx.conf'));
  assert.ok(!files().includes('site-signal.htaccess.example'));
  const [bundle,installer]=all('.wp-export button');
  bundle.click();
  installer.click();
  assert.deepEqual(downloads.map(d=>d.name),['site-signal-sample-wordpress-review.zip','site-signal-wp.zip']);
  assert.ok(downloads.every(d=>d.blob.type==='application/zip'));
  const zipped=await downloads[0].blob.text();
  assert.match(zipped,/settings\/site-signal\.nginx\.conf/);
  assert.doesNotMatch(zipped,/site-signal\.htaccess\.example/);
  const inner=await downloads[1].blob.text();
  assert.ok(inner.includes($('.wp-file pre').textContent));
  assert.doesNotMatch(inner,/settings\/|SITE-SIGNAL-REVIEW/);
  host('managed');
  assert.deepEqual(scores(),['86点','89点','あと1点']);
  assert.equal($('.wp-result').textContent,'');
  assert.deepEqual(files().filter(name=>name.includes('nginx')||name.includes('htaccess')),[]);
  assert.equal($('.wp-option input[value^="head-"]'),null);
  assert.ok($('.wp-next .change-row'));
  const other=$('.wp-option input[value="wp-editor"]');
  assert.equal(other.checked,false);
  other.click();
  assert.match($('.wp-file[data-file="wp-config.settings.txt"] pre').textContent,/DISALLOW_FILE_EDIT/);
  assert.deepEqual(scores(),['86点','89点','あと1点']);
  assert.deepEqual(requests,[]);
});

test('clearing all selections exports only the review, and a rejected choice disables stale downloads',settings,async t=>{
  const {$,all,downloads,scores}=await setup(t);
  const [reset,clear]=all('.wp-toolbar button');
  const [bundle,plugin]=all('.wp-export button');
  clear.click();
  assert.deepEqual(scores(),['86点','86点','あと4点']);
  assert.equal(all('.wp-option input:checked').length,0);
  assert.equal(all('.wp-file').length,1);
  assert.equal($('.wp-file').dataset.file,'notes');
  assert.ok(plugin.disabled && plugin.hidden);
  plugin.click();
  bundle.click();
  assert.equal(downloads.length,1);
  const notes=await downloads[0].blob.text();
  assert.match(notes,/SITE-SIGNAL-REVIEW\.txt/);
  assert.doesNotMatch(notes,/site-signal-wp\.zip|settings\//);
  reset.click();
  assert.deepEqual(scores(),['86点','91点','90点以上']);
  assert.ok(!plugin.disabled && !bundle.disabled);
  const extra=$('.wp-option input:not(:checked)');
  extra.value='invalid';
  extra.click();
  assert.equal(all('.wp-file').length,0);
  assert.match($('.wp-result').textContent,/作れません/);
  assert.ok(plugin.disabled && bundle.disabled);
  plugin.click();
  bundle.click();
  assert.equal(downloads.length,1);
});

test('ordinary diagnosis starts with managed hosting and survives the demonstration without history changes',settings,async t=>{
  const {w,$,fixture,submit,host,until,scores,requests,csv}=await setup(t,{demo:false});
  await submit(fixture);
  assert.equal($('.wp-host select').value,'managed');
  assert.ok($('.repair-jump') && $('.repair-editor'));
  assert.match(await csv(),/"実測"/);
  const stored=w.localStorage.getItem(key);
  assert.ok(stored);
  host('apache');
  assert.deepEqual(scores(),['86点','91点','90点以上']);
  $('#wp-example').click();
  await until(()=>$('.wp-kit').open && $('.wp-option'));
  assert.equal(w.localStorage.getItem(key),stored);
  assert.equal($('.radar-before'),null);
  await submit(fixture);
  assert.ok($('.radar-before'));
  assert.equal($('.score-shift b').textContent,'86 → 86点');
  assert.equal($('.wp-host select').value,'managed');
  assert.equal(requests.filter(([path])=>path==='/api/check').length,2);
});

test('failed pages and inconsistent scores have no usable WordPress export controls',settings,async t=>{
  const {$,all,submit,fixture,downloads}=await setup(t,{demo:false});
  await submit({...fixture,report:{...fixture.report,pageFailure:{code:'TIMEOUT'},score:null,grade:null,pagesObserved:0}});
  assert.match($('.wp-kit').textContent,/診断が完了していません/);
  assert.equal($('.wp-export'),null);
  await submit({...fixture,report:{...fixture.report,score:99}});
  assert.match($('.wp-result').textContent,/作れません/);
  assert.ok(all('.wp-export button').length===2 && all('.wp-export button').every(b=>b.disabled));
  assert.equal($('.wp-file'),null);
  assert.equal(downloads.length,0);
});
