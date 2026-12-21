import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync, realpathSync, mkdtempSync, rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {createRequire} from 'node:module';
import {fileURLToPath} from 'node:url';
import {openStore} from '../vulnerability/store.mjs';
import {digest} from '../vulnerability/policy.mjs';
import {createVulnerabilityService} from '../vulnerability/service.mjs';
import {newKey, getKey} from '../vulnerability/access.mjs';

function getDOM() {
  const local = createRequire(import.meta.url);
  let entry;
  try { entry = local.resolve('jsdom'); } catch {}
  const paths = [process.env.SITE_CHECK_N8N_BIN, fileURLToPath(new URL('../../../n8n/node_modules/n8n/bin/n8n',import.meta.url))];
  for (const path of paths.filter(Boolean)) {
    if (entry) break;
    try {
      const cli = createRequire(realpathSync(path));
      entry = createRequire(cli.resolve('n8n-nodes-base')).resolve('jsdom');
    } catch {}
  }
  return entry && local(entry).JSDOM;
}

const JSDOM = getDOM();
const settings = {skip:JSDOM ? false : 'Set SITE_CHECK_N8N_BIN to run DOM tests with the installed n8n dependency.'};
const page = name => readFileSync(new URL('../public/'+name,import.meta.url),'utf8');
const tick = () => new Promise(resolve=>setImmediate(resolve));

function setup(t) {
  const dir = mkdtempSync(join(tmpdir(),'site-signal-ui-'));
  const store = openStore(dir,{ai:false});
  t.after(()=>{ store.close(); rmSync(dir,{recursive:true,force:true}); });
  const service = createVulnerabilityService({store,directory:dir,trigger:async()=>{}});
  const admin = getKey(dir,'admin'), north = newKey(), south = newKey();
  for (const [id,name,token] of [['n','北',north],['s','南',south]]) {
    store.registerCustomer({id,name,contracted:true,tokenHash:digest(token)});
    store.registerAsset({customerId:id,name:'=test-'+name,vendor:'Demo',product:'Sample',version:'2',verified:true});
  }
  store.registerAsset({customerId:'n',name:'不明資産',vendor:'Demo',product:'Sample',version:'',verified:true});
  const now = new Date().toISOString();
  const sample = {
    cve:'CVE-2099-0001',customerTitle:'title',title:'<sample>危険&"data"',summary:'test',summaryJa:'JVNここだけ',
    remediation:'patch',cvss:9.8,severity:'critical',kev:true,sources:['NVD','JVN','KEV'],modifiedAt:now,publishedAt:now,
    products:[{vendor:'Demo',name:'Sample',versions:[{from:'1',to:'3'}]}],refs:['https://nvd.nist.gov/','javascript:alert(1)']
  };
  const explanation = {summary:'AI要約',impact:'影響',action:'推奨',priority:'優先度',plain:'解説',model:'model'};
  store.addOfficial(sample,explanation,'ready',now);
  store.addOfficial({...sample,cve:'CVE-2099-0002',withdrawn:true,kev:false,severity:'high'},null,'off',now);
  store.alert('新着','本文',['msg',1]);

  // Run the real page and API on a disposable SQLite store. Do not bind sockets,
  // request remote data, or touch the installed service's credentials or records.
  const dom = new JSDOM(page('vulnerabilities.html'),{runScripts:'outside-only',url:'http://127.0.0.1:17840/vulnerabilities'});
  const w = dom.window, d = w.document;
  t.after(()=>w.close());
  const $ = sel=>d.querySelector(sel), all = sel=>[...d.querySelectorAll(sel)];
  const errors = [];
  let downloaded;
  Object.assign(w,{AbortSignal,AbortController,Blob,confirm:()=>true});
  w.HTMLElement.prototype.scrollIntoView = ()=>{};
  w.HTMLAnchorElement.prototype.click = ()=>{};
  w.URL.createObjectURL = blob=>{downloaded=blob;return 'blob:demo';};
  w.URL.revokeObjectURL = ()=>{};
  w.addEventListener('error',e=>errors.push(e.error));
  w.fetch = async (url,opts)=>{
    assert.equal(opts.redirect,'error');
    assert.equal(opts.mode,'same-origin');
    assert.equal(opts.credentials,'omit');
    assert.ok(opts.headers.Authorization.startsWith('Bearer '));
    assert.ok(url.startsWith('/api/vulnerability/') && !url.includes('?'));
    let result;
    const headers = {host:'127.0.0.1:17840',authorization:opts.headers.Authorization,'content-type':opts.headers['Content-Type']};
    await service.handle({url,method:opts.method||'GET',headers},{},{
      send:(_r,status,body)=>{result=Response.json(body,{status});},
      fail:(_r,status,_c,message)=>{result=Response.json({error:{message}},{status});},
      readJson:async()=>JSON.parse(opts.body)
    });
    return result;
  };
  w.eval(page('vulnerabilities.js'));

  async function click(btn) {
    const node = typeof btn==='string'?all('button').find(n=>n.textContent.startsWith(btn)):btn;
    assert.ok(node,'missing '+btn+' '+$('#warning').textContent);
    node.click();
    await tick();
    assert.equal($('#warning').textContent,'');
    assert.equal(errors.length,0,String(errors[0]));
  }
  async function login(token) {
    $('#access').value=' '+token+' ';
    await click($('#enter'));
    assert.equal($('#access').value,'');
    assert.equal(w.localStorage.length,0);
    assert.equal(w.sessionStorage.length,0);
    assert.equal($('#dashboard').hidden,false);
    assert.equal($('#gate').hidden,true);
  }
  return {store,w,$,all,login,click,admin,north,south,csv:()=>downloaded.text()};
}

test('local admin filters, reviews and restores a draft, with safe rendering and sync controls',settings,async t=>{
  const {store,w,$,all,login,click,admin}=setup(t);
  await login(admin);
  assert.equal(all('.v-row').length,2);
  await click('新着');
  assert.equal(all('.v-row').length,2);
  await click('KEV掲載');
  assert.equal(all('.v-row').length,1);
  await click('条件を解除');
  assert.equal(all('.v-row').length,2);
  const [level,product] = all('.list-tools select');
  level.value='high';
  level.dispatchEvent(new w.Event('change'));
  assert.equal(all('.v-row').length,1);
  product.value='Sample';
  product.dispatchEvent(new w.Event('change'));
  const search=$('[type=search]');
  search.value='0002';
  search.dispatchEvent(new w.Event('input'));
  assert.equal(all('.v-row').length,1);
  await click($('.v-row'));
  assert.equal(all('button').filter(n=>n.textContent.includes('承認して有効化')).length,0);
  await click('却下');
  assert.equal(store.read(2).status,'rejected');
  await click('条件を解除');
  await click('承認待ち');
  await click($('.v-row'));
  assert.match($('#content').textContent,/JVNここだけ/);
  assert.ok(!$('sample'));
  assert.ok(!$('a[href^=javascript]'));
  const summary=$('textarea');
  summary.value='管理者の要約';
  summary.dispatchEvent(new w.Event('input'));
  await click('編集を保存');
  assert.equal(store.read(1).editorial.summaryJa,'管理者の要約');
  await click($('.v-row'));
  await click('承認して有効化');
  assert.equal(store.read(1).active,true);
  await click('承認済み');
  await click($('.v-row'));
  await click('無効化');
  assert.equal(store.read(1).active,false);
  await click($('.v-row'));
  await click('有効化');
  assert.equal(store.read(1).active,true);
  await click('操作履歴');
  assert.match($('#content').textContent,/承認/);
  await click('お知らせ');
  await click('既読にする');
  assert.ok(!$('#content').textContent.includes('未読'));
  await click('脆弱性一覧');
  await click($('.v-row'));
  await click(all('button').filter(n=>n.textContent.includes('編集内容のみ復元')).at(-1));
  assert.equal(store.read(1).status,'pending');
  assert.equal(store.read(1).active,false);
  assert.deepEqual(store.read(1).editorial,{});
  await click('同期状況');
  await click('手動同期');
  assert.equal($('#sync').disabled,true);
  w.dispatchEvent(new w.Event('pagehide'));
  assert.equal($('#dashboard').hidden,true);
  assert.equal($('#content').textContent,'');
});

test('approved customer report and CSV respect tenant isolation and unconfirmed versions',settings,async t=>{
  const {store,w,$,login,click,admin,north,south,csv}=setup(t);
  await login(north);
  assert.doesNotMatch($('#content').textContent,/CVE-2099/);
  await click('ログアウト');
  await login(admin);
  await click($('.v-row'));
  await click('承認して有効化');
  assert.equal(store.read(1).active,true);
  await click('ログアウト');
  assert.equal($('#dashboard').textContent.includes('JVNここだけ'),false);
  await login(north);
  assert.equal($('#sync').hidden,true);
  assert.equal($('#maintenance').hidden,true);
  assert.ok(!w.document.body.textContent.includes('JVNここだけ'));
  assert.match($('#content').textContent,/AI要約/);
  assert.match($('#content').textContent,/最優先/);
  assert.match($('#content').textContent,/要確認/);
  assert.ok(!$('#content').textContent.includes('=test-南'));
  await click('CSV出力');
  const exportText = await csv();
  assert.match(exportText,/'=test-北/);
  assert.match(exportText,/Site Signal（管理者承認済み）／ AIを使用した箇所/);
  assert.match(exportText,/すべての脆弱性の検出/);
  assert.match(w.document.body.textContent,/uses the NVD API but is not endorsed/);
  assert.doesNotMatch(exportText,/南|JVNここだけ|javascript:/);
  assert.equal(exportText.trim().split('\r\n').length,3);
  await click('お知らせ');
  assert.match($('#content').textContent,/test-北/);
  w.dispatchEvent(new w.Event('beforeprint'));
  assert.match($('#content').textContent,/対応推奨事項/);
  w.dispatchEvent(new w.Event('afterprint'));
  assert.match($('#content').textContent,/お知らせ/);
  await click('ログアウト');
  await login(south);
  assert.ok(!$('#content').textContent.includes('=test-北'));
});

test('unauthenticated requests and late responses do not leave private data on screen',settings,async t=>{
  const {w,$,click,admin,login}=setup(t);
  $('#access').value=newKey();
  $('#enter').click();
  await tick();
  assert.equal($('#dashboard').hidden,true);
  assert.equal($('#access').value,'');
  assert.match($('#warning').textContent,/認証/);
  await login(admin);
  const fetch=w.fetch;
  let resolve;
  w.fetch=(url,opts)=>new Promise(done=>{resolve=()=>done(fetch(url,opts));});
  $('#refresh').click();
  await click('ログアウト');
  resolve();
  await tick();
  assert.equal($('#dashboard').hidden,true);
  assert.equal($('#content').textContent,'');
  assert.equal($('#summary').textContent,'');
});
