import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {evaluate127,withHardening} from '../scripts/engine.mjs';
import config from '../public/wp-server.js';

const {choices,render}=config;
const read=name=>readFileSync(new URL('../'+name,import.meta.url),'utf8');
const sample=JSON.parse(read('public/sample.json'));
const normal=()=>({...structuredClone(sample.report),hardening:structuredClone(sample.hardening)});
function missingHeaders() {
  const source=JSON.parse(read('fixtures/sample.json'));
  delete source.headers['x-content-type-options'];
  delete source.headers['referrer-policy'];
  source.headerFacts.legacyCrossDomain='absent';
  const {report,hardening}=withHardening(evaluate127(source));
  return {...report,hardening};
}
const ids=(r,server)=>choices(r,server).map(c=>c.id);
const heads=(r,s)=>ids(r,s).filter(id=>id.startsWith('head-'));
const all=(r,s)=>render(r,s,ids(r,s));
const byName=(list,name)=>list.find(f=>f.name===name)?.content;
const names=['head-17','head-18','head-23'];

test('WordPress and PHP snippets are selected individually, including on managed hosting',()=>{
  const report=normal(), copy=structuredClone(report);
  const env='managed';
  assert.deepEqual(render(report,env,[]),[]);
  assert.deepEqual(choices(report,env).filter(c=>c.recommended).map(c=>c.id),['wp-debug','php-errors']);
  const [wp]=render(report,env,['wp-editor']);
  assert.equal(wp.name,'wp-config.settings.txt');
  assert.match(wp.content,/DISALLOW_FILE_EDIT', true/);
  assert.doesNotMatch(wp.content,/WP_DEBUG|DISALLOW_FILE_MODS|DB_PASSWORD|<\?php/);
  const [debug,php]=render(report,env,['wp-debug','php-errors']);
  assert.match(debug.content,/WP_DEBUG', false/);
  assert.match(debug.content,/WP_DEBUG_DISPLAY', false/);
  assert.doesNotMatch(debug.content,/DISALLOW_FILE_EDIT|WP_DEBUG_LOG/);
  assert.equal(php.name,'php-settings.ini');
  assert.match(php.content,/^display_errors = Off\ndisplay_startup_errors = Off$/m);
  assert.doesNotMatch(php.content,/expose_php|log_errors/);
  assert.match(render(report,env,['php-version'])[0].content,/^expose_php = Off$/m);
  assert.deepEqual(report,copy);
});

test('Every deployable server directive is opt-in and tied to its environment',()=>{
  const report=normal();
  for (const server of ['managed','apache','nginx']) {
    const opts=choices(report,server);
    assert.ok(opts.every(c=>c.title && c.description && c.verify && Array.isArray(c.numbers) && typeof c.recommended==='boolean'));
    assert.ok(!opts.find(c=>c.id==='wp-editor').recommended);
    assert.deepEqual(heads(report,server),[]);
    assert.equal(new Set(ids(report,server)).size,opts.length);
    assert.throws(()=>render(report,server,['head-17']));
    for (const bad of [null,{},'wp-debug',['wp-debug','wp-debug'],['wp-debug',null],['__proto__'],['wp-editor\nERROR'],Array(1)]) {
      assert.throws(()=>render(report,server,bad));
    }
  }
  for (const invalid of [null,'Apache','all','',[],new String('apache')]) {
    assert.throws(()=>choices(report,invalid));
    assert.throws(()=>render(report,invalid,[]));
  }
  assert.throws(()=>render(report,'managed',['wp-protect']));
  assert.throws(()=>render(report,'apache',['nginx-version']));
  const [apache]=render(report,'apache',['wp-protect']);
  assert.equal(apache.name,'site-signal.htaccess.example');
  assert.match(apache.content,/<Files "wp-config.php">\s+Require all denied\s+<\/Files>/);
  assert.doesNotMatch(apache.content,/Header always|ServerTokens|RewriteRule|php_flag/);
  const [nginx]=render(report,'nginx',['wp-protect','nginx-version']);
  assert.equal(nginx.name,'site-signal.nginx.conf');
  assert.match(nginx.content,/server_tokens off;/);
  assert.match(nginx.content,/location = \/wp-config\.php \{\s+return 404;\s+\}/);
  assert.doesNotMatch(nginx.content,/add_header|try_files|fastcgi_pass/);
  assert.throws(()=>render({...report,url:'https://sample.example/nested/'},'nginx',['wp-protect']));
});

test('n8n missing header proposals are scoped to HTTPS root and deduplicated',()=>{
  const r=missingHeaders();
  assert.deepEqual(heads(r,'managed'),[]);
  for (const s of ['nginx','apache']) {
    assert.deepEqual(heads(r,s),names);
    const [file]=render(r,s,names);
    for (const key of ['X-Content-Type-Options','Referrer-Policy','X-Permitted-Cross-Domain-Policies']) {
      const count=file.content.split('\n').filter(l=>l.includes(key));
      assert.equal(count.length,1);
    }
    assert.doesNotMatch(file.content,/Strict-Transport|Content-Security-Policy|Set-Cookie/i);
    const [partial]=render(r,s,['head-18']);
    assert.match(partial.content,/strict-origin-when-cross-origin/);
    assert.doesNotMatch(partial.content,/X-Content-Type-Options|X-Permitted-Cross-Domain-Policies/);
    for (const url of ['http://sample.example/','https://sample.example/page','https://sample.example/?p=2','https://sample.example:443/','https://sample.example/\n']) {
      assert.deepEqual(heads({...r,url},s),[]);
    }
  }
  const apache=byName(all(r,'apache'),'site-signal.htaccess.example');
  assert.match(apache,/Header always setifempty X-Content-Type-Options "nosniff"/);
  assert.match(apache,/%\{HTTPS\} == 'on'.*%\{THE_REQUEST\}/);
  const nginx=byName(all(r,'nginx'),'site-signal.nginx.conf');
  assert.match(nginx,/set \$site_signal_request "\$https:\$request_method:\$request_uri"/);
  assert.match(nginx,/\^on:\(\?:GET\|HEAD\):\/\$/);
  assert.match(nginx,/add_header X-Content-Type-Options \$site_signal_header_17 always;/);
});

test('Missing signal, MIME mismatch, changed check, failed result and untrusted template cannot enable a header',()=>{
  const r=missingHeaders();
  for (const change of [
    x=>{x.checks[16].headerAbsent=false;}, x=>{x.checks[16].status='warn';},
    x=>{x.checks[16].id='other';}, x=>{x.checks[33].status='unknown';},
    x=>{x.hardening=undefined;}, x=>{x.hardening.files[1].content+='test VALUE;\n';},
    x=>{x.hardening.files.push(x.hardening.files[1]);}, x=>{x.hardening.version=22;}
  ]) {
    const copy=structuredClone(r);
    change(copy);
    for (const server of ['apache','nginx']) {
      assert.ok(!ids(copy,server).includes('head-17'));
      assert.throws(()=>render(copy,server,['head-17']));
    }
  }
  for (const patch of [{pageFailure:{}},{score:null},{score:101},{pagesObserved:0},{revision:11},{checks:[]},{checks:Array(127)},
    {checks:[{...r.checks[0],id:r.checks[16].id},...r.checks.slice(1)]}]) {
    const invalid={...r,...patch};
    assert.deepEqual(choices(invalid,'apache'),[]);
    assert.throws(()=>render(invalid,'nginx',['wp-editor']));
  }
});

test('Configuration is fixed text, independent from URLs, diagnostics and template comments',()=>{
  const report=missingHeaders();
  const copy=structuredClone(report);
  copy.url='https://untrusted.example/';
  copy.hardening.files[1].content+='# UNTRUSTED\n';
  for (const c of copy.checks) {
    c.title=c.evidence=c.advice='UNTRUSTED\ninclude other;';
  }
  for (const env of ['managed','apache','nginx']) {
    assert.deepEqual(all(copy,env),all(report,env));
  }
  const context={};
  runInNewContext(read('public/wp-server.js'),context);
  assert.ok(Object.isFrozen(context.SiteWpServer));
  assert.equal(JSON.stringify(context.SiteWpServer.render(copy,'apache',names)),JSON.stringify(render(report,'apache',names)));
});
