import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import plugin from '../public/wp-plugin.js';

const read = name => readFileSync(new URL('../public/'+name,import.meta.url),'utf8');
const hooks = {
  generator: ['wp_generator'],
  assets: ['script_loader_src','style_loader_src'],
  noopener: ['the_content'],
  canonical: ['get_canonical_url']
};
const ids = Object.keys(hooks);

test('WordPress choices are immutable, match existing rules and work in the offline browser', () => {
  const context = {};
  runInNewContext(read('wp-plugin.js'),context);
  const api = context.SiteWpPlugin;
  assert.equal(api.render(ids),plugin.render(ids));
  assert.deepEqual(JSON.parse(JSON.stringify(api.features)),plugin.features);
  assert.ok(Object.isFrozen(api) && Object.isFrozen(api.features));
  const rows = JSON.parse(read('sample.json')).report.checks;
  assert.deepEqual(plugin.features.map(row=>row.id),ids);
  assert.deepEqual(plugin.features.flatMap(row=>row.numbers),[27,40,48,57]);
  for (const f of api.features) {
    assert.ok(Object.isFrozen(f) && Object.isFrozen(f.numbers));
    for (const n of f.numbers) assert.equal(rows[n-1].id,'ref-'+n);
    for (const value of [f.title,f.description,f.verify]) assert.ok(value.trim());
  }
});

test('all 15 nonempty plugin selections have one valid header and only the requested hooks', () => {
  const outputs = new Set();
  for (let mask=1;mask<16;mask++) {
    const selected = ids.filter((_,i)=>mask & 1<<i);
    const source = plugin.render(selected);
    outputs.add(source);
    assert.equal(plugin.render([...selected].reverse()),source);
    assert.match(source,/^<\?php\n\/\*\*\n \* Plugin Name: Site Signal/);
    assert.equal(source.match(/Plugin Name:/g).length,1);
    assert.match(source,/Requires at least: 6\.5\n/);
    assert.match(source,/Requires PHP: 7\.4\n/);
    assert.match(source,/Update URI: false\n/);
    assert.match(source,/defined\( 'ABSPATH' \) \|\| exit;/);
    assert.doesNotMatch(source,/\?>|\$_(?:POST|COOKIE|GET|REQUEST|SERVER)|\b(?:include|require|eval|exec|system|fopen|header)\s*\(|wp_remote|file_(get|put)_contents|update_option|wp_update_post|wpdb/i);
    assert.match(source,/add_action\( 'template_redirect', static function/);
    for (const guard of ['! is_ssl','is_admin','wp_is_rest_endpoint','wp_doing_ajax','wp_doing_cron','is_feed','is_preview','is_customize_preview','wp_is_json_request','is_embed']) {
      assert.ok(source.includes(guard+'()'),guard);
    }
    for (const id of ids) {
      for (const name of hooks[id]) assert.equal(source.includes("'"+name+"'"),selected.includes(id),name);
    }
    const needsHTTPS = selected.includes('assets') || selected.includes('canonical');
    assert.equal((source.match(/\$upgrade = static function/g)||[]).length,Number(needsHTTPS));
    assert.equal(source.includes('WP_HTML_Tag_Processor'),selected.includes('noopener'));
  }
  assert.equal(outputs.size,15);
});

test('invalid choices, repeated IDs and values supplied as code cannot enter the PHP file',()=>{
  const hostile={toString(){throw Error('unexpected coercion');}};
  for (const list of [undefined,null,'assets',[],Array(1),[''],['generator','generator'],[hostile],
    ['__proto__'],['constructor'],['assets',0],['No.27'],["canonical');"],['<?php'],[...ids,'unknown']]) {
    assert.throws(()=>plugin.render(list),/WordPress/);
  }
});

test('WordPress filters only upgrade absolute same-host HTTP URLs and preserve link policy',()=>{
  const source=plugin.render(ids);
  assert.ok(source.includes("remove_action( 'wp_head', 'wp_generator' )"));
  assert.ok(source.includes("home_url( '/' )"));
  assert.match(source,/0 !== strcasecmp\( \$source\[1\], \$home\[1\] \)/);
  assert.ok(source.includes("return 'https:' . substr( $url, 5 );"));
  // Verify the exact host boundary used by the fixed PHP fragment.
  const pattern=source.match(/preg_match\( '~(.+?)~i', \$url, \$source \)/)[1];
  const capture=new RegExp(pattern.replace('\\A','^').replace('\\z','$'),'i');
  assert.equal(capture.exec('HTTP://SITE.EXAMPLE/style.css?v=2')[1],'SITE.EXAMPLE');
  for(const url of ['https://site.example/', '//site.example/', 'http://site.example:8080/',
    'http://site.example@else.example/', 'http://site.example\\x', ' /http://site.example/']) {
    assert.equal(capture.test(url),false,url);
  }
  assert.ok(source.includes("! is_singular() || ! is_main_query() || ! in_the_loop()"));
  assert.ok(source.includes("$html->next_tag( 'A' )"));
  assert.ok(source.includes("$html->set_attribute( 'rel'"));
  const policy = new RegExp(source.match(/preg_match\( '\/(.+?)\/i', \(string\) \$rel \)/)[1],'i');
  for(const rel of ['opener','NoOpEnEr','nofollow noreferrer','nofollow\tOPENER  external']) assert.ok(policy.test(rel));
  for(const rel of ['','nofollow','external','x-opener']) assert.equal(policy.test(rel),false);
});
