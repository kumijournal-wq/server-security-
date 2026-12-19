import test from 'node:test';
import assert from 'node:assert/strict';
import {collectUpdates} from '../security/feed.mjs';

const release = {draft:false,prerelease:false,tag_name:'v5.0.0_release',published_at:'2025-05-30T09:35:31Z'};
const notice = {state:'published',ghsa_id:'GHSA-2222-3333-4444',summary:'Test bulletin',severity:'high',
  published_at:'2026-03-01T12:00:00Z',withdrawn_at:null};
const markdown = text => new Response(text,{headers:{'content-type':'text/markdown; charset=utf-8'}});
function mock(overrides = {}) {
  const handlers = {
    'registry.npmjs.org/-/package/n8n/dist-tags': () => Response.json({'release-v2':'2.10.0',latest:'3.0.0',next:'4.0.0'}),
    'docs.n8n.io/deploy/host-n8n/install-options/install-with-docker.md': () => markdown('Current `stable`: 3.0.0 Current `beta`: 3.1.0'),
    'api.github.com/repos/n8n-io/n8n/security-advisories': () => Response.json([notice]),
    'api.github.com/repos/OWASP/ASVS/releases': () => Response.json([
      {...release,tag_name:'latest'}, {...release,tag_name:'v6.0.0_release',draft:true},
      {...release,tag_name:'v6.0.0-rc.3'}, {...release,tag_name:'v6.0.1',prerelease:true},
      {...release,tag_name:'v4.0.3_release'},release,
    ]),
    ...overrides,
  };
  return (input, options) => {
    const url = new URL(input);
    return handlers[url.host + url.pathname](url,options);
  };
}

test('uses four fixed public URLs and separates maintenance releases, stable majors, advisories and ASVS', async () => {
  const requests = [];
  const fetchImpl = (url,options) => {
    requests.push({url,options});
    return mock()(url,options);
  };
  const result = await collectUpdates({currentVersion:'2.9.21',fetchImpl});
  assert.deepEqual(result.errors,[]);
  assert.ok(Number.isFinite(Date.parse(result.checkedAt)));
  assert.equal(result.currentVersion,'2.9.21');
  assert.equal(result.latestVersion,'2.10.0');
  assert.equal(result.updateAvailable,true);
  assert.equal(result.stableVersion,'3.0.0');
  assert.equal(result.majorUpgradeAvailable,true);
  assert.deepEqual(result.advisories,[{
    id:notice.ghsa_id,title:'Test bulletin',severity:'high',publishedAt:'2026-03-01T12:00:00.000Z',
    url:'https://github.com/n8n-io/n8n/security/advisories/'+notice.ghsa_id,
  }]);
  assert.deepEqual(result.asvs,{
    version:'5.0.0',url:'https://github.com/OWASP/ASVS/releases/tag/v5.0.0_release',
    publishedAt:'2025-05-30T09:35:31.000Z',
  });
  assert.equal(requests.length,4);
  const gh = requests.find(req => req.url.includes('security-advisories'));
  assert.equal(new URL(gh.url).searchParams.get('state'),'published');
  for (const {url,options} of requests) {
    assert.match(url,/^https:\/\/(?:api\.github\.com|docs\.n8n\.io|registry\.npmjs\.org)\//);
    assert.equal(options.redirect,'error');
    assert.equal(options.credentials,'omit');
    assert.ok(options.signal instanceof AbortSignal);
    assert.equal(options.body,undefined);
    assert.doesNotMatch(JSON.stringify(options.headers),/authorization|cookie/i);
  }
});

test('does not treat a different major, a beta, or an invalid local version as a routine update', async () => {
  for (const [currentVersion,latestVersion,updateAvailable,majorUpgradeAvailable] of [
    ['2.10.0','2.10.0',false,true],
    ['2.10.1','2.10.0',false,true],
    ['3.0.0','3.0.0',false,false],
    ['1.2.3',null,null,true],
    ['3.0.0-rc.1',null,null,null],
    [undefined,null,null,null],
  ]) {
    const result = await collectUpdates({currentVersion,fetchImpl:mock()});
    assert.equal(result.latestVersion,latestVersion);
    assert.equal(result.updateAvailable,updateAvailable);
    assert.equal(result.majorUpgradeAvailable,majorUpgradeAvailable);
    assert.equal(result.errors.length,latestVersion === null ? 1 : 0);
  }
  const result = await collectUpdates({currentVersion:'2.9.0',fetchImpl:mock({
    'registry.npmjs.org/-/package/n8n/dist-tags': () => Response.json({'release-v2':'2.10.0-rc.1',latest:'2.7.0'}),
    'docs.n8n.io/deploy/host-n8n/install-options/install-with-docker.md': () => markdown('Current `stable`: 4.0.0-beta.1'),
  })});
  assert.equal(result.errors.length,2);
  assert.equal(result.latestVersion,null);
  assert.equal(result.stableVersion,null);
  assert.equal(result.updateAvailable,null);
  assert.equal(result.majorUpgradeAvailable,null);
});

test('GitHub failure is distinct from a valid empty list and leaves other feeds usable', async () => {
  const unavailable = await collectUpdates({currentVersion:'2.1.0',fetchImpl:mock({
    'api.github.com/repos/n8n-io/n8n/security-advisories': () => new Response('sensitive body',{status:429}),
  })});
  assert.equal(unavailable.updateAvailable,true);
  assert.equal(unavailable.asvs.version,'5.0.0');
  assert.equal(unavailable.errors.length,1);
  assert.match(unavailable.errors[0],/GitHub/);
  assert.doesNotMatch(JSON.stringify(unavailable),/sensitive/);
  const empty = await collectUpdates({currentVersion:'2.1.0',fetchImpl:mock({
    'api.github.com/repos/n8n-io/n8n/security-advisories': () => Response.json([]),
  })});
  assert.deepEqual(empty.errors,[]);
  assert.deepEqual(empty.advisories,[]);
});

test('does not relay remote links, descriptions, drafts, out-of-bounds text or untrusted identifiers', async () => {
  const result = await collectUpdates({currentVersion:'2.10.0',fetchImpl:mock({
    'api.github.com/repos/n8n-io/n8n/security-advisories': () => Response.json([
      {...notice,html_url:'https://wrong.invalid/',description:'secret',summary:'<Hi>\u202e\r\n'+'A'.repeat(700),severity:'secret'},
      notice,
      {...notice,ghsa_id:'GHSA-aaaa-bbbb-cccc',state:'draft'},
      {...notice,ghsa_id:'GHSA-3333-4444-5555',withdrawn_at:notice.published_at},
      {...notice,ghsa_id:'GHSA-4444-5555-6666',published_at:'2026-02-31T01:02:03Z'},
      {...notice,ghsa_id:'../../wrong.invalid'},
    ]),
  })});
  assert.equal(result.advisories.length,1);
  assert.equal(result.advisories[0].severity,'unknown');
  assert.equal(result.advisories[0].title.length,180);
  assert.equal(result.errors.length,1);
  assert.doesNotMatch(JSON.stringify(result),/wrong\.invalid|secret|<|>|\u202e/);
});

test('oversized streams, wrong content type, bad JSON and redirects fail closed', async () => {
  const result = await collectUpdates({currentVersion:'2.2.2',fetchImpl:mock({
    'registry.npmjs.org/-/package/n8n/dist-tags': () => Response.json({latest:'2.3.0',padding:' '.repeat(17000)}),
    'docs.n8n.io/deploy/host-n8n/install-options/install-with-docker.md': () => new Response('Current `stable`: 3.0.0'),
    'api.github.com/repos/n8n-io/n8n/security-advisories': () => new Response('not-json',{headers:{'Content-Type':'application/json'}}),
    'api.github.com/repos/OWASP/ASVS/releases': () => Response.redirect('https://wrong.invalid/'),
  })});
  assert.equal(result.errors.length,4);
  assert.deepEqual(result.advisories,[]);
  assert.equal(result.updateAvailable,null);
  assert.equal(result.majorUpgradeAvailable,null);
  assert.equal(result.asvs,null);
});

test('a timeout or rejected fetch does not leak network error details', async () => {
  const result = await collectUpdates({currentVersion:'2.2.2',fetchImpl: async () => {
    throw new DOMException('private proxy error','TimeoutError');
  }});
  assert.equal(result.errors.length,4);
  assert.equal(result.updateAvailable,null);
  assert.equal(result.majorUpgradeAvailable,null);
  assert.doesNotMatch(JSON.stringify(result),/private/);
});

function backupFixtures({version='5.0.0',tag='v5.0.0_release',count=10,host='github.com',level='moderate'}={}) {
  const text=(type,body)=>new Response(body,{headers:{'content-type':type}});
  const fallback=mock({
    'api.github.com/repos/n8n-io/n8n/security-advisories':()=>new Response('',{status:503}),
    'api.github.com/repos/OWASP/ASVS/releases':()=>new Response('',{status:503}),
    'raw.githubusercontent.com/OWASP/ASVS/master/README.md':()=>text('text/plain','## Latest Stable Version - '+version+'\n'),
    'github.com/OWASP/ASVS/releases.atom':()=>text('application/atom+xml',
      '<feed><entry><id>tag:github.com,2008:Repository/25990824/latest</id></entry>'+
      '<entry><id>tag:github.com,2008:Repository/25990824/'+tag+'</id><updated>2025-05-30T09:35:31Z</updated>'+
      '<link rel="alternate" type="text/html" href="https://'+host+'/OWASP/ASVS/releases/tag/'+tag+'"/></entry></feed>'),
    'github.com/n8n-io/n8n/security/advisories':()=>text('text/html','<html><ul>'+
      Array.from({length:count},(_,i)=>'<li><svg aria-label="Published advisory"></svg>'+
        '<a href="/n8n-io/n8n/security/advisories/GHSA-bbbb-cccc-222'+i+'">A &amp; B</a>'+
        ' published <relative-time datetime="2026-01-01T00:00:00Z"></relative-time><span title="Severity: '+level+'"></span></li>').join('')+
      '</ul></html>')
  });
  return (url,options)=>{
    assert.equal(options.redirect,'error');
    assert.equal(options.credentials,'omit');
    assert.equal(new URL(url).protocol,'https:');
    return fallback(url,options);
  };
}

test('fallback requires the official stable declaration and release feed to agree and only reads published notice metadata',async()=>{
  const result=await collectUpdates({fetchImpl:backupFixtures(),currentVersion:'2.9.21',useBackups:true});
  assert.deepEqual(result.errors,[]);
  assert.deepEqual(result.backups,['ASVS','n8n-advisories']);
  assert.equal(result.asvs.version,'5.0.0');
  assert.equal(result.asvs.updatedAt,'2025-05-30T09:35:31.000Z');
  assert.equal(result.asvs.publishedAt,undefined);
  assert.equal(result.advisories.length,10);
  assert.equal(result.advisories[0].severity,'medium');
  assert.equal(result.advisories[0].title,'A & B');
});

test('mismatched versions or hosts, development tags, truncated bulletins and unknown severities stay pending',async()=>{
  for(const change of [{version:'5.1.0'},{host:'other.example'},{tag:'latest'},{tag:'v5.0.0-pre'}]){
    const result=await collectUpdates({fetchImpl:backupFixtures(change),currentVersion:'2.9.21',useBackups:true});
    assert.equal(result.asvs,null);
    assert.equal(result.errors.length,1);
  }
  for(const change of [{count:9},{level:'unknown'}]){
    const result=await collectUpdates({fetchImpl:backupFixtures(change),currentVersion:'2.9.21',useBackups:true});
    assert.deepEqual(result.advisories,[]);
    assert.equal(result.errors.length,1);
  }
});

test('healthy primary sources never contact backup endpoints',async()=>{
  const calls=[];
  const result=await collectUpdates({fetchImpl:(url,opts)=>{calls.push(url);return mock()(url,opts);},
    currentVersion:'2.9.21',useBackups:true});
  assert.deepEqual(result.errors,[]);
  assert.equal(result.backups,undefined);
  assert.equal(calls.length,4);
});
