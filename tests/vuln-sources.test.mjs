import test from 'node:test';
import assert from 'node:assert/strict';
import {fetchSource,fetchNvdDetails} from '../vulnerability/sources.mjs';
import {parseJvn,parseKev,parseNvd} from '../vulnerability/source-records.mjs';

// Synthetic bulletin metadata only. Do not query live providers in the test suite.
const now='2026-09-02T04:00:00.000Z', since='2026-09-01T04:00:00.000Z';
const cve='CVE-2026-99999999';
const nvd=(id=cve)=>({id,published:'2026-09-01T01:00:00.000',lastModified:'2026-09-02T02:00:01.000',
  descriptions:[{lang:'en',value:'Example advisory'},{lang:'ja',value:'メタデータの例'}],
  references:[{url:'https://untrusted.invalid/'}],
  metrics:{cvssMetricV31:[{type:'Primary',cvssData:{baseScore:7.1,baseSeverity:'HIGH'}}]},
  affected:[{affectedData:[{vendor:'Source',product:'Demo',versions:[
    {version:'1.0.0',status:'affected',lessThan:'1.2.0'},
    {version:'2.0',status:'affected',lessThanOrEqual:'2.0.9'},
  ]}]}],
});
const page=(rows,index=0,total=rows.length)=>Response.json({
  startIndex:index,totalResults:total,vulnerabilities:rows.map(cve=>({cve})),
});
const kev=()=>({catalogVersion:'2026.09.01',count:1,dateReleased:'2026-09-01T10:00:00.000Z',
  vulnerabilities:[{cveID:cve,vendorProject:'Source',product:'Demo',vulnerabilityName:'Example',
    dateAdded:'2026-09-01',shortDescription:'A notice',requiredAction:'Review the official release.',
    notes:'https://untrusted.invalid/'}]});
const link='https://jvndb.jvn.jp/ja/contents/2026/JVNDB-2026-999999.html';
const rdf=(extra='')=>'<?xml version="1.0" encoding="UTF-8"?>'+
  '<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" xmlns="http://purl.org/rss/1.0/" '+
  'xmlns:sec="http://jvn.jp/rss/mod_sec/" xmlns:dcterms="http://purl.org/dc/terms/">'+
  '<channel><items><rdf:Seq><rdf:li rdf:resource="'+link+'"/></rdf:Seq></items></channel>'+
  '<item rdf:about="'+link+'"><title>テスト &amp; 検証</title><link>'+link+'</link>'+
  '<description>日本語の例</description><sec:identifier>JVNDB-2026-999999</sec:identifier>'+
  '<sec:references source="CVE" id="'+cve+'">https://untrusted.invalid/</sec:references>'+
  '<sec:references source="NVD" id="'+cve+'"/>'+extra+
  '<sec:cpe vendor="試験" product="Demo">cpe:/a:source:demo</sec:cpe>'+
  '<sec:cvss type="Base" score="4.3" version="3.0" severity="Medium"/>'+
  '<dcterms:issued>2026-09-01T12:00+09:00</dcterms:issued>'+
  '<dcterms:modified>2026-09-01T14:00+09:00</dcterms:modified></item></rdf:RDF>';
const xml=text=>new Response(text,{headers:{'Content-Type':'application/rdf+xml; charset=utf-8'}});
const noop=async()=>{};

test('NVD requests a bounded last-modified interval and paginates with a fixed origin and header-only key',async()=>{
  const calls=[],delays=[];
  const result=await fetchSource('NVD',{now,since,apiKey:'mock-key',sleep:async ms=>delays.push(ms),
    fetchImpl:async (address,options)=>{
      const url=new URL(address);
      assert.equal(url.origin,'https://services.nvd.nist.gov');
      assert.equal(url.pathname,'/rest/json/cves/2.0');
      assert.equal(url.searchParams.get('lastModStartDate'),'2026-09-01T02:00:00.000Z');
      assert.equal(url.searchParams.get('lastModEndDate'),now);
      assert.equal(url.searchParams.get('resultsPerPage'),'1000');
      assert.ok(!address.includes('mock-key'));
      assert.equal(options.headers.apiKey,'mock-key');
      assert.equal(options.redirect,'error');
      assert.equal(options.credentials,'omit');
      assert.ok(options.signal instanceof AbortSignal);
      calls.push(url.searchParams.get('startIndex'));
      return calls.length===1?page([nvd()],0,2):page([nvd('CVE-2026-99999998')],1,2);
    }});
  assert.equal(result.cursor,now);
  assert.deepEqual(calls,['0','1']);
  assert.equal(delays.length,1);
  assert.ok(delays[0]>0);
  const [row]=result.records;
  assert.equal(row.summaryJa,'メタデータの例');
  assert.deepEqual(row.products[0].versions,[{from:'1.0.0',to:'1.2.0'},{from:'2.0',toInclusive:'2.0.9'}]);
  assert.equal(row.severity,'high');
  assert.equal(row.modifiedAt,'2026-09-02T02:00:01.000Z');
  assert.deepEqual(row.refs,['https://nvd.nist.gov/vuln/detail/'+cve]);
  assert.equal(result.records.length,2);
});

test('NVD safely separates simple CPE intervals, conditional claims, unknowns and withdrawals',()=>{
  const match={vulnerable:true,criteria:'cpe:2.3:a:source:demo:*:*:*:*:*:*:*:*',
    versionStartExcluding:'1.2',versionEndIncluding:'1.5'};
  const raw={...nvd(),affected:[],configurations:[{nodes:[{operator:'OR',cpeMatch:[match,{...match,vulnerable:false}]}]}]};
  const parsed=parseNvd(raw);
  assert.deepEqual(parsed.products,[{vendor:'source',name:'demo',versions:[{fromExclusive:'1.2',toInclusive:'1.5'}]}]);
  raw.configurations[0].operator='AND';
  assert.equal(parseNvd(raw).products[0].conditional,true);
  raw.configurations=[];
  raw.affected=[{affectedData:[{vendor:'Source',product:'Demo',versions:[{version:'1.0',status:'affected',changes:[{}]}]}]}];
  assert.deepEqual(parseNvd(raw).products[0].versions,[]);
  assert.equal(parseNvd({...raw,metrics:{}}).severity,'unknown');
  const withdrawn=parseNvd({...raw,vulnStatus:'Rejected'});
  assert.equal(withdrawn.withdrawn,true);
  assert.deepEqual(withdrawn.products,[]);
  assert.throws(()=>parseNvd({...raw,metrics:{cvssMetricV40:[{cvssData:{baseScore:11}}]}}));
  assert.throws(()=>parseNvd({...raw,published:'2026-02-30T00:00:00Z'}));
});

test('NVD never jumps over a long outage or silently commits partial and changing pages',async()=>{
  const first=await fetchSource('NVD',{now,since:null,fetchImpl:async url=>{
    assert.equal(new URL(url).searchParams.get('lastModStartDate'),since);
    return page([]);
  }});
  assert.equal(first.cursor,now);
  const old='2026-01-01T02:00:00.000Z';
  const bounded=await fetchSource('NVD',{now,since:old,fetchImpl:async()=>page([])});
  assert.equal(bounded.cursor,'2026-01-08T00:00:00.000Z');
  let runs=0;
  const split=await fetchSource('NVD',{now,since:null,sleep:noop,fetchImpl:async()=>{
    runs++;
    return runs===1?page([nvd()],0,99999):page([]);
  }});
  assert.equal(split.cursor,'2026-09-01T16:00:00.000Z');
  for (const second of [()=>page([nvd()],1,2),()=>page([],1,2),()=>page([nvd('CVE-2026-99999998')],1,3)]) {
    let count=0;
    await assert.rejects(fetchSource('NVD',{now,since,sleep:noop,fetchImpl:async()=>{
      count++;
      return count===1?page([nvd()],0,2):second();
    }}),/FORMAT/);
  }
});

test('JVN reads published Japanese RSS with namespaces, a canonical detail URL and no API key',async()=>{
  const result=await fetchSource('JVN',{now,since,apiKey:'never-forward',fetchImpl:async(url,options)=>{
    assert.equal(url,'https://jvndb.jvn.jp/ja/rss/jvndb.rdf');
    assert.ok(!Object.hasOwn(options.headers,'apiKey'));
    return xml(rdf());
  }});
  const [row]=result.records;
  assert.equal(row.cve,cve);
  assert.equal(row.jvnId,'JVNDB-2026-999999');
  assert.equal(row.summaryJa,'日本語の例');
  assert.equal(row.title,'テスト & 検証');
  assert.equal(row.cvss,4.3);
  assert.equal(row.publishedAt,'2026-09-01T03:00:00.000Z');
  assert.deepEqual(row.refs,[link]);
  assert.deepEqual(row.products,[{vendor:'試験',name:'Demo',versions:[]}]);
  const [group]=parseJvn(rdf('<sec:references source="CVE" id="CVE-2026-99999998"/>'));
  assert.equal(group.cve,null);
  assert.equal(group.cvss,null);
  assert.equal(group.relatedCves.length,2);
  assert.equal(parseJvn(rdf().replaceAll(cve,'none'))[0].cve,null);
});

test('JVN rejects doctypes, malformed content, inconsistent index and redirected item links',()=>{
  for (const document of [
    rdf().replace('<rdf:RDF','<!DOCTYPE rdf:RDF><rdf:RDF'),
    rdf().replace('xmlns:sec="http://jvn.jp/rss/mod_sec/"','xmlns:sec="urn:wrong"'),
    rdf().replace('<link>'+link,'<link>https://wrong.invalid/'),
    rdf().replace('rdf:resource="'+link,'rdf:resource="https://wrong.invalid/'),
    rdf().replace('</rdf:RDF>',''),
    '<html>Service unavailable</html>'
  ]) assert.throws(()=>parseJvn(document));
});

test('KEV keeps the complete membership snapshot without inventing CVSS or affected versions',async()=>{
  const result=await fetchSource('KEV',{now,since,apiKey:'never-forward',fetchImpl:async(url,options)=>{
    assert.equal(url,'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json');
    assert.equal(options.headers.apiKey,undefined);
    return Response.json(kev());
  }});
  const [row]=result.records;
  assert.equal(row.cve,cve);
  assert.equal(row.remediation,'Review the official release.');
  assert.equal(row.cvss,null);
  assert.equal(row.severity,'unknown');
  assert.equal(row.kevAddedAt,'2026-09-01T00:00:00.000Z');
  assert.deepEqual(row.products[0].versions,[]);
  assert.doesNotMatch(JSON.stringify(result),/untrusted/);
  assert.throws(()=>parseKev({...kev(),count:2}));
  assert.throws(()=>parseKev({...kev(),count:0,vulnerabilities:[]}));
  assert.throws(()=>parseKev({...kev(),count:2,vulnerabilities:kev().vulnerabilities.concat(kev().vulnerabilities)}));
});

test('network failures respect Retry-After, retry limits and the CISA mirror allowlist',async()=>{
  let calls=0;
  const delays=[];
  await fetchSource('NVD',{now,sleep:async ms=>delays.push(ms),fetchImpl:async()=>{
    calls++;
    return calls===1?new Response('',{status:429,headers:{'Retry-After':'9'}}):page([]);
  }});
  assert.equal(calls,2);
  assert.equal(delays[0],9000);
  let attempts=0;
  await assert.rejects(fetchSource('KEV',{now,sleep:noop,fetchImpl:async()=>{
    attempts++;
    return new Response('',{status:429,headers:{'Retry-After':'90'}});
  }}),/HTTP_429/);
  assert.equal(attempts,1);
  const urls=[];
  const result=await fetchSource('KEV',{now,sleep:noop,fetchImpl:async url=>{
    urls.push(url);
    if (!url.includes('raw.githubusercontent.com')) throw Error('private network details');
    return new Response(JSON.stringify(kev()),{headers:{'Content-Type':'text/plain'}});
  }});
  assert.equal(urls.length,4);
  assert.equal(urls[3],'https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json');
  assert.equal(result.records.length,1);
});

test('unknown inputs, invalid JSON, oversize, HTML and upstream errors fail closed without leaking secrets',async()=>{
  await assert.rejects(fetchSource('__proto__',{now}),/未対応/);
  await assert.rejects(fetchSource('NVD',{now,since:'invalid'}),/FORMAT/);
  for(const fetchImpl of [
    async()=>new Response('private body',{headers:{'content-type':'application/json'}}),
    async()=>new Response('not json',{headers:{'content-type':'text/html'}}),
    async()=>new Response('[]',{headers:{'content-type':'application/json','content-length':'999999999'}}),
    async()=>Response.redirect('https://private.invalid'),
    async()=>{throw Error('private upstream error');}
  ]) await assert.rejects(fetchSource('NVD',{now,sleep:noop,apiKey:'mock-key',fetchImpl}),err=>
    /失敗/.test(err.message) && !/private|mock-key/.test(err.message));
});

test('NVD detail batch sends only unique published IDs and leaves missing metadata unknown',async()=>{
  const other='CVE-2026-99999997';
  const requests=[];
  const result=await fetchNvdDetails([cve,other,cve],{apiKey:'mock-key',fetchImpl:async(address,options)=>{
    requests.push({address,options});
    return page([nvd(other)]);
  }});
  assert.equal(requests.length,1);
  const {address,options}=requests[0],url=new URL(address);
  assert.equal(url.origin+url.pathname,'https://services.nvd.nist.gov/rest/json/cves/2.0');
  assert.deepEqual([...url.searchParams],[['cveIds',cve+','+other]]);
  assert.equal(options.headers.apiKey,'mock-key');
  assert.equal(options.redirect,'error');
  assert.equal(options.credentials,'omit');
  assert.deepEqual(result,[parseNvd(nvd(other))]);
  assert.deepEqual(await fetchNvdDetails([cve],{fetchImpl:async()=>page([])}),[]);
});

test('NVD detail batches reject non-CVE inputs, unexpected or duplicate returns and incomplete pages',async()=>{
  let calls=0;
  const options={fetchImpl:async()=>{calls++;return page([]);}};
  for (const list of [[cve+',bad'],[cve+'\n'],[42],['https://private.invalid/'],Array(21).fill(cve),Array(2),null])
    await assert.rejects(fetchNvdDetails(list,options),/FORMAT/);
  assert.deepEqual(await fetchNvdDetails([],options),[]);
  assert.equal(calls,0);
  const ids=[cve,'CVE-2026-99999997'];
  for (const response of [page([nvd('CVE-2026-99999996')]),page([nvd(),nvd()]),page([nvd()],0,2)])
    await assert.rejects(fetchNvdDetails(ids,{fetchImpl:async()=>response}),/FORMAT/);
});

test('NVD detail failures honor shared API limits without leaking response data',async()=>{
  const pauses=[];
  let calls=0;
  const fetchImpl=async()=>{
    calls++;
    return calls===1?page([]):new Response('private-error',{status:403});
  };
  const options={fetchImpl,sleep:async ms=>pauses.push(ms)};
  await fetchSource('NVD',{now,...options});
  await assert.rejects(fetchNvdDetails([cve],options),err=>/HTTP_403/.test(err.message) && !err.message.includes('private-error'));
  assert.equal(calls,2);
  assert.ok(pauses[0]>5000);
});
