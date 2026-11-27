import test from 'node:test';
import assert from 'node:assert/strict';
import {summarizeSecurityTxt} from '../collector/policy-auto.mjs';
import rules from '../rules/ops127.js';

const url='https://example.org/.well-known/security.txt';
const checkedAt='2026-11-27T00:00:00Z';
const contact='Contact: mailto:private-team@example.org';
const expires='Expires: 2027-11-27T08:00:00+08:00';
function observe(body,options={}) {
  return summarizeSecurityTxt({status:200,contentType:'text/plain; charset=UTF-8',bytes:Buffer.from(body),truncated:false,url,...options},checkedAt);
}
const statuses=(securityTxt,numbers=[69,70,91])=>{
  const rows=rules.ops127({securityTxt});
  return numbers.map(n=>rows.find(row=>row.number===n).status);
};

test('public signed/unsigned policy extracts contact, expiry, media and canonical evidence without storing URIs or signatures',()=>{
  const body=[contact,'Contact: https://example.org/private-team-site',expires,'Canonical: '+url,'Extension: optional information','# secret comment',''].join('\n');
  const signed=['-----BEGIN PGP SIGNED MESSAGE-----','Hash: SHA256','',body,'-----BEGIN PGP SIGNATURE-----','privateSignatureValue','-----END PGP SIGNATURE-----',''].join('\r\n');
  for (const input of [body,signed]) {
    const f=observe(input);
    assert.deepEqual(statuses(f),['pass','pass','pass']);
    assert.equal(f.contacts,2);assert.equal(f.canonicalMatches,true);
    assert.doesNotMatch(JSON.stringify(f),/private|example\.org|secret|SignatureValue/);
  }
});
test('unknown optional fields are allowed, but foreign canonical, non-HTTPS web contact, missing fields and malformed syntax are distinct',()=>{
  const base=[contact,expires].join('\n');
  assert.deepEqual(statuses(observe(base+'\nX-Example: future protocol')),['pass','pass','pass']);
  assert.deepEqual(statuses(observe(base+'\nCanonical: https://other.example/security.txt')),['pass','pass','warn']);
  assert.deepEqual(statuses(observe('Contact: http://example.org/help\n'+expires)),['warn','pass','warn']);
  assert.deepEqual(statuses(observe('Contact: private-team@example.org\n'+expires)),['warn','pass','warn']);
  assert.deepEqual(statuses(observe(contact)),['pass','warn','warn']);
  assert.equal(statuses(observe('Contact: xmpp:private@example.org\n'+expires))[0],'unknown');
  assert.deepEqual(statuses(observe(base+'\n'+expires)),['pass','warn','warn']);
  assert.deepEqual(statuses(observe(base+'\nmalformed')),['pass','pass','warn']);
});
test('expired, offset timezone, invalid calendar days and leap-year dates are compared with observation time',()=>{
  for (const date of ['2026-11-27T03:00:00+03:00','2025-10-01T00:00:00Z']) {
    assert.deepEqual(statuses(observe(contact+'\nExpires: '+date)),['pass','fail','pass']);
  }
  for (const date of ['2027-02-29T00:00:00Z','2027-12-04','2027-12-02T24:00:00Z','2027-12-02T03:00:00+26:12']) {
    assert.deepEqual(statuses(observe(contact+'\nExpires: '+date)),['pass','warn','warn']);
  }
  assert.deepEqual(statuses(observe(contact+'\nExpires: 2028-02-29T00:00:00Z')),['pass','pass','pass']);
});
test('missing, redirect, unavailable, oversized and wrong-type policy responses remain distinguishable',()=>{
  for (const status of [404,410]) assert.deepEqual(statuses(observe('',{status})),['warn','na','na']);
  for (const status of [302,403,500]) assert.deepEqual(statuses(observe('',{status})),['unknown','unknown','unknown']);
  const body=contact+'\n'+expires;
  for (const f of [observe(body,{truncated:true}),observe(body,{bytes:Buffer.alloc(65537)}),summarizeSecurityTxt(null,checkedAt)]) {
    assert.deepEqual(statuses(f),['unknown','unknown','unknown']);
  }
  assert.deepEqual(statuses(observe(body,{contentType:'text/html'})),['warn','unknown','warn']);
  assert.deepEqual(statuses(observe(body,{bytes:Buffer.from([0xc2,0xff])})),['warn','unknown','warn']);
  assert.deepEqual(statuses(observe('-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n'+body)),['warn','unknown','warn']);
});
test('natural policy error retains only structural header facts, and incomplete error evidence stays unconfirmed',()=>{
  const securityTxt=observe('',{status:404,headers:{'content-type':['text/html; charset=utf-8'],server:['PrivateCMS/1.2.3'],'x-content-type-options':['nosniff'],'set-cookie':['private-cookie=secret-value']}});
  assert.equal(securityTxt.errorHeaders.html,true);
  assert.doesNotMatch(JSON.stringify(securityTxt),/private|secret|PrivateCMS|1\.2\.3/);
  const check=(headers,n)=>rules.ops127({securityTxt,headers}).find(r=>r.number===n).status;
  assert.equal(check({'content-security-policy':"default-src 'self'"},78),'warn');
  assert.equal(check({'x-content-type-options':'nosniff'},78),'pass');
  assert.equal(check({},78),'unknown');
  assert.equal(check({},122),'warn');
});
