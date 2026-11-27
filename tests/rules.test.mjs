import test from 'node:test';
import assert from 'node:assert/strict';
import rules from '../rules/evaluate.js';

const { evaluate } = rules;
const baseline = {
  url: 'https://site.example/',
  checkedAt: '2026-11-01T12:00:00Z',
  statusCode: 200,
  headers: {
    'content-type': 'text/html; charset=utf-8',
    'strict-transport-security': 'max-age=31536000; includeSubDomains',
    'content-security-policy': "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
    'referrer-policy': 'strict-origin-when-cross-origin',
    'x-content-type-options': 'nosniff',
    'set-cookie': ['cookie=; HttpOnly; Secure; SameSite=None; Partitioned'],
  },
  tls: { authorized: true, protocol: 'TLSv1.3', validTo: '2026-12-01T12:00:00Z' },
};
const reportFor = headers => evaluate({ ...baseline, headers: { ...baseline.headers, ...headers } });
function status(report, id) {
  return report.checks.find(c => c.id === id).status;
}

test('17 distinct checks produce complete weighted results for an HTML response', () => {
  const report = evaluate(baseline);
  assert.equal(report.checks.length, 17);
  assert.equal(new Set(report.checks.map(c => c.id)).size, 17);
  assert.equal(new Set(report.checks.map(c => c.category)).size, 4);
  assert.deepEqual(report.summary, { pass: 17, warn: 0, fail: 0, na: 0, unknown: 0 });
  assert.equal(report.score, 100);
  assert.equal(report.grade, 'A');
  for (const check of report.checks) {
    assert.ok(check.evidence && check.advice && check.title);
    assert.ok(['high', 'medium', 'low'].includes(check.priority));
  }
  assert.equal(evaluate(baseline).checkedAt, baseline.checkedAt);
});

test('missing TLS metadata and absent cookies do not earn or lose points', () => {
  const report = evaluate({ ...baseline, tls: {}, headers: { ...baseline.headers, 'set-cookie': undefined } });
  assert.equal(report.summary.na, 4);
  assert.equal(report.summary.unknown, 3);
  assert.equal(report.score, 100);
});

test('failure and partial confirmation follow the weighted denominator', () => {
  const report = reportFor({
    'set-cookie': undefined,
    'x-content-type-options': undefined,
    'referrer-policy': undefined,
  });
  // 29 possible points on the 13 applicable checks. Missing nosniff loses 2,
  // and default referrer policy earns one half of its low-priority point.
  assert.equal(report.summary.na, 4);
  assert.equal(report.score, Math.round(100 * (29 - 2 - 0.5) / 29));
});

test('report-only does not enforce CSP; header-only judgments remain scoped', () => {
  const report = reportFor({
    'content-security-policy': undefined,
    'content-security-policy-report-only': "default-src 'none'; frame-ancestors 'none'",
  });
  assert.equal(status(report, 'csp-enforced'), 'warn');
  for (const id of ['csp-inline', 'csp-eval', 'csp-object', 'csp-base']) assert.equal(status(report, id), 'na');
  assert.equal(status(report, 'frame-policy'), 'fail');
});

test('CSP script element policy and eval follow different fallbacks; intersection of policies is restrictive', () => {
  const headers = { 'content-security-policy': "script-src 'unsafe-eval' 'unsafe-inline'; script-src-elem 'nonce-YQ==' 'unsafe-inline'" };
  const initial = reportFor(headers);
  assert.equal(status(initial, 'csp-inline'), 'pass');
  assert.equal(status(initial, 'csp-eval'), 'warn');
  const combined = reportFor({ 'content-security-policy': [headers['content-security-policy'], "default-src 'none'"] });
  assert.equal(status(combined, 'csp-eval'), 'pass');
  assert.equal(status(combined, 'csp-object'), 'pass');
  assert.equal(status(combined, 'csp-base'), 'warn');
  assert.equal(status(combined, 'frame-policy'), 'fail');
});

test('first directive wins inside a policy; strict-dynamic and valid nonce/hash override unsafe-inline', () => {
  for (const extra of ["'strict-dynamic'", "'sha256-YQ=='", "'nonce-YQ=='"]) {
    assert.equal(status(reportFor({ 'content-security-policy': "script-src 'unsafe-inline' " + extra }), 'csp-inline'), 'pass');
  }
  assert.equal(status(reportFor({
    'content-security-policy': "script-src 'unsafe-inline' 'nonce-?'; script-src 'none'",
  }), 'csp-inline'), 'warn');
  assert.equal(status(reportFor({ 'content-security-policy': "script-src 'unsafe-inline' 'unsafe-eval', script-src 'none'" }), 'csp-eval'), 'pass');
});

test('enforced frame-ancestors overrides XFO; report-only and default-src do not', () => {
  const common = { 'x-frame-options': 'DENY' };
  assert.equal(status(reportFor({ ...common, 'content-security-policy': "frame-ancestors * 'none'" }), 'frame-policy'), 'warn');
  assert.equal(status(reportFor({ ...common, 'content-security-policy': "default-src 'none'", 'content-security-policy-report-only': 'frame-ancestors *' }), 'frame-policy'), 'pass');
  assert.equal(status(reportFor({ 'content-security-policy': 'frame-ancestors https://embed.example' }), 'frame-policy'), 'pass');
});

test('HSTS first header, duplicate directives, disablement and quoted values', () => {
  for (const field of ['max-age=0', 'max-age=-2', 'max-age=3; Max-Age=20', 'max-age=1; includeSubDomains=bad', 'max-age="2x"']) {
    const report = reportFor({ 'strict-transport-security': field });
    assert.equal(status(report, 'hsts'), 'fail');
    assert.equal(status(report, 'hsts-duration'), 'na');
  }
  assert.equal(status(reportFor({ 'strict-transport-security': ['max-age="60"; custom="a;b"', 'max-age=0'] }), 'hsts-duration'), 'warn');
});

test('referrer fallback and MIME sniffing use the effective token', () => {
  const a = reportFor({ 'referrer-policy': 'no-referrer, unsafe-url, unknown-policy', 'x-content-type-options': 'invalid, nosniff' });
  assert.equal(status(a, 'referrer'), 'fail');
  assert.equal(status(a, 'nosniff'), 'fail');
  const b = reportFor({ 'referrer-policy': ['unsafe-url', 'strict-origin'], 'x-content-type-options': ['NOSNIFF','invalid'] });
  assert.equal(status(b, 'referrer'), 'pass');
  assert.equal(status(b, 'nosniff'), 'pass');
});

test('reports omit cookie identities, contents, nonce and third-party hosts', () => {
  const report = reportFor({
    'set-cookie': ['actualName=secretValue; SameSite=None; Partitioned', 'x=y; Secure; SameSite=Strict'],
    'content-security-policy': "script-src 'unsafe-inline' 'nonce-privateABC'; frame-ancestors https://partner.example",
  });
  assert.equal(status(report, 'cookie-cross-site'), 'fail');
  assert.equal(status(report, 'cookie-httponly'), 'warn');
  assert.equal(status(report, 'cookie-samesite'), 'pass');
  assert.equal(status(report, 'cookie-secure'), 'fail');
  assert.doesNotMatch(JSON.stringify(report), /actualName|secretValue|privateABC|partner\.example/);
});

test('an explicit SameSite=None check applies to the effective last attribute', () => {
  const r = reportFor({ 'set-cookie': ['cookie=; SameSite=None; SameSite=Lax'] });
  assert.equal(status(r, 'cookie-cross-site'), 'na');
});

test('expiry uses observation time, including the 14-day boundary and expired time', () => {
  const expiry = end => evaluate({ ...baseline, tls: { ...baseline.tls, validTo: end } });
  assert.equal(status(expiry('2026-11-15T12:00:00Z'), 'tls-expiry'), 'warn');
  assert.equal(status(expiry('2026-11-15T12:00:01Z'), 'tls-expiry'), 'pass');
  assert.equal(status(expiry('2026-11-01T11:59:59Z'), 'tls-expiry'), 'fail');
});

test('redirect, HTTP error, non-HTML, missing or ambiguous media type do not get a grade', () => {
  for (const statusCode of [301, 403, 501]) {
    assert.throws(() => evaluate({ ...baseline, statusCode }), /HTML/);
  }
  for (const type of ['application/json', 'text/html-archive', undefined]) {
    assert.throws(() => reportFor({ 'content-type': type }), /HTML/);
  }
});
