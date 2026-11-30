import assert from 'node:assert/strict';
import { summarizeDeclaredScript, summarizeHtml } from '../collector/page127.mjs';
import { summarizeSitemap } from '../collector/public35.mjs';

const page = new URL('https://example.com/');
const html = summarizeHtml(Buffer.from('<!doctype html><html lang="en"><title>Example</title></html>'), {
  url: page.href, contentType: 'text/html; charset=utf-8',
});
assert.equal(html.parsed, true, 'parse5 must parse the HTML');
const script = summarizeDeclaredScript(Buffer.from('const example = 1;'));
assert.equal(script.parsed, true, 'acorn must parse the script');
const xml = '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://example.com/</loc></url></urlset>';
const sitemap = summarizeSitemap({ status: 200, contentType: 'application/xml', bytes: Buffer.from(xml) }, page);
assert.equal(sitemap.publicMatches, 1, 'saxes must parse the sitemap');
console.log('Verified HTML, JavaScript and XML parsing with Node ' + process.version);
