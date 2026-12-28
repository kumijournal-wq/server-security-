import {summarizeHtml} from '../collector/page127.mjs';

// Fictional site, same observations and engine as an ordinary diagnosis.
// The example never visits a site or modifies the user's comparison baseline.
export function wordpressSnapshot(sample, fixed=false) {
  const data=structuredClone(sample);
  data.headers['set-cookie']=['__Host-cookie=; Path=/; Secure; HttpOnly; SameSite=Lax'];
  data.headers['strict-transport-security']=['max-age=31536000'];
  data.headerFacts.legacyCrossDomain=fixed?'none':'absent';
  if (!fixed) {
    delete data.headers['x-content-type-options'];
    delete data.headers['referrer-policy'];
  }
  const root = fixed ? 'https://sample.example/' : 'http://sample.example/';
  const html='<!doctype html><html lang="ja"><head><meta charset="utf-8"><title>海辺の図書室</title>'+
    (fixed?'':'<meta name="generator" content="WordPress">')+
    '<link rel="stylesheet" href="https://assets.example.invalid/layout.css">'+
    '<link rel="canonical" href="'+root+'"><link rel="stylesheet" href="'+root+'wp-content/themes/sample/style.css">'+
    '</head><body><a href="/about" target="_blank"'+(fixed?' rel="noopener"':'')+'>図書室について</a></body></html>';
  data.html=summarizeHtml(Buffer.from(html),{url:data.url,contentType:'text/html; charset=utf-8'});
  return data;
}
