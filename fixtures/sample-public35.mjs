import {readPublicGuidance} from '../collector/public35.mjs';

// New public documents for the unchanged two-page fictional site.
export function samplePublicGuidance(page,children) {
  const bodies={
    '/robots.txt':['text/plain; charset=utf-8','User-agent: *\nAllow: /\nSitemap: https://sample.example/sitemap.xml\n'],
    '/sitemap.xml':['application/xml','<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://sample.example/</loc></url><url><loc>https://sample.example/about</loc></url></urlset>'],
  };
  const read=async url=>{
    const [contentType,text]=bodies[url.pathname];
    return {status:200,bytes:Buffer.from(text),contentType};
  };
  return readPublicGuidance(page,'',new AbortController().signal,children,read);
}
