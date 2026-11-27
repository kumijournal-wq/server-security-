import https from 'node:https';
import { isIP } from 'node:net';
import { declaredCorsHeaders } from './headers127.mjs';
import { publicErrorHeaders } from './policy-auto.mjs';
import { isPublicAddress } from './public-address.mjs';

export const stylesheetPath = /^\/(?:[a-z0-9_-]+\/){0,6}[a-z0-9_-]+(?:\.[a-z0-9_-]+)*\.css$/i;

// Only read status and headers of a single ordinary stylesheet linked by the input page.
export function observeStylesheet(page,address,signal,path,get=https.get) {
  if (typeof path!=='string' || path.length>240 || !stylesheetPath.test(path) ||
      page.protocol!=='https:' || !isPublicAddress(address)) return Promise.resolve(null);
  return new Promise((resolve,reject)=>{
    const req=get({hostname:address,port:443,family:isIP(address),servername:page.hostname,
      agent:false,method:'GET',path,signal,rejectUnauthorized:true,maxHeaderSize:32768,
      headers:{Host:page.hostname,Accept:'text/css,*/*;q=0.1','Accept-Encoding':'identity','User-Agent':'SiteSignal/4.0',Connection:'close'}},res=>{
      try {
        const status=res.statusCode;
        if (!Number.isInteger(status) || status<100 || status>599) return resolve(null);
        const facts={state:'observed',status};
        if (status>=200 && status<300) Object.assign(facts,declaredCorsHeaders(res.headersDistinct));
        if (status>=400) facts.errorHeaders=publicErrorHeaders(res.headersDistinct);
        resolve(facts);
      } finally { res.destroy(); }
    });
    req.on('error',reject);
  });
}
