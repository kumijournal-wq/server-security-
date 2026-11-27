import http from 'node:http';
import https from 'node:https';
import { isIP } from 'node:net';
import { declaredCorsHeaders } from './headers127.mjs';
import { publicErrorHeaders, summarizeSecurityTxt } from './policy-auto.mjs';

function connection(page, address, signal) {
  return { hostname:address, family:isIP(address), agent:false, signal, maxHeaderSize:32768,
    headers:{Host:page.hostname,'User-Agent':'SiteSignal/3.0','Accept-Encoding':'identity',Connection:'close'} };
}

// A HEAD on the HTTP root only. Its Location is classified without making another request.
export function httpEntryHead(page, address, signal, send=http.request) {
  return new Promise((resolve,reject)=>{
    const req=send({...connection(page,address,signal),port:80,path:'/',method:'HEAD'}, res=>{
      let redirect='none';
      const value=res.headers.location;
      if (value) {
        try {
          const target=new URL(value,'http://'+page.hostname+'/');
          const sameSite=target.hostname.replace(/^www\./,'')===page.hostname.replace(/^www\./,'');
          redirect=target.protocol==='https:' ? (sameSite && !target.port && !target.username && !target.password ? 'same-https' : 'other-https')
            : target.protocol==='http:' ? 'http' : 'invalid';
        } catch { redirect='invalid'; }
      }
      resolve({state:'observed',status:res.statusCode,redirect}); res.destroy();
    });
    req.on('error',reject); req.end();
  });
}

// Only local processing receives document bytes; the workflow receives reduced facts.
export function readPublicFile(url, address, signal, send=https.get) {
  return new Promise((resolve,reject)=>{
    const req=send({...connection(url,address,signal),port:443,servername:url.hostname,rejectUnauthorized:true,path:url.pathname}, async res=>{
      const contentType=res.headers['content-type'] || '';
      const data={status:res.statusCode,contentType,headers:res.headersDistinct,url:url.href,bytes:Buffer.alloc(0),truncated:false};
      try {
        if (res.statusCode>=200 && res.statusCode<300) {
          if (res.headers['content-encoding'] && res.headers['content-encoding']!=='identity') data.truncated=true;
          else {
            const chunks=[]; let size=0;
            for await (const chunk of res) {
              if (size+chunk.length>65536) { data.truncated=true; break; }
              size+=chunk.length; chunks.push(chunk);
            }
            if (!data.truncated) data.bytes=Buffer.concat(chunks,size);
          }
        }
        resolve(data);
      } catch (error) { reject(error); }
      finally { res.destroy(); }
    });
    req.on('error',reject);
  });
}

export async function readSecurityPolicy(page,address,signal,now) {
  const raw=await readPublicFile(new URL('/.well-known/security.txt',page),address,signal);
  return summarizeSecurityTxt(raw,now);
}

export async function readManifest(page,address,signal,read=readPublicFile) {
  const raw=await read(page,address,signal);
  if (raw.status>=400 && raw.status<=599) {
    return {state:[404,410].includes(raw.status)?'missing':'unavailable',status:raw.status,errorHeaders:publicErrorHeaders(raw.headers)};
  }
  if (raw.status!==200 || raw.truncated) return {state:'unavailable',status:raw.status};
  if (!/^application\/(?:manifest\+json|json)(?:\s*;|$)/i.test(raw.contentType)) return {state:'invalid',status:raw.status};
  try {
    const parsed=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(raw.bytes));
    const valid=parsed!==null && typeof parsed==='object' && !Array.isArray(parsed);
    return {state:valid?'valid':'invalid',status:raw.status,...(valid?declaredCorsHeaders(raw.headers):{})};
  } catch { return {state:'invalid',status:raw.status}; }
}
