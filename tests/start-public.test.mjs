import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { WORKFLOW_ID } from '../web/server.mjs';

// Represent an already running backend without connecting to the developer's own service.
const occupiedBackend = `
import { Server } from 'node:http';
globalThis.fetch = async () => Response.json({app:'n8n-site-check',workflowId:${JSON.stringify(WORKFLOW_ID)},ready:true});
Server.prototype.listen = function(port,host) {
  if (port!==17840 || host!=='127.0.0.1') throw Error('unexpected listen');
  this.emit('error',Object.assign(Error('backend port is occupied'),{code:'EADDRINUSE'}));
  return this;
};`;
const launch = extra => spawnSync(process.execPath,[
  '--import','data:text/javascript,'+encodeURIComponent(occupiedBackend),
  fileURLToPath(new URL('../scripts/start.mjs',import.meta.url)),...extra,
],{encoding:'utf8',timeout:5000,env:{...process.env,SITE_CHECK_PUBLIC_ORIGIN:'https://site-signal-ci.example',
  PORT:'8080',SITE_CHECK_N8N_BIN:fileURLToPath(import.meta.url)}});

test('hosted startup must own the backend even when another ready UI reports the correct workflow',{
  skip:Number(process.versions.node.split('.')[0])<24 ? 'The launcher requires Node 24 or later' : false,
},()=>{
  const hosted=launch(['--public']);
  assert.equal(hosted.status,1,hosted.stderr);
  assert.match(hosted.stderr,/backend port is occupied/);
  const local=launch([]);
  assert.equal(local.status,0,local.stderr);
  assert.match(local.stdout,/診断画面/);
});
