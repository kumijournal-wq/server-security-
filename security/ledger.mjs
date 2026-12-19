import { randomUUID } from 'node:crypto';
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { collectUpdates } from './feed.mjs';
import { assessUpdates } from './workflow.mjs';

const interval=6*3600_000;
export function publicState(ledger,now=Date.now()) {
  const last=ledger?.latest?.feed;
  if (!last) return {state:'pending',checkedAt:null};
  const age=now-Date.parse(last.checkedAt);
  return {state:!Number.isFinite(age)||age<0||age>interval+3600_000?'stale':last.errors.length?'partial':'checked',
    checkedAt:last.checkedAt};
}

export async function createMaintenance({directory,currentVersion,collect=collectUpdates,now=Date.now}) {
  await mkdir(directory,{recursive:true,mode:0o700});
  const path=join(directory,'security-updates.json');
  let data={history:[]}, pending=null, collecting=false;
  try {
    const saved=JSON.parse(await readFile(path,'utf8'));
    if (!Array.isArray(saved.history)||!saved.latest?.feed?.checkedAt) throw Error('invalid');
    data=saved;
  } catch (e) {
    if (e.code!=='ENOENT') console.warn('更新台帳を読み込めませんでした。次回の取得時に再構築します。');
  }
  return {
    read:()=>({...data,summary:publicState(data,now())}),
    async begin(){
      if (collecting) return null;
      if(pending && now()-pending.time<60000) return pending.value;
      collecting=true;
      try {
        const previous=data.complete||null;
        const cached=data.latest?.feed;
        const elapsed=now()-Date.parse(cached?.checkedAt);
        const feed=cached && cached.currentVersion===currentVersion && elapsed>=0 && elapsed<60000
          ? cached : await collect({currentVersion});
        const value={id:randomUUID(),feed,previous};
        pending={time:now(),value};
        return value;
      } finally { collecting=false; }
    },
    async commit({id,review}={}){
      if (!pending || id!==pending.value.id || now()-pending.time>120000 ||
          !isDeepStrictEqual(review,assessUpdates(pending.value))) return null;
      const {feed}=pending.value;
      pending=null;
      if (data.latest?.feed.checkedAt!==feed.checkedAt) {
        const next={latest:{feed,review},complete:feed.errors.length?data.complete||null:feed,
          history:[{checkedAt:feed.checkedAt,version:feed.currentVersion,status:review.status,
            newIds:review.newIds,errors:feed.errors.length},...data.history].slice(0,120)};
        const temporary=path+'.'+randomUUID()+'.tmp';
        await writeFile(temporary,JSON.stringify(next,null,2)+'\n',{mode:0o600,flag:'wx'});
        await rename(temporary,path);
        data=next;
      }
      const summary=publicState(data,now());
      console.info('Site Signal 公式情報の確認',summary.checkedAt,summary.state,review.status);
      return {ok:true,...summary};
    }
  };
}

const esc=value=>String(value??'未確認').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;');
const date=s=>s?new Date(s).toLocaleString('ja-JP',{timeZone:'Asia/Tokyo'}):'未確認';
export function renderLedger({summary,latest,complete,history}) {
  const feed=latest?.feed;
  const label={pending:'最初の確認を待っています',checked:'取得完了',partial:'一部取得できませんでした',stale:'最終確認から7時間以上経過しています'};
  const list=a=>a.map(t=>'<li>'+esc(t)+'</li>').join('');
  const shown=feed?.errors.length && complete?complete:feed;
  const notices=(shown?.advisories||[]).map(row=>'<li><a href="https://github.com/n8n-io/n8n/security/advisories/'+encodeURIComponent(row.id)+'">'+esc(row.id)+'</a>　'+esc(row.severity)+'　'+esc(row.title)+'</li>').join('');
  return '<!doctype html><html lang="ja"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'+
    '<title>セキュリティ更新管理 | Site Signal</title><link rel="stylesheet" href="/style.css">'+
    '<main class="shell maintenance"><a href="/">← Site Signal</a><h2>セキュリティ更新管理</h2>'+
    '<p>n8n が毎日 0・6・12・18 時の各15分に確認します（日本時間）。</p><h3>'+esc(label[summary.state])+'　'+date(summary.checkedAt)+'</h3>'+
    '<p>全情報を取得できた最終日時　'+date(complete?.checkedAt)+'</p><ul>'+list([...(feed?.errors||[]),...(latest?.review.messages||[])])+'</ul>'+
    '<h3>バージョン照合</h3><p>稼働中の n8n　'+esc(feed?.currentVersion)+' ／ 同系列の保守版　'+esc(feed?.latestVersion)+
    ' ／ 公式安定版　'+esc(feed?.stableVersion)+' ／ OWASP ASVS　'+esc(feed?.asvs?.version)+'</p>'+
    '<p><a href="https://github.com/kumijournal-wq/server-security-/pulls">更新候補とテスト結果</a>　<a href="https://github.com/OWASP/ASVS/releases">OWASP ASVS</a></p>'+
    '<h3>n8n 公式のお知らせ（直近最大10件）</h3><p>参照日時　'+date(shown?.checkedAt)+'。稼働版に影響するかは各リンクの対象バージョンを確認してください。</p>'+
    '<ul>'+notices+'</ul><h3>確認履歴</h3><ol>'+list(history.slice(0,12).map(row=>date(row.checkedAt)+'　新着 '+row.newIds.length+'件 ／ 取得エラー '+row.errors+'件'))+
    '</ol><p><a href="/api/maintenance">更新台帳をJSONで表示</a></p></main></html>';
}
