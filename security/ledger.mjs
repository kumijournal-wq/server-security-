import { randomUUID } from 'node:crypto';
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { collectStandards } from './standards.mjs';
import { currentCatalog, covered, catalogSummary } from './catalog.mjs';
import { assessUpdates } from './workflow.mjs';

const staleAfter=90*60_000;
export function publicState(ledger,now=Date.now()) {
  const last=ledger?.latest?.feed;
  if (!last) return {state:'pending',checkedAt:null};
  const age=now-Date.parse(last.checkedAt);
  return {state:!Number.isFinite(age)||age<0||age>staleAfter?'stale':last.errors.length?'partial':'checked',
    checkedAt:last.checkedAt};
}

export async function createMaintenance({directory,currentVersion,collect=collectStandards,now=Date.now}) {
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
        const value={id:randomUUID(),feed,previous,active:currentCatalog(data.catalog).names,covered:[...covered]};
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
        const catalog=review.catalog && !review.catalog.hold
          ? currentCatalog({names:review.catalog.names,checkedAt:feed.checkedAt})
          : currentCatalog(data.catalog);
        const asvs=feed.requirements?{...feed.requirements,checkedAt:feed.checkedAt}:data.asvs;
        const next={catalog,asvs,latest:{feed,review},complete:feed.errors.length?data.complete||null:feed,
          history:[{checkedAt:feed.checkedAt,version:feed.currentVersion,status:review.status,
            newIds:review.newIds,errors:feed.errors.length,added:review.catalog?.added||[],total:catalogSummary(catalog).total},...data.history].slice(0,120)};
        const temporary=path+'.'+randomUUID()+'.tmp';
        await writeFile(temporary,JSON.stringify(next,null,2)+'\n',{mode:0o600,flag:'wx'});
        await rename(temporary,path);
        data=next;
      }
      const summary=publicState(data,now());
      // Only source labels and validated counts go into the operator log.
      const unavailable=[!feed.latestVersion && 'npm',!feed.stableVersion && 'n8n-docs',
        feed.errors.some(e=>e.includes('GitHub')) && 'n8n-advisories',!feed.asvs && 'ASVS-release',
        !feed.requirements && 'ASVS-requirements',!feed.recommended && 'OWASP-headers'].filter(Boolean);
      console.info('Site Signal 公式情報の確認',summary.checkedAt,summary.state,review.status,
        'missing='+ (unavailable.join(',')||'none'),'backup='+ (feed.backups?.join(',')||'none'),
        'items='+catalogSummary(data.catalog).total,'ASVS='+(feed.requirements?.count??'pending'));
      return {ok:true,...summary};
    }
  };
}

const esc=value=>String(value??'未確認').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;');
const date=s=>s?new Date(s).toLocaleString('ja-JP',{timeZone:'Asia/Tokyo'}):'未確認';
export function renderLedger({summary,latest,complete,history,catalog,asvs}) {
  const feed=latest?.feed;
  const label={pending:'最初の確認を待っています',checked:'取得完了',partial:'一部取得できませんでした',stale:'最終確認から90分を超えています'};
  const list=a=>a.map(t=>'<li>'+esc(t)+'</li>').join('');
  const shown=feed?.errors.length && complete?complete:feed;
  const notices=(shown?.advisories||[]).map(row=>'<li><a href="https://github.com/n8n-io/n8n/security/advisories/'+encodeURIComponent(row.id)+'">'+esc(row.id)+'</a>　'+esc(row.severity)+'　'+esc(row.title)+'</li>').join('');
  const info=catalogSummary(catalog);
  const names=currentCatalog(catalog).names;
  const changes=latest?.review.catalog;
  const items=names.map((name,i)=>'No.'+(128+i)+'　'+name);
  const details=asvs?'<p>ASVS '+esc(asvs.version)+' の '+esc(asvs.count)+'件を基準版 5.0.0 と照合　'+date(asvs.checkedAt)+'</p>'+
    '<ul>'+list([['追加',asvs.added],['改訂',asvs.changed],['削除候補',asvs.removed]].map(([key,ids])=>key+' '+ids.length+'件　'+ids.join('、')))+'</ul>':'<p>正式版の要件を確認中です。</p>';
  return '<!doctype html><html lang="ja"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'+
    '<title>セキュリティ更新管理 | Site Signal</title><link rel="stylesheet" href="/style.css">'+
    '<main class="shell maintenance"><a href="/">← Site Signal</a>　<a href="/vulnerabilities">脆弱性情報管理</a><h2>セキュリティ更新管理</h2>'+
    '<p>n8n が起動時と毎時15分に確認します（日本時間）。</p><h3>'+esc(label[summary.state])+'　'+date(summary.checkedAt)+'</h3>'+
    '<p>全情報を取得できた最終日時　'+date(complete?.checkedAt)+'</p><ul>'+list([...(feed?.errors||[]),...(latest?.review.messages||[])])+'</ul>'+
    (feed?.backups?.length?'<p>公式の予備配信を使用　'+esc(feed.backups.join('、'))+'</p>':'')+
    '<h3>実測 '+info.total+'項目　基本127件 ＋ 追加'+info.added+'件</h3>'+
    '<p>推奨一覧の確認　'+date(info.checkedAt)+' ／ 版 '+esc(info.version)+'</p>'+
    '<p><a href="https://github.com/OWASP/secure-headers-project/blob/master/ci/headers_add.json">OWASP Secure Headers</a> の追加分は、次の診断から既存の応答で確認します。サイトへの自動設定は行いません。</p>'+
    '<ul>'+list(items)+'</ul>'+
    (changes?.held.length?'<p>追加保留　'+esc(changes.held.join('、'))+'</p>':'')+
    (changes?.removed.length?'<p>削除の要確認　'+esc(changes.removed.join('、'))+'</p>':'')+
    '<h3>ASVSの要件差分</h3>'+details+'<p>公開情報で判定できない要件は管理者が確認します。自動で得点に含めません。</p>'+
    '<h3>バージョン照合</h3><p>稼働中の n8n　'+esc(feed?.currentVersion)+' ／ 同系列の保守版　'+esc(feed?.latestVersion)+
    ' ／ 公式安定版　'+esc(feed?.stableVersion)+' ／ OWASP ASVS　'+esc(feed?.asvs?.version)+'</p>'+
    '<p><a href="https://github.com/kumijournal-wq/server-security-/pulls">更新候補とテスト結果</a>　<a href="https://github.com/OWASP/ASVS/releases">OWASP ASVS</a></p>'+
    '<h3>n8n 公式のお知らせ（直近最大10件）</h3><p>参照日時　'+date(shown?.checkedAt)+'。稼働版に影響するかは各リンクの対象バージョンを確認してください。</p>'+
    '<ul>'+notices+'</ul><h3>確認履歴</h3><ol>'+list(history.slice(0,12).map(row=>date(row.checkedAt)+'　新着 '+row.newIds.length+'件 ／ 取得エラー '+row.errors+'件'+(row.total?' ／ 実測 '+row.total+'項目':'')+(row.added?.length?' ／ 追加 '+row.added.join('、'):'')))+
    '</ol><p><a href="/api/maintenance">更新台帳をJSONで表示</a></p></main></html>';
}
