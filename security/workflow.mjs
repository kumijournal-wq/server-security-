import {chooseHeaders} from './catalog.mjs';
// A private n8n workflow, independent of visitors' requests.
export const MAINTENANCE_ID='SiteSignalMaintenance';
export const MAINTENANCE_HOOK='site-signal-maintenance';
export const SCHEDULE='15 * * * *';

export function assessUpdates({feed,previous,active,covered}) {
  const known=new Set(previous?.advisories.map(row=>row.id) || []);
  const added=feed.advisories.filter(row=>!known.has(row.id));
  const messages=[];
  if (feed.errors.length) messages.push('一部の公式情報を取得できませんでした。前回の正常時の情報と区別し、次回再確認します。');
  if (feed.updateAvailable===true) messages.push('同じ系列の保守版が公開されています。更新PRのテスト結果を確認してください。');
  if (feed.majorUpgradeAvailable===true) messages.push('新しいメジャー版があります。移行手順と拡張機能の互換性を別環境で確認してください。');
  if (feed.asvs && previous?.asvs && previous.asvs.version!==feed.asvs.version)
    messages.push('OWASP ASVSの版が変わりました。該当する診断項目・対策とテストを見直してください。');
  if (added.length) messages.push((previous?'新しく確認した情報':'初回に取得した情報')+'が'+added.length+'件あります。対象バージョンと適用条件は公式情報で確認してください。');
  const high=added.filter(item=>['high','critical'].includes(item.severity)).length;
  const catalog=feed.recommended && active && covered
    ? chooseHeaders({active,covered,recommended:feed.recommended}) : null;
  if (catalog?.added.length) messages.push('次回の診断から追加　'+catalog.added.join('、'));
  if (catalog?.removed.length) messages.push('推奨一覧から外れた項目の確認が必要です。自動削除は行いません。');
  if (catalog?.hold) messages.push('一覧の大幅な変更を保留しました。管理者が内容を確認してください。');
  const delta=feed.requirements;
  if (delta && (delta.added.length || delta.changed.length || delta.removed.length))
    messages.push('ASVSに追加・改訂・削除があります。確認対象の要件番号を管理台帳に記録しました。');
  return {newIds:added.map(row=>row.id),high,messages,...(catalog?{catalog}:{}),
    status:feed.errors.length?'partial':high?'priority':messages.length?'review':'checked'};
}

export function buildMaintenance({node,uuid,edge}) {
  const timer='毎時15分に公式情報を確認', trigger='起動時の確認', collect='固定した公式情報源を取得',
    review='保守版・推奨ヘッダー・ASVS要件の差分を照合', record='更新台帳に記録';
  const call=(name,path,x,body)=>node(name,'httpRequest',4.2,[x,100],{
    method:'POST',url:'http://127.0.0.1:17840/internal/updates/'+path,
    sendHeaders:true,headerParameters:{parameters:[{name:'X-Site-Signal',value:'maintenance-v1'}]},
    sendBody:true,specifyBody:'json',jsonBody:body,
    options:{timeout:30000,redirect:{redirect:{followRedirects:false}},response:{response:{responseFormat:'json'}}}
  });
  const nodes=[
    node(timer,'scheduleTrigger',1.2,[0,0],{rule:{interval:[{field:'cronExpression',expression:SCHEDULE}]}}),
    node(trigger,'webhook',2.1,[0,200],{httpMethod:'POST',path:MAINTENANCE_HOOK,responseMode:'lastNode',options:{}},{webhookId:uuid(trigger)}),
    call(collect,'collect',260,'{}'),
    node(review,'code',2,[520,100],{jsCode:chooseHeaders.toString()+'\n'+assessUpdates.toString()+'\nconst data=$input.first().json;\nreturn [{json:{id:data.id,review:assessUpdates(data)}}];'}),
    call(record,'commit',780,'={{ $json }}'),
  ];
  const connections=Object.fromEntries([[timer,collect],[trigger,collect],[collect,review],[review,record]].map(([a,b])=>[a,{main:[edge(b)]}]));
  return {name:'Site Signal | セキュリティ更新管理',id:MAINTENANCE_ID,versionId:uuid(JSON.stringify(nodes)),
    active:false,nodes,connections,settings:{executionOrder:'v1',timezone:'Asia/Tokyo',
      saveDataErrorExecution:'none',saveDataSuccessExecution:'none',saveManualExecutions:false,saveExecutionProgress:false},pinData:{}};
}
