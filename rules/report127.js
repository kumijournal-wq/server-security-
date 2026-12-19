// A failed HTTPS observation still yields the full checklist. Keep only facts
// that are independent of an HTML document; never grade unobserved headers as missing.
function makeReport127(snapshot,engines) {
  const failure=snapshot.pageFailure;
  const legacy=engines.evaluate(snapshot,Boolean(failure));
  const rows=[
    ...engines.transport127(snapshot,legacy,engines.evaluate),
    ...engines.page127(snapshot),
    ...engines.ops127(snapshot),
  ].sort((a,b)=>a.number-b.number);
  if (rows.length!==127 || rows.some((row,i)=>row.number!==i+1 || !row.advice || !row.evidence ||
      row.source!=='auto' || row.question || !['pass','warn','fail','unknown','na'].includes(row.status))) {
    throw new Error('127項目の診断ルールの構成を確認してください。');
  }
  const entryReasons={
    4:'入力したHTTPSページだけを取得したため、HTTP入口の応答は未観測です。',
    69:'単一ページ診断ではsecurity.txtを取得していません。',
    70:'単一ページ診断ではsecurity.txtの期限・書式を確認していません。',
    71:'単一ページ診断ではrobots.txtを取得していません。',
    72:'単一ページ診断ではサイトマップを取得していません。',
    91:'単一ページ診断では連絡先の公開文書を取得していません。'
  };
  const checks=rows.map(row=>{
    let result=row;
    if (failure) {
      const dns=row.number>=61 && row.number<=67 || row.number>=92 && row.number<=94;
      const observedTls=snapshot.tls?.authorized===true && [2,3,80,81,82].includes(row.number);
      const observedAuth=row.number===127 && failure.code==='REDIRECT' && snapshot.tls?.authorized===true &&
        [301,302,303,307,308].includes(snapshot.statusCode) && ['code-s256','front-channel-token','plain-challenge','http-endpoint','unspecified'].includes(snapshot.oauthRedirect);
      if (row.number===33 && /^https:\/\/[^/]+\/$/.test(snapshot.url) && Number.isInteger(snapshot.statusCode) && snapshot.statusCode>=400) {
        result={...row,status:'fail',evidence:'入力されたトップページはHTTP '+snapshot.statusCode+' を返しました。'};
      } else if (!dns && !observedTls && !observedAuth && row.number!==4 && !(row.number===83 && snapshot.redirectDowngrade===true)) {
        result={...row,status:'unknown',evidence:'対象HTMLの観測を完了できませんでした。'+failure.message};
      }
    }
    if (snapshot.scope==='entry') {
      const dnsRule=row.number>=61 && row.number<=66 || row.number>=92 && row.number<=94 || row.number===67 && !snapshot.dnssec;
      const reason=dnsRule?'この項目に必要なDNSレコードは、今回の単一ページ診断では照会していません。':entryReasons[row.number];
      if (reason) result={...row,status:'unknown',evidence:reason};
    }
    return {...result,id:row.id || 'ref-'+row.number};
  });
  const extra=engines.extended(snapshot);
  checks.push(...extra);
  const catalog=extra.length?{catalog:{version:snapshot.extensions.version,checkedAt:snapshot.extensions.checkedAt,added:extra.length}}:{};
  return engines.score127({...catalog,edition:127,revision:5,scope:snapshot.scope==='entry'?'entry':'full',mode:'url-only',url:snapshot.url,requestedUrl:snapshot.requestedUrl || snapshot.url,
    checkedAt:snapshot.checkedAt,pageFailure:failure || null,pagesObserved:failure?0:1+(snapshot.pages?.length || 0),checks});
}
if (typeof module!=='undefined' && module.exports) module.exports={makeReport127};
