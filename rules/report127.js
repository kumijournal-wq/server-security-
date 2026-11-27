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
  const checks=rows.map(row=>{
    let result=row;
    if (failure) {
      const dns=row.number>=61 && row.number<=67 || row.number>=92 && row.number<=94;
      const observedTls=snapshot.tls?.authorized===true && [2,3,80,81,82].includes(row.number);
      if (row.number===33 && /^https:\/\/[^/]+\/$/.test(snapshot.url) && Number.isInteger(snapshot.statusCode) && snapshot.statusCode>=400) {
        result={...row,status:'fail',evidence:'入力されたトップページはHTTP '+snapshot.statusCode+' を返しました。'};
      } else if (!dns && !observedTls && row.number!==4 && !(row.number===83 && snapshot.redirectDowngrade===true)) {
        result={...row,status:'unknown',evidence:'対象HTMLの観測を完了できませんでした。'+failure.message};
      }
    }
    return {...result,id:row.id || 'ref-'+row.number};
  });
  return engines.score127({edition:127,revision:3,mode:'url-only',url:snapshot.url,requestedUrl:snapshot.requestedUrl || snapshot.url,
    checkedAt:snapshot.checkedAt,pageFailure:failure || null,pagesObserved:failure?0:1+(snapshot.pages?.length || 0),checks});
}
if (typeof module!=='undefined' && module.exports) module.exports={makeReport127};
