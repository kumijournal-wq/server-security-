// Built into the existing scoring node. The feed supplies names only.
// Unreviewed semantics are not considered proof of protection.
function extended(snapshot) {
  const ext=snapshot.extensions;
  if (!ext) return [];
  if (!Array.isArray(ext.entries) || ext.entries.length>64 ||
      new Set(ext.entries.map(e=>e.name)).size!==ext.entries.length) throw Error('追加項目が不正です。');
  return ext.entries.map(({name,state},i)=>{
    if (typeof name!=='string' || name.length>64 || !/^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/.test(name))
      throw Error('追加項目の名前が不正です。');
    let title,advice,evidence,status='unknown';
    if (name==='clear-site-data') {
      title='閲覧データの消去指示（Clear-Site-Data）';
      advice='ログアウトなど消去が必要な応答に限定し、通常の閲覧でログイン状態や保存データが消えないことを確認します。';
      if (state==='absent') {
        status='na'; evidence='この応答にデータの消去指示はありません。ログアウト処理での消去は未確認です。';
      } else if (state==='empty') {
        status='warn'; evidence='消去指示に空の値があります。対象データを指定できているか確認してください。';
      } else {
        status='warn';
        evidence=state==='all'?'すべての対象データを消去する指示があります。':
          state==='session'?'Cookieまたはストレージを消去する指示があります。':'消去指示の宣言があります。対象データと利用目的を確認してください。';
      }
    } else if (name==='x-dns-prefetch-control') {
      title='DNSの先読み制御（X-DNS-Prefetch-Control）';
      advice='一部のブラウザ向けの非標準設定です。外部ホストの先読みが必要か確認し、抑止したい場合は対応ブラウザで off を検証します。';
      if (state==='absent') {
        status='na'; evidence='この応答では先読みを明示的に変更していません。実際の挙動はブラウザやHTMLによって異なります。';
      } else if (state==='off') {
        status='pass'; evidence='対応ブラウザに先読みを抑止する off を指定しています。実際の通信は未確認です。';
      } else {
        status='warn'; evidence=state==='on'?'先読みを許可する on の指定があります。外部宛ての先読みが意図通りか確認してください。':'値が空、重複、または on・off のいずれでもありません。';
      }
    } else {
      title='推奨ヘッダーの宣言（'+name+'）';
      advice='OWASP Secure Headers の '+name+' の利用条件を確認します。対象ページに必要な場合だけ、既存の宣言と競合しない設定を検証環境で試してください。';
      if (state==='empty') {
        status='warn'; evidence=name+' の値に空の宣言があります。設定の意図を確認してください。';
      } else {
        evidence=(state==='present'?'この応答に宣言があります。':'この応答に宣言はありません。')+'新しく追加された項目です。適用条件と値の妥当性は未判定です。';
      }
    }
    if (snapshot.pageFailure || state==='unobserved') {
      status='unknown'; evidence='対象HTMLの応答を取得できず、宣言を確認できませんでした。';
    }
    return {number:128+i,id:'oshp:'+name,category:'追加項目（OWASP）',title,priority:'low',status,evidence,advice,source:'auto'};
  });
}
if (typeof module!=='undefined' && module.exports) module.exports={extended};
