import {collectUpdates} from './feed.mjs';
import {fetchHeaderNames} from './header-source.mjs';
import {validateRecommendations} from './catalog.mjs';
import {fetchAsvsIndex,diffAsvs} from './asvs.mjs';

// One independent source outage must not roll back another source's most
// recent successful revision. No descriptions or configuration text travel
// from the external documents into the evaluator.
export async function collectStandards({currentVersion,fetchImpl=fetch}) {
  const [feed,recommended]=await Promise.all([
    collectUpdates({currentVersion,fetchImpl,useBackups:true}),
    fetchHeaderNames({fetchImpl}).then(validateRecommendations).catch(()=>null)
  ]);
  if (!recommended) feed.errors.push('OWASPの推奨ヘッダー一覧を確認できません。前回の診断項目を維持します。');
  let requirements=null;
  if (feed.asvs) {
    try {
      const index=await fetchAsvsIndex({asvs:feed.asvs,fetchImpl});
      requirements={...diffAsvs(index),count:Object.keys(index.requirements).length,version:index.version};
    } catch {
      feed.errors.push('OWASP ASVSの要件差分を確定できません。正式版の形式や大幅な変更を確認してください。');
    }
  }
  return {...feed,checkedAt:new Date().toISOString(),recommended,requirements};
}
