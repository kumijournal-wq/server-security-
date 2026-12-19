import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';

const files = {
  evaluate:'../rules/evaluate.js', transport127:'../rules/transport127.js',
  page127:'../rules/page127.js', ops127:'../rules/ops127.js',
  extended:'../rules/extended.js', score127:'../rules/score127.js', makeReport127:'../rules/report127.js'
};
const require = createRequire(import.meta.url);
export function evaluate127(snapshot) {
  const engines = Object.fromEntries(Object.entries(files).map(([name,path]) => [name,require(path)[name]]));
  return engines.makeReport127(snapshot, engines);
}
export async function n8nEngineSource() {
  const modules = await Promise.all(Object.entries(files).map(async ([name,path]) => {
    const source = await readFile(new URL(path,import.meta.url),'utf8');
    return name + ': (() => {\nconst module = { exports: {} };\n' + source + '\nreturn module.exports.' + name + ';\n})()';
  }));
  return 'const engines = {\n' + modules.join(',\n') + '\n};';
}

export function withHardening(report) {
  const {buildHardeningPlan}=require('../hardening/plan.js');
  return {ok:true,report,hardening:buildHardeningPlan(report)};
}
export async function hardeningSource() {
  const src=await readFile(new URL('../hardening/plan.js',import.meta.url),'utf8');
  return `const input = $input.first().json;
if (input.ok !== true) return [{json:input}];
const buildPlan = (()=>{const module={exports:{}};
${src}
return module.exports.buildHardeningPlan;})();
return [{json:{ok:true,report:input.report,hardening:buildPlan(input.report)}}];`;
}
