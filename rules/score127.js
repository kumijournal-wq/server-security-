function score127(report) {
  const weights={high:3,medium:2,low:1};
  const credit={pass:1,warn:0.5,fail:0};
  const summary={pass:0,warn:0,fail:0,unknown:0,na:0};
  let earned=0,possible=0;
  for (const row of report.checks) {
    summary[row.status]++;
    if (Object.hasOwn(credit,row.status)) {
      possible+=weights[row.priority];
      earned+=weights[row.priority]*credit[row.status];
    }
  }
  const score=possible && !report.pageFailure ? Math.round(100*earned/possible) : null;
  const grade=score===null ? null : score>=90?'A':score>=80?'B':score>=65?'C':score>=50?'D':'E';
  const assessed=summary.pass+summary.fail+summary.warn;
  return {...report,score,grade,summary,coverage:{assessed,unknown:summary.unknown,notApplicable:summary.na}};
}
if (typeof module!=='undefined' && module.exports) module.exports={score127};
