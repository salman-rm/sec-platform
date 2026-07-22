import ScoreRing  from './shared/ScoreRing';
import TrendChart  from './shared/TrendChart';
import Badge       from './shared/Badge';

export default function HistorySection({ lang, isAr, history, onClear }) {
  const t = {
    en: {
      title: 'Scan History', sub: 'All previous scans, newest first.',
      empty: 'No scan history yet', emptySub: 'Your completed scans will appear here.',
      clear: 'Clear All', score: 'Score', ports: 'Ports', vulns: 'CVEs', target: 'Target',
      trend: 'Score trend (latest scans)', date: 'Date',
      compare: 'vs previous scan',
    },
    ar: {
      title: 'سجل الفحوصات', sub: 'جميع الفحوصات السابقة، الأحدث أولاً.',
      empty: 'لا يوجد سجل فحوصات بعد', emptySub: 'ستظهر الفحوصات المكتملة هنا.',
      clear: 'مسح الكل', score: 'الدرجة', ports: 'المنافذ', vulns: 'CVEs', target: 'الهدف',
      trend: 'تطور الدرجة (آخر الفحوصات)', date: 'التاريخ',
      compare: 'مقارنة بالفحص السابق',
    },
  }[lang];

  const trendData = history.slice(0, 10).reverse().map(h => h.score || 0);

  function scoreDiff(current, idx) {
    if (idx >= history.length - 1) return null;
    const prev = history[idx + 1].score;
    const diff = current - prev;
    if (diff === 0) return null;
    return { diff, improved: diff > 0 };
  }

  return (
    <div className="px-6 py-12 max-w-3xl mx-auto">
      <div className="flex items-start justify-between mb-2">
        <h2 className="text-2xl font-bold">{t.title}</h2>
        {history.length > 0 && (
          <button onClick={onClear}
            className="text-xs text-slate-500 hover:text-red-400 transition-colors border border-white/10 px-3 py-1.5 rounded-lg">
            {t.clear}
          </button>
        )}
      </div>
      <p className="text-slate-400 text-sm mb-8">{t.sub}</p>

      {/* Trend */}
      {trendData.length >= 2 && (
        <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-5 mb-6">
          <div className="text-xs text-slate-500 mb-3">{t.trend}</div>
          <TrendChart data={trendData} width={560} height={90} />
        </div>
      )}

      {/* List */}
      {history.length === 0
        ? <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-14 text-center">
            <div className="text-5xl mb-4">📋</div>
            <p className="text-slate-300 font-medium mb-1">{t.empty}</p>
            <p className="text-slate-500 text-xs">{t.emptySub}</p>
          </div>
        : <div className="space-y-3">
            {history.map((scan, idx) => {
              const diff = scoreDiff(scan.score, idx);
              const vulnCount = Object.keys(scan.vulns || {}).length;
              return (
                <div key={scan.id} className="rounded-2xl border border-white/5 bg-white/[0.02] p-4 hover:border-cyan-500/20 transition-all">
                  <div className="flex items-center gap-4">
                    <ScoreRing score={scan.score || 0} size={70} />
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-2 mb-1">
                        <span className="font-mono text-sm text-white">{scan.target}</span>
                        {diff && (
                          <span className={`text-xs font-semibold ${diff.improved ? 'text-green-400' : 'text-red-400'}`}>
                            {diff.improved ? '▲' : '▼'} {Math.abs(diff.diff)}
                          </span>
                        )}
                      </div>
                      <div className="text-xs text-slate-500 mb-2">{new Date(scan.timestamp).toLocaleString()}</div>
                      <div className="flex flex-wrap gap-2">
                        <Badge variant={scan.score > 75 ? 'low' : scan.score > 55 ? 'medium' : 'high'}>
                          {isAr ? 'الدرجة' : 'Score'}: {scan.score}
                        </Badge>
                        {scan.portCount > 0 && (
                          <Badge variant="neutral">{t.ports}: {scan.portCount}</Badge>
                        )}
                        {vulnCount > 0 && (
                          <Badge variant="critical">{t.vulns}: {vulnCount}</Badge>
                        )}
                        {scan.country && (
                          <Badge variant="neutral">{scan.country}</Badge>
                        )}
                        {scan.os && (
                          <Badge variant="neutral">{scan.os}</Badge>
                        )}
                      </div>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
      }
    </div>
  );
}
