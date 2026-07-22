/**
 * SEC Platform — Vulnerability Scanner
 *
 * Deep vulnerability assessment for monitored assets.
 * Checks ports, CVEs, SSL, and HTTP security headers.
 *
 * Props: { lang, isAr, monitorTargets }
 */

import { useState, useCallback } from 'react';

const SEV = {
  critical: { cls:'text-red-400 bg-red-500/10 border-red-500/20',       label_en:'Critical', label_ar:'حرج',     score_cls:'text-red-400' },
  high:     { cls:'text-orange-400 bg-orange-500/10 border-orange-500/20', label_en:'High',     label_ar:'عالي',    score_cls:'text-orange-400' },
  medium:   { cls:'text-yellow-400 bg-yellow-500/10 border-yellow-500/20', label_en:'Medium',   label_ar:'متوسط',   score_cls:'text-yellow-400' },
  low:      { cls:'text-green-400 bg-green-500/10 border-green-500/20',    label_en:'Low',      label_ar:'منخفض',   score_cls:'text-green-400' },
  info:     { cls:'text-slate-400 bg-slate-500/10 border-slate-500/20',    label_en:'Info',     label_ar:'معلومة',  score_cls:'text-slate-400' },
};

const TYPE_ICON = { port:'🔌', cve:'⚡', ssl:'🔒', header:'🛡', config:'⚙', info:'ℹ' };

function FindingCard({ finding, isAr }) {
  const [open, setOpen] = useState(false);
  const sev = SEV[finding.severity] || SEV.info;
  return (
    <div className={`rounded-xl border ${sev.cls.includes('border') ? '' : 'border-white/5'} overflow-hidden transition-all`}
      style={{ borderColor: undefined }}>
      <button onClick={() => setOpen(o => !o)}
        className="w-full flex items-center gap-3 p-3.5 hover:bg-white/[0.02] transition-colors text-left rtl:text-right">
        <span className="text-base shrink-0">{TYPE_ICON[finding.type] || '🔍'}</span>
        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-2 flex-wrap">
            <span className="text-sm text-white font-medium">{finding.title}</span>
            <span className={`text-[10px] px-2 py-0.5 rounded-full border font-semibold ${sev.cls}`}>
              {isAr ? sev.label_ar : sev.label_en}
            </span>
            {finding.cvss && (
              <span className={`text-[10px] font-mono font-bold ${sev.score_cls}`}>
                CVSS {finding.cvss.toFixed(1)}
              </span>
            )}
          </div>
        </div>
        <span className="text-xs text-slate-600 shrink-0">{open ? '▲' : '▼'}</span>
      </button>

      {open && (
        <div className="border-t border-white/5 px-4 py-3 space-y-3 bg-white/[0.01]">
          <p className="text-sm text-slate-300 leading-relaxed">{finding.description}</p>
          <div className="rounded-lg bg-green-500/5 border border-green-500/15 p-3">
            <div className="text-[10px] text-green-400 font-semibold uppercase tracking-widest mb-1">
              {isAr ? '✅ خطوات الإصلاح' : '✅ Remediation'}
            </div>
            <p className="text-xs text-slate-300">{finding.remediation}</p>
          </div>
          {finding.references?.length > 0 && (
            <div className="flex flex-wrap gap-2">
              {finding.references.map((r, i) => (
                <a key={i} href={r} target="_blank" rel="noopener noreferrer"
                  className="text-[10px] text-cyan-400/70 hover:text-cyan-400 underline transition-colors">
                  {r.replace(/^https?:\/\//, '').split('/')[0]}
                </a>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export default function VulnScanner({ lang, isAr, monitorTargets = [] }) {
  const [target,   setTarget]   = useState('');
  const [scanning, setScanning] = useState(false);
  const [result,   setResult]   = useState(null);
  const [error,    setError]    = useState('');
  const [filter,   setFilter]   = useState('all');

  const T = {
    en: {
      title:    'Vulnerability Scanner',
      sub:      'Deep security assessment — ports, CVEs, SSL, and HTTP headers.',
      inputPh:  'Enter target IP or domain (e.g. 8.8.8.8 or company.com)',
      orChoose: 'Or choose from monitored assets:',
      scan:     'Run Vulnerability Scan',
      scanning: 'Scanning…',
      noTarget: 'Enter a target above.',
      results:  'Vulnerability Report',
      riskScore:'Risk Score',
      filter:   'Filter:',
      allFinds: 'All', noFinds: 'No vulnerabilities found for this target.',
      target:   'Target', scannedAt: 'Scanned at', ip: 'IP',
      findings: 'Findings',
    },
    ar: {
      title:    'فحص الثغرات',
      sub:      'تقييم أمني شامل — المنافذ، CVEs، SSL، وترويسات HTTP.',
      inputPh:  'أدخل IP أو نطاق الهدف (مثال: 8.8.8.8 أو company.com)',
      orChoose: 'أو اختر من الأصول المراقبة:',
      scan:     'تشغيل فحص الثغرات',
      scanning: 'يفحص…',
      noTarget: 'أدخل هدفاً أعلاه.',
      results:  'تقرير الثغرات',
      riskScore:'درجة المخاطرة',
      filter:   'تصفية:',
      allFinds: 'الكل', noFinds: 'لا ثغرات مكتشفة لهذا الهدف.',
      target:   'الهدف', scannedAt: 'وقت الفحص', ip: 'IP',
      findings: 'النتائج',
    },
  }[lang];

  const runScan = useCallback(async () => {
    const t = target.trim();
    if (!t) return;
    setScanning(true);
    setResult(null);
    setError('');
    try {
      const r = await fetch('/api/vulnscan', {
        method:  'POST',
        headers: { 'content-type': 'application/json' },
        body:    JSON.stringify({ target: t }),
      });
      const d = await r.json();
      if (!r.ok || d.error) throw new Error(d.error || 'Scan failed');
      setResult(d);
    } catch (e) {
      setError(e.message);
    } finally {
      setScanning(false);
    }
  }, [target]);

  const filteredFindings = result?.findings.filter(f =>
    filter === 'all' || f.severity === filter
  ) || [];

  const scoreColor = result
    ? result.summary.riskScore >= 80 ? 'text-green-400'
    : result.summary.riskScore >= 60 ? 'text-yellow-400'
    : result.summary.riskScore >= 40 ? 'text-orange-400'
    : 'text-red-400'
    : 'text-slate-400';

  return (
    <div className="space-y-6 animate-fade-in-up">
      {/* Header */}
      <div>
        <h3 className="text-lg font-bold mb-1">{T.title}</h3>
        <p className="text-slate-400 text-sm">{T.sub}</p>
      </div>

      {/* Target input */}
      <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-4 space-y-3">
        <div className="flex gap-2">
          <input value={target} onChange={e => setTarget(e.target.value)}
            onKeyDown={e => e.key === 'Enter' && !scanning && runScan()}
            placeholder={T.inputPh}
            className="flex-1 bg-white/[0.04] border border-white/10 rounded-xl px-3 py-2.5 text-sm text-white placeholder-slate-600 outline-none focus:border-cyan-500/50 transition-all font-mono" />
          <button onClick={runScan} disabled={scanning || !target.trim()}
            className="px-5 py-2.5 rounded-xl bg-cyan-500 text-black font-bold text-sm hover:bg-cyan-400 transition-all disabled:opacity-40 shrink-0">
            {scanning ? T.scanning : T.scan}
          </button>
        </div>

        {/* Quick-select from monitored targets */}
        {monitorTargets.length > 0 && (
          <div>
            <div className="text-[10px] text-slate-600 mb-2">{T.orChoose}</div>
            <div className="flex flex-wrap gap-1.5">
              {monitorTargets.slice(0, 10).map(t => (
                <button key={t.id || t.target} onClick={() => setTarget(t.target)}
                  className={`text-xs px-2.5 py-1 rounded-lg border transition-all font-mono ${
                    target === t.target
                      ? 'border-cyan-500/40 bg-cyan-500/10 text-cyan-400'
                      : 'border-white/10 bg-white/[0.02] text-slate-400 hover:text-white'
                  }`}>
                  {t.target}
                </button>
              ))}
            </div>
          </div>
        )}

        {error && <p className="text-xs text-red-400">⚠ {error}</p>}
      </div>

      {/* Scan in progress */}
      {scanning && (
        <div className="flex items-center gap-3 rounded-xl border border-cyan-500/20 bg-cyan-500/5 px-4 py-3">
          <div className="w-3 h-3 rounded-full border-2 border-cyan-500/40 border-t-cyan-400 animate-spin" />
          <span className="text-sm text-cyan-400">{isAr ? 'يفحص المنافذ والثغرات وترويسات HTTP…' : 'Scanning ports, CVEs, SSL, and HTTP headers…'}</span>
        </div>
      )}

      {/* Results */}
      {result && (
        <div className="space-y-5 animate-fade-in-up">
          {/* Summary */}
          <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-5">
            <div className="flex items-center justify-between mb-4 flex-wrap gap-3">
              <div>
                <div className="text-xs text-slate-500 uppercase tracking-widest mb-1">{T.results}</div>
                <div className="text-sm font-mono text-cyan-400">{result.target}</div>
                {result.ip && result.ip !== result.target && (
                  <div className="text-xs text-slate-600 font-mono">{T.ip}: {result.ip}</div>
                )}
                <div className="text-xs text-slate-600 mt-0.5">{T.scannedAt}: {new Date(result.scannedAt).toLocaleString()}</div>
              </div>
              <div className="text-center">
                <div className={`text-4xl font-bold ${scoreColor}`}>{result.summary.riskScore}</div>
                <div className="text-[10px] text-slate-500">{T.riskScore} /100</div>
              </div>
            </div>

            {/* Severity counts */}
            <div className="grid grid-cols-2 sm:grid-cols-5 gap-2">
              {['critical','high','medium','low','info'].map(s => (
                <button key={s} onClick={() => setFilter(filter === s ? 'all' : s)}
                  className={`rounded-xl border p-2.5 text-center transition-all ${
                    filter === s ? (SEV[s]?.cls || 'border-white/5') : 'border-white/5 bg-white/[0.02] hover:border-white/10'
                  }`}>
                  <div className={`text-lg font-bold ${SEV[s]?.score_cls || 'text-slate-400'}`}>
                    {result.summary[s]}
                  </div>
                  <div className="text-[9px] text-slate-500 capitalize">
                    {isAr ? (SEV[s]?.label_ar || s) : (SEV[s]?.label_en || s)}
                  </div>
                </button>
              ))}
            </div>
          </div>

          {/* Findings list */}
          <div>
            <div className="flex items-center justify-between mb-3">
              <div className="text-xs text-slate-500 font-semibold uppercase tracking-widest">
                {T.findings} ({filteredFindings.length})
              </div>
              {filter !== 'all' && (
                <button onClick={() => setFilter('all')} className="text-[10px] text-cyan-400 hover:text-white transition-colors">
                  {T.allFinds} ×
                </button>
              )}
            </div>

            {filteredFindings.length === 0 ? (
              <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-10 text-center">
                <div className="text-3xl mb-2 opacity-40">✅</div>
                <p className="text-slate-400 text-sm">{T.noFinds}</p>
              </div>
            ) : (
              <div className="space-y-2">
                {filteredFindings.map(f => (
                  <FindingCard key={f.id} finding={f} isAr={isAr} />
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
