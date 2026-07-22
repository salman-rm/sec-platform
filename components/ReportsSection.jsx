import { useState } from 'react';
import ScoreRing       from './shared/ScoreRing';
import Badge           from './shared/Badge';
import ProtectionTool  from './ProtectionTool';
import { generateSecurityReport } from '../lib/pdfReport';

// ── Port badge styles ─────────────────────────────────────────────────────────
const PORT_BADGE = {
  critical: 'text-red-400 bg-red-500/10 border border-red-500/20',
  high:     'text-orange-400 bg-orange-500/10 border border-orange-500/20',
  medium:   'text-yellow-400 bg-yellow-500/10 border border-yellow-500/20',
  low:      'text-green-400 bg-green-500/10 border border-green-500/20',
};

// ── Severity styles ───────────────────────────────────────────────────────────
const SEV_BG = {
  Critical:'bg-red-500/10 border-red-500/30',    حرج:'bg-red-500/10 border-red-500/30',
  High:'bg-orange-400/10 border-orange-400/30',  عالي:'bg-orange-400/10 border-orange-400/30',
  Medium:'bg-yellow-400/10 border-yellow-400/30',متوسط:'bg-yellow-400/10 border-yellow-400/30',
  Low:'bg-green-400/10 border-green-400/30',     منخفض:'bg-green-400/10 border-green-400/30',
};
const SEV_DOT = {
  Critical:'bg-red-500',    حرج:'bg-red-500',
  High:'bg-orange-400',     عالي:'bg-orange-400',
  Medium:'bg-yellow-400',   متوسط:'bg-yellow-400',
  Low:'bg-green-400',       منخفض:'bg-green-400',
};
const SEV_TEXT = {
  Critical:'text-red-400',    حرج:'text-red-400',
  High:'text-orange-400',     عالي:'text-orange-400',
  Medium:'text-yellow-400',   متوسط:'text-yellow-400',
  Low:'text-green-400',       منخفض:'text-green-400',
};

// ── Main ReportsSection ───────────────────────────────────────────────────────
export default function ReportsSection({ lang, isAr, scanData, geoData, whoisData, scanTarget, scanThreats, scanSummary, complianceData, otxData, onNavigate }) {
  const t = {
    en: {
      title: 'Security Report', sub: 'Generated from your latest scan.',
      noReport: 'No report yet', noReportSub: 'Run a scan to generate a full security report.',
      startScan: 'Start Scan', print: 'Export / Print',
      execSummary: 'Executive Summary', downloadSummary: 'Download Summary', networkInfo: 'Network Information',
      openPorts: 'Open Ports', vulns: 'Vulnerabilities',
      threats: 'Detected Threats', threatSub: 'Extracted from scan data + source intelligence.',
      threatIntel: 'Threat Intelligence', recs: 'Recommendations',
      score: 'Security Score', ip: 'IP', org: 'Organization', country: 'Country',
      city: 'City', os: 'OS', lastSeen: 'Last Indexed', scanDate: 'Scan Date',
      noVulns: 'No vulnerabilities detected', noPorts: 'No open ports detected',
      noThreats: 'No threats detected from this scan.',
      threatNote: 'Threat intelligence requires VirusTotal / AbuseIPDB keys (coming soon).',
      otxPulses: 'Threat Reports (Pulses)', otxMalware: 'Malware Families',
      otxCves: 'Actively Exploited CVEs', otxTags: 'Community Tags',
      otxRelatedDns: 'Related Hostnames', otxRelatedUrls: 'Related URLs',
      otxScore: 'Threat Score', otxSources: 'Recent Threat Reports',
      otxNoKey: 'Add OTX_API_KEY to .env.local for live threat intelligence.',
      otxClean: 'No known threats found in AlienVault OTX.',
      otxPowered: 'Powered by AlienVault OTX',
    },
    ar: {
      title: 'التقرير الأمني', sub: 'مُولَّد من آخر فحص.',
      noReport: 'لا يوجد تقرير بعد', noReportSub: 'أجرِ فحصاً لتوليد تقرير أمني كامل.',
      startScan: 'ابدأ الفحص', print: 'تصدير / طباعة',
      execSummary: 'الملخص التنفيذي', networkInfo: 'معلومات الشبكة',
      openPorts: 'المنافذ المفتوحة', vulns: 'الثغرات',
      threats: 'التهديدات المكتشفة', threatSub: 'مستخرجة من بيانات الفحص والاستخبارات.',
      threatIntel: 'استخبارات التهديدات', recs: 'التوصيات',
      score: 'درجة الأمان', ip: 'عنوان IP', org: 'المنظمة', country: 'الدولة',
      city: 'المدينة', os: 'نظام التشغيل', lastSeen: 'آخر فهرسة', scanDate: 'تاريخ الفحص',
      noVulns: 'لا توجد ثغرات مكتشفة', noPorts: 'لا توجد منافذ مفتوحة',
      noThreats: 'لا تهديدات مكتشفة من هذا الفحص.',
      threatNote: 'استخبارات التهديدات تتطلب مفاتيح VirusTotal / AbuseIPDB (قريباً).',
      otxPulses: 'تقارير التهديدات (Pulses)', otxMalware: 'عائلات البرمجيات الخبيثة',
      otxCves: 'ثغرات تُستغل فعلياً', otxTags: 'تصنيفات المجتمع',
      otxRelatedDns: 'أسماء نطاق مرتبطة', otxRelatedUrls: 'روابط مرتبطة',
      otxScore: 'درجة التهديد', otxSources: 'أحدث تقارير التهديد',
      otxNoKey: 'أضف OTX_API_KEY في .env.local للحصول على استخبارات تهديد مباشرة.',
      otxClean: 'لا تهديدات معروفة لهذا الـ IP في قاعدة AlienVault OTX.',
      otxPowered: 'مدعوم بـ AlienVault OTX',
    },
  }[lang];

  const [pdfLoading, setPdfLoading] = useState(false);
  const [pdfError,   setPdfError]   = useState('');

  const handleExportPdf = async () => {
    if (!scanData) return;
    setPdfLoading(true);
    setPdfError('');
    try {
      await generateSecurityReport({ scanData, geoData, whoisData, complianceData, scanTarget, lang, isAr });
    } catch (err) {
      console.error('[PDF]', err);
      setPdfError(err.message || 'PDF generation failed');
    } finally {
      setPdfLoading(false);
    }
  };

  const vulnCount = Object.keys(scanData?.vulns || {}).length;
  const city      = scanData?.city || geoData?.city || null;

  // ── Executive Summary helpers ─────────────────────────────────────────────
  const critCount = scanThreats?.filter(th => th.severity === 'Critical' || th.severity === 'حرج').length  || 0;
  const highCount = scanThreats?.filter(th => th.severity === 'High'     || th.severity === 'عالي').length || 0;
  const totalRecsCount = scanData?.recs?.length || 0;
  const complianceItems = complianceData ? [...(complianceData.citra || []), ...(complianceData.cbk || [])] : [];
  const compPass  = complianceItems.filter(i => i.s === 'pass').length;
  const compFail  = complianceItems.filter(i => i.s === 'fail').length;
  const compWarn  = complianceItems.filter(i => i.s === 'warn').length;
  const compTotal = complianceItems.length;

  // Risk level derived from score
  const riskLevel = scanData?.score >= 80
    ? { en: 'Low Risk',      ar: 'خطر منخفض',    cls: 'text-green-400',  bg: 'bg-green-500/10 border-green-500/20' }
    : scanData?.score >= 60
    ? { en: 'Moderate Risk', ar: 'خطر متوسط',     cls: 'text-yellow-400', bg: 'bg-yellow-500/10 border-yellow-500/20' }
    : scanData?.score >= 40
    ? { en: 'High Risk',     ar: 'خطر مرتفع',     cls: 'text-orange-400', bg: 'bg-orange-500/10 border-orange-500/20' }
    : { en: 'Critical Risk', ar: 'خطر حرج',       cls: 'text-red-400',    bg: 'bg-red-500/10 border-red-500/20' };

  // Download executive summary as plain text
  const downloadExecSummary = () => {
    if (!scanData) return;
    const now    = new Date().toLocaleString();
    const grade  = isAr ? scanData.grade?.label_ar : scanData.grade?.label_en;
    const lines  = [
      '=== EXECUTIVE SECURITY SUMMARY ===',
      `Generated: ${now}`,
      `Target: ${scanTarget || scanData.ip}`,
      `IP: ${scanData.ip}`,
      `Organization: ${scanData.org || '—'}`,
      `Country: ${scanData.country || '—'}`,
      '',
      '--- RISK OVERVIEW ---',
      `Security Score: ${scanData.score}/100 (${grade})`,
      `Risk Level: ${riskLevel.en}`,
      `Open Ports: ${scanData.openPorts?.length || 0}`,
      `Vulnerabilities (CVE): ${vulnCount}`,
      `Critical Threats: ${critCount}`,
      `High Threats: ${highCount}`,
      '',
      '--- COMPLIANCE STATUS ---',
      complianceData
        ? `Compliant: ${compPass}/${compTotal}   Fail: ${compFail}   Needs Attention: ${compWarn}`
        : 'No scan data available for compliance check.',
      '',
      '--- TOP THREATS ---',
      ...(scanThreats || []).slice(0, 5).map(th => `[${th.severity}] ${th.type}`),
      '',
      '--- RECOMMENDATIONS ---',
      ...(scanData.recs || []).map((r, i) => `${i + 1}. ${r}`),
      '',
      '=== END OF SUMMARY ===',
    ];
    const blob = new Blob([lines.join('\n')], { type: 'text/plain' });
    const url  = URL.createObjectURL(blob);
    const a    = Object.assign(document.createElement('a'), { href: url, download: `SEC-Executive-Summary-${scanData.ip}-${Date.now()}.txt` });
    document.body.appendChild(a); a.click(); document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  return (
    <div className="px-6 py-12 max-w-3xl mx-auto">
      <div className="flex items-start justify-between mb-2">
        <div>
          <h2 className="text-2xl font-bold">{t.title}</h2>
          <p className="text-slate-400 text-sm mt-1">{t.sub}</p>
        </div>
        {scanData && (
          <div className="flex flex-col items-end gap-1 mt-1">
            <button
              onClick={handleExportPdf}
              disabled={pdfLoading}
              className="flex items-center gap-2 px-4 py-2 rounded-xl bg-cyan-500 text-black text-sm font-semibold hover:bg-cyan-400 transition-all disabled:opacity-60 disabled:cursor-not-allowed shrink-0">
              {pdfLoading
                ? <><span className="w-3.5 h-3.5 border-2 border-black/30 border-t-black rounded-full animate-spin" />{isAr ? 'جاري التوليد…' : 'Generating…'}</>
                : <><span>⬇</span>{isAr ? 'تصدير PDF' : 'Export PDF'}</>}
            </button>
            {pdfError && <p className="text-red-400 text-xs">{pdfError}</p>}
          </div>
        )}
      </div>

      {!scanData ? (
        <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-14 text-center mt-8">
          <div className="text-5xl mb-4">📋</div>
          <p className="text-slate-300 font-medium mb-1">{t.noReport}</p>
          <p className="text-slate-500 text-xs mb-5">{t.noReportSub}</p>
          <button onClick={() => onNavigate('scan')}
            className="px-5 py-2 rounded-xl bg-cyan-500/10 border border-cyan-500/30 text-cyan-400 text-sm hover:bg-cyan-500/20 transition-all">
            {t.startScan}
          </button>
        </div>
      ) : (
        <div className="mt-6 space-y-5 print:text-black print:bg-white">

          {/* Executive Summary — Enhanced */}
          <div className="rounded-2xl border border-cyan-500/15 bg-gradient-to-br from-cyan-500/[0.04] to-transparent p-5">
            <div className="flex items-center justify-between mb-4 flex-wrap gap-2">
              <div className="text-xs text-slate-500 font-semibold uppercase tracking-widest">{t.execSummary}</div>
              <button onClick={downloadExecSummary}
                className="flex items-center gap-1.5 text-xs px-3 py-1.5 rounded-lg bg-cyan-500/10 border border-cyan-500/20 text-cyan-400 hover:bg-cyan-500/20 transition-all">
                ⬇ {isAr ? 'تحميل الملخص' : 'Download Summary'}
              </button>
            </div>

            {/* Score + Risk Level */}
            <div className="flex items-center gap-6 mb-5">
              <ScoreRing score={scanData.score} size={110} />
              <div className="flex-1">
                <div className="text-xs text-slate-500 mb-1">{t.score}</div>
                <div className="text-4xl font-bold mb-1">{scanData.score}<span className="text-slate-500 text-xl">/100</span></div>
                <div className={`text-sm font-semibold mb-2 ${scanData.grade?.color || 'text-yellow-400'}`}>
                  {isAr ? scanData.grade?.label_ar : scanData.grade?.label_en}
                </div>
                <span className={`inline-block text-xs px-2.5 py-1 rounded-full border font-medium ${riskLevel.bg} ${riskLevel.cls}`}>
                  {isAr ? riskLevel.ar : riskLevel.en}
                </span>
              </div>
            </div>

            {/* KPI grid */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 mb-5">
              {[
                { label: isAr ? 'المنافذ' : 'Open Ports',  value: scanData.openPorts?.length || 0, cls: 'text-white' },
                { label: isAr ? 'الثغرات CVE' : 'CVEs',   value: vulnCount, cls: vulnCount > 0 ? 'text-red-400' : 'text-green-400' },
                { label: isAr ? 'تهديدات حرجة' : 'Critical Threats', value: critCount, cls: critCount > 0 ? 'text-red-400' : 'text-green-400' },
                { label: isAr ? 'التوصيات' : 'Recommendations', value: totalRecsCount, cls: 'text-cyan-400' },
              ].map(({ label, value, cls }) => (
                <div key={label} className="rounded-xl border border-white/5 bg-white/[0.02] p-3 text-center">
                  <div className={`text-2xl font-bold ${cls}`}>{value}</div>
                  <div className="text-[10px] text-slate-500 mt-0.5">{label}</div>
                </div>
              ))}
            </div>

            {/* Compliance mini table */}
            {complianceData && (
              <div className="rounded-xl border border-white/5 bg-white/[0.02] p-3 mb-3">
                <div className="text-[10px] text-slate-500 font-semibold uppercase tracking-widest mb-2">
                  {isAr ? 'الامتثال (CITRA + CBK)' : 'Compliance (CITRA + CBK)'}
                </div>
                <div className="flex items-center gap-3 flex-wrap">
                  {[
                    { label: isAr ? 'ممتثل'        : 'Compliant',  value: compPass,  cls: 'text-green-400 bg-green-500/10 border-green-500/20' },
                    { label: isAr ? 'يحتاج مراجعة' : 'Attention',  value: compWarn,  cls: 'text-yellow-400 bg-yellow-500/10 border-yellow-500/20' },
                    { label: isAr ? 'غير ممتثل'    : 'Non-Compliant', value: compFail, cls: 'text-red-400 bg-red-500/10 border-red-500/20' },
                  ].map(({ label, value, cls }) => (
                    <div key={label} className={`flex items-center gap-2 text-xs px-3 py-1.5 rounded-lg border ${cls}`}>
                      <span className="font-bold">{value}</span>
                      <span className="opacity-70">{label}</span>
                    </div>
                  ))}
                  <span className="text-[10px] text-slate-600 ml-auto">{compTotal} {isAr ? 'بند' : 'items'}</span>
                </div>
              </div>
            )}

            {/* Top threats summary */}
            {scanThreats?.length > 0 && (
              <div>
                <div className="text-[10px] text-slate-500 font-semibold uppercase tracking-widest mb-2">
                  {isAr ? 'أبرز التهديدات' : 'Top Threats'}
                </div>
                <div className="space-y-1.5">
                  {scanThreats.slice(0, 3).map((th, i) => (
                    <div key={i} className={`flex items-center gap-2 px-3 py-2 rounded-lg border text-xs ${SEV_BG[th.severity] || 'border-white/5 bg-white/[0.02]'}`}>
                      <div className={`w-1.5 h-1.5 rounded-full shrink-0 ${SEV_DOT[th.severity] || 'bg-slate-500'}`} />
                      <span className="flex-1 truncate text-slate-300">{th.type}</span>
                      <span className={`font-semibold ${SEV_TEXT[th.severity] || 'text-slate-400'}`}>{th.severity}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>



          {/* Detected Threats */}
          <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-5">
            <div className="text-xs text-slate-500 font-semibold uppercase tracking-widest mb-1">{t.threats}</div>
            <p className="text-xs text-slate-600 mb-4">{t.threatSub}</p>

            {!scanThreats || scanThreats.length === 0 ? (
              <p className="text-slate-500 text-sm">{t.noThreats}</p>
            ) : (
              <>
                {/* Summary counts */}
                <div className="grid grid-cols-3 gap-2 mb-4">
                  {['Critical', 'High', 'Medium'].map(sev => {
                    const arMap = { Critical: 'حرج', High: 'عالي', Medium: 'متوسط' };
                    const count = scanThreats.filter(th => th.severity === sev || th.severity === arMap[sev]).length;
                    return (
                      <div key={sev} className={`rounded-xl border p-2 text-center ${SEV_BG[sev] || ''}`}>
                        <div className={`text-lg font-bold ${SEV_TEXT[sev] || ''}`}>{count}</div>
                        <div className="text-[10px] text-slate-500">{isAr ? arMap[sev] : sev}</div>
                      </div>
                    );
                  })}
                </div>

                {/* Threat list */}
                <div className="space-y-2">
                  {scanThreats.map((item, i) => (
                    <div key={i} className={`flex items-center justify-between p-3 rounded-xl border ${SEV_BG[item.severity] || 'bg-slate-500/10 border-slate-500/30'}`}>
                      <div className="flex items-center gap-3 min-w-0">
                        <div className={`w-2.5 h-2.5 rounded-full shrink-0 ${SEV_DOT[item.severity] || 'bg-slate-500'}`} />
                        <div className="min-w-0">
                          <div className="text-xs font-medium truncate">{item.type}</div>
                          <div className="text-[10px] text-slate-500 font-mono">{item.ip}</div>
                        </div>
                      </div>
                      <div className="text-right shrink-0 ml-3">
                        <div className={`text-xs font-semibold ${SEV_TEXT[item.severity] || 'text-slate-400'}`}>{item.severity}</div>
                        <div className="text-[10px] text-slate-600">{item.time}</div>
                      </div>
                    </div>
                  ))}
                </div>
              </>
            )}
          </div>

          {/* Network Info */}
          <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-5">
            <div className="text-xs text-slate-500 font-semibold uppercase tracking-widest mb-3">{t.networkInfo}</div>
            <div className="grid grid-cols-2 gap-3 text-sm">
              {[
                [t.ip,       scanData.ip,        true],
                [t.org,      scanData.org,        false],
                [t.country,  scanData.country,    false],
                [t.city,     city,                false],
                ['ISP',      scanData.isp,        false],
                ['ASN',      scanData.asn,        true],
                [t.os,       scanData.os,         false],
                [t.lastSeen, scanData.last_update ? new Date(scanData.last_update).toLocaleDateString() : null, false],
              ].filter(([, v]) => v).map(([label, value, mono]) => (
                <div key={label} className="p-3 rounded-xl bg-white/[0.02]">
                  <div className="text-xs text-slate-500 mb-0.5">{label}</div>
                  <div className={`text-sm ${mono ? 'font-mono text-cyan-400' : 'text-slate-200'}`}>{value}</div>
                </div>
              ))}
            </div>
          </div>

          {/* Open Ports */}
          <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-5">
            <div className="text-xs text-slate-500 font-semibold uppercase tracking-widest mb-3">
              {t.openPorts} ({scanData.openPorts?.length || 0})
            </div>
            {scanData.openPorts?.length
              ? <div className="flex flex-wrap gap-2">
                  {scanData.openPorts.map((p, i) => (
                    <span key={i} className={`px-3 py-1 rounded-lg text-xs font-mono ${PORT_BADGE[p.risk] || PORT_BADGE.medium}`}>{p.label}</span>
                  ))}
                </div>
              : <p className="text-slate-500 text-sm">{t.noPorts}</p>
            }
          </div>

          {/* Vulnerabilities */}
          {vulnCount > 0 && (
            <div className="rounded-2xl border border-red-500/20 bg-red-500/5 p-5">
              <div className="text-xs text-red-400 font-semibold uppercase tracking-widest mb-3">⚠ {t.vulns} ({vulnCount})</div>
              <div className="flex flex-wrap gap-2">
                {Object.entries(scanData.vulns).map(([cve, info]) => {
                  const cvss = typeof info === 'object' ? (info.cvss || 0) : 0;
                  return (
                    <a key={cve} href={`https://nvd.nist.gov/vuln/detail/${cve}`} target="_blank" rel="noopener noreferrer"
                      className="flex items-center gap-1.5 text-xs font-mono text-red-300 bg-red-500/10 border border-red-500/20 px-2 py-1 rounded hover:bg-red-500/20 transition-colors">
                      {cve}{cvss > 0 && <span className="text-red-400/70">({cvss})</span>}
                    </a>
                  );
                })}
              </div>
            </div>
          )}

          {/* Threat Intelligence — OTX */}
          <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-5">
            <div className="flex items-center justify-between mb-4">
              <div className="text-xs text-slate-500 font-semibold uppercase tracking-widest">{t.threatIntel}</div>
            </div>

            {/* No API key */}
            {!otxData && (
              <div className="flex items-center gap-3 p-3 rounded-xl bg-white/[0.02]">
                <span className="text-xl">🔑</span>
                <p className="text-sm text-slate-400">{t.otxNoKey}</p>
              </div>
            )}

            {/* OTX data loaded */}
            {otxData && (() => {
              const ts = otxData.threatScore || 0;
              const tsColor = ts >= 70 ? 'text-red-400' : ts >= 40 ? 'text-orange-400' : ts >= 10 ? 'text-yellow-400' : 'text-green-400';
              const tsBg    = ts >= 70 ? 'bg-red-500/10 border-red-500/20' : ts >= 40 ? 'bg-orange-500/10 border-orange-500/20' : ts >= 10 ? 'bg-yellow-500/10 border-yellow-500/20' : 'bg-green-500/10 border-green-500/20';

              return (
                <div className="space-y-4">

                  {/* Threat Score + Pulse Count */}
                  <div className="grid grid-cols-2 gap-3">
                    <div className={`rounded-xl border p-3 ${tsBg}`}>
                      <div className="text-xs text-slate-500 mb-1">{t.otxScore}</div>
                      <div className={`text-2xl font-bold ${tsColor}`}>{ts}<span className="text-sm font-normal text-slate-500">/100</span></div>
                    </div>
                    <div className="rounded-xl border border-white/5 bg-white/[0.02] p-3">
                      <div className="text-xs text-slate-500 mb-1">{t.otxPulses}</div>
                      <div className="text-2xl font-bold text-orange-400">{otxData.pulseCount || 0}</div>
                    </div>
                  </div>

                  {/* Clean bill */}
                  {ts === 0 && otxData.pulseCount === 0 && (
                    <div className="flex items-center gap-2 p-3 rounded-xl bg-green-500/5 border border-green-500/20">
                      <span className="text-green-400">✓</span>
                      <p className="text-sm text-green-400">{t.otxClean}</p>
                    </div>
                  )}

                  {/* Malware families */}
                  {otxData.malwareFamilies?.length > 0 && (
                    <div>
                      <div className="text-xs text-slate-500 mb-2">{t.otxMalware}</div>
                      <div className="flex flex-wrap gap-2">
                        {otxData.malwareFamilies.map((m, i) => (
                          <span key={i} className="text-xs px-2.5 py-1 rounded-lg bg-red-500/10 border border-red-500/20 text-red-400 font-medium">
                            🦠 {m}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Actively exploited CVEs */}
                  {otxData.exploitedCves?.length > 0 && (
                    <div>
                      <div className="text-xs text-slate-500 mb-2">{t.otxCves}</div>
                      <div className="flex flex-wrap gap-2">
                        {otxData.exploitedCves.map((c, i) => (
                          <span key={i} className="text-xs px-2.5 py-1 rounded-lg bg-orange-500/10 border border-orange-500/20 text-orange-400 font-mono">
                            ⚡ {c}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Community tags */}
                  {otxData.tags?.length > 0 && (
                    <div>
                      <div className="text-xs text-slate-500 mb-2">{t.otxTags}</div>
                      <div className="flex flex-wrap gap-1.5">
                        {otxData.tags.slice(0, 12).map((tag, i) => (
                          <span key={i} className="text-xs px-2 py-0.5 rounded-md bg-white/5 border border-white/10 text-slate-400">
                            {tag}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Related hostnames */}
                  {otxData.relatedDns?.length > 0 && (
                    <div>
                      <div className="text-xs text-slate-500 mb-2">{t.otxRelatedDns}</div>
                      <div className="space-y-1">
                        {otxData.relatedDns.slice(0, 5).map((d, i) => (
                          <div key={i} className="flex items-center justify-between text-xs rounded-lg bg-white/[0.02] px-3 py-1.5">
                            <span className="font-mono text-slate-300">{d.hostname}</span>
                            <span className="text-slate-600">{d.address}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Recent pulse sources */}
                  {otxData.pulseSources?.length > 0 && (
                    <div>
                      <div className="text-xs text-slate-500 mb-2">{t.otxSources}</div>
                      <div className="space-y-2">
                        {otxData.pulseSources.slice(0, 3).map((p, i) => (
                          <div key={i} className="rounded-lg border border-white/5 bg-white/[0.02] px-3 py-2">
                            <div className="text-xs text-slate-300 font-medium truncate">{p.name}</div>
                            <div className="text-[10px] text-slate-600 mt-0.5 flex gap-2">
                              <span>👤 {p.author}</span>
                              {p.modified && <span>🕒 {new Date(p.modified).toLocaleDateString()}</span>}
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                </div>
              );
            })()}
          </div>

          {/* Recommendations */}
          <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-5">
            <div className="text-xs text-slate-500 font-semibold uppercase tracking-widest mb-3">{t.recs}</div>
            <ul className="space-y-2">
              {scanData.recs?.map((r, i) => (
                <li key={i} className="flex items-start gap-2 text-sm text-slate-300">
                  <span className="text-cyan-400 mt-0.5 shrink-0">→</span>{r}
                </li>
              ))}
            </ul>
          </div>

          {/* Protection Action Plan */}
          <div>
            <div className="text-xs text-slate-500 font-semibold uppercase tracking-widest mb-3">
              {isAr ? 'خطة الحماية والإصلاح' : 'Protection Action Plan'}
            </div>
            <ProtectionTool lang={lang} isAr={isAr} scanData={scanData} />
          </div>

          {/* Footer */}
          <div className="text-center text-xs text-slate-600 pt-2">
            {t.scanDate}: {new Date().toLocaleString()} — {isAr ? 'هدف الفحص' : 'Target'}: {scanTarget} — SEC Platform
          </div>
        </div>
      )}
    </div>
  );
}
