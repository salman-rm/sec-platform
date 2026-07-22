import { useState } from 'react';
import ScoreRing from './shared/ScoreRing';
import Badge     from './shared/Badge';
import { lookupKB, portToKBKey } from '../lib/vulnKB';

// ── Skeleton Loader ───────────────────────────────────────────────────────────
function ScanSkeleton() {
  return (
    <div className="space-y-4 animate-fade-in">
      {/* Score skeleton */}
      <div className="glass-card p-6 flex items-center gap-6">
        <div className="skeleton skeleton-circle w-24 h-24 shrink-0" />
        <div className="flex-1 space-y-3">
          <div className="skeleton skeleton-text-lg w-1/3" />
          <div className="skeleton skeleton-text w-1/2" />
          <div className="skeleton skeleton-text w-2/3" />
          <div className="skeleton skeleton-text w-1/2" />
        </div>
      </div>
      {/* Cards skeleton */}
      {[1, 2, 3].map(i => (
        <div key={i} className="glass-card p-5 space-y-2">
          <div className="skeleton skeleton-text w-1/4 mb-3" />
          <div className="skeleton skeleton-text w-full" />
          <div className="skeleton skeleton-text w-3/4" />
        </div>
      ))}
    </div>
  );
}

const PORT_BADGE = {
  critical: 'text-red-400 bg-red-500/10 border border-red-500/20',
  high:     'text-orange-400 bg-orange-500/10 border border-orange-500/20',
  medium:   'text-yellow-400 bg-yellow-500/10 border border-yellow-500/20',
  low:      'text-green-400 bg-green-500/10 border border-green-500/20',
};

function InfoRow({ label, value, mono = false }) {
  if (!value && value !== 0) return null;
  return (
    <div className="flex items-start justify-between py-1.5 border-b border-white/5 last:border-0 gap-4">
      <span className="text-xs text-slate-500 shrink-0">{label}</span>
      <span className={`text-xs text-slate-200 text-right ${mono ? 'font-mono' : ''}`}>{value}</span>
    </div>
  );
}

function Section({ title, children }) {
  return (
    <div className="glass-card p-5 animate-fade-in-up">
      <div className="text-xs text-slate-500 font-semibold uppercase tracking-widest mb-3">{title}</div>
      {children}
    </div>
  );
}

// ── Remediation KB Panel ──────────────────────────────────────────────────────

const KB_SEV_STYLE = {
  critical: { border: 'border-red-500/25',    bg: 'bg-red-500/[0.04]',    badge: 'bg-red-500/10 text-red-400 border-red-500/20'    },
  high:     { border: 'border-orange-500/25', bg: 'bg-orange-500/[0.04]', badge: 'bg-orange-500/10 text-orange-400 border-orange-500/20' },
  medium:   { border: 'border-yellow-500/20', bg: 'bg-yellow-500/[0.03]', badge: 'bg-yellow-500/10 text-yellow-400 border-yellow-500/20' },
  low:      { border: 'border-white/8',       bg: 'bg-white/[0.02]',      badge: 'bg-white/5 text-slate-400 border-white/10'           },
};

function KBPanel({ entry, isAr }) {
  if (!entry) return null;

  const style = KB_SEV_STYLE[entry.severity] || KB_SEV_STYLE.low;
  const desc  = isAr ? entry.description_ar   : entry.description_en;
  const steps = isAr
    ? (entry.remediationSteps_ar?.length ? entry.remediationSteps_ar : entry.remediationSteps)
    : entry.remediationSteps;

  return (
    <div className={`mt-3 rounded-xl border p-4 animate-fade-in ${style.border} ${style.bg}`}
      dir={isAr ? 'rtl' : 'ltr'}>

      {/* Header row */}
      <div className="flex items-center flex-wrap gap-2 mb-3">
        <span className="text-[10px] px-2 py-0.5 rounded-full bg-white/[0.05] border border-white/10 text-slate-400 font-semibold tracking-wide">
          {isAr ? '🔧 دليل الإصلاح' : '🔧 Remediation Guide'}
        </span>
        {entry.severity && (
          <span className={`text-[9px] px-2 py-0.5 rounded-full border font-bold uppercase ${style.badge}`}>
            {isAr
              ? { critical: 'حرج', high: 'عالٍ', medium: 'متوسط', low: 'منخفض' }[entry.severity]
              : entry.severity}
          </span>
        )}
        {entry.citraControl && (
          <span className="text-[9px] px-1.5 py-0.5 rounded bg-cyan-500/8 border border-cyan-500/20 text-cyan-400 font-mono">
            CITRA {entry.citraControl}
          </span>
        )}
        {entry.cbkControl && (
          <span className="text-[9px] px-1.5 py-0.5 rounded bg-violet-500/8 border border-violet-500/20 text-violet-400 font-mono">
            CBK {entry.cbkControl}
          </span>
        )}
      </div>

      {/* Description */}
      <p className="text-xs text-slate-300 leading-relaxed mb-4">{desc}</p>

      {/* Fix steps */}
      {steps?.length > 0 && (
        <div className="mb-3">
          <div className="text-[10px] text-slate-500 uppercase tracking-widest font-semibold mb-2.5">
            {isAr ? 'خطوات الإصلاح' : 'Fix Steps'}
          </div>
          <ol className="space-y-2">
            {steps.map((step, i) => (
              <li key={i} className="flex items-start gap-2.5 text-xs text-slate-300 leading-relaxed">
                <span className="shrink-0 w-4 h-4 rounded-full bg-white/[0.05] border border-white/10 flex items-center justify-center text-[9px] text-slate-500 font-bold mt-px">
                  {i + 1}
                </span>
                {step}
              </li>
            ))}
          </ol>
        </div>
      )}

      {/* Reference links */}
      {entry.referenceLinks?.filter(Boolean).length > 0 && (
        <div className="flex flex-wrap gap-1.5 mt-3 pt-3 border-t border-white/[0.06]">
          <span className="text-[10px] text-slate-600 self-center">{isAr ? 'مصادر:' : 'Refs:'}</span>
          {entry.referenceLinks.filter(Boolean).map((url, i) => {
            let domain = url;
            try { domain = new URL(url).hostname.replace(/^www\./, ''); } catch {}
            return (
              <a key={i} href={url} target="_blank" rel="noopener noreferrer"
                className="text-[10px] px-2 py-0.5 rounded-md bg-white/[0.03] border border-white/8 text-cyan-400 hover:text-cyan-300 hover:border-cyan-500/25 transition-colors">
                ↗ {domain}
              </a>
            );
          })}
        </div>
      )}
    </div>
  );
}

// ── Port card (replaces flat badge for risky ports) ───────────────────────────

function PortCard({ port, isAr, openKB, setOpenKB }) {
  const kbKey  = portToKBKey(port.port);
  const entry  = kbKey ? lookupKB(kbKey) : null;
  const id     = `port_${port.port}`;
  const isOpen = openKB === id;

  // Low-risk ports without KB stay as simple badges
  if (!entry && port.risk === 'low') {
    return (
      <span className={`px-3 py-1 rounded-lg text-xs font-mono ${PORT_BADGE[port.risk] || PORT_BADGE.medium}`}>
        {port.label}
      </span>
    );
  }

  const style  = KB_SEV_STYLE[entry?.severity || port.risk] || KB_SEV_STYLE.low;

  return (
    <div className={`rounded-xl border transition-all duration-200 ${isOpen ? `${style.border} ${style.bg}` : 'border-white/8 bg-white/[0.015] hover:border-white/15'}`}>
      <button
        onClick={() => setOpenKB(isOpen ? null : id)}
        className="w-full flex items-center justify-between px-3 py-2.5 gap-3 text-left">
        <div className="flex items-center gap-2 min-w-0">
          <span className={`font-mono text-xs shrink-0 ${PORT_BADGE[port.risk] ? port.risk === 'critical' ? 'text-red-400' : port.risk === 'high' ? 'text-orange-400' : port.risk === 'medium' ? 'text-yellow-400' : 'text-green-400' : 'text-slate-400'}`}>
            {port.port}
          </span>
          <span className="text-xs text-slate-300 truncate">{port.label.replace(`${port.port} (`, '').replace(')', '')}</span>
          <span className={`text-[9px] px-1.5 py-0.5 rounded border font-semibold uppercase shrink-0 ${PORT_BADGE[port.risk] || PORT_BADGE.medium}`}>
            {port.risk}
          </span>
        </div>
        {entry && (
          <span className={`text-[10px] shrink-0 transition-colors ${isOpen ? 'text-cyan-400' : 'text-slate-600 hover:text-slate-400'}`}>
            {isOpen
              ? (isAr ? '▲ إخفاء' : '▲ Hide')
              : (isAr ? '▼ دليل الإصلاح' : '▼ Fix Guide')
            }
          </span>
        )}
      </button>
      {isOpen && entry && (
        <div className="px-3 pb-3">
          <KBPanel entry={entry} isAr={isAr} />
        </div>
      )}
    </div>
  );
}

export default function ScanSection({
  lang, isAr,
  scanInput, setScanInput,
  scanning, scanStatus,
  scanDone, scanData, geoData, dnsData, whoisData,
  otxData,
  scanError, noData,
  onScan,
  guestMode,
  onShowAuth,
}) {
  const t = {
    en: {
      title: 'Attack Surface Scanner',
      sub: 'Enter a public IP address or domain to analyze its external exposure.',
      placeholder: 'e.g. 203.0.113.10 or company.com',
      btn: 'Run Scan', scanning: 'Scanning...',
      score: 'Security Score', ip: 'IP Address', hostname: 'Hostname', isp: 'ISP',
      asn: 'ASN', org: 'Organization', country: 'Country', city: 'City',
      coords: 'Coordinates', os: 'Operating System', lastSeen: 'Last Shodan Index',
      ports: 'Open Ports', services: 'Running Services', ssl: 'SSL Certificate',
      dns: 'DNS Records', whois: 'Whois / RDAP', vulns: 'Vulnerabilities (CVEs)',
      recs: 'Recommendations', noData: 'No Shodan data for this IP',
      noDataSub: 'The IP may not be internet-facing or not yet indexed.',
      product: 'Product', version: 'Version', port: 'Port', transport: 'Transport',
      subject: 'Subject', issuer: 'Issuer', expires: 'Expires', cipher: 'Cipher',
      expired: 'EXPIRED', expiringSoon: 'Expiring Soon',
      registrar: 'Registrar', created: 'Created', updated: 'Updated', nameservers: 'Name Servers',
      cvss: 'CVSS', severity: 'Severity', verified: 'Verified', exploitable: 'Exploitable',
      threatIntel: 'Threat Intelligence', otxPulses: 'Threat Reports',
      otxScore: 'Threat Score', otxMalware: 'Malware Families',
      otxCves: 'Exploited CVEs', otxTags: 'Tags', otxClean: 'No known threats in OTX',
      otxNoKey: 'Add OTX_API_KEY for live threat intel.',
    },
    ar: {
      threatIntel: 'استخبارات التهديدات', otxPulses: 'تقارير التهديد',
      otxScore: 'درجة التهديد', otxMalware: 'عائلات البرمجيات الخبيثة',
      otxCves: 'ثغرات تُستغل فعلياً', otxTags: 'التصنيفات',
      otxClean: 'لا تهديدات معروفة في OTX',
      otxNoKey: 'أضف OTX_API_KEY للحصول على استخبارات تهديد مباشرة.',
      title: 'فاحص سطح الهجوم',
      sub: 'أدخل عنوان IP أو نطاقاً عاماً لتحليل انكشافه الخارجي.',
      placeholder: 'مثال: 203.0.113.10 أو company.com',
      btn: 'ابدأ الفحص', scanning: 'جاري الفحص...',
      score: 'درجة الأمان', ip: 'عنوان IP', hostname: 'اسم المضيف', isp: 'مزود الخدمة',
      asn: 'رقم ASN', org: 'المنظمة', country: 'الدولة', city: 'المدينة',
      coords: 'الإحداثيات', os: 'نظام التشغيل', lastSeen: 'آخر فهرسة Shodan',
      ports: 'المنافذ المفتوحة', services: 'الخدمات النشطة', ssl: 'شهادة SSL',
      dns: 'سجلات DNS', whois: 'Whois / RDAP', vulns: 'الثغرات (CVEs)',
      recs: 'التوصيات', noData: 'لا توجد بيانات Shodan لهذا الـ IP',
      noDataSub: 'قد يكون الـ IP داخلياً أو لم يُفهرس بعد.',
      product: 'المنتج', version: 'الإصدار', port: 'المنفذ', transport: 'البروتوكول',
      subject: 'الموضوع', issuer: 'المُصدِر', expires: 'انتهاء الصلاحية', cipher: 'التشفير',
      expired: 'منتهية الصلاحية', expiringSoon: 'تنتهي قريباً',
      registrar: 'المسجِّل', created: 'تاريخ الإنشاء', updated: 'آخر تحديث', nameservers: 'خوادم الأسماء',
      cvss: 'درجة CVSS', severity: 'مستوى الخطورة', verified: 'مُحقَّق', exploitable: 'قابل للاستغلال',
    },
  }[lang];

  // Which KB panel is open: 'port_3389' | 'cve_CVE-xxx' | 'ssl_443' | null
  const [openKB, setOpenKB] = useState(null);

  const cvssVariant = (cvss) => cvss >= 9 ? 'critical' : cvss >= 7 ? 'high' : cvss >= 4 ? 'medium' : 'low';
  const cvssLabel   = (cvss) => cvss >= 9 ? (isAr ? 'حرج' : 'Critical') : cvss >= 7 ? (isAr ? 'عالٍ' : 'High') : cvss >= 4 ? (isAr ? 'متوسط' : 'Medium') : (isAr ? 'منخفض' : 'Low');

  // Best hostname: from scanData or geoData
  const hostname = scanData?.hostnames?.[0] || whoisData?.name || '—';
  const city     = scanData?.city || geoData?.city || null;
  const lat      = scanData?.latitude  || geoData?.latitude  || null;
  const lon      = scanData?.longitude || geoData?.longitude || null;

  return (
    <div className="px-6 py-12 max-w-3xl mx-auto">

      {/* Header */}
      <div className="mb-8 animate-fade-in-up">
        <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-cyan-500/[0.06] border border-cyan-500/20 text-cyan-400 text-[10px] font-medium mb-3">
          <span className="w-1.5 h-1.5 rounded-full bg-cyan-400 animate-pulse" />
          {isAr ? 'محرّك الفحص المباشر' : 'Live Scan Engine'}
        </div>
        <h2 className="text-2xl font-black mb-1.5" style={{ letterSpacing: '-0.01em' }}>
          {isAr ? <>{t.title}</> : <><span className="gradient-text">{t.title.split(' ')[0]}</span>{' '}{t.title.split(' ').slice(1).join(' ')}</>}
        </h2>
        <p className="text-slate-400 text-sm">{t.sub}</p>
      </div>

      {/* Input */}
      <div className="flex gap-3 mb-8 animate-fade-in-up delay-100">
        <div className="flex-1 relative">
          <input value={scanInput} onChange={e => setScanInput(e.target.value)}
            placeholder={t.placeholder} dir="ltr"
            className="w-full bg-white/[0.03] border border-white/10 rounded-xl px-4 py-3 text-sm text-white placeholder-slate-600 focus:outline-none focus:border-cyan-500/40 focus:bg-white/[0.05] transition-all pr-10"
            onKeyDown={e => e.key === 'Enter' && onScan()} />
          {scanInput && (
            <button onClick={() => setScanInput('')}
              className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-600 hover:text-slate-400 text-xs transition-colors">
              ✕
            </button>
          )}
        </div>
        <button onClick={onScan} disabled={scanning || !scanInput.trim()}
          className="btn-primary px-6 py-3 text-sm whitespace-nowrap disabled:opacity-40 disabled:cursor-not-allowed disabled:transform-none disabled:shadow-none">
          {scanning
            ? <span className="flex items-center gap-2">
                <span className="w-3.5 h-3.5 border-2 border-black/40 border-t-black rounded-full animate-spin" />
                {t.scanning}
              </span>
            : t.btn}
        </button>
      </div>

      {/* Loading skeleton */}
      {scanning && (
        <div className="mb-6">
          {/* Status bar */}
          <div className="glass-card px-5 py-4 mb-4 flex items-center gap-4 animate-fade-in">
            <div className="relative shrink-0">
              <div className="w-8 h-8 rounded-full border-2 border-cyan-500/30 border-t-cyan-500 animate-spin" />
            </div>
            <div className="flex-1 min-w-0">
              <div className="text-sm font-medium text-cyan-400 mb-0.5">{scanStatus || t.scanning}</div>
              <div className="text-xs text-slate-500 font-mono truncate">{scanInput}</div>
            </div>
            <div className="text-[10px] text-slate-600 shrink-0">
              {isAr ? 'قد يستغرق ٣٠ ثانية' : 'up to 30s'}
            </div>
          </div>
          {/* Progress bar */}
          <div className="h-0.5 rounded-full bg-white/5 overflow-hidden mb-4">
            <div className="scan-progress-bar h-full w-1/2 rounded-full" />
          </div>
          <ScanSkeleton />
        </div>
      )}

      {/* Error */}
      {scanError && !scanning && (
        <div className="glass-card border-red-500/25 bg-red-500/[0.03] p-5 mb-6 animate-fade-in">
          <div className="flex items-start gap-3">
            <div className="w-8 h-8 rounded-xl bg-red-500/10 flex items-center justify-center text-base shrink-0">⚠️</div>
            <div>
              <div className="text-sm font-semibold text-red-300 mb-1">
                {isAr ? 'فشل الفحص' : 'Scan Failed'}
              </div>
              <p className="text-red-400/80 text-xs leading-relaxed">{scanError}</p>
              <button onClick={onScan}
                className="mt-3 text-xs px-3 py-1.5 rounded-lg bg-red-500/10 border border-red-500/20 text-red-400 hover:bg-red-500/20 transition-all">
                {isAr ? 'أعد المحاولة' : 'Retry Scan'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Results */}
      {scanDone && scanData && !scanning && (
        <div className="space-y-4">

          {/* Guest save-prompt banner */}
          {guestMode && (
            <div className="glass-card border-cyan-500/20 bg-cyan-500/[0.03] px-5 py-3.5 flex items-center justify-between gap-3 animate-fade-in">
              <div className="flex items-center gap-3">
                <div className="w-7 h-7 rounded-lg bg-cyan-500/10 flex items-center justify-center text-sm shrink-0">💾</div>
                <p className="text-cyan-400/90 text-xs leading-relaxed">
                  {isAr
                    ? 'سجّل دخولك لحفظ نتائج الفحص في سجلك الشخصي'
                    : 'Sign in to save these results to your account'}
                </p>
              </div>
              {onShowAuth && (
                <button onClick={onShowAuth}
                  className="shrink-0 px-3.5 py-1.5 rounded-lg bg-cyan-500 text-black text-[11px] font-bold hover:bg-cyan-400 transition-all whitespace-nowrap">
                  {isAr ? 'تسجيل الدخول' : 'Sign In'}
                </button>
              )}
            </div>
          )}

          {/* Limited data banner */}
          {noData && (
            <div className="glass-card border-yellow-500/20 bg-yellow-500/[0.03] px-5 py-4 flex gap-3 items-start animate-fade-in">
              <div className="w-8 h-8 rounded-xl bg-yellow-500/10 flex items-center justify-center text-base shrink-0">⚠️</div>
              <div>
                <p className="text-yellow-300 text-sm font-semibold mb-0.5">
                  {isAr ? 'بيانات Shodan غير متوفرة لهذا الـ IP' : 'Limited Shodan Data'}
                </p>
                <p className="text-yellow-500/70 text-xs leading-relaxed">
                  {isAr
                    ? 'النتائج مبنية على بيانات الموقع الجغرافي فقط — الـ IP قد يكون داخلياً أو غير مفهرس. جرّب domain عام مثل google.com.'
                    : 'Results use geo data only — this IP may be internal or not yet indexed. Try a public domain like google.com.'}
                </p>
              </div>
            </div>
          )}

          {/* Score + Overview */}
          <div className="glass-card p-6 flex items-center gap-6 animate-fade-in-up">
            <ScoreRing score={scanData.score} />
            <div className="flex-1">
              <div className="text-xs text-slate-500 mb-1">{t.score}</div>
              <div className="text-3xl font-bold mb-1">{scanData.score}<span className="text-slate-500 text-lg">/100</span></div>
              <div className={`text-sm font-semibold mb-3 ${scanData.grade?.color || 'text-yellow-400'}`}>
                {isAr ? scanData.grade?.label_ar : scanData.grade?.label_en}
              </div>
              <div className="grid grid-cols-2 gap-x-4 gap-y-0.5 text-xs">
                <InfoRow label={t.ip}      value={scanData.ip}      mono />
                <InfoRow label={t.hostname} value={hostname}         mono />
                <InfoRow label={t.org}     value={scanData.org} />
                <InfoRow label={t.isp}     value={scanData.isp} />
                <InfoRow label={t.asn}     value={scanData.asn}     mono />
                <InfoRow label={t.country} value={scanData.country} />
                {city     && <InfoRow label={t.city}   value={city} />}
                {lat && lon && <InfoRow label={t.coords} value={`${lat?.toFixed(4)}, ${lon?.toFixed(4)}`} mono />}
                {scanData.os && <InfoRow label={t.os}   value={scanData.os} />}
                <InfoRow label={t.lastSeen} value={scanData.last_update ? new Date(scanData.last_update).toLocaleDateString() : '—'} />
              </div>
            </div>
          </div>

          {/* CVEs */}
          {Object.keys(scanData.vulns || {}).length > 0 && (
            <Section title={`⚠ ${t.vulns} (${Object.keys(scanData.vulns).length})`}>
              <div className="space-y-3">
                {Object.entries(scanData.vulns).map(([cve, info]) => {
                  const cvss    = typeof info === 'object' ? (info.cvss || 0) : 0;
                  const v       = cvssVariant(cvss);
                  const kbKey   = cvss >= 9 ? 'cve_critical' : cvss >= 7 ? 'cve_high' : null;
                  const kbEntry = kbKey ? lookupKB(kbKey) : null;
                  const id      = `cve_${cve}`;
                  const isOpen  = openKB === id;

                  return (
                    <div key={cve} className={`rounded-xl border transition-colors duration-200 ${isOpen ? 'border-red-500/20 bg-red-500/[0.03]' : 'border-white/5 bg-white/[0.02]'} p-3`}>
                      <div className="flex items-center justify-between mb-1.5 flex-wrap gap-2">
                        <a href={`https://nvd.nist.gov/vuln/detail/${cve}`} target="_blank" rel="noopener noreferrer"
                          className="text-sm font-mono font-semibold text-red-300 hover:underline">{cve}</a>
                        <div className="flex items-center gap-2 flex-wrap">
                          {cvss > 0 && <Badge variant={v}>{t.cvss}: {cvss}</Badge>}
                          <Badge variant={v}>{cvssLabel(cvss)}</Badge>
                          {typeof info === 'object' && info.verified && <Badge variant="info">{t.verified} ✓</Badge>}
                          {/* KB toggle — only for high/critical */}
                          {kbEntry && (
                            <button
                              onClick={() => setOpenKB(isOpen ? null : id)}
                              className={`text-[10px] px-2 py-0.5 rounded-md border transition-colors ${isOpen ? 'border-cyan-500/30 text-cyan-400 bg-cyan-500/5' : 'border-white/10 text-slate-500 hover:text-slate-300 hover:border-white/20'}`}>
                              {isOpen ? (isAr ? '▲ إخفاء' : '▲ Hide') : (isAr ? '🔧 إصلاح' : '🔧 Fix')}
                            </button>
                          )}
                        </div>
                      </div>
                      {typeof info === 'object' && info.summary && (
                        <p className="text-xs text-slate-400 leading-relaxed">{info.summary.slice(0, 200)}</p>
                      )}
                      {isOpen && kbEntry && <KBPanel entry={kbEntry} isAr={isAr} />}
                    </div>
                  );
                })}
              </div>
            </Section>
          )}

          {/* Open Ports */}
          <Section title={`${t.ports} (${scanData.openPorts?.length || 0})`}>
            {!scanData.openPorts?.length
              ? <p className="text-slate-500 text-sm">{isAr ? 'لا توجد منافذ مكتشفة' : 'No open ports detected'}</p>
              : (() => {
                  // Split: risky ports get cards, low-without-KB get badges
                  const cardPorts = scanData.openPorts.filter(p => p.risk !== 'low' || portToKBKey(p.port));
                  const badgePorts = scanData.openPorts.filter(p => p.risk === 'low' && !portToKBKey(p.port));
                  return (
                    <div className="space-y-2">
                      {cardPorts.map((p, i) => (
                        <PortCard key={i} port={p} isAr={isAr} openKB={openKB} setOpenKB={setOpenKB} />
                      ))}
                      {badgePorts.length > 0 && (
                        <div className="flex flex-wrap gap-2 pt-1">
                          {badgePorts.map((p, i) => (
                            <span key={i} className={`px-3 py-1 rounded-lg text-xs font-mono ${PORT_BADGE[p.risk] || PORT_BADGE.medium}`}>
                              {p.label}
                            </span>
                          ))}
                        </div>
                      )}
                    </div>
                  );
                })()
            }
          </Section>

          {/* Services */}
          {scanData.services?.length > 0 && (
            <Section title={t.services}>
              <div className="space-y-2">
                {scanData.services.filter(s => s.product || s.banner || s.http).map((svc, i) => (
                  <div key={i} className="rounded-xl border border-white/5 bg-white/[0.02] p-3">
                    <div className="flex items-center gap-2 mb-1">
                      <span className="font-mono text-cyan-400 text-xs">{svc.port}/{svc.transport}</span>
                      {svc.product && <span className="text-xs text-white">{svc.product}</span>}
                      {svc.version && <span className="text-xs text-slate-400">v{svc.version}</span>}
                      {svc.http?.title && <span className="text-xs text-slate-400 truncate">— {svc.http.title}</span>}
                    </div>
                    {svc.cpe?.length > 0 && (
                      <div className="text-[10px] text-slate-600 font-mono">{svc.cpe.join(' ')}</div>
                    )}
                  </div>
                ))}
              </div>
            </Section>
          )}

          {/* SSL Certificates */}
          {scanData.sslCerts?.length > 0 && (
            <Section title={t.ssl}>
              <div className="space-y-3">
                {scanData.sslCerts.map((cert, i) => {
                  const hasIssue = cert.expired || cert.expiringSoon || cert.selfSigned;
                  const kbKey    = cert.expired ? 'ssl_expired' : cert.expiringSoon ? 'ssl_expiring_soon' : cert.selfSigned ? 'ssl_self_signed' : null;
                  const kbEntry  = kbKey ? lookupKB(kbKey) : null;
                  const id       = `ssl_${cert.port}`;
                  const isOpen   = openKB === id;

                  return (
                    <div key={i} className={`rounded-xl border transition-colors duration-200 p-3
                      ${isOpen && hasIssue ? 'border-yellow-500/20 bg-yellow-500/[0.02]' : 'border-white/5 bg-white/[0.02]'}`}>
                      <div className="flex items-center justify-between mb-1.5 flex-wrap gap-2">
                        <span className="font-mono text-xs text-cyan-400">Port {cert.port}</span>
                        <div className="flex items-center gap-1.5 flex-wrap">
                          {cert.expired      && <Badge variant="critical">{t.expired}</Badge>}
                          {cert.expiringSoon  && <Badge variant="high">{t.expiringSoon}</Badge>}
                          {cert.selfSigned    && <Badge variant="medium">Self-signed</Badge>}
                          {/* KB toggle — only when there's an issue */}
                          {kbEntry && (
                            <button
                              onClick={() => setOpenKB(isOpen ? null : id)}
                              className={`text-[10px] px-2 py-0.5 rounded-md border transition-colors ${isOpen ? 'border-cyan-500/30 text-cyan-400 bg-cyan-500/5' : 'border-white/10 text-slate-500 hover:text-slate-300 hover:border-white/20'}`}>
                              {isOpen ? (isAr ? '▲ إخفاء' : '▲ Hide') : (isAr ? '🔧 إصلاح' : '🔧 Fix')}
                            </button>
                          )}
                        </div>
                      </div>
                      <div className="space-y-0.5">
                        <InfoRow label={t.subject} value={cert.subject} />
                        <InfoRow label={t.issuer}  value={cert.issuer} />
                        <InfoRow label={t.expires} value={cert.expires ? new Date(cert.expires).toLocaleDateString() : null} />
                        <InfoRow label={t.cipher}  value={cert.cipher ? `${cert.cipher} (${cert.bits || '?'}bit)` : null} mono />
                      </div>
                      {isOpen && kbEntry && <KBPanel entry={kbEntry} isAr={isAr} />}
                    </div>
                  );
                })}
              </div>
            </Section>
          )}

          {/* DNS Records */}
          {dnsData && Object.keys(dnsData).some(k => dnsData[k]?.length) && (
            <Section title={t.dns}>
              <div className="space-y-3">
                {Object.entries(dnsData).filter(([, recs]) => recs?.length).map(([type, records]) => (
                  <div key={type}>
                    <div className="text-xs font-semibold text-cyan-400 mb-1">{type}</div>
                    {records.map((r, i) => (
                      <div key={i} className="text-xs font-mono text-slate-300 py-0.5 border-b border-white/5 last:border-0 flex justify-between">
                        <span>{r.value}</span>
                        <span className="text-slate-600">TTL {r.ttl}</span>
                      </div>
                    ))}
                  </div>
                ))}
              </div>
            </Section>
          )}

          {/* Whois */}
          {whoisData && (
            <Section title={t.whois}>
              <div className="space-y-0.5">
                <InfoRow label={t.registrar}    value={whoisData.registrar?.name || whoisData.registrar?.org} />
                <InfoRow label={t.created}      value={whoisData.created  ? new Date(whoisData.created).toLocaleDateString()  : null} />
                <InfoRow label={t.updated}      value={whoisData.updated  ? new Date(whoisData.updated).toLocaleDateString()  : null} />
                <InfoRow label="Status"         value={whoisData.status?.join(', ')} />
                {whoisData.nameservers?.length > 0 && (
                  <InfoRow label={t.nameservers} value={whoisData.nameservers.join(', ')} mono />
                )}
              </div>
            </Section>
          )}

          {/* Threat Intelligence — OTX */}
          <Section title={t.threatIntel}>
            {!otxData ? (
              <p className="text-sm text-slate-500">{t.otxNoKey}</p>
            ) : (() => {
              const ts = otxData.threatScore || 0;
              const tsColor = ts >= 70 ? 'text-red-400' : ts >= 40 ? 'text-orange-400' : ts >= 10 ? 'text-yellow-400' : 'text-green-400';
              return (
                <div className="space-y-3">
                  {/* Score + Pulses */}
                  <div className="grid grid-cols-2 gap-2">
                    <div className="rounded-xl bg-white/[0.02] border border-white/5 p-3">
                      <div className="text-xs text-slate-500 mb-1">{t.otxScore}</div>
                      <div className={`text-xl font-bold ${tsColor}`}>{ts}<span className="text-xs font-normal text-slate-500">/100</span></div>
                    </div>
                    <div className="rounded-xl bg-white/[0.02] border border-white/5 p-3">
                      <div className="text-xs text-slate-500 mb-1">{t.otxPulses}</div>
                      <div className="text-xl font-bold text-orange-400">{otxData.pulseCount || 0}</div>
                    </div>
                  </div>

                  {ts === 0 && otxData.pulseCount === 0 && (
                    <div className="flex items-center gap-2 p-2.5 rounded-xl bg-green-500/5 border border-green-500/20 text-sm text-green-400">
                      <span>✓</span>{t.otxClean}
                    </div>
                  )}

                  {otxData.malwareFamilies?.length > 0 && (
                    <div>
                      <div className="text-xs text-slate-500 mb-1.5">{t.otxMalware}</div>
                      <div className="flex flex-wrap gap-1.5">
                        {otxData.malwareFamilies.map((m, i) => (
                          <span key={i} className="text-xs px-2 py-0.5 rounded-md bg-red-500/10 border border-red-500/20 text-red-400">🦠 {m}</span>
                        ))}
                      </div>
                    </div>
                  )}

                  {otxData.exploitedCves?.length > 0 && (
                    <div>
                      <div className="text-xs text-slate-500 mb-1.5">{t.otxCves}</div>
                      <div className="flex flex-wrap gap-1.5">
                        {otxData.exploitedCves.map((c, i) => (
                          <span key={i} className="text-xs px-2 py-0.5 rounded-md bg-orange-500/10 border border-orange-500/20 text-orange-400 font-mono">⚡ {c}</span>
                        ))}
                      </div>
                    </div>
                  )}

                  {otxData.tags?.length > 0 && (
                    <div>
                      <div className="text-xs text-slate-500 mb-1.5">{t.otxTags}</div>
                      <div className="flex flex-wrap gap-1">
                        {otxData.tags.slice(0, 10).map((tag, i) => (
                          <span key={i} className="text-xs px-2 py-0.5 rounded-md bg-white/5 border border-white/10 text-slate-400">{tag}</span>
                        ))}
                      </div>
                    </div>
                  )}

                </div>
              );
            })()}
          </Section>

          {/* Recommendations */}
          <Section title={t.recs}>
            <ul className="space-y-2">
              {scanData.recs?.map((r, i) => (
                <li key={i} className="flex items-start gap-2 text-sm text-slate-300">
                  <span className="text-cyan-400 mt-0.5 shrink-0">→</span>{r}
                </li>
              ))}
            </ul>
          </Section>

        </div>
      )}
    </div>
  );
}
