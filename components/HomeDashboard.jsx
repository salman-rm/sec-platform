/**
 * components/HomeDashboard.jsx
 * Security Command Center — answers the 9 security questions immediately.
 */

import { useState, useEffect } from 'react';
import { getDashboardData } from '../lib/dashboardStore';

// ── Translations ──────────────────────────────────────────────────────────────
const T = {
  en: {
    welcome:       'Security Command Center',
    scoreLabel:    'Security Score',
    good:          'Good', fair: 'Fair', poor: 'Poor', critical: 'Critical',
    assets:        'Assets',   agents:    'Agents',
    criticalVulns: 'Critical', incidents: 'Incidents',
    trendTitle:    'Security Trend',
    trendEmpty:    'Run your first scan to see the trend',
    agentTitle:    'Agent Coverage',
    agentOnline:   'Online', agentOffline: 'Offline', agentPending: 'Pending',
    agentNone:     'No agent configured',
    agentLastSeen: 'Last seen',
    agentScans:    'Total scans',
    incidentTitle: 'Active Incidents',
    noIncidents:   'No active incidents — all clear',
    findingsTitle: 'Priority Findings',
    noFindings:    'No critical or high findings',
    actionsTitle:  'Recommended Actions',
    runScan:       'Run External Scan',
    setupAgent:    'Set Up Agent',
    viewIncidents: 'View Incidents',
    viewReports:   'View Reports',
    viewMonitor:   'View Monitor',
    neverScanned:  'No scan history yet',
    loading:       'Loading security data...',
    noData:        'Complete your first scan to populate this dashboard.',
    severityLabels: { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' },
    ago:           'ago', justNow: 'Just now',
  },
  ar: {
    welcome:       'مركز القيادة الأمنية',
    scoreLabel:    'نقاط الأمان',
    good:          'جيد', fair: 'مقبول', poor: 'ضعيف', critical: 'حرج',
    assets:        'الأصول',  agents:    'العملاء',
    criticalVulns: 'حرجة',    incidents: 'الحوادث',
    trendTitle:    'مسار الأمان',
    trendEmpty:    'شغّل أول فحص لرؤية المسار',
    agentTitle:    'تغطية العميل',
    agentOnline:   'متصل', agentOffline: 'غير متصل', agentPending: 'في الانتظار',
    agentNone:     'لم يُعدّ أي عميل',
    agentLastSeen: 'آخر اتصال',
    agentScans:    'إجمالي الفحوصات',
    incidentTitle: 'الحوادث النشطة',
    noIncidents:   'لا توجد حوادث نشطة',
    findingsTitle: 'النتائج الأولوية',
    noFindings:    'لا توجد نتائج حرجة أو عالية',
    actionsTitle:  'الإجراءات الموصى بها',
    runScan:       'تشغيل فحص خارجي',
    setupAgent:    'إعداد العميل',
    viewIncidents: 'عرض الحوادث',
    viewReports:   'عرض التقارير',
    viewMonitor:   'عرض المراقبة',
    neverScanned:  'لا يوجد سجل فحص بعد',
    loading:       'جاري تحميل بيانات الأمان...',
    noData:        'أجرِ أول فحص لتعبئة هذه اللوحة.',
    severityLabels: { critical: 'حرج', high: 'عالي', medium: 'متوسط', low: 'منخفض' },
    ago:           'مضت', justNow: 'منذ لحظات',
  },
};

// ── Severity helpers ──────────────────────────────────────────────────────────
const SEV = {
  critical: { dot: 'bg-red-500',    badge: 'text-red-400 bg-red-500/10 border border-red-500/20' },
  high:     { dot: 'bg-orange-500', badge: 'text-orange-400 bg-orange-500/10 border border-orange-500/20' },
  medium:   { dot: 'bg-yellow-500', badge: 'text-yellow-400 bg-yellow-500/10 border border-yellow-500/20' },
  low:      { dot: 'bg-green-500',  badge: 'text-green-400 bg-green-500/10 border border-green-500/20' },
};

function scoreColor(s) {
  if (s >= 80) return { stroke: '#22c55e', text: 'text-green-400', glow: '#22c55e44' };
  if (s >= 60) return { stroke: '#eab308', text: 'text-yellow-400', glow: '#eab30844' };
  if (s >= 40) return { stroke: '#f97316', text: 'text-orange-400', glow: '#f9731644' };
  return               { stroke: '#ef4444', text: 'text-red-400',    glow: '#ef444444' };
}

function timeAgo(ts, t) {
  if (!ts) return '';
  const m = Math.floor((Date.now() - ts) / 60000);
  if (m < 1) return t.justNow;
  if (m < 60) return m + 'm ' + t.ago;
  const h = Math.floor(m / 60);
  if (h < 24) return h + 'h ' + t.ago;
  return Math.floor(h / 24) + 'd ' + t.ago;
}

// ── Score Ring ────────────────────────────────────────────────────────────────
function ScoreRing({ score, t }) {
  const r     = 52;
  const circ  = 2 * Math.PI * r;
  const off   = circ - (score / 100) * circ;
  const col   = scoreColor(score);
  const label = score >= 80 ? t.good : score >= 60 ? t.fair : score >= 40 ? t.poor : t.critical;

  return (
    <div className="flex flex-col items-center justify-center py-4">
      <svg width="140" height="140" viewBox="0 0 140 140"
           style={{ filter: 'drop-shadow(0 0 12px ' + col.glow + ')' }}>
        <circle cx="70" cy="70" r={r} fill="none" stroke="#1e293b" strokeWidth="10" />
        <circle cx="70" cy="70" r={r} fill="none"
          stroke={col.stroke} strokeWidth="10"
          strokeDasharray={circ} strokeDashoffset={off}
          strokeLinecap="round"
          transform="rotate(-90 70 70)"
          style={{ transition: 'stroke-dashoffset 1.2s ease-out' }}
        />
        <text x="70" y="61" textAnchor="middle" fill="white"
              fontSize="30" fontWeight="bold" fontFamily="Inter,sans-serif">{score}</text>
        <text x="70" y="79" textAnchor="middle" fill="#64748b"
              fontSize="11" fontFamily="Inter,sans-serif">/ 100</text>
      </svg>
      <div className={`text-sm font-semibold mt-1 ${col.text}`}>{label}</div>
      <div className="text-[11px] text-slate-500 mt-0.5">{t.scoreLabel}</div>
    </div>
  );
}

// ── Trend Sparkline ───────────────────────────────────────────────────────────
function TrendChart({ trend, t }) {
  if (!trend || trend.length < 2) {
    return (
      <div className="flex flex-col items-center justify-center h-24 text-slate-600 text-xs gap-2">
        <span className="text-2xl">📈</span>
        <span>{t.trendEmpty}</span>
      </div>
    );
  }

  const W = 100, H = 60;
  const scores = trend.map(p => p.score);
  const lo = Math.max(0,   Math.min(...scores) - 5);
  const hi = Math.min(100, Math.max(...scores) + 5);
  const toX = i => (i / (trend.length - 1)) * W;
  const toY = s => H - 4 - ((s - lo) / (hi - lo || 1)) * (H - 8);
  const pts = trend.map((p, i) => toX(i) + ',' + toY(p.score)).join(' ');

  return (
    <div className="w-full">
      <svg viewBox={'0 0 ' + W + ' ' + H} className="w-full" style={{ height: 80 }}
           preserveAspectRatio="none">
        <defs>
          <linearGradient id="tg" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#22d3ee" stopOpacity="0.25" />
            <stop offset="100%" stopColor="#22d3ee" stopOpacity="0" />
          </linearGradient>
        </defs>
        <polygon points={'0,' + H + ' ' + pts + ' ' + W + ',' + H} fill="url(#tg)" />
        <polyline points={pts} fill="none" stroke="#22d3ee" strokeWidth="1.5"
                  strokeLinecap="round" strokeLinejoin="round" vectorEffect="non-scaling-stroke" />
        {trend.map((p, i) => (
          <circle key={i} cx={toX(i)} cy={toY(p.score)} r="2.5" fill="#22d3ee"
                  vectorEffect="non-scaling-stroke" />
        ))}
      </svg>
      <div className="flex justify-between px-0.5 mt-1">
        {trend.map((p, i) => (
          <span key={i} className="text-[9px] text-slate-600">{p.label}</span>
        ))}
      </div>
    </div>
  );
}

// ── Stat Card ─────────────────────────────────────────────────────────────────
function StatCard({ icon, label, value, sub, accent = 'cyan', onClick }) {
  const accentMap = {
    cyan:   'text-cyan-400   bg-cyan-500/10   border-cyan-500/20',
    red:    'text-red-400    bg-red-500/10    border-red-500/20',
    orange: 'text-orange-400 bg-orange-500/10 border-orange-500/20',
    green:  'text-green-400  bg-green-500/10  border-green-500/20',
    violet: 'text-violet-400 bg-violet-500/10 border-violet-500/20',
  };
  return (
    <div
      onClick={onClick}
      className={'rounded-2xl border border-white/[0.08] bg-[#0d1628] p-4 flex flex-col gap-1' +
                 (onClick ? ' cursor-pointer hover:border-white/[0.16] transition-colors' : '')}>
      <div className={'w-8 h-8 rounded-lg border flex items-center justify-center text-base ' + accentMap[accent]}>
        {icon}
      </div>
      <div className="text-2xl font-bold text-slate-100 mt-1">{value ?? '—'}</div>
      <div className="text-[11px] text-slate-500">{label}</div>
      {sub && <div className="text-[10px] text-slate-600">{sub}</div>}
    </div>
  );
}

// ── Main Component ────────────────────────────────────────────────────────────
export default function HomeDashboard({ uid, isAr, lang, onNavigate }) {
  const t = T[isAr ? 'ar' : 'en'];
  const [data,    setData]    = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    if (!uid) { setLoading(false); return; }
    getDashboardData(uid)
      .then(d => setData(d))
      .catch(err => console.error('[HomeDashboard]', err))
      .finally(() => setLoading(false));
  }, [uid]);

  // ── Loading ──────────────────────────────────────────────────────────────
  if (loading) {
    return (
      <div className="max-w-6xl mx-auto px-4 py-10 space-y-4">
        <div className="h-6 w-56 rounded-lg bg-white/[0.04] animate-pulse" />
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
          {[...Array(4)].map((_, i) => (
            <div key={i} className="h-28 rounded-2xl bg-white/[0.04] animate-pulse" />
          ))}
        </div>
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <div className="lg:col-span-2 h-52 rounded-2xl bg-white/[0.04] animate-pulse" />
          <div className="h-52 rounded-2xl bg-white/[0.04] animate-pulse" />
        </div>
      </div>
    );
  }

  const score  = data?.score ?? (uid ? 85 : 0);
  const col    = scoreColor(score);
  const trend  = data?.trend  ?? [];

  // Agent status
  const agent      = data?.agentConfig  ?? null;
  const agentOnline = data?.agentOnline ?? false;
  const agentStatus = !agent ? 'none' : agentOnline ? 'online' : agent.lastCheckin ? 'offline' : 'pending';
  const agentStatusLabel = {
    none:    t.agentNone,
    online:  t.agentOnline,
    offline: t.agentOffline,
    pending: t.agentPending,
  }[agentStatus];
  const agentStatusColor = {
    none:    'text-slate-500',
    online:  'text-green-400',
    offline: 'text-red-400',
    pending: 'text-yellow-400',
  }[agentStatus];

  const openIncidents = data?.openIncidents ?? [];
  const priorityFindings = data?.priorityFindings ?? [];

  // ── Render ───────────────────────────────────────────────────────────────
  return (
    <div className="max-w-6xl mx-auto px-4 py-6 space-y-5" dir={isAr ? 'rtl' : 'ltr'}>

      {/* Header */}
      <div className="flex items-center gap-3">
        <div className="w-8 h-8 rounded-lg bg-gradient-to-br from-cyan-500/20 to-violet-500/20
                        border border-white/[0.08] flex items-center justify-center text-lg">🛡</div>
        <h1 className="text-lg font-bold text-slate-100">{t.welcome}</h1>
      </div>

      {/* Row 1 — Score + Stats */}
      <div className="grid grid-cols-1 sm:grid-cols-5 gap-4">
        {/* Score Card */}
        <div className="sm:col-span-2 rounded-2xl border border-white/[0.08] bg-[#0d1628]
                        flex flex-col items-center justify-center">
          <ScoreRing score={score} t={t} />
        </div>

        {/* Stats Grid */}
        <div className="sm:col-span-3 grid grid-cols-2 gap-4">
          <StatCard icon="🖥" label={t.assets} value={data?.totalAssets || 0}
                    accent="cyan"
                    sub={data?.latestMonitor ? undefined : t.neverScanned}
                    onClick={() => onNavigate('scan')} />
          <StatCard icon="⚡" label={t.agents}
                    value={data?.agentCount ?? 0}
                    accent={agentStatus === 'online' ? 'green' : 'violet'}
                    sub={agentStatusLabel}
                    onClick={() => onNavigate('agent')} />
          <StatCard icon="🔴" label={t.criticalVulns}
                    value={data?.criticalCount ?? 0}
                    accent={data?.criticalCount > 0 ? 'red' : 'green'}
                    sub={data?.highCount > 0 ? data.highCount + ' high' : undefined}
                    onClick={() => onNavigate('scan')} />
          <StatCard icon="🚨" label={t.incidents}
                    value={openIncidents.length}
                    accent={openIncidents.length > 0 ? 'orange' : 'green'}
                    onClick={() => onNavigate('incidents')} />
        </div>
      </div>

      {/* Row 2 — Trend + Agent */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Security Trend */}
        <div className="lg:col-span-2 rounded-2xl border border-white/[0.08] bg-[#0d1628] p-5">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-slate-200">{t.trendTitle}</h2>
            {trend.length > 0 && (
              <span className={`text-xs font-semibold px-2 py-0.5 rounded-full ${
                trend[trend.length - 1]?.score >= (trend[0]?.score || 0)
                  ? 'text-green-400 bg-green-500/10'
                  : 'text-red-400 bg-red-500/10'
              }`}>
                {trend[trend.length - 1]?.score >= (trend[0]?.score || 0) ? '↑' : '↓'}
                {' '}{Math.abs((trend[trend.length - 1]?.score || 0) - (trend[0]?.score || 0))} pts
              </span>
            )}
          </div>
          <TrendChart trend={trend} t={t} />
        </div>

        {/* Agent Coverage */}
        <div className="rounded-2xl border border-white/[0.08] bg-[#0d1628] p-5">
          <h2 className="text-sm font-semibold text-slate-200 mb-4">{t.agentTitle}</h2>
          {!agent ? (
            <div className="flex flex-col items-center justify-center gap-3 py-6 text-center">
              <div className="w-12 h-12 rounded-xl bg-violet-500/10 border border-violet-500/20
                              flex items-center justify-center text-2xl">🖧</div>
              <p className="text-slate-500 text-xs">{t.agentNone}</p>
              <button onClick={() => onNavigate('agent')}
                className="px-4 py-1.5 rounded-lg bg-cyan-500/10 border border-cyan-500/20
                           text-cyan-400 text-xs font-medium hover:bg-cyan-500/20 transition-colors">
                {t.setupAgent}
              </button>
            </div>
          ) : (
            <div className="space-y-3">
              {/* Status indicator */}
              <div className="flex items-center justify-between p-3 rounded-xl
                              bg-[#070d1a] border border-white/[0.06]">
                <div className="flex items-center gap-2">
                  <span className="relative flex h-2.5 w-2.5">
                    {agentStatus === 'online' && (
                      <span className="animate-ping absolute inline-flex h-full w-full
                                       rounded-full bg-green-400 opacity-75" />
                    )}
                    <span className={'relative inline-flex rounded-full h-2.5 w-2.5 ' +
                      (agentStatus === 'online' ? 'bg-green-500' :
                       agentStatus === 'offline' ? 'bg-red-500' : 'bg-yellow-500')} />
                  </span>
                  <span className={'text-sm font-semibold ' + agentStatusColor}>
                    {agentStatusLabel}
                  </span>
                </div>
                <button onClick={() => onNavigate('agent')}
                  className="text-[10px] text-slate-500 hover:text-cyan-400 transition-colors">
                  →
                </button>
              </div>

              {/* Agent meta */}
              {[
                { label: t.agentLastSeen, value: timeAgo(agent.lastCheckin, t) || '—' },
                { label: t.agentScans,    value: agent.totalScans ?? 0 },
                { label: 'Subnet',        value: agent.subnet || '—' },
              ].map(({ label, value }) => (
                <div key={label} className="flex justify-between text-xs">
                  <span className="text-slate-500">{label}</span>
                  <span className="text-slate-300 font-mono">{value}</span>
                </div>
              ))}

              {/* Internal findings summary */}
              {data?.latestInternal && (
                <div className="mt-2 pt-2 border-t border-white/[0.06]">
                  <div className="text-[11px] text-slate-500 mb-1.5">Latest internal scan</div>
                  <div className="flex gap-2">
                    {[
                      { sev: 'critical', n: data.latestInternal.criticalCount },
                      { sev: 'high',     n: data.latestInternal.highCount },
                      { sev: 'medium',   n: data.latestInternal.mediumCount },
                    ].filter(x => x.n > 0).map(({ sev, n }) => (
                      <span key={sev} className={'text-[10px] px-1.5 py-0.5 rounded font-semibold ' +
                                                  (SEV[sev]?.badge || '')}>
                        {n} {t.severityLabels[sev]}
                      </span>
                    ))}
                    {!data.latestInternal.criticalCount &&
                     !data.latestInternal.highCount &&
                     !data.latestInternal.mediumCount && (
                      <span className="text-[10px] text-green-400">✓ Clean</span>
                    )}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Row 3 — Incidents + Findings */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Active Incidents */}
        <div className="rounded-2xl border border-white/[0.08] bg-[#0d1628] p-5">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-slate-200">{t.incidentTitle}</h2>
            {openIncidents.length > 0 && (
              <span className="px-2 py-0.5 rounded-full text-[10px] font-bold
                               bg-orange-500/10 text-orange-400 border border-orange-500/20">
                {openIncidents.length}
              </span>
            )}
          </div>
          {openIncidents.length === 0 ? (
            <div className="flex items-center gap-3 py-6 justify-center text-center">
              <div>
                <div className="text-2xl mb-1">✅</div>
                <p className="text-slate-500 text-xs">{t.noIncidents}</p>
              </div>
            </div>
          ) : (
            <div className="space-y-2">
              {openIncidents.slice(0, 5).map((inc, i) => {
                const sev = inc.severity || 'medium';
                return (
                  <div key={inc.id || i}
                       className="flex items-start gap-3 p-2.5 rounded-xl bg-[#070d1a]
                                  border border-white/[0.06]">
                    <span className={'mt-1 w-2 h-2 rounded-full shrink-0 ' + (SEV[sev]?.dot || 'bg-slate-500')} />
                    <div className="flex-1 min-w-0">
                      <div className="text-xs font-medium text-slate-200 truncate">
                        {inc.title || inc.title_en || 'Incident'}
                      </div>
                      <div className="text-[10px] text-slate-600 mt-0.5">
                        {timeAgo(inc.createdAt, t)}
                      </div>
                    </div>
                    <span className={'text-[10px] px-1.5 py-0.5 rounded font-semibold shrink-0 ' +
                                     (SEV[sev]?.badge || '')}>
                      {t.severityLabels[sev] || sev}
                    </span>
                  </div>
                );
              })}
              {openIncidents.length > 5 && (
                <button onClick={() => onNavigate('incidents')}
                  className="w-full text-center text-[11px] text-slate-500 hover:text-cyan-400
                             transition-colors pt-1">
                  +{openIncidents.length - 5} more →
                </button>
              )}
            </div>
          )}
        </div>

        {/* Priority Findings */}
        <div className="rounded-2xl border border-white/[0.08] bg-[#0d1628] p-5">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-slate-200">{t.findingsTitle}</h2>
            {priorityFindings.length > 0 && (
              <span className="text-[10px] text-slate-500">
                {data?.criticalCount || 0}C / {data?.highCount || 0}H
              </span>
            )}
          </div>
          {priorityFindings.length === 0 ? (
            <div className="flex flex-col items-center justify-center gap-2 py-6 text-center">
              <div className="text-2xl">🟢</div>
              <p className="text-slate-500 text-xs">{t.noFindings}</p>
            </div>
          ) : (
            <div className="space-y-2">
              {priorityFindings.map((f, i) => {
                const sev = f.severity || 'high';
                const name = f.name || f.vulnerabilityType || f.service || 'Finding';
                const asset = f.host || f.assetIp || f.domain || '';
                return (
                  <div key={i}
                       className="flex items-start gap-3 p-2.5 rounded-xl bg-[#070d1a]
                                  border border-white/[0.06]">
                    <span className={'mt-1 w-2 h-2 rounded-full shrink-0 ' + (SEV[sev]?.dot || 'bg-slate-500')} />
                    <div className="flex-1 min-w-0">
                      <div className="text-xs font-medium text-slate-200 truncate">{name}</div>
                      {asset && (
                        <div className="text-[10px] text-slate-600 font-mono truncate mt-0.5">{asset}</div>
                      )}
                    </div>
                    <span className={'text-[10px] px-1.5 py-0.5 rounded font-semibold shrink-0 ' +
                                     (SEV[sev]?.badge || '')}>
                      {t.severityLabels[sev] || sev}
                    </span>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>

      {/* Row 4 — Quick Actions */}
      <div className="rounded-2xl border border-white/[0.08] bg-[#0d1628] p-5">
        <h2 className="text-sm font-semibold text-slate-200 mb-3">{t.actionsTitle}</h2>
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
          {[
            { icon: '🔍', label: t.runScan,       tab: 'scan',      accent: 'cyan' },
            { icon: '🖧',  label: t.setupAgent,    tab: 'agent',     accent: 'violet' },
            { icon: '🚨', label: t.viewIncidents,  tab: 'incidents', accent: 'orange' },
            { icon: '📊', label: t.viewReports,    tab: 'reports',   accent: 'green' },
          ].map(({ icon, label, tab, accent }) => {
            const accentStyles = {
              cyan:   'border-cyan-500/20   hover:bg-cyan-500/10   text-cyan-400',
              violet: 'border-violet-500/20 hover:bg-violet-500/10 text-violet-400',
              orange: 'border-orange-500/20 hover:bg-orange-500/10 text-orange-400',
              green:  'border-green-500/20  hover:bg-green-500/10  text-green-400',
            }[accent];
            return (
              <button key={tab} onClick={() => onNavigate(tab)}
                className={'flex items-center gap-2 px-4 py-3 rounded-xl border bg-transparent' +
                           ' transition-all text-sm font-medium ' + accentStyles}>
                <span>{icon}</span>
                <span>{label}</span>
              </button>
            );
          })}
        </div>
      </div>

    </div>
  );
}
