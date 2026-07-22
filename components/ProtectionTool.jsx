import { useState } from 'react';
import { generateProtectionPlan, protectionStats } from '../lib/protectionEngine';

const PRIO_STYLE = {
  critical: { bar: 'bg-red-500',    badge: 'bg-red-500/10 border-red-500/20 text-red-400',    icon: '🔴', dot: 'bg-red-500' },
  high:     { bar: 'bg-orange-500', badge: 'bg-orange-500/10 border-orange-500/20 text-orange-400', icon: '🟠', dot: 'bg-orange-500' },
  medium:   { bar: 'bg-yellow-500', badge: 'bg-yellow-500/10 border-yellow-500/20 text-yellow-400', icon: '🟡', dot: 'bg-yellow-500' },
  low:      { bar: 'bg-green-500',  badge: 'bg-green-500/10 border-green-500/20 text-green-400',    icon: '🟢', dot: 'bg-green-500' },
};

const CAT_ICON = { port: '🔌', ssl: '🔒', cve: '⚠️', config: '⚙️', network: '🌐' };

function ActionCard({ action, isAr, defaultOpen = false }) {
  const [open,    setOpen]    = useState(defaultOpen);
  const [copied,  setCopied]  = useState(null);
  const style = PRIO_STYLE[action.priority] || PRIO_STYLE.medium;

  const copyCmd = (cmd, i) => {
    navigator.clipboard?.writeText(cmd).then(() => {
      setCopied(i);
      setTimeout(() => setCopied(null), 1500);
    });
  };

  const effortLabel = isAr
    ? { quick: 'سريع', moderate: 'متوسط', complex: 'معقد' }[action.effort] || action.effort
    : { quick: 'Quick', moderate: 'Moderate', complex: 'Complex' }[action.effort] || action.effort;

  return (
    <div className={`rounded-xl border ${open ? 'border-white/10 bg-white/[0.03]' : 'border-white/5 bg-white/[0.02]'} overflow-hidden transition-all`}>
      {/* Header row */}
      <button
        onClick={() => setOpen(o => !o)}
        className="w-full flex items-center gap-3 p-4 text-left hover:bg-white/[0.02] transition-all">
        {/* Priority bar */}
        <div className={`w-1 self-stretch rounded-full ${style.bar} shrink-0`} />
        {/* Category icon */}
        <span className="text-lg shrink-0">{CAT_ICON[action.category] || '🔧'}</span>
        {/* Title + meta */}
        <div className="flex-1 min-w-0">
          <div className="text-sm font-semibold text-white truncate">{action.title}</div>
          <div className="flex items-center gap-2 mt-1 flex-wrap">
            <span className={`text-[10px] px-2 py-0.5 rounded-full border font-semibold ${style.badge}`}>
              {isAr
                ? { critical: 'حرج', high: 'عالٍ', medium: 'متوسط', low: 'منخفض' }[action.priority]
                : { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' }[action.priority]}
            </span>
            {action.time && (
              <span className="text-[10px] text-slate-500">⏱ {action.time}</span>
            )}
            {action.effort && (
              <span className="text-[10px] text-slate-500">🔧 {effortLabel}</span>
            )}
            {action.cve && (
              <span className="text-[10px] font-mono text-slate-500">{action.cve}</span>
            )}
            {action.port && (
              <span className="text-[10px] text-slate-500">{isAr ? 'منفذ' : 'Port'} {action.port}</span>
            )}
            {action.cvss !== undefined && action.cvss > 0 && (
              <span className="text-[10px] font-mono text-orange-400">CVSS {action.cvss}</span>
            )}
          </div>
        </div>
        <span className={`text-slate-500 text-sm shrink-0 transition-transform ${open ? 'rotate-180' : ''}`}>▾</span>
      </button>

      {/* Expanded content */}
      {open && (
        <div className="px-4 pb-4 space-y-4 border-t border-white/5 pt-4">
          {/* Description */}
          <div>
            <div className="text-xs text-slate-500 font-semibold mb-1 uppercase tracking-wide">
              {isAr ? 'المشكلة' : 'Problem'}
            </div>
            <p className="text-sm text-slate-300 leading-relaxed">{action.description}</p>
          </div>

          {/* Impact */}
          <div className="rounded-lg bg-red-500/5 border border-red-500/10 p-3">
            <div className="text-xs text-red-400 font-semibold mb-1">
              {isAr ? '⚡ التأثير المحتمل' : '⚡ Potential Impact'}
            </div>
            <p className="text-xs text-slate-400 leading-relaxed">{action.impact}</p>
          </div>

          {/* Steps */}
          {action.steps?.length > 0 && (
            <div>
              <div className="text-xs text-slate-500 font-semibold mb-2 uppercase tracking-wide">
                {isAr ? 'خطوات الإصلاح' : 'Fix Steps'}
              </div>
              <ol className="space-y-2">
                {action.steps.map((step, i) => (
                  <li key={i} className="flex gap-3 text-sm text-slate-300">
                    <span className="w-5 h-5 rounded-full bg-cyan-500/20 text-cyan-400 text-xs font-bold flex items-center justify-center shrink-0 mt-0.5">{i + 1}</span>
                    <span className="leading-relaxed">{step}</span>
                  </li>
                ))}
              </ol>
            </div>
          )}

          {/* Commands */}
          {action.commands?.length > 0 && (
            <div>
              <div className="text-xs text-slate-500 font-semibold mb-2 uppercase tracking-wide">
                {isAr ? 'الأوامر' : 'Commands'}
              </div>
              <div className="rounded-xl bg-black/40 border border-white/5 overflow-hidden">
                {action.commands.map((cmd, i) => (
                  <div key={i}
                    className="flex items-center justify-between gap-2 px-3 py-2 border-b border-white/5 last:border-0 group hover:bg-white/[0.02]">
                    <code className="text-xs text-green-300 font-mono flex-1 min-w-0 truncate">{cmd}</code>
                    {!cmd.startsWith('#') && (
                      <button
                        onClick={() => copyCmd(cmd, i)}
                        className="text-[10px] text-slate-600 group-hover:text-slate-400 shrink-0 transition-colors">
                        {copied === i ? '✓' : isAr ? 'نسخ' : 'Copy'}
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export default function ProtectionTool({ lang, isAr, scanData }) {
  const [filter, setFilter] = useState('all');

  const T = {
    en: {
      title: 'Protection Action Plan',
      sub: 'Prioritized fixes based on your scan results.',
      noScan: 'Run a scan to generate your personalized protection plan.',
      noActions: 'No immediate actions required — great security posture!',
      all: 'All', critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low',
      actions: 'actions', fixAll: 'Fix all critical issues first',
      statCritical: 'Critical', statHigh: 'High', statMedium: 'Medium', statLow: 'Low',
    },
    ar: {
      title: 'خطة الحماية والإصلاح',
      sub: 'إجراءات مرتبة حسب الأولوية بناءً على نتائج فحصك.',
      noScan: 'أجرِ فحصاً لتوليد خطة حماية مخصصة.',
      noActions: 'لا إجراءات عاجلة — وضع أمني ممتاز!',
      all: 'الكل', critical: 'حرج', high: 'عالٍ', medium: 'متوسط', low: 'منخفض',
      actions: 'إجراء', fixAll: 'ابدأ بإصلاح الحالات الحرجة أولاً',
      statCritical: 'حرج', statHigh: 'عالٍ', statMedium: 'متوسط', statLow: 'منخفض',
    },
  }[lang];

  if (!scanData) {
    return (
      <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-8 text-center">
        <div className="text-3xl mb-3">🛡️</div>
        <p className="text-slate-400 text-sm">{T.noScan}</p>
      </div>
    );
  }

  const plan  = generateProtectionPlan(scanData, isAr);
  const stats = protectionStats(plan);

  const filtered = filter === 'all' ? plan : plan.filter(a => a.priority === filter);

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-5">
        <div className="flex items-start justify-between gap-4 mb-4">
          <div>
            <div className="text-xs text-slate-500 font-semibold uppercase tracking-widest mb-1">{T.title}</div>
            <p className="text-xs text-slate-500">{T.sub}</p>
          </div>
          <div className="text-2xl shrink-0">🛡️</div>
        </div>

        {/* Stats row */}
        <div className="grid grid-cols-4 gap-2">
          {[
            { key: 'critical', label: T.statCritical, color: 'text-red-400',    bg: 'bg-red-500/10 border-red-500/20'       },
            { key: 'high',     label: T.statHigh,     color: 'text-orange-400', bg: 'bg-orange-500/10 border-orange-500/20' },
            { key: 'medium',   label: T.statMedium,   color: 'text-yellow-400', bg: 'bg-yellow-500/10 border-yellow-500/20' },
            { key: 'low',      label: T.statLow,      color: 'text-green-400',  bg: 'bg-green-500/10 border-green-500/20'   },
          ].map(s => (
            <button key={s.key}
              onClick={() => setFilter(f => f === s.key ? 'all' : s.key)}
              className={`rounded-xl border p-2.5 text-center transition-all ${filter === s.key ? s.bg : 'border-white/5 bg-white/[0.02] hover:bg-white/[0.04]'}`}>
              <div className={`text-xl font-bold ${s.color}`}>{stats[s.key]}</div>
              <div className="text-[10px] text-slate-500 mt-0.5">{s.label}</div>
            </button>
          ))}
        </div>

        {stats.critical > 0 && (
          <div className="mt-3 flex items-center gap-2 p-2.5 rounded-lg bg-red-500/5 border border-red-500/15">
            <span className="text-red-400 text-sm">⚡</span>
            <p className="text-xs text-red-400">{T.fixAll}</p>
          </div>
        )}
      </div>

      {/* Filter tabs */}
      <div className="flex gap-1.5 flex-wrap">
        {['all', 'critical', 'high', 'medium', 'low'].map(f => (
          <button key={f}
            onClick={() => setFilter(f)}
            className={`px-3 py-1 rounded-lg text-xs font-medium transition-all ${
              filter === f
                ? 'bg-cyan-500/20 text-cyan-400 border border-cyan-500/30'
                : 'bg-white/[0.02] text-slate-500 border border-white/5 hover:text-white'
            }`}>
            {T[f]}
            {f !== 'all' && ` (${stats[f] || 0})`}
          </button>
        ))}
      </div>

      {/* Action cards */}
      {filtered.length === 0 ? (
        <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-8 text-center">
          <div className="text-3xl mb-3">✅</div>
          <p className="text-slate-400 text-sm">{T.noActions}</p>
        </div>
      ) : (
        <div className="space-y-2">
          {filtered.map((action, i) => (
            <ActionCard key={action.id} action={action} isAr={isAr} defaultOpen={i === 0 && action.priority === 'critical'} />
          ))}
        </div>
      )}
    </div>
  );
}
