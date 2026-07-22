/**
 * SEC Platform — MDR Lite Dashboard
 *
 * Managed Detection & Response for small businesses.
 * Auto-detection + auto-response powered by the MDR engine.
 *
 * Props: { lang, isAr, uid, enabled, onToggle }
 */

import { useState, useEffect, useCallback } from 'react';
import { getMDRLog, clearMDRLog, getBlockedIPs, unblockIP, clearBlockedIPs, MDR_RULES } from '../lib/mdrEngine';

// ── Severity helpers ──────────────────────────────────────────────────────────

const SEV = {
  critical: { cls: 'text-red-400 bg-red-500/10 border-red-500/20', dot: 'bg-red-500', label_en: 'Critical', label_ar: 'حرج' },
  high:     { cls: 'text-orange-400 bg-orange-500/10 border-orange-500/20', dot: 'bg-orange-500', label_en: 'High', label_ar: 'عالي' },
  medium:   { cls: 'text-yellow-400 bg-yellow-500/10 border-yellow-500/20', dot: 'bg-yellow-500', label_en: 'Medium', label_ar: 'متوسط' },
  low:      { cls: 'text-green-400 bg-green-500/10 border-green-500/20', dot: 'bg-green-500', label_en: 'Low', label_ar: 'منخفض' },
};

const ACTION_META = {
  incident_created: { en: '📝 Incident Created',       ar: '📝 حادث مُنشأ' },
  ip_blocked:       { en: '🚫 IP Logged for Blocking', ar: '🚫 IP مسجل للحجب' },
  notified:         { en: '🔔 Team Notified',          ar: '🔔 تم إخطار الفريق' },
};

// ── MDR Toggle ────────────────────────────────────────────────────────────────

function MDRToggle({ enabled, onToggle, isAr }) {
  return (
    <button onClick={onToggle}
      className={`flex items-center gap-2 px-4 py-2 rounded-xl border text-sm font-semibold transition-all ${
        enabled
          ? 'bg-cyan-500/15 border-cyan-500/40 text-cyan-400 hover:bg-cyan-500/20'
          : 'bg-white/[0.03] border-white/10 text-slate-500 hover:text-white hover:border-white/20'
      }`}>
      <span className={`w-2 h-2 rounded-full ${enabled ? 'bg-cyan-400 animate-pulse' : 'bg-slate-600'}`} />
      {enabled
        ? (isAr ? 'الاستجابة التلقائية: فعّالة' : 'Auto-Response: Active')
        : (isAr ? 'الاستجابة التلقائية: معطّلة' : 'Auto-Response: Off')}
    </button>
  );
}

// ── Event Card ────────────────────────────────────────────────────────────────

function EventCard({ event, isAr }) {
  const sev = SEV[event.severity] || SEV.high;
  const time = new Date(event.triggeredAt).toLocaleString(isAr ? 'ar-KW' : 'en-GB', { dateStyle: 'short', timeStyle: 'short' });

  return (
    <div className="rounded-xl border border-white/5 bg-white/[0.02] p-4 hover:border-white/10 transition-all">
      <div className="flex items-start gap-3">
        <div className={`w-2 h-2 rounded-full mt-1.5 shrink-0 ${sev.dot}`} />
        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-2 flex-wrap mb-1">
            <span className="text-sm font-medium text-white truncate">{event.title}</span>
            <span className={`text-[10px] px-2 py-0.5 rounded-full border font-semibold ${sev.cls}`}>
              {isAr ? sev.label_ar : sev.label_en}
            </span>
          </div>

          <div className="text-xs text-slate-500 mb-2">
            {isAr ? event.ruleName_ar : event.ruleName_en}
            {' · '}{time}
          </div>

          {/* Actions taken */}
          <div className="flex flex-wrap gap-1.5">
            {(event.actions || []).map(a => (
              <span key={a} className="text-[10px] bg-white/[0.04] border border-white/5 text-slate-400 px-2 py-0.5 rounded-full">
                {ACTION_META[a]?.[isAr ? 'ar' : 'en'] || a}
              </span>
            ))}
          </div>

          {/* IOCs/Assets */}
          {(event.linkedIOCs?.length > 0 || event.linkedAssets?.length > 0) && (
            <div className="mt-2 flex flex-wrap gap-1">
              {[...event.linkedIOCs, ...event.linkedAssets].slice(0, 3).map((v, i) => (
                <span key={i} className="text-[10px] font-mono text-cyan-400/70 bg-cyan-500/5 border border-cyan-500/10 px-2 py-0.5 rounded">
                  {v}
                </span>
              ))}
            </div>
          )}
        </div>

        {/* Playbook badge */}
        {event.playbook && (
          <span className="text-[9px] text-slate-600 border border-white/5 px-2 py-0.5 rounded shrink-0">
            📘 {event.playbook}
          </span>
        )}
      </div>
    </div>
  );
}

// ── Blocked IPs Panel ─────────────────────────────────────────────────────────

function BlockedIPsPanel({ isAr }) {
  const [ips, setIps] = useState([]);

  useEffect(() => { setIps(getBlockedIPs()); }, []);

  const handleUnblock = (ip) => {
    unblockIP(ip);
    setIps(getBlockedIPs());
  };

  if (ips.length === 0) return (
    <div className="text-center py-8 text-slate-600 text-sm">
      {isAr ? 'لا IPs مسجلة للحجب' : 'No IPs logged for blocking'}
    </div>
  );

  return (
    <div className="space-y-2">
      {ips.map(e => (
        <div key={e.ip} className="flex items-center justify-between p-3 rounded-xl bg-red-500/[0.04] border border-red-500/15">
          <div>
            <div className="text-sm font-mono text-red-400">{e.ip}</div>
            <div className="text-[10px] text-slate-500">{e.reason || (isAr ? 'مكتشف تلقائياً' : 'Auto-detected')} · {new Date(e.blockedAt).toLocaleDateString()}</div>
          </div>
          <button onClick={() => handleUnblock(e.ip)}
            className="text-[11px] px-2.5 py-1 rounded-lg border border-white/10 text-slate-500 hover:text-green-400 hover:border-green-500/20 transition-all">
            {isAr ? 'إلغاء الحجب' : 'Unblock'}
          </button>
        </div>
      ))}
      <button onClick={() => { clearBlockedIPs(); setIps([]); }}
        className="text-[10px] text-slate-600 hover:text-red-400 transition-colors mt-2">
        {isAr ? 'مسح الكل' : 'Clear all'}
      </button>
    </div>
  );
}

// ── Rules Reference ───────────────────────────────────────────────────────────

function RulesPanel({ isAr }) {
  return (
    <div className="space-y-3">
      {MDR_RULES.map(r => (
        <div key={r.id} className="rounded-xl border border-white/5 bg-white/[0.02] p-4">
          <div className="flex items-center gap-2 mb-1">
            <span className={`text-[10px] px-2 py-0.5 rounded-full border font-semibold ${(SEV[r.severity] || SEV.high).cls}`}>
              {isAr ? (SEV[r.severity]?.label_ar || r.severity) : (SEV[r.severity]?.label_en || r.severity)}
            </span>
            <span className="text-sm font-medium text-white">{isAr ? r.name_ar : r.name_en}</span>
          </div>
          <p className="text-xs text-slate-400 mb-2">{isAr ? r.desc_ar : r.desc_en}</p>
          <div className="flex flex-wrap gap-1.5">
            {r.actions.map(a => (
              <span key={a} className="text-[10px] bg-white/[0.04] border border-white/5 text-slate-500 px-2 py-0.5 rounded-full">
                {ACTION_META[a]?.[isAr ? 'ar' : 'en'] || a}
              </span>
            ))}
            {r.playbook && (
              <span className="text-[10px] text-cyan-400/60 border border-cyan-500/10 px-2 py-0.5 rounded-full">
                📘 {r.playbook}
              </span>
            )}
          </div>
        </div>
      ))}
    </div>
  );
}

// ── Main Component ────────────────────────────────────────────────────────────

export default function MDRDashboard({ lang, isAr, uid, enabled, onToggle }) {
  const [log,      setLog]      = useState([]);
  const [loading,  setLoading]  = useState(false);
  const [tab,      setTab]      = useState('feed'); // feed | blocked | rules
  const [blocked,  setBlocked]  = useState([]);

  const T = {
    en: {
      title:    'MDR Lite — Managed Detection & Response',
      sub:      'Automated threat detection and response for your monitored assets.',
      loginReq: 'Sign in to view MDR activity.',
      feed:     'Response Feed', blocked: 'Blocked IPs', rules: 'Detection Rules',
      noLog:    'No MDR events yet.', noLogSub: 'Events appear here when threats are auto-detected.',
      clear:    'Clear Log', reload: 'Refresh',
      stats:    { events: 'Total Events', critical: 'Critical', blocked: 'Blocked IPs', rules: 'Active Rules' },
    },
    ar: {
      title:    'MDR Lite — كشف واستجابة مُدارة',
      sub:      'كشف تلقائي عن التهديدات واستجابة فورية لأصولك المراقبة.',
      loginReq: 'سجّل الدخول لعرض نشاط MDR.',
      feed:     'سجل الاستجابات', blocked: 'IPs المحجوبة', rules: 'قواعد الكشف',
      noLog:    'لا أحداث MDR بعد.', noLogSub: 'تظهر الأحداث هنا عند الكشف التلقائي عن التهديدات.',
      clear:    'مسح السجل', reload: 'تحديث',
      stats:    { events: 'إجمالي الأحداث', critical: 'حرجة', blocked: 'IPs محجوبة', rules: 'قواعد نشطة' },
    },
  }[lang];

  const load = useCallback(async () => {
    if (!uid) return;
    setLoading(true);
    try {
      const data = await getMDRLog(uid, 100);
      setLog(data);
    } catch (e) { /* silent */ }
    finally { setLoading(false); }
    setBlocked(getBlockedIPs());
  }, [uid]);

  useEffect(() => { load(); }, [load]);

  const handleClear = async () => {
    if (!uid) return;
    await clearMDRLog(uid).catch(() => {});
    setLog([]);
  };

  const critCount = log.filter(e => e.severity === 'critical').length;
  const tabs = [
    { k: 'feed',    label: T.feed    },
    { k: 'blocked', label: T.blocked },
    { k: 'rules',   label: T.rules   },
  ];

  if (!uid) return (
    <div className="px-6 py-20 text-center">
      <div className="text-4xl mb-3">🛡</div>
      <p className="text-slate-400">{T.loginReq}</p>
    </div>
  );

  return (
    <div className="px-4 sm:px-6 py-10 max-w-4xl mx-auto">
      {/* Header */}
      <div className="flex items-start justify-between mb-6 gap-4 flex-wrap">
        <div>
          <div className="flex items-center gap-2 mb-1">
            <span className="text-2xl">🛡</span>
            <h2 className="text-2xl font-bold">{T.title}</h2>
          </div>
          <p className="text-slate-400 text-sm">{T.sub}</p>
        </div>
        <MDRToggle enabled={enabled} onToggle={onToggle} isAr={isAr} />
      </div>

      {/* Status banner when disabled */}
      {!enabled && (
        <div className="mb-5 rounded-xl border border-yellow-500/20 bg-yellow-500/[0.04] px-4 py-3 flex items-center gap-3">
          <span className="text-yellow-400 text-lg">⚠</span>
          <p className="text-sm text-yellow-400/80">
            {isAr
              ? 'الاستجابة التلقائية معطّلة. الأحداث ستُكتشف لكن لن تُنشأ حوادث تلقائياً.'
              : 'Auto-response is off. Threats will be detected but incidents won\'t be created automatically.'}
          </p>
        </div>
      )}

      {/* KPI grid */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 mb-6">
        {[
          { label: T.stats.events,   value: log.length,        cls: 'text-white' },
          { label: T.stats.critical, value: critCount,         cls: critCount > 0 ? 'text-red-400' : 'text-green-400' },
          { label: T.stats.blocked,  value: blocked.length,    cls: blocked.length > 0 ? 'text-orange-400' : 'text-green-400' },
          { label: T.stats.rules,    value: MDR_RULES.length,  cls: 'text-cyan-400' },
        ].map(({ label, value, cls }) => (
          <div key={label} className="rounded-xl border border-white/5 bg-white/[0.02] p-3 text-center">
            <div className={`text-2xl font-bold ${cls}`}>{value}</div>
            <div className="text-[10px] text-slate-500 mt-0.5">{label}</div>
          </div>
        ))}
      </div>

      {/* Tabs */}
      <div className="flex gap-1.5 mb-5 flex-wrap">
        {tabs.map(({ k, label }) => (
          <button key={k} onClick={() => setTab(k)}
            className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-all border ${
              tab === k
                ? 'bg-cyan-500/20 text-cyan-400 border-cyan-500/30'
                : 'bg-white/5 border-white/10 text-slate-400 hover:text-white'
            }`}>
            {label}
          </button>
        ))}
        {tab === 'feed' && log.length > 0 && (
          <div className="flex items-center gap-1.5 ml-auto">
            <button onClick={load} className="text-[10px] text-slate-500 hover:text-white border border-white/10 px-2.5 py-1 rounded-lg transition-all">{T.reload}</button>
            <button onClick={handleClear} className="text-[10px] text-slate-500 hover:text-red-400 border border-white/10 px-2.5 py-1 rounded-lg transition-all">{T.clear}</button>
          </div>
        )}
      </div>

      {/* Tab content */}
      {tab === 'feed' && (
        loading ? (
          <div className="text-center py-12 text-slate-600 text-sm">{isAr ? 'يُحمّل…' : 'Loading…'}</div>
        ) : log.length === 0 ? (
          <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-14 text-center">
            <div className="text-4xl mb-3 opacity-40">🛡</div>
            <p className="text-slate-300 font-medium mb-1">{T.noLog}</p>
            <p className="text-slate-500 text-sm">{T.noLogSub}</p>
          </div>
        ) : (
          <div className="space-y-3">
            {log.map(e => <EventCard key={e.id} event={e} isAr={isAr} />)}
          </div>
        )
      )}

      {tab === 'blocked' && (
        <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-5">
          <div className="text-xs text-slate-500 font-semibold uppercase tracking-widest mb-4">
            {T.blocked} ({blocked.length})
          </div>
          <BlockedIPsPanel isAr={isAr} />
        </div>
      )}

      {tab === 'rules' && (
        <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-5">
          <div className="text-xs text-slate-500 font-semibold uppercase tracking-widest mb-4">
            {T.rules} ({MDR_RULES.length})
          </div>
          <RulesPanel isAr={isAr} />
        </div>
      )}
    </div>
  );
}
