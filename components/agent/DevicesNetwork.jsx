/**
 * components/agent/DevicesNetwork.jsx
 * Network device card grid with per-device detail drawer.
 * Reads live from device_inventory + agent_scans (Go agent collections).
 *
 * Props:
 *   uid    {string}   — Firebase user ID
 *   agent  {object}   — agent config doc
 *   isAr   {boolean}  — Arabic locale
 */

import { useState, useEffect, useCallback, useMemo } from 'react';
import { getDeviceInventory, getAgentScans } from '../../lib/agentStore';

// ── Constants ─────────────────────────────────────────────────────────────────

const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };
const SEV_STYLE = {
  critical: { text: 'text-red-400',    bg: 'bg-red-500/10 border-red-500/20',       dot: 'bg-red-500',    ring: 'ring-red-500/30'    },
  high:     { text: 'text-orange-400', bg: 'bg-orange-500/10 border-orange-500/20', dot: 'bg-orange-500', ring: 'ring-orange-500/30' },
  medium:   { text: 'text-yellow-400', bg: 'bg-yellow-500/10 border-yellow-500/20', dot: 'bg-yellow-500', ring: 'ring-yellow-500/30' },
  low:      { text: 'text-blue-400',   bg: 'bg-blue-500/10 border-blue-500/20',     dot: 'bg-blue-500',   ring: 'ring-blue-500/30'   },
};

// ── Helpers ───────────────────────────────────────────────────────────────────

function topSev(findings) {
  if (!findings || findings.length === 0) return null;
  return findings.reduce((best, f) => {
    if (best === null) return f.severity;
    return (SEV_ORDER[f.severity] ?? 9) < (SEV_ORDER[best] ?? 9) ? f.severity : best;
  }, null);
}

function riskScore(findings) {
  if (!findings || findings.length === 0) return 0;
  const c = findings.filter(f => f.severity === 'critical').length;
  const h = findings.filter(f => f.severity === 'high').length;
  const m = findings.filter(f => f.severity === 'medium').length;
  const l = findings.filter(f => f.severity === 'low').length;
  return Math.min(100, c * 20 + h * 10 + m * 4 + l * 1);
}

function timeAgo(ts, isAr) {
  if (!ts) return '—';
  const diff = Date.now() - ts;
  const m = Math.floor(diff / 60000);
  const h = Math.floor(diff / 3600000);
  const d = Math.floor(diff / 86400000);
  if (isAr) {
    if (m < 1)  return 'الآن';
    if (m < 60) return `${m}د`;
    if (h < 24) return `${h}س`;
    return `${d}ي`;
  }
  if (m < 1)  return 'now';
  if (m < 60) return `${m}m`;
  if (h < 24) return `${h}h`;
  return `${d}d`;
}

// ── Device Card ───────────────────────────────────────────────────────────────

function DeviceCard({ device, onClick, isAr }) {
  const sev   = topSev(device.findings);
  const style = sev ? SEV_STYLE[sev] : null;
  const risk  = riskScore(device.findings);
  const isOnline = device.status === 'up' || device.lastSeen > Date.now() - 5 * 60 * 1000;

  return (
    <div
      className={
        `relative rounded-xl border bg-[#0d1628] cursor-pointer transition-all hover:border-white/[0.15] hover:bg-[#111f3a] ` +
        (style ? `border-white/[0.08] ring-1 ${style.ring}` : 'border-white/[0.08]')
      }
      onClick={() => onClick(device)}
    >
      <div className="p-4">
        {/* Header */}
        <div className="flex items-start justify-between gap-2 mb-3">
          <div className="flex items-center gap-2 min-w-0">
            <span className={`w-2 h-2 rounded-full flex-shrink-0 ${isOnline ? 'bg-emerald-400' : 'bg-slate-600'}`} />
            <span className="text-sm font-mono text-slate-200 truncate">{device.ip}</span>
          </div>
          {sev && (
            <span className={`text-[10px] font-bold uppercase px-1.5 py-0.5 rounded border ${style.bg} ${style.text} flex-shrink-0`}>
              {isAr
                ? { critical: 'حرج', high: 'عالٍ', medium: 'متوسط', low: 'منخفض' }[sev]
                : sev}
            </span>
          )}
        </div>

        {/* Hostname / MAC */}
        {device.hostname && device.hostname !== device.ip && (
          <p className="text-xs text-slate-400 mb-1 truncate">{device.hostname}</p>
        )}
        {device.mac && (
          <p className="text-[11px] font-mono text-slate-600 mb-2 truncate">{device.mac}</p>
        )}

        {/* Stats row */}
        <div className="flex items-center gap-3 mt-2">
          <div className="flex-1">
            <div className="text-[11px] text-slate-500 mb-1">
              {(device.findings?.length || 0)} {isAr ? 'نتيجة' : 'findings'}
              {' · '}
              {(device.openPorts?.length || 0)} {isAr ? 'منفذ' : 'ports'}
            </div>
            {/* Risk bar */}
            <div className="h-1 rounded-full bg-white/[0.05] overflow-hidden">
              <div
                className="h-full rounded-full transition-all"
                style={{
                  width: `${risk}%`,
                  background: risk >= 60 ? '#ef4444' : risk >= 30 ? '#f97316' : '#22d3ee',
                }}
              />
            </div>
          </div>
          <div className="text-[11px] text-slate-500 flex-shrink-0">
            {timeAgo(device.lastSeen, isAr)}
          </div>
        </div>
      </div>
    </div>
  );
}

// ── Detail Drawer ─────────────────────────────────────────────────────────────

function DetailDrawer({ device, onClose, isAr }) {
  if (!device) return null;

  const sev   = topSev(device.findings);
  const style = sev ? SEV_STYLE[sev] : { text: 'text-slate-400', bg: 'bg-slate-500/10 border-slate-500/20' };

  const sevOrder = ['critical', 'high', 'medium', 'low'];
  const grouped  = sevOrder.map(s => ({
    s,
    items: (device.findings || []).filter(f => f.severity === s),
  })).filter(g => g.items.length > 0);

  return (
    <div className="fixed inset-0 z-50 flex" dir={isAr ? 'rtl' : 'ltr'}>
      {/* backdrop */}
      <div className="flex-1 bg-black/60 backdrop-blur-sm" onClick={onClose} />
      {/* panel */}
      <div className={`w-full max-w-lg bg-[#0a1020] border-l border-white/[0.08] flex flex-col overflow-hidden ${isAr ? 'border-l-0 border-r' : ''}`}>
        {/* Header */}
        <div className="flex items-center justify-between px-5 py-4 border-b border-white/[0.08]">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <span className="text-base font-mono text-slate-200">{device.ip}</span>
              {sev && (
                <span className={`text-[10px] font-bold uppercase px-1.5 py-0.5 rounded border ${style.bg} ${style.text}`}>{sev}</span>
              )}
            </div>
            {device.hostname && device.hostname !== device.ip && (
              <p className="text-xs text-slate-500 mt-0.5">{device.hostname}</p>
            )}
          </div>
          <button onClick={onClose}
            className="p-1.5 rounded-lg text-slate-500 hover:text-slate-200 hover:bg-white/[0.05] transition-colors">
            ✕
          </button>
        </div>

        {/* Body */}
        <div className="flex-1 overflow-y-auto p-5 space-y-5">

          {/* Device info */}
          <div className="grid grid-cols-2 gap-3">
            {[
              { label: isAr ? 'IP' : 'IP Address', value: device.ip },
              { label: isAr ? 'MAC' : 'MAC Address', value: device.mac || '—' },
              { label: isAr ? 'اسم الجهاز' : 'Hostname', value: device.hostname || '—' },
              { label: isAr ? 'المورّد' : 'Vendor', value: device.vendor || '—' },
              { label: isAr ? 'نظام التشغيل' : 'OS Guess', value: device.osGuess || '—' },
              { label: isAr ? 'آخر ظهور' : 'Last Seen', value: device.lastSeen ? new Date(device.lastSeen).toLocaleString() : '—' },
            ].map(({ label, value }) => (
              <div key={label} className="bg-white/[0.02] rounded-lg p-2.5 border border-white/[0.05]">
                <div className="text-[10px] text-slate-500 uppercase tracking-wider mb-0.5">{label}</div>
                <div className="text-xs text-slate-300 font-mono truncate">{value}</div>
              </div>
            ))}
          </div>

          {/* Open ports */}
          {device.openPorts && device.openPorts.length > 0 && (
            <div>
              <h4 className="text-xs text-slate-400 uppercase tracking-wider mb-2">
                {isAr ? 'المنافذ المفتوحة' : 'Open Ports'} ({device.openPorts.length})
              </h4>
              <div className="flex flex-wrap gap-1.5">
                {device.openPorts.map((p, i) => (
                  <span key={i}
                    className="text-[11px] font-mono px-2 py-0.5 rounded bg-cyan-500/10 border border-cyan-500/20 text-cyan-300">
                    {p.port}/{p.protocol}{p.service ? ` (${p.service})` : ''}
                  </span>
                ))}
              </div>
            </div>
          )}

          {/* Findings by severity */}
          {grouped.length > 0 && (
            <div>
              <h4 className="text-xs text-slate-400 uppercase tracking-wider mb-2">
                {isAr ? 'النتائج' : 'Findings'} ({device.findings.length})
              </h4>
              <div className="space-y-3">
                {grouped.map(({ s, items }) => {
                  const ss = SEV_STYLE[s] || SEV_STYLE.low;
                  return (
                    <div key={s}>
                      <div className="flex items-center gap-1.5 mb-1.5">
                        <span className={`w-2 h-2 rounded-full ${ss.dot}`} />
                        <span className={`text-[11px] font-semibold uppercase ${ss.text}`}>{s} ({items.length})</span>
                      </div>
                      <div className="space-y-1.5">
                        {items.map((f, i) => (
                          <div key={i} className={`flex items-start gap-2 p-2 rounded-lg border ${ss.bg}`}>
                            <div className="min-w-0">
                              <span className="text-xs text-slate-300">
                                {f.service || f.vulnerabilityType || 'Unknown'}
                                {f.port ? ` :${f.port}` : ''}
                              </span>
                              {f.description && (
                                <p className="text-[11px] text-slate-500 mt-0.5">{f.description}</p>
                              )}
                              {f.cveIfKnown && (
                                <span className="inline-block mt-1 text-[10px] px-1.5 py-0.5 rounded bg-red-500/10 text-red-400 border border-red-500/20">
                                  {f.cveIfKnown}
                                </span>
                              )}
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {grouped.length === 0 && (!device.openPorts || device.openPorts.length === 0) && (
            <div className="flex flex-col items-center justify-center h-32 text-center">
              <div className="text-3xl mb-2">✅</div>
              <p className="text-sm text-emerald-400">{isAr ? 'لا توجد نتائج' : 'No findings'}</p>
              <p className="text-xs text-slate-500 mt-1">{isAr ? 'الجهاز يبدو آمناً' : 'Device looks clean'}</p>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

// ── Main Component ────────────────────────────────────────────────────────────

export default function DevicesNetwork({ uid, agent, isAr = false }) {
  const [devices,    setDevices]    = useState([]);
  const [scanMap,    setScanMap]    = useState({});  // { ip: scan_doc }
  const [selected,   setSelected]   = useState(null);
  const [loading,    setLoading]    = useState(true);
  const [search,     setSearch]     = useState('');
  const [filterSev,  setFilterSev]  = useState('all');

  const fetchData = useCallback(async () => {
    if (!uid) { setLoading(false); return; }
    try {
      const [devList, scanList] = await Promise.all([
        getDeviceInventory(uid, 200),
        getAgentScans(uid, 200),
      ]);

      // Build scan lookup by IP key (safeIP format: dots replaced with underscores)
      const map = {};
      for (const sc of scanList) {
        const ip = sc.ip || sc.id?.replace(/_/g, '.');
        if (ip) map[ip] = sc;
      }
      setScanMap(map);

      // Merge scan findings into device docs
      const merged = devList.map(dev => {
        const sc = map[dev.ip] || map[dev.id?.replace(/_/g, '.')] || {};
        return {
          ...dev,
          openPorts: sc.openPorts || [],
          findings:  sc.findings  || [],
          osGuess:   sc.osGuess   || dev.osGuess,
        };
      });

      setDevices(merged);
    } catch (err) {
      console.warn('[DevicesNetwork] fetch error:', err.message);
    } finally {
      setLoading(false);
    }
  }, [uid]);

  useEffect(() => {
    fetchData();
    const t = setInterval(fetchData, 60_000);
    return () => clearInterval(t);
  }, [fetchData]);

  const filtered = useMemo(() => {
    let list = devices;
    if (search) {
      const q = search.toLowerCase();
      list = list.filter(d =>
        d.ip?.includes(q) ||
        d.hostname?.toLowerCase().includes(q) ||
        d.mac?.toLowerCase().includes(q) ||
        d.vendor?.toLowerCase().includes(q)
      );
    }
    if (filterSev !== 'all') {
      list = list.filter(d => topSev(d.findings) === filterSev);
    }
    return [...list].sort((a, b) => {
      const ra = riskScore(a.findings);
      const rb = riskScore(b.findings);
      return rb - ra;
    });
  }, [devices, search, filterSev]);

  const t = {
    title:      isAr ? 'أجهزة الشبكة' : 'Network Devices',
    search:     isAr ? 'بحث بـ IP أو اسم...' : 'Search by IP or hostname...',
    noDevices:  isAr ? 'لم يتم اكتشاف أجهزة بعد' : 'No devices discovered yet',
    noDevSub:   isAr ? 'شغّل العميل لبدء اكتشاف الشبكة' : 'Run the agent to start network discovery',
    noResults:  isAr ? 'لا توجد نتائج للبحث' : 'No results match your search',
    all:        isAr ? 'الكل' : 'All',
    total:      isAr ? 'جهاز' : 'devices',
    lastScan:   isAr ? 'آخر فحص' : 'Last scan',
  };

  if (loading) {
    return (
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
        {[1,2,3,4,5,6].map(i => (
          <div key={i} className="h-32 rounded-xl bg-white/[0.03] border border-white/[0.05] animate-pulse" />
        ))}
      </div>
    );
  }

  return (
    <div className="space-y-4" dir={isAr ? 'rtl' : 'ltr'}>
      {/* Toolbar */}
      <div className="flex flex-col sm:flex-row gap-3">
        <input
          type="text"
          placeholder={t.search}
          value={search}
          onChange={e => setSearch(e.target.value)}
          className="flex-1 bg-[#0a1020] border border-white/[0.08] rounded-lg px-3 py-2 text-sm text-slate-200 placeholder:text-slate-600 focus:outline-none focus:border-cyan-500/50"
        />
        <div className="flex gap-1.5">
          {['all', 'critical', 'high', 'medium', 'low'].map(s => (
            <button
              key={s}
              onClick={() => setFilterSev(s)}
              className={
                'px-3 py-1.5 rounded-lg text-xs font-medium transition-all ' +
                (filterSev === s
                  ? 'bg-cyan-500 text-black'
                  : 'bg-white/[0.04] text-slate-400 hover:text-slate-200 border border-white/[0.06]')
              }
            >
              {s === 'all' ? t.all : s}
            </button>
          ))}
        </div>
      </div>

      {/* Stats bar */}
      {devices.length > 0 && (
        <div className="flex items-center gap-4 text-xs text-slate-500">
          <span>{filtered.length} / {devices.length} {t.total}</span>
          {agent?.lastNetworkScan && (
            <span>{t.lastScan}: {timeAgo(agent.lastNetworkScan, isAr)}</span>
          )}
        </div>
      )}

      {/* Empty state */}
      {devices.length === 0 && (
        <div className="flex flex-col items-center justify-center h-64 text-center">
          <div className="text-4xl mb-3">🖧</div>
          <p className="text-slate-300 font-medium">{t.noDevices}</p>
          <p className="text-slate-500 text-sm mt-1">{t.noDevSub}</p>
        </div>
      )}

      {devices.length > 0 && filtered.length === 0 && (
        <div className="flex flex-col items-center justify-center h-40 text-center">
          <p className="text-slate-500 text-sm">{t.noResults}</p>
        </div>
      )}

      {/* Card grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
        {filtered.map(dev => (
          <DeviceCard
            key={dev.ip || dev.id}
            device={dev}
            onClick={setSelected}
            isAr={isAr}
          />
        ))}
      </div>

      {/* Detail drawer */}
      {selected && (
        <DetailDrawer
          device={selected}
          onClose={() => setSelected(null)}
          isAr={isAr}
        />
      )}
    </div>
  );
}
