/**
 * SOCDashboard.jsx — v4.0
 * 100% real Firestore data. Zero hardcoded/demo values.
 * Collections: agent_events, incidents, device_inventory, agent_scans,
 *              agent_processes, agent_logins, agent_login_events,
 *              network_scans, agent_inventory,
 *              agents/{id}/audit/latest, agents/{id}/patches/latest
 */

import { useState, useEffect } from 'react';
import { db, auth } from '../../lib/firebase';
import { agentOnlineStatus, lastSeenLabel } from '../../lib/agentStore';
import {
  collection, query, orderBy, limit, onSnapshot,
  getDocs, doc, getDoc,
} from 'firebase/firestore';

/* ─── Time helpers ─────────────────────────────────────────────────────────── */

function timeAgo(ts) {
  if (!ts) return '—';
  const d = Date.now() - ts;
  const m = Math.floor(d / 60000);
  if (m < 1) return 'Just now';
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(d / 3600000);
  if (h < 24) return `${h}h ago`;
  return `${Math.floor(d / 86400000)}d ago`;
}

function fmtTs(ts, isAr) {
  if (!ts) return '—';
  try {
    return new Date(ts).toLocaleString(isAr ? 'ar-SA' : 'en-GB', {
      month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit',
    });
  } catch { return '—'; }
}

function isPublicIP(ip) {
  if (!ip) return false;
  return !/^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|127\.|::1|fe80:)/i.test(ip);
}

const SEV_MAP = {
  critical: { dot:'bg-red-500',    text:'text-red-400',    bg:'bg-red-500/10',    border:'border-red-500/25'    },
  high:     { dot:'bg-orange-500', text:'text-orange-400', bg:'bg-orange-500/10', border:'border-orange-500/25' },
  medium:   { dot:'bg-yellow-500', text:'text-yellow-400', bg:'bg-yellow-500/10', border:'border-yellow-500/25' },
  low:      { dot:'bg-blue-400',   text:'text-blue-400',   bg:'bg-blue-500/10',   border:'border-blue-500/20'   },
  info:     { dot:'bg-slate-500',  text:'text-slate-400',  bg:'bg-slate-500/10',  border:'border-slate-500/20'  },
};
const S = (sev) => SEV_MAP[sev] || SEV_MAP.info;

/* ─── Layout atoms ──────────────────────────────────────────────────────────── */

function Section({ id, title, badge, children }) {
  return (
    <section id={id} className="scroll-mt-28">
      <div className="flex items-center gap-2 mb-3">
        <h2 className="text-sm font-bold text-slate-200 tracking-wide uppercase">{title}</h2>
        {badge && (
          <span className="text-[9px] font-bold px-1.5 py-0.5 rounded border border-sky-500/30 bg-sky-500/10 text-sky-400">
            {badge}
          </span>
        )}
      </div>
      {children}
    </section>
  );
}

function Card({ children, className = '' }) {
  return (
    <div className={`bg-white/[0.03] border border-white/[0.07] rounded-xl p-4 backdrop-blur-sm ${className}`}>
      {children}
    </div>
  );
}

function CT({ children }) {
  return <p className="text-[10px] font-semibold text-slate-500 uppercase tracking-wide mb-2">{children}</p>;
}

function Empty({ isAr, label }) {
  return (
    <div className="flex flex-col items-center justify-center py-8 gap-1 text-slate-600">
      <span className="text-2xl">📡</span>
      <p className="text-xs">{label || (isAr ? 'لا توجد بيانات بعد' : 'No data yet')}</p>
      <p className="text-[10px]">
        {isAr ? 'شغّل الأيجنت لبدء جمع البيانات' : 'Start the agent to collect data'}
      </p>
    </div>
  );
}

function DonutRing({ value = 0, max = 100, size = 72, stroke = 8, color = '#0EA5E9' }) {
  const r = (size - stroke) / 2;
  const circ = 2 * Math.PI * r;
  const dash = Math.min(value / max, 1) * circ;
  return (
    <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} className="rotate-[-90deg]">
      <circle cx={size/2} cy={size/2} r={r} fill="none"
        stroke="rgba(255,255,255,0.05)" strokeWidth={stroke} />
      <circle cx={size/2} cy={size/2} r={r} fill="none" stroke={color}
        strokeWidth={stroke} strokeLinecap="round"
        strokeDasharray={`${dash} ${circ}`}
        style={{ transition: 'stroke-dasharray 0.6s ease' }} />
    </svg>
  );
}

/* ─── Section 1: Executive Overview ──────────────────────────────────────────── */

function ExecOverview({ events, incidents, devices, audit, patches, agent, isAr }) {
  const hb = agent?.heartbeat || {};
  const score = audit?.complianceScore ?? agent?.complianceScore ?? null;
  const scoreColor = score === null ? '#475569' : score >= 80 ? '#34D399' : score >= 60 ? '#FACC15' : '#EF4444';
  const scoreText  = score === null ? 'text-slate-500' : score >= 80 ? 'text-emerald-400' : score >= 60 ? 'text-yellow-400' : 'text-red-400';

  const activeThreats = incidents.filter(i => i.status !== 'resolved').length;
  const now24 = Date.now() - 86400000;
  const critAlerts = events.filter(e => e.severity === 'critical' && (e.timestamp || 0) > now24).length;
  const recentDevices = devices.filter(d => Date.now() - (d.lastSeenAt || d.updatedAt || 0) < 5 * 60000).length;
  const missingPatch = patches?.missingCount ?? agent?.pendingPatches ?? null;
  const lastScan = devices.reduce((m, d) => Math.max(m, d.updatedAt || 0), 0);
  const lastInc  = incidents.reduce((m, i) => Math.max(m, i.detectedAt || 0), 0);
  const online = agentOnlineStatus(agent);

  const kpis = [
    {
      id: 'score', label: isAr ? 'درجة الأمان' : 'Security Score',
      value: score !== null ? `${score}%` : '—', textCls: scoreText,
      sub: isAr ? 'من الامتثال' : 'compliance audit',
      ring: score !== null ? { value: score, color: scoreColor } : null,
    },
    {
      id: 'threats', label: isAr ? 'التهديدات النشطة' : 'Active Threats',
      value: activeThreats, textCls: activeThreats > 0 ? 'text-red-400' : 'text-emerald-400',
      sub: isAr ? 'حوادث مفتوحة' : 'open incidents',
    },
    {
      id: 'crits', label: isAr ? 'تنبيهات حرجة' : 'Critical Alerts',
      value: critAlerts, textCls: critAlerts > 0 ? 'text-red-400' : 'text-emerald-400',
      sub: isAr ? 'آخر 24 ساعة' : 'last 24 h',
    },
    {
      id: 'devices', label: isAr ? 'الأجهزة' : 'Devices',
      value: `${recentDevices}/${devices.length}`, textCls: 'text-sky-400',
      sub: isAr ? 'متصل / إجمالي' : 'online / total',
    },
    {
      id: 'patches', label: isAr ? 'تصحيحات مفقودة' : 'Missing Patches',
      value: missingPatch !== null ? missingPatch : '—',
      textCls: missingPatch > 0 ? 'text-orange-400' : 'text-emerald-400',
      sub: isAr ? 'تحديثات أمنية' : 'security updates',
    },
    {
      id: 'agent', label: isAr ? 'حالة الأيجنت' : 'Agent',
      value: online ? (isAr ? 'متصل' : 'Online') : (isAr ? 'غير متصل' : 'Offline'),
      textCls: online ? 'text-emerald-400' : 'text-red-400',
      sub: lastSeenLabel(agent, isAr),
    },
    {
      id: 'cpu', label: 'CPU / RAM',
      value: hb.cpu !== undefined ? `${hb.cpu}%` : '—',
      textCls: (hb.cpu || 0) > 85 ? 'text-red-400' : 'text-purple-400',
      sub: hb.ram !== undefined ? `RAM ${hb.ram}%` : '—',
    },
    {
      id: 'lastscan', label: isAr ? 'آخر فحص' : 'Last Scan',
      value: lastScan ? timeAgo(lastScan) : '—', textCls: 'text-slate-300',
      sub: lastInc ? `${isAr ? 'حادثة:' : 'Incident:'} ${timeAgo(lastInc)}` : (isAr ? 'لا حوادث' : 'No incidents'),
    },
  ];

  return (
    <Section id="soc-overview" title={isAr ? 'نظرة عامة تنفيذية' : 'Executive Overview'} badge="LIVE">
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
        {kpis.map(k => (
          <Card key={k.id} className="flex items-center gap-3">
            {k.ring && (
              <div className="relative flex-shrink-0">
                <DonutRing value={k.ring.value} color={k.ring.color} size={56} stroke={7} />
                <span className={`absolute inset-0 flex items-center justify-center text-[10px] font-bold ${k.textCls}`}>
                  {k.ring.value}%
                </span>
              </div>
            )}
            <div className="min-w-0">
              <p className={`text-xl font-bold tabular-nums ${k.textCls}`}>{k.value}</p>
              <p className="text-[10px] font-semibold text-slate-500 uppercase tracking-wide leading-tight">{k.label}</p>
              <p className="text-[9px] text-slate-600 truncate">{k.sub}</p>
            </div>
          </Card>
        ))}
      </div>
    </Section>
  );
}

/* ─── Section 2: Threat Feed ─────────────────────────────────────────────────── */

function ThreatFeed({ events, isAr }) {
  const types = {};
  for (const e of events) {
    const t = e.type || 'unknown';
    types[t] = (types[t] || 0) + 1;
  }
  const typeList = Object.entries(types).sort((a, b) => b[1] - a[1]).slice(0, 7);
  const total = events.length || 1;

  return (
    <Section id="soc-threats" title={isAr ? 'مراقبة التهديدات' : 'Threat Monitoring'} badge="LIVE">
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
        <Card className="sm:col-span-2">
          <CT>{isAr ? 'أحدث الأحداث' : 'Latest Events'}</CT>
          {events.length === 0 ? <Empty isAr={isAr} /> : (
            <div className="space-y-0 max-h-60 overflow-y-auto">
              {events.slice(0, 15).map((e, i) => (
                <div key={e.id || i} className="flex items-start gap-2 text-xs py-1.5 border-b border-white/[0.04] last:border-0">
                  <span className={`w-1.5 h-1.5 rounded-full flex-shrink-0 mt-1 ${S(e.severity).dot}`} />
                  <div className="flex-1 min-w-0">
                    <span className="text-slate-200 font-medium">
                      {e.message || e.title || e.type || '—'}
                    </span>
                    {e.asset && <span className="text-slate-500 ml-1">· {e.asset}</span>}
                  </div>
                  <span className="text-[10px] text-slate-600 flex-shrink-0 whitespace-nowrap">
                    {timeAgo(e.timestamp)}
                  </span>
                </div>
              ))}
            </div>
          )}
        </Card>
        <Card>
          <CT>{isAr ? 'حسب النوع' : 'By Event Type'}</CT>
          {typeList.length === 0 ? <Empty isAr={isAr} /> : (
            <div className="space-y-2">
              {typeList.map(([type, count]) => (
                <div key={type} className="space-y-1">
                  <div className="flex justify-between text-[10px]">
                    <span className="text-slate-400 capitalize">{type}</span>
                    <span className="text-slate-300 font-semibold">{count}</span>
                  </div>
                  <div className="h-1.5 bg-white/[0.05] rounded-full overflow-hidden">
                    <div className="h-full bg-sky-500/70 rounded-full"
                      style={{ width: `${(count / total) * 100}%`, transition: 'width 0.5s ease' }} />
                  </div>
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>
    </Section>
  );
}

/* ─── Section 3: Vulnerability Management ────────────────────────────────────── */

function VulnMgmt({ scansData, isAr }) {
  const riskCounts = { critical: 0, high: 0, medium: 0, low: 0 };
  let totalOpen = 0;

  for (const h of scansData) {
    const lvl = h.riskLevel || 'low';
    if (riskCounts[lvl] !== undefined) riskCounts[lvl]++;
    for (const p of (h.ports || [])) {
      if (p.state === 'open') totalOpen++;
    }
  }

  const hosts = [...scansData]
    .map(h => ({ ...h, openCount: (h.ports || []).filter(p => p.state === 'open').length }))
    .sort((a, b) => b.openCount - a.openCount)
    .slice(0, 8);

  return (
    <Section id="soc-vulns" title={isAr ? 'إدارة الثغرات' : 'Vulnerability Management'}>
      {scansData.length === 0 ? (
        <Card><Empty isAr={isAr} /></Card>
      ) : (
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <Card>
            <CT>{isAr ? 'ملخص المخاطر' : 'Risk Summary'}</CT>
            <div className="space-y-3">
              {(['critical','high','medium','low']).map(lvl => (
                <div key={lvl} className="space-y-1">
                  <div className="flex justify-between text-[10px]">
                    <span className={`capitalize font-semibold ${S(lvl).text}`}>{lvl}</span>
                    <span className="text-slate-300 font-bold">{riskCounts[lvl]}</span>
                  </div>
                  <div className="h-1.5 bg-white/[0.05] rounded-full overflow-hidden">
                    <div className={`h-full rounded-full ${S(lvl).dot}`}
                      style={{ width: `${scansData.length ? (riskCounts[lvl]/scansData.length)*100 : 0}%` }} />
                  </div>
                </div>
              ))}
              <p className="text-[10px] text-slate-600 pt-1 border-t border-white/[0.06]">
                {isAr
                  ? `${totalOpen} منفذ مفتوح · ${scansData.length} مضيف`
                  : `${totalOpen} open ports · ${scansData.length} hosts`}
              </p>
            </div>
          </Card>
          <Card className="sm:col-span-2 overflow-x-auto">
            <CT>{isAr ? 'أعلى المضيفين خطورة' : 'Highest Risk Hosts'}</CT>
            <table className="w-full text-xs min-w-[380px]">
              <thead>
                <tr className="text-[10px] text-slate-500 border-b border-white/[0.06]">
                  {['IP','Hostname','Open Ports','Risk Level'].map(h => (
                    <th key={h} className="text-left py-1.5 px-2 font-medium">{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {hosts.map((h, i) => (
                  <tr key={h.id || i} className="border-b border-white/[0.03] hover:bg-white/[0.02]">
                    <td className="py-2 px-2 font-mono text-sky-400 text-[11px]">{h.ip || '—'}</td>
                    <td className="py-2 px-2 text-slate-400 text-[11px]">{h.hostname || '—'}</td>
                    <td className="py-2 px-2 text-slate-200 font-bold">{h.openCount}</td>
                    <td className="py-2 px-2">
                      {h.riskLevel ? (
                        <span className={`text-[10px] font-bold px-1.5 py-0.5 rounded border uppercase ${S(h.riskLevel).text} ${S(h.riskLevel).bg} ${S(h.riskLevel).border}`}>
                          {h.riskLevel}
                        </span>
                      ) : <span className="text-slate-600">—</span>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </Card>
        </div>
      )}
    </Section>
  );
}

/* ─── Section 4: Asset Inventory ─────────────────────────────────────────────── */

function AssetInventory({ devices, inventory, isAr }) {
  const osGroups = { windows: 0, linux: 0, macos: 0, other: 0 };
  for (const d of devices) {
    const s = (d.os || d.hostname || '').toLowerCase();
    if (s.includes('win'))   osGroups.windows++;
    else if (s.includes('linux') || s.includes('ubuntu') || s.includes('debian') || s.includes('centos') || s.includes('rhel')) osGroups.linux++;
    else if (s.includes('mac') || s.includes('darwin')) osGroups.macos++;
    else osGroups.other++;
  }
  const online = devices.filter(d => Date.now() - (d.lastSeenAt || d.updatedAt || 0) < 5 * 60000).length;

  return (
    <Section id="soc-assets" title={isAr ? 'جرد الأصول' : 'Asset Inventory'}>
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
        <Card>
          <CT>{isAr ? 'الأجهزة المكتشفة' : 'Discovered Devices'}</CT>
          {devices.length === 0 ? <Empty isAr={isAr} /> : (
            <div className="space-y-2.5">
              {[
                ['🪟', isAr ? 'ويندوز' : 'Windows', osGroups.windows, '#0EA5E9'],
                ['🐧', 'Linux',                       osGroups.linux,   '#34D399'],
                ['🍎', 'macOS',                       osGroups.macos,   '#A855F7'],
                ['📟', isAr ? 'أخرى' : 'Other',      osGroups.other,   '#94A3B8'],
              ].map(([icon, name, count, color]) => (
                <div key={name} className="flex items-center gap-2 text-xs">
                  <span className="w-4 text-center">{icon}</span>
                  <span className="text-slate-400 flex-1">{name}</span>
                  <div className="w-24 h-1.5 bg-white/[0.05] rounded-full overflow-hidden flex-shrink-0">
                    <div className="h-full rounded-full transition-all"
                      style={{ width: `${devices.length ? (count/devices.length)*100 : 0}%`, background: color }} />
                  </div>
                  <span className="text-slate-300 font-semibold w-5 text-right">{count}</span>
                </div>
              ))}
              <div className="mt-1 pt-2 border-t border-white/[0.06] flex justify-between text-xs">
                <span className="text-slate-500">{isAr ? 'متصل الآن' : 'Online now'}</span>
                <span className="text-emerald-400 font-bold">{online}/{devices.length}</span>
              </div>
            </div>
          )}
        </Card>
        <Card>
          <CT>{isAr ? 'معلومات المضيف الرئيسي' : 'Host Agent Info'}</CT>
          {!inventory ? <Empty isAr={isAr} /> : (
            <div className="space-y-1.5 text-xs">
              {[
                [isAr ? 'نظام التشغيل' : 'OS',
                  `${typeof inventory.os === 'object' ? (inventory.os?.name || inventory.os?.platform || '—') : (inventory.os || '—')} ${inventory.osVersion || ''}`.trim()],
                [isAr ? 'المعمارية'   : 'Arch',
                  typeof inventory.architecture === 'object' ? JSON.stringify(inventory.architecture) : (inventory.architecture || '—')],
                [isAr ? 'المعالج'     : 'CPU',
                  typeof inventory.cpu === 'object'
                    ? `${inventory.cpu?.model || 'CPU'} · ${inventory.cpu?.physicalCores || '?'}c`
                    : (inventory.cpu || '—')],
                [isAr ? 'الذاكرة'     : 'RAM',
                  (() => {
                    if (!inventory.ram) return '—';
                    const b = typeof inventory.ram === 'object'
                      ? (inventory.ram.total || inventory.ram.used || 0)
                      : Number(inventory.ram);
                    return b > 0 ? `${(b / 1073741824).toFixed(1)} GB` : '—';
                  })()],
                [isAr ? 'جدار الحماية': 'Firewall',
                  inventory.firewall_enabled !== undefined
                    ? (inventory.firewall_enabled ? '✅ Active' : '❌ Inactive')
                    : (typeof inventory.firewall === 'object'
                        ? (inventory.firewall?.enabled ? '✅ Active' : '❌ Inactive')
                        : (inventory.firewall ? '✅ Active' : '—'))],
                [isAr ? 'مضاد الفيروسات' : 'Antivirus',
                  typeof inventory.antivirus === 'object'
                    ? (inventory.antivirus?.productName || inventory.antivirus?.name || '—')
                    : (inventory.antivirus || '—')],
                [isAr ? 'البرامج المثبتة' : 'Software',
                  inventory.installedSoftware?.length
                    ? `${inventory.installedSoftware.length} apps`
                    : inventory.software_count
                    ? `${inventory.software_count} apps`
                    : '—'],
              ].map(([k, v]) => (
                <div key={k} className="flex justify-between items-center border-b border-white/[0.04] pb-1.5">
                  <span className="text-slate-500">{k}</span>
                  <span className="text-slate-300 font-medium truncate ml-2 max-w-[55%] text-right">{v}</span>
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>
    </Section>
  );
}

/* ─── Section 5: Network Topology (real device IPs) ──────────────────────────── */

function NetworkTopology({ devices, scansData, isAr }) {
  const W = 560, H = 290, CX = 275, CY = 140, RX = 215, RY = 115;
  const nodes = devices.slice(0, 24);
  const scanMap = {};
  for (const s of scansData) if (s.ip) scanMap[s.ip] = s;

  const RISK_CLR = {
    critical: '#EF4444', high: '#F97316', medium: '#EAB308', low: '#3B82F6', none: '#475569',
  };

  return (
    <Section id="soc-network" title={isAr ? 'طبولوجيا الشبكة' : 'Network Topology'}>
      <Card className="overflow-hidden p-0">
        {nodes.length === 0 ? (
          <div className="p-4"><Empty isAr={isAr} /></div>
        ) : (
          <>
            <svg viewBox={`0 0 ${W} ${H}`} className="w-full" style={{ background: 'rgba(4,9,18,0.7)' }}>
              {/* Gateway node */}
              <rect x={CX-22} y={CY-14} width={44} height={28} rx={5}
                fill="rgba(14,165,233,0.15)" stroke="rgba(14,165,233,0.55)" strokeWidth={1.5} />
              <text x={CX} y={CY+5} textAnchor="middle" fill="rgba(14,165,233,0.9)" fontSize={9} fontWeight="700">GATEWAY</text>

              {nodes.map((d, i) => {
                const angle = (i / nodes.length) * 2 * Math.PI - Math.PI / 2;
                const x = CX + RX * Math.cos(angle);
                const y = CY + RY * Math.sin(angle);
                const scan = scanMap[d.ip];
                const risk = scan?.riskLevel || 'none';
                const clr = RISK_CLR[risk] || RISK_CLR.none;
                const ageMs = Date.now() - (d.lastSeenAt || d.updatedAt || 0);
                const isOnline = ageMs < 5 * 60000;
                const label = (d.hostname || d.ip || '').slice(0, 11);
                const ipShort = d.ip ? d.ip.split('.').slice(-2).join('.') : '';
                return (
                  <g key={d.id || i}>
                    <line x1={CX} y1={CY} x2={x} y2={y}
                      stroke={isOnline ? `${clr}35` : 'rgba(71,85,105,0.18)'}
                      strokeWidth={isOnline ? 0.9 : 0.5} />
                    <circle cx={x} cy={y} r={17} fill={`${clr}14`}
                      stroke={clr} strokeWidth={isOnline ? 1.5 : 0.6} />
                    {isOnline && (
                      <circle cx={x} cy={y} r={20} fill="none"
                        stroke={clr} strokeWidth={0.4} opacity={0.35} />
                    )}
                    <text x={x} y={y-1} textAnchor="middle" fontSize={6.5}
                      fill={isOnline ? 'rgba(226,232,240,0.85)' : 'rgba(100,116,139,0.5)'}>
                      {label}
                    </text>
                    <text x={x} y={y+8} textAnchor="middle" fontSize={5.5}
                      fill="rgba(100,116,139,0.7)">{ipShort}</text>
                    {scan && (
                      <text x={x} y={y+17} textAnchor="middle" fontSize={5.5}
                        fill={clr} fontWeight="700">{scan.openPorts || 0}p</text>
                    )}
                  </g>
                );
              })}
            </svg>
            <div className="flex gap-3 flex-wrap px-4 py-2 border-t border-white/[0.05]">
              {Object.entries(RISK_CLR).map(([r, c]) => (
                <div key={r} className="flex items-center gap-1 text-[9px] text-slate-500">
                  <span className="w-2 h-2 rounded-full inline-block" style={{ background: c }} />
                  {r}
                </div>
              ))}
            </div>
          </>
        )}
      </Card>
    </Section>
  );
}

/* ─── Section 6: Live Events table ───────────────────────────────────────────── */

function LiveEvents({ events, isAr }) {
  const headers = isAr
    ? ['الخطورة', 'النوع', 'الرسالة', 'الأصل', 'الوقت']
    : ['Sev', 'Type', 'Message', 'Asset', 'Time'];

  return (
    <Section id="soc-events" title={isAr ? 'الأحداث المباشرة' : 'Live Events'} badge="LIVE">
      <Card>
        {events.length === 0 ? <Empty isAr={isAr} /> : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs min-w-[500px]">
              <thead>
                <tr className="text-[10px] text-slate-500 border-b border-white/[0.06]">
                  {headers.map(h => <th key={h} className="text-left py-1.5 px-2 font-medium">{h}</th>)}
                </tr>
              </thead>
              <tbody>
                {events.slice(0, 20).map((e, i) => (
                  <tr key={e.id || i} className="border-b border-white/[0.03] hover:bg-white/[0.015]">
                    <td className="py-2 px-2">
                      <span className={`inline-block w-1.5 h-1.5 rounded-full ${S(e.severity).dot}`} />
                    </td>
                    <td className="py-2 px-2 font-mono text-sky-400 text-[10px]">{e.type || '—'}</td>
                    <td className="py-2 px-2 text-slate-300 max-w-[200px] truncate">
                      {e.message || e.title || '—'}
                    </td>
                    <td className="py-2 px-2 text-slate-500 font-mono text-[10px]">{e.asset || '—'}</td>
                    <td className="py-2 px-2 text-slate-600 text-[10px] whitespace-nowrap">
                      {fmtTs(e.timestamp, isAr)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </Section>
  );
}

/* ─── Section 7: Attack Timeline (kill-chain mapped from real event types) ───── */

function AttackTimeline({ events, isAr }) {
  const TYPE_STAGE = {
    network:0, discovery:0, scan:0, arp:0,
    login:1, auth:1, brute:1, ssh:1,
    process:2, exec:2, script:2, powershell:2,
    persistence:3, service:3, startup:3, registry:3,
    fim:4, file:4, usb:4, collection:4,
    ioc:5, exfil:5, dns:5, c2:5,
    ransomware:6, impact:6, encrypt:6,
  };
  const STAGES = [
    { label: isAr?'استطلاع':'Recon',           icon:'🔍', color:'#94A3B8' },
    { label: isAr?'وصول أولي':'Initial Access', icon:'🔑', color:'#60A5FA' },
    { label: isAr?'تنفيذ':'Execution',          icon:'⚡', color:'#F59E0B' },
    { label: isAr?'استمرار':'Persistence',       icon:'⚙️',color:'#F97316' },
    { label: isAr?'جمع':'Collection',            icon:'📦', color:'#A855F7' },
    { label: isAr?'تسريب':'Exfiltration',        icon:'📤', color:'#EF4444' },
    { label: isAr?'تأثير':'Impact',              icon:'💀', color:'#EF4444' },
  ];

  const counts = Array(STAGES.length).fill(0);
  for (const e of events) {
    const t = (e.type || '').toLowerCase();
    const stage = TYPE_STAGE[t];
    if (stage !== undefined) counts[stage]++;
  }
  const maxC = Math.max(...counts, 1);
  const hasAny = counts.some(c => c > 0);

  return (
    <Section id="soc-timeline" title={isAr ? 'سلسلة الهجوم' : 'Attack Chain'} badge="KILL CHAIN">
      <Card>
        {!hasAny ? <Empty isAr={isAr} /> : (
          <div className="flex items-end justify-around gap-1">
            {STAGES.map((s, i) => (
              <div key={s.label} className="flex flex-col items-center gap-1 flex-1 min-w-[52px]">
                <span className="text-[10px] font-bold text-slate-400 h-4">
                  {counts[i] > 0 ? counts[i] : ''}
                </span>
                <div className="w-full bg-white/[0.04] rounded-t overflow-hidden" style={{ height: 56 }}>
                  {counts[i] > 0 && (
                    <div className="w-full rounded-t" style={{
                      height: `${(counts[i]/maxC)*100}%`,
                      background: `${s.color}70`,
                      border: `1px solid ${s.color}55`,
                      marginTop: `${(1-(counts[i]/maxC))*100}%`,
                      transition: 'height 0.6s ease',
                    }} />
                  )}
                </div>
                <span className="text-xl leading-none">{s.icon}</span>
                <span className="text-[8px] text-slate-500 text-center leading-tight">{s.label}</span>
              </div>
            ))}
          </div>
        )}
      </Card>
    </Section>
  );
}

/* ─── Section 8: Alerts Center ───────────────────────────────────────────────── */

function AlertsCenter({ incidents, events, isAr }) {
  const [filter, setFilter] = useState('all');

  const critEvents = events
    .filter(e => e.severity === 'critical' || e.severity === 'high')
    .slice(0, 10)
    .map(e => ({
      id: `ev_${e.id}`, severity: e.severity,
      title: e.message || e.title || e.type,
      status: 'open', detectedAt: e.timestamp, _src: 'event',
    }));

  const all = [
    ...incidents.map(i => ({ ...i, _src: 'incident' })),
    ...critEvents,
  ].sort((a, b) => (b.detectedAt || 0) - (a.detectedAt || 0));

  const filtered = filter === 'all'
    ? all
    : all.filter(a => a.status === filter || a.severity === filter);

  const FILTERS = ['all','open','resolved','critical','high'];

  return (
    <Section id="soc-alerts" title={isAr ? 'مركز التنبيهات' : 'Alerts Center'} badge={`${all.length}`}>
      <Card>
        <div className="flex gap-1.5 mb-3 flex-wrap">
          {FILTERS.map(f => (
            <button key={f} onClick={() => setFilter(f)}
              className={`text-[10px] font-semibold px-2.5 py-1 rounded-lg border transition-all capitalize ${
                filter === f
                  ? 'bg-sky-500/15 border-sky-500/40 text-sky-300'
                  : 'bg-white/[0.02] border-white/[0.06] text-slate-500 hover:text-slate-300'
              }`}>{f}</button>
          ))}
        </div>
        {filtered.length === 0 ? <Empty isAr={isAr} /> : (
          <div className="space-y-1.5 max-h-72 overflow-y-auto">
            {filtered.slice(0, 25).map((a, i) => (
              <div key={a.id || i}
                className={`flex items-center gap-3 p-2.5 rounded-lg border ${S(a.severity).bg} ${S(a.severity).border}`}>
                <span className={`w-1.5 h-1.5 rounded-full flex-shrink-0 ${S(a.severity).dot}`} />
                <div className="flex-1 min-w-0">
                  <p className="text-xs font-semibold text-slate-200 truncate">{a.title || '—'}</p>
                  <p className="text-[10px] text-slate-500">
                    {fmtTs(a.detectedAt, isAr)} · {a._src}
                  </p>
                </div>
                <span className={`text-[10px] font-bold px-1.5 py-0.5 rounded border flex-shrink-0 ${
                  a.status === 'resolved'
                    ? 'text-emerald-400 bg-emerald-400/10 border-emerald-400/20'
                    : `${S(a.severity).text} ${S(a.severity).bg} ${S(a.severity).border}`
                }`}>{a.status || a.severity || '—'}</span>
              </div>
            ))}
          </div>
        )}
      </Card>
    </Section>
  );
}

/* ─── Section 9: Endpoint Health ─────────────────────────────────────────────── */

function EndpointHealth({ agent, inventory, devices, isAr }) {
  const hb = agent?.heartbeat || {};
  const cpu = hb.cpu ?? null;
  const ram = hb.ram ?? null;

  const HealthBar = ({ val, dangerAt = 85, warnAt = 65 }) => (
    <div className="flex items-center gap-2">
      <div className="flex-1 h-1.5 bg-white/[0.05] rounded-full overflow-hidden">
        <div className="h-full rounded-full transition-all"
          style={{
            width: `${val ?? 0}%`,
            background: val > dangerAt ? '#EF4444' : val > warnAt ? '#F97316' : '#34D399',
          }} />
      </div>
      <span className="text-[10px] font-bold text-slate-300 w-8 text-right">
        {val !== null ? `${val}%` : '—'}
      </span>
    </div>
  );

  return (
    <Section id="soc-endpoint" title={isAr ? 'صحة نقطة النهاية' : 'Endpoint Health'}>
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
        <Card>
          <CT>{isAr ? 'الأيجنت الرئيسي' : `Main Agent — ${hb.hostname || agent?.agentId || '—'}`}</CT>
          {!hb.lastSeen ? <Empty isAr={isAr} /> : (
            <div className="space-y-3">
              <div>
                <div className="flex justify-between text-[10px] text-slate-500 mb-1">
                  <span>CPU</span><span>{cpu !== null ? `${cpu}%` : '—'}</span>
                </div>
                <HealthBar val={cpu} />
              </div>
              <div>
                <div className="flex justify-between text-[10px] text-slate-500 mb-1">
                  <span>RAM</span><span>{ram !== null ? `${ram}%` : '—'}</span>
                </div>
                <HealthBar val={ram} />
              </div>
              <div className="space-y-1.5 pt-1">
                {[
                  ['IP',                        hb.ip || '—'],
                  ['OS',
                    (() => {
                      const o = hb.os || inventory?.os;
                      if (!o) return '—';
                      if (typeof o === 'object') return o?.name || o?.platform || '—';
                      return o;
                    })()],
                  [isAr ? 'وقت التشغيل' : 'Uptime',
                    hb.uptimeSecs ? `${Math.floor(hb.uptimeSecs/3600)}h ${Math.floor((hb.uptimeSecs%3600)/60)}m` : '—'],
                  [isAr ? 'آخر اتصال' : 'Last seen', timeAgo(hb.lastSeen)],
                  [isAr ? 'مضاد فيروسات' : 'Antivirus',
                    typeof inventory?.antivirus === 'object'
                      ? (inventory.antivirus?.productName || inventory.antivirus?.name || '—')
                      : (inventory?.antivirus || '—')],
                  [isAr ? 'جدار الحماية' : 'Firewall',
                    inventory?.firewall_enabled !== undefined
                      ? (inventory.firewall_enabled ? '✅ Active' : '❌ Inactive')
                      : (typeof inventory?.firewall === 'object'
                          ? (inventory.firewall?.enabled ? '✅ Active' : '❌ Inactive')
                          : (inventory?.firewall ? '✅ Active' : '—'))],
                ].map(([k, v]) => (
                  <div key={k} className="flex justify-between text-xs border-t border-white/[0.04] pt-1.5">
                    <span className="text-slate-500">{k}</span>
                    <span className="text-slate-300 font-medium">{v}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </Card>
        <Card>
          <CT>{isAr ? 'الأجهزة المكتشفة' : 'Discovered Devices'}</CT>
          {devices.length === 0 ? <Empty isAr={isAr} /> : (
            <div className="space-y-0 max-h-64 overflow-y-auto">
              {devices.slice(0, 20).map((d, i) => {
                const isOnline = Date.now() - (d.lastSeenAt || d.updatedAt || 0) < 5 * 60000;
                return (
                  <div key={d.id || i}
                    className="flex items-center gap-2 text-xs py-1.5 border-b border-white/[0.03] last:border-0">
                    <span className={`w-1.5 h-1.5 rounded-full flex-shrink-0 ${isOnline ? 'bg-emerald-400' : 'bg-slate-600'}`} />
                    <span className="font-mono text-sky-400 text-[10px] w-28 flex-shrink-0">{d.ip || '—'}</span>
                    <span className="text-slate-400 flex-1 truncate">{d.hostname || '—'}</span>
                    <span className="text-[10px] text-slate-600 flex-shrink-0">{timeAgo(d.lastSeenAt || d.updatedAt)}</span>
                  </div>
                );
              })}
            </div>
          )}
        </Card>
      </div>
    </Section>
  );
}

/* ─── Section 10: Attack Surface ─────────────────────────────────────────────── */

function AttackSurface({ scansData, devices, patches, isAr }) {
  const totalOpen  = scansData.reduce((n, h) => n + (h.ports || []).filter(p => p.state === 'open').length, 0);
  const publicIPs  = devices.filter(d => isPublicIP(d.ip)).length;
  const missing    = patches?.missingCount ?? 0;
  const highRisk   = scansData.filter(h => h.riskLevel === 'critical' || h.riskLevel === 'high').length;
  const critHosts  = scansData.filter(h => h.riskLevel === 'critical').length;
  const withPorts  = scansData.filter(h => (h.openPorts || 0) > 0).length;

  const metrics = [
    { icon:'🔓', label:isAr?'منافذ مفتوحة':'Open Ports',      val:totalOpen, cls:totalOpen>20?'text-red-400':'text-yellow-400' },
    { icon:'🌐', label:isAr?'IPs عامة':'Public IPs',          val:publicIPs, cls:publicIPs>0?'text-orange-400':'text-emerald-400' },
    { icon:'🩹', label:isAr?'تصحيحات مفقودة':'Missing Patches',val:missing,   cls:missing>5?'text-red-400':missing>0?'text-yellow-400':'text-emerald-400' },
    { icon:'⚠️', label:isAr?'مضيفون عالي المخاطر':'High Risk', val:highRisk,  cls:highRisk>0?'text-red-400':'text-emerald-400' },
    { icon:'💀', label:isAr?'مضيفون حرجون':'Critical Hosts',   val:critHosts, cls:critHosts>0?'text-red-400':'text-emerald-400' },
    { icon:'🖥️', label:isAr?'إجمالي الأجهزة':'Total Devices',  val:devices.length, cls:'text-sky-400' },
    { icon:'🔍', label:isAr?'ممسوحون':'Scanned Hosts',         val:scansData.length, cls:'text-purple-400' },
    { icon:'📡', label:isAr?'مع منافذ':'With Open Ports',       val:withPorts, cls:withPorts>0?'text-orange-400':'text-emerald-400' },
  ];

  return (
    <Section id="soc-surface" title={isAr ? 'سطح الهجوم' : 'Attack Surface'}>
      <div className="grid grid-cols-4 gap-2">
        {metrics.map((m, i) => (
          <Card key={i} className="text-center py-3 px-2">
            <span className="text-xl block mb-1">{m.icon}</span>
            <p className={`text-xl font-bold tabular-nums ${m.cls}`}>{m.val}</p>
            <p className="text-[9px] text-slate-500 mt-1 leading-tight">{m.label}</p>
          </Card>
        ))}
      </div>
    </Section>
  );
}

/* ─── Section 11: Recent Scans ───────────────────────────────────────────────── */

function RecentScans({ netScans, scansData, audit, patches, isAr }) {
  const latestScan = scansData.reduce(
    (m, s) => (!m || (s.scannedAt||0) > (m.scannedAt||0)) ? s : m, null
  );
  const latestNet = netScans[0] || null;

  const cards = [
    {
      icon: '🔌', title: isAr ? 'فحص الشبكة' : 'Network Discovery',
      ts: latestNet?.scannedAt || latestNet?.receivedAt,
      detail: latestNet
        ? (isAr ? `${latestNet.deviceCount||0} جهاز` : `${latestNet.deviceCount||0} devices on ${latestNet.subnet||'—'}`)
        : null,
    },
    {
      icon: '🔍', title: isAr ? 'فحص المنافذ' : 'Port Scan (Nmap)',
      ts: latestScan?.scannedAt,
      detail: latestScan
        ? (isAr ? `${latestScan.openPorts||0} منفذ على ${latestScan.ip}` : `${latestScan.openPorts||0} ports on ${latestScan.ip}`)
        : null,
    },
    {
      icon: '🛡️', title: isAr ? 'تدقيق الامتثال' : 'Compliance Audit',
      ts: audit?.receivedAt || audit?.collectedAt,
      detail: audit
        ? (isAr ? `${audit.complianceScore||0}% — ${audit.passed||0}/${audit.total||0}` : `Score ${audit.complianceScore||0}% (${audit.passed||0}/${audit.total||0})`)
        : null,
    },
    {
      icon: '🩹', title: isAr ? 'فحص التصحيحات' : 'Patch Scan',
      ts: patches?.receivedAt || patches?.collectedAt,
      detail: patches
        ? (isAr ? `${patches.missingCount||0} مفقود` : `${patches.missingCount||0} missing, ${patches.installedCount||0} installed`)
        : null,
    },
  ];

  return (
    <Section id="soc-scans" title={isAr ? 'أحدث الفحوصات' : 'Recent Scans'}>
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
        {cards.map((c, i) => (
          <Card key={i}>
            <span className="text-2xl block mb-2">{c.icon}</span>
            <p className="text-xs font-semibold text-slate-300">{c.title}</p>
            {c.ts ? (
              <>
                <p className="text-[10px] text-sky-400 mt-1 font-semibold">{timeAgo(c.ts)}</p>
                <p className="text-[10px] text-slate-500 mt-0.5">{c.detail}</p>
              </>
            ) : (
              <p className="text-[10px] text-slate-600 mt-1">{isAr ? 'لم يُشغَّل بعد' : 'Not run yet'}</p>
            )}
          </Card>
        ))}
      </div>
    </Section>
  );
}

/* ─── Section 12: Compliance Dashboard ───────────────────────────────────────── */

function ComplianceDash({ audit, isAr }) {
  if (!audit) {
    return (
      <Section id="soc-compliance" title={isAr ? 'الامتثال' : 'Compliance'}>
        <Card>
          <div className="flex flex-col items-center py-8 text-slate-500 gap-2">
            <span className="text-3xl">🛡️</span>
            <p className="text-sm">{isAr ? 'شغّل الأيجنت لاستيراد بيانات الامتثال' : 'Start the agent to populate compliance data'}</p>
          </div>
        </Card>
      </Section>
    );
  }

  const checks = audit.checks || [];
  const passed = checks.filter(c => c.passed).length;
  const failed = checks.filter(c => !c.passed);
  const score  = audit.complianceScore ?? Math.round((passed / Math.max(checks.length, 1)) * 100);
  const scoreColor = score >= 80 ? '#34D399' : score >= 60 ? '#FACC15' : '#EF4444';
  const scoreCls   = score >= 80 ? 'text-emerald-400' : score >= 60 ? 'text-yellow-400' : 'text-red-400';

  // Per-framework scores derived from check.frameworks tags
  const FW_LIST = ['CIS', 'NIST', 'ISO27001', 'SOC2', 'PCI-DSS', 'HIPAA'];
  const fwScores = FW_LIST.map(fw => {
    const fwChecks = checks.filter(c => Array.isArray(c.frameworks) && c.frameworks.includes(fw));
    const p = fwChecks.filter(c => c.passed).length;
    const t = fwChecks.length;
    return { fw, passed: p, total: t, pct: t ? Math.round(p / t * 100) : 0 };
  });

  const FW_COLOR = (pct) =>
    pct >= 80 ? { bar: 'bg-emerald-500', text: 'text-emerald-400' }
    : pct >= 60 ? { bar: 'bg-yellow-500', text: 'text-yellow-400' }
    : { bar: 'bg-red-500', text: 'text-red-400' };

  const bySev = { critical: [], high: [], medium: [], low: [] };
  for (const c of failed) {
    const k = c.severity || 'low';
    if (bySev[k]) bySev[k].push(c);
  }
  const sortedFails = [...bySev.critical, ...bySev.high, ...bySev.medium, ...bySev.low];

  return (
    <Section id="soc-compliance" title={isAr ? 'لوحة الامتثال' : 'Compliance Dashboard'}>
      {/* Row 1: overall score + failed checks */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 mb-3">
        <Card className="flex flex-col items-center justify-center py-6">
          <div className="relative">
            <DonutRing value={score} size={88} stroke={10} color={scoreColor} />
            <span className={`absolute inset-0 flex items-center justify-center text-xl font-bold ${scoreCls}`}>
              {score}%
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-3">{isAr ? 'درجة الامتثال' : 'Compliance Score'}</p>
          <p className="text-[10px] text-slate-500 mt-0.5">
            {passed}/{checks.length} {isAr ? 'اختبار ناجح' : 'checks passed'}
          </p>
          {audit.os && <p className="text-[10px] text-slate-600 mt-1">{audit.os}</p>}
        </Card>
        <Card className="sm:col-span-2">
          <CT>
            {failed.length === 0
              ? (isAr ? 'كل الفحوصات ناجحة ✅' : 'All Checks Passed ✅')
              : (isAr ? `${failed.length} فحوصات فاشلة` : `${failed.length} Failed Checks`)}
          </CT>
          {failed.length === 0 ? (
            <p className="text-xs text-emerald-400 py-4 text-center">✅ {isAr ? 'لا توجد مشاكل' : 'No issues found'}</p>
          ) : (
            <div className="space-y-1.5 max-h-52 overflow-y-auto">
              {sortedFails.slice(0, 15).map((c, i) => (
                <div key={c.id || i}
                  className={`flex items-start gap-2 p-2 rounded-lg border ${S(c.severity||'medium').bg} ${S(c.severity||'medium').border}`}>
                  <span className={`text-[9px] font-bold px-1.5 py-0.5 rounded border flex-shrink-0 mt-0.5 ${S(c.severity||'medium').text} ${S(c.severity||'medium').bg} ${S(c.severity||'medium').border}`}>
                    {(c.severity || 'MED').toUpperCase().slice(0,4)}
                  </span>
                  <p className="text-xs text-slate-300 flex-1">{c.name || c.id || '—'}</p>
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>

      {/* Row 2: per-framework scores */}
      <Card>
        <CT>{isAr ? 'الامتثال بالإطار' : 'Per-Framework Scores'}</CT>
        <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 mt-2">
          {fwScores.map(({ fw, passed: p, total: t, pct }) => {
            const col = FW_COLOR(pct);
            return (
              <div key={fw} className="bg-white/[0.02] border border-white/[0.06] rounded-xl p-3">
                <div className="flex items-center justify-between mb-2">
                  <span className="text-[11px] font-bold text-slate-300">{fw}</span>
                  <span className={`text-[11px] font-bold ${col.text}`}>{pct}%</span>
                </div>
                <div className="h-1.5 bg-slate-800 rounded-full overflow-hidden">
                  <div className={`h-full ${col.bar} rounded-full transition-all`}
                    style={{ width: `${pct}%` }} />
                </div>
                <p className="text-[9px] text-slate-600 mt-1.5">
                  {t > 0 ? `${p}/${t} ${isAr ? 'ناجح' : 'passed'}` : (isAr ? 'لا فحوصات' : 'no checks')}
                </p>
              </div>
            );
          })}
        </div>
      </Card>
    </Section>
  );
}

/* ─── Section 13: Process Monitor ────────────────────────────────────────────── */

function ProcessMonitor({ processData, isAr }) {
  const procs     = processData?.processes || [];
  const suspicious = processData?.suspicious || [];

  return (
    <Section id="soc-processes" title={isAr ? 'مراقبة العمليات' : 'Process Monitor'}
      badge={suspicious.length > 0 ? `${suspicious.length} SUSPICIOUS` : undefined}>
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
        {suspicious.length > 0 && (
          <Card className="border-red-500/20 bg-red-500/[0.02]">
            <CT>{isAr ? `${suspicious.length} عملية مشبوهة` : `${suspicious.length} Suspicious Processes`}</CT>
            <div className="space-y-1.5">
              {suspicious.slice(0, 10).map((p, i) => (
                <div key={i}
                  className="flex items-center gap-2 text-xs py-1.5 border-b border-white/[0.04] last:border-0">
                  <span className="w-1.5 h-1.5 bg-red-500 rounded-full flex-shrink-0" />
                  <span className="font-mono text-red-300 flex-1 truncate">{p.name || p.cmd || p.cmdline || '—'}</span>
                  {p.pid && <span className="text-slate-600 text-[10px] flex-shrink-0">PID {p.pid}</span>}
                </div>
              ))}
            </div>
          </Card>
        )}
        <Card className={suspicious.length === 0 ? 'sm:col-span-2' : ''}>
          <CT>{isAr ? 'أكثر العمليات استهلاكاً للذاكرة' : 'Top Processes by Memory'}</CT>
          {procs.length === 0 ? <Empty isAr={isAr} /> : (
            <div className="space-y-0 max-h-60 overflow-y-auto">
              {[...procs]
                .sort((a, b) => (b.memoryMB || b.memory_mb || 0) - (a.memoryMB || a.memory_mb || 0))
                .slice(0, 15)
                .map((p, i) => {
                  const mem = p.memoryMB || p.memory_mb || 0;
                  return (
                    <div key={i}
                      className="flex items-center gap-2 text-xs py-1.5 border-b border-white/[0.03] last:border-0">
                      <span className="text-slate-600 w-4 text-right flex-shrink-0">{i+1}</span>
                      <span className="font-mono text-slate-300 flex-1 truncate">
                        {p.name || p.cmd || p.cmdline || '—'}
                      </span>
                      {p.pid && (
                        <span className="text-[10px] text-slate-600 flex-shrink-0">PID {p.pid}</span>
                      )}
                      <span className="text-[10px] text-sky-400 font-mono flex-shrink-0">
                        {mem ? `${mem}MB` : '—'}
                      </span>
                    </div>
                  );
                })}
            </div>
          )}
        </Card>
      </div>
    </Section>
  );
}

/* ─── Section 14: Login Events ────────────────────────────────────────────────── */

function LoginEvents({ loginData, loginEvents, isAr }) {
  const evts = loginEvents.length > 0
    ? loginEvents
    : (loginData?.events || loginData?.logins || []);

  const failures = loginData?.failures
    ?? evts.filter(e => e.success === false || e.result === 'failed' || e.type === 'failed').length;

  return (
    <Section id="soc-logins"
      title={isAr ? 'أحداث تسجيل الدخول' : 'Login Events'}
      badge={failures > 0 ? `${failures} FAILED` : undefined}>
      <Card>
        {evts.length === 0 ? <Empty isAr={isAr} /> : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs min-w-[440px]">
              <thead>
                <tr className="text-[10px] text-slate-500 border-b border-white/[0.06]">
                  {(isAr
                    ? ['النتيجة','المستخدم','من IP','الوقت']
                    : ['Result','User','From IP','Time']
                  ).map(h => <th key={h} className="text-left py-1.5 px-2 font-medium">{h}</th>)}
                </tr>
              </thead>
              <tbody>
                {evts.slice(0, 20).map((e, i) => {
                  const failed = e.success === false || e.result === 'failed' || e.type === 'failed';
                  return (
                    <tr key={i}
                      className={`border-b border-white/[0.03] ${failed ? 'bg-red-500/[0.03]' : ''}`}>
                      <td className="py-2 px-2">
                        <span className={`text-[10px] font-bold ${failed ? 'text-red-400' : 'text-emerald-400'}`}>
                          {failed ? '✗ FAIL' : '✓ OK'}
                        </span>
                      </td>
                      <td className="py-2 px-2 font-mono text-slate-300 text-[10px]">
                        {e.user || e.username || '—'}
                      </td>
                      <td className="py-2 px-2 font-mono text-slate-500 text-[10px]">
                        {e.sourceIP || e.source_ip || e.ip || '—'}
                      </td>
                      <td className="py-2 px-2 text-slate-600 text-[10px]">
                        {fmtTs(e.timestamp || e.eventTime || e.event_time, isAr)}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </Section>
  );
}

/* ─── Section 15: SOC Metrics ─────────────────────────────────────────────────── */

function SOCMetrics({ incidents, events, agent, isAr }) {
  const total    = incidents.length;
  const resolved = incidents.filter(i => i.status === 'resolved').length;
  const open     = total - resolved;
  const resRate  = total > 0 ? Math.round((resolved / total) * 100) : null;
  const hb       = agent?.heartbeat || {};
  const agentUp  = hb.lastSeen && Date.now() - hb.lastSeen < 2 * 60000;
  const uptimeH  = hb.uptimeSecs ? (hb.uptimeSecs / 3600).toFixed(1) : null;
  const critOpen = incidents.filter(i => i.status !== 'resolved' && i.severity === 'critical').length;
  const highOpen = incidents.filter(i => i.status !== 'resolved' && i.severity === 'high').length;

  const kpis = [
    { label: isAr?'إجمالي الحوادث':'Total Incidents',  val: total,    cls:'text-slate-300' },
    { label: isAr?'مفتوحة':'Open',                      val: open,     cls: open>0?'text-red-400':'text-emerald-400' },
    { label: isAr?'تم حلها':'Resolved',                 val: resolved, cls:'text-emerald-400' },
    { label: isAr?'معدل الحل':'Resolution Rate',
      val: resRate !== null ? `${resRate}%` : '—',
      cls: resRate === null ? 'text-slate-500' : resRate >= 80 ? 'text-emerald-400' : 'text-yellow-400' },
    { label: isAr?'حرجة مفتوحة':'Critical Open',        val: critOpen, cls: critOpen>0?'text-red-400':'text-emerald-400' },
    { label: isAr?'عالية مفتوحة':'High Open',           val: highOpen, cls: highOpen>0?'text-orange-400':'text-emerald-400' },
    { label: isAr?'إجمالي الأحداث':'Total Events',      val: events.length, cls:'text-sky-400' },
    { label: isAr?'وقت التشغيل':'Uptime',
      val: uptimeH ? `${uptimeH}h` : '—',
      cls: agentUp ? 'text-emerald-400' : 'text-slate-500' },
  ];

  return (
    <Section id="soc-metrics" title={isAr ? 'مقاييس مركز العمليات' : 'SOC Metrics'}>
      <div className="grid grid-cols-4 gap-2 mb-3">
        {kpis.map((k, i) => (
          <Card key={i} className="text-center py-3">
            <p className={`text-2xl font-bold tabular-nums ${k.cls}`}>{k.val}</p>
            <p className="text-[9px] text-slate-500 uppercase tracking-wide mt-1">{k.label}</p>
          </Card>
        ))}
      </div>
      {incidents.length > 0 && (
        <Card>
          <CT>{isAr ? 'أحدث الحوادث' : 'Recent Incidents'}</CT>
          <div className="space-y-0">
            {incidents.slice(0, 6).map((inc, i) => (
              <div key={inc.id || i}
                className="flex items-center gap-2 text-xs py-1.5 border-b border-white/[0.04] last:border-0">
                <span className={`w-1.5 h-1.5 rounded-full flex-shrink-0 ${S(inc.severity).dot}`} />
                <span className="text-slate-300 flex-1 truncate">{inc.title || '—'}</span>
                <span className={`text-[10px] font-semibold flex-shrink-0 ${inc.status==='resolved'?'text-emerald-400':'text-red-400'}`}>
                  {inc.status || '—'}
                </span>
                <span className="text-[10px] text-slate-600 flex-shrink-0 w-14 text-right">
                  {timeAgo(inc.detectedAt)}
                </span>
              </div>
            ))}
          </div>
        </Card>
      )}
    </Section>
  );
}

/* ─── Section 16: AI Recommendations (derived from real data) ────────────────── */

function AIRecommendations({ incidents, audit, patches, isAr }) {
  const recs = [];

  // Open critical/high incidents → investigate
  for (const inc of incidents
    .filter(i => i.status !== 'resolved' && (i.severity === 'critical' || i.severity === 'high'))
    .slice(0, 3)) {
    recs.push({
      sev: inc.severity,
      title: `${isAr ? 'تحقيق في:' : 'Investigate:'} ${inc.title || '—'}`,
      body: isAr
        ? `حادثة ${inc.severity} مفتوحة منذ ${timeAgo(inc.detectedAt)}`
        : `Open ${inc.severity} incident detected ${timeAgo(inc.detectedAt)}`,
      action: isAr ? 'مراجعة' : 'Review',
    });
  }

  // Missing patches
  if (patches?.missingCount > 0) {
    recs.push({
      sev: patches.missingCount > 10 ? 'critical' : 'high',
      title: isAr
        ? `تطبيق ${patches.missingCount} تصحيح أمني مفقود`
        : `Apply ${patches.missingCount} missing security patches`,
      body: isAr
        ? 'التصحيحات المفقودة تزيد من سطح الهجوم بشكل كبير'
        : 'Unpatched systems significantly increase your attack surface',
      action: isAr ? 'تصحيح' : 'Patch Now',
    });
  }

  // Failed critical/high audit checks
  const failedChecks = (audit?.checks || [])
    .filter(c => !c.passed && (c.severity === 'critical' || c.severity === 'high'))
    .slice(0, 3);

  for (const c of failedChecks) {
    recs.push({
      sev: c.severity,
      title: `${isAr ? 'إصلاح:' : 'Fix:'} ${c.name || c.id || '—'}`,
      body: isAr ? 'فشل في اختبار الامتثال الأمني' : 'Failed security compliance check',
      action: isAr ? 'إصلاح' : 'Fix',
    });
  }

  return (
    <Section id="soc-recs"
      title={isAr ? 'التوصيات الآلية' : 'Recommendations'}
      badge={recs.length > 0 ? `${recs.length}` : 'AUTO'}>
      {recs.length === 0 ? (
        <Card>
          <Empty isAr={isAr} label={isAr ? '✅ لا توصيات — وضع جيد' : '✅ No issues — looking good!'} />
        </Card>
      ) : (
        <div className="space-y-2">
          {recs.map((r, i) => (
            <div key={i}
              className={`flex items-start gap-3 border rounded-xl p-3.5 ${S(r.sev).border} hover:border-white/[0.14] transition-colors`}>
              <span className="text-lg flex-shrink-0 mt-0.5">
                {r.sev === 'critical' ? '🔴' : r.sev === 'high' ? '🟠' : '🟡'}
              </span>
              <div className="flex-1 min-w-0">
                <div className="flex items-center gap-2 mb-0.5">
                  <span className={`text-[9px] font-bold px-1.5 py-0.5 rounded border ${S(r.sev).text} ${S(r.sev).bg} ${S(r.sev).border}`}>
                    {r.sev.toUpperCase()}
                  </span>
                  <p className="text-xs font-semibold text-slate-200 truncate">{r.title}</p>
                </div>
                <p className="text-[11px] text-slate-400 leading-relaxed">{r.body}</p>
              </div>
              <button className="flex-shrink-0 text-[10px] font-semibold text-sky-400 bg-sky-400/[0.08] border border-sky-400/20 px-2.5 py-1 rounded-lg hover:bg-sky-400/15 transition-colors whitespace-nowrap">
                {r.action}
              </button>
            </div>
          ))}
        </div>
      )}
    </Section>
  );
}

/* ─── Section 17: Quick Actions ──────────────────────────────────────────────── */

function QuickActions({ uid, agentId, isAr }) {
  const [modal,  setModal]  = useState(null);  // { ...action }
  const [status, setStatus] = useState('idle'); // idle | loading | ok | err

  // command: string for real actions, null for coming-soon
  const actions = [
    { emoji:'🔍', label:isAr?'بدء فحص':'Start Scan',          color:'text-emerald-400', border:'border-emerald-500/20', command:'scan_now',     confirm:isAr?'تشغيل فحص أمني فوري؟':'Run an immediate security scan?' },
    { emoji:'🔄', label:isAr?'إعادة تشغيل':'Restart Agent',    color:'text-sky-400',     border:'border-sky-500/20',     command:'restart',      confirm:isAr?'إعادة تشغيل الأيجنت الآن؟':'Restart the agent process now?' },
    { emoji:'📁', label:isAr?'قاعدة FIM':'Baseline FIM',        color:'text-purple-400',  border:'border-purple-500/20',  command:'fim_baseline', confirm:isAr?'تسجيل قاعدة مراقبة الملفات؟':'Record a new FIM integrity baseline?' },
    { emoji:'🛡️', label:isAr?'عزل جهاز':'Isolate Device',     color:'text-red-400',     border:'border-red-500/20',     command:null },
    { emoji:'🚫', label:isAr?'حظر IP':'Block IP',              color:'text-orange-400',  border:'border-orange-500/20',  command:null },
    { emoji:'🔒', label:isAr?'تعطيل مستخدم':'Disable User',    color:'text-yellow-400',  border:'border-yellow-500/20',  command:null },
    { emoji:'💀', label:isAr?'إنهاء عملية':'Kill Process',      color:'text-slate-400',   border:'border-slate-500/20',   command:null },
    { emoji:'📦', label:isAr?'عزل ملف':'Quarantine File',       color:'text-indigo-400',  border:'border-indigo-500/20',  command:null },
    { emoji:'⚡', label:isAr?'نشر تصحيح':'Push Patch',          color:'text-yellow-400',  border:'border-yellow-500/20',  command:null },
  ];

  const openModal = (a) => {
    if (!a.command) return; // coming-soon: no modal
    setModal(a);
    setStatus('idle');
  };

  const execute = async () => {
    if (!modal?.command) return;
    setStatus('loading');
    try {
      const res = await fetch('/api/agent/commands', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ uid, agentId, command: modal.command, target: '' }),
      });
      setStatus(res.ok ? 'ok' : 'err');
    } catch {
      setStatus('err');
    }
    setTimeout(() => { setModal(null); setStatus('idle'); }, 1600);
  };

  return (
    <Section id="soc-actions" title={isAr ? 'إجراءات سريعة' : 'Quick Actions'} badge="PLAYBOOK">
      <div className="grid grid-cols-3 gap-2">
        {actions.map((a, i) => (
          <div key={i} className="relative">
            <button
              onClick={() => openModal(a)}
              disabled={!a.command}
              className={`w-full flex flex-col items-center gap-2 bg-white/[0.02] border ${a.border} rounded-xl p-4 transition-all
                ${a.command
                  ? 'hover:bg-white/[0.04] hover:shadow-lg cursor-pointer'
                  : 'opacity-40 cursor-not-allowed'}`}>
              <span className="text-2xl">{a.emoji}</span>
              <span className={`text-[10px] font-semibold ${a.color}`}>{a.label}</span>
            </button>
            {!a.command && (
              <span className="absolute top-1.5 right-1.5 text-[8px] font-bold px-1 py-0.5 rounded bg-slate-700/80 text-slate-400 border border-slate-600/40 pointer-events-none">
                {isAr ? 'قريباً' : 'SOON'}
              </span>
            )}
          </div>
        ))}
      </div>

      {modal && (
        <div className="fixed inset-0 bg-black/60 backdrop-blur-sm z-50 flex items-center justify-center p-4"
          onClick={() => status === 'idle' && setModal(null)}>
          <div className="bg-[#0D1829] border border-white/[0.12] rounded-2xl p-6 max-w-sm w-full"
            onClick={e => e.stopPropagation()}>
            <p className="text-base font-bold text-slate-100 mb-2">{modal.emoji} {modal.label}</p>
            <p className="text-sm text-slate-400 mb-5 leading-relaxed">{modal.confirm}</p>
            <div className="flex gap-3 justify-end">
              <button onClick={() => setModal(null)} disabled={status === 'loading'}
                className="px-4 py-2 text-xs font-semibold bg-white/[0.05] border border-white/[0.08] text-slate-400 rounded-lg hover:border-white/[0.14] disabled:opacity-40">
                {isAr ? 'إلغاء' : 'Cancel'}
              </button>
              <button onClick={execute} disabled={status !== 'idle'}
                className={`px-4 py-2 text-xs font-bold rounded-lg text-white transition-all min-w-[80px] ${
                  status === 'ok'      ? 'bg-emerald-500' :
                  status === 'err'     ? 'bg-red-700' :
                  status === 'loading' ? 'bg-sky-600 opacity-70' :
                                         'bg-sky-600 hover:bg-sky-500'
                }`}>
                {status === 'ok'      ? `✓ ${isAr ? 'تم' : 'Sent'}` :
                 status === 'err'     ? `✗ ${isAr ? 'خطأ' : 'Error'}` :
                 status === 'loading' ? (isAr ? '…' : '…') :
                                        (isAr ? 'تنفيذ' : 'Execute')}
              </button>
            </div>
          </div>
        </div>
      )}

      <p className="text-[10px] text-slate-700 text-center mt-2">
        {isAr ? 'جميع الإجراءات مسجّلة ومراجعة' : 'All actions are logged and audited'}
      </p>
    </Section>
  );
}

/* ─── Main Export ─────────────────────────────────────────────────────────────── */

export default function SOCDashboard({ uid: uidProp, agent, scans = [], isAr = false }) {
  const uid     = uidProp || auth.currentUser?.uid;
  const agentId = agent?.agentId;

  // ── State ──────────────────────────────────────────────────────────────────
  const [events,      setEvents]      = useState([]);    // agent_events  (onSnapshot)
  const [incidents,   setIncidents]   = useState([]);    // incidents     (onSnapshot)
  const [devices,     setDevices]     = useState([]);    // device_inventory
  const [scansData,   setScansData]   = useState(scans); // agent_scans
  const [netScans,    setNetScans]    = useState([]);    // network_scans
  const [audit,       setAudit]       = useState(null);  // agents/{id}/audit/latest
  const [patches,     setPatches]     = useState(null);  // agents/{id}/patches/latest
  const [processData, setProcessData] = useState(null);  // agent_processes/{id}
  const [loginData,   setLoginData]   = useState(null);  // agent_logins/{id}
  const [loginEvents, setLoginEvents] = useState([]);    // agent_login_events
  const [inventory,   setInventory]   = useState(null);  // agent_inventory/{id}
  const [loading,     setLoading]     = useState(true);
  const [activeSection, setActive]    = useState(null);

  const online  = agentOnlineStatus(agent);
  const lastSeen = lastSeenLabel(agent, isAr);

  // ── Firestore subscriptions + fetches ──────────────────────────────────────
  useEffect(() => {
    if (!uid || !agentId) { setLoading(false); return; }

    const col = (name) => collection(db, 'users', uid, name);

    // Real-time: agent_events
    const unsubEvents = onSnapshot(
      query(col('agent_events'), orderBy('timestamp', 'desc'), limit(50)),
      snap => setEvents(snap.docs.map(d => ({ id: d.id, ...d.data() }))),
      err  => console.warn('[SOC] agent_events snapshot:', err.code)
    );

    // Real-time: incidents
    const unsubInc = onSnapshot(
      query(col('incidents'), orderBy('detectedAt', 'desc'), limit(100)),
      snap => setIncidents(snap.docs.map(d => ({ id: d.id, ...d.data() }))),
      err  => console.warn('[SOC] incidents snapshot:', err.code)
    );

    // Batch fetches (on-mount + every 5 min)
    const fetchAll = async () => {
      try {
        // Parallel flat-collection fetches
        const [devSnap, scanSnap, netSnap, loginEvSnap] = await Promise.all([
          getDocs(col('device_inventory')),
          getDocs(col('agent_scans')),
          getDocs(query(col('network_scans'), orderBy('scannedAt', 'desc'), limit(5))),
          getDocs(query(col('agent_login_events'), orderBy('timestamp', 'desc'), limit(30))),
        ]);

        setDevices(devSnap.docs.map(d => ({ id: d.id, ...d.data() })));
        if (scanSnap.docs.length > 0) {
          setScansData(scanSnap.docs.map(d => ({ id: d.id, ...d.data() })));
        }
        setNetScans(netSnap.docs.map(d => ({ id: d.id, ...d.data() })));
        setLoginEvents(loginEvSnap.docs.map(d => ({ id: d.id, ...d.data() })));

        // Sub-document fetches (agents/{agentId}/...)
        const [auditSnap, patchSnap, procSnap, loginSnap, invSnap] = await Promise.all([
          getDoc(doc(db, 'users', uid, 'agents', agentId, 'audit', 'latest')),
          getDoc(doc(db, 'users', uid, 'agents', agentId, 'patches', 'latest')),
          getDoc(doc(db, 'users', uid, 'agent_processes', agentId)),
          getDoc(doc(db, 'users', uid, 'agent_logins', agentId)),
          getDoc(doc(db, 'users', uid, 'agent_inventory', agentId)),
        ]);

        if (auditSnap.exists())  setAudit(auditSnap.data());
        if (patchSnap.exists())  setPatches(patchSnap.data());
        if (procSnap.exists())   setProcessData(procSnap.data());
        if (loginSnap.exists())  setLoginData(loginSnap.data());
        if (invSnap.exists())    setInventory(invSnap.data());
      } catch (e) {
        console.error('[SOCDashboard] fetchAll error:', e.message);
      } finally {
        setLoading(false);
      }
    };

    fetchAll();
    const timer = setInterval(fetchAll, 5 * 60 * 1000);

    return () => {
      unsubEvents();
      unsubInc();
      clearInterval(timer);
    };
  }, [uid, agentId]);

  // ── Nav ────────────────────────────────────────────────────────────────────
  const NAV = [
    { id:'soc-overview',    label:isAr?'نظرة عامة':'Overview'   },
    { id:'soc-threats',     label:isAr?'التهديدات':'Threats'     },
    { id:'soc-vulns',       label:isAr?'الثغرات':'Vulns'         },
    { id:'soc-assets',      label:isAr?'الأصول':'Assets'         },
    { id:'soc-network',     label:isAr?'الشبكة':'Network'        },
    { id:'soc-events',      label:isAr?'الأحداث':'Events'        },
    { id:'soc-timeline',    label:isAr?'السلسلة':'Kill Chain'    },
    { id:'soc-alerts',      label:isAr?'التنبيهات':'Alerts'      },
    { id:'soc-endpoint',    label:isAr?'النقاط':'Endpoint'       },
    { id:'soc-surface',     label:isAr?'السطح':'Surface'         },
    { id:'soc-scans',       label:isAr?'الفحوصات':'Scans'        },
    { id:'soc-compliance',  label:isAr?'الامتثال':'Compliance'   },
    { id:'soc-processes',   label:isAr?'العمليات':'Processes'    },
    { id:'soc-logins',      label:isAr?'الدخول':'Logins'         },
    { id:'soc-metrics',     label:isAr?'المقاييس':'Metrics'      },
    { id:'soc-recs',        label:isAr?'توصيات':'Recs'           },
    { id:'soc-actions',     label:isAr?'إجراءات':'Actions'       },
  ];

  const scrollTo = (id) => {
    document.getElementById(id)?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    setActive(id);
  };

  // ── Loading ────────────────────────────────────────────────────────────────
  if (loading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="text-center">
          <div className="w-10 h-10 border-2 border-sky-400/40 border-t-sky-400 rounded-full animate-spin mx-auto mb-3" />
          <p className="text-xs text-slate-500">{isAr ? 'جارٍ تحميل لوحة العمليات…' : 'Loading SOC dashboard…'}</p>
        </div>
      </div>
    );
  }

  if (!uid || !agentId) {
    return (
      <div className="flex flex-col items-center justify-center h-64 text-slate-500">
        <span className="text-4xl mb-3">🔒</span>
        <p className="text-sm">
          {isAr ? 'يرجى تسجيل الدخول وتفعيل الأيجنت' : 'Log in and activate the agent to view the dashboard'}
        </p>
      </div>
    );
  }

  // ── Render ─────────────────────────────────────────────────────────────────
  return (
    <div className="relative" dir={isAr ? 'rtl' : 'ltr'}>
      {/* Sticky header: status + section nav */}
      <div className="sticky top-0 z-20 mb-4 bg-[#060C16]/90 backdrop-blur border-b border-white/[0.06] px-1 py-2">
        <div className="flex items-center gap-3 mb-2">
          <div className={`w-2 h-2 rounded-full flex-shrink-0 ${online
            ? 'bg-emerald-400 shadow-[0_0_6px_#34D399]'
            : 'bg-red-500'}`}
          />
          <span className="text-xs font-semibold text-slate-300">
            {agent?.heartbeat?.hostname || agentId}
          </span>
          <span className="text-[10px] text-slate-500">{lastSeen}</span>
          <span className={`ml-auto text-[10px] font-bold px-1.5 py-0.5 rounded border ${
            online
              ? 'text-emerald-400 bg-emerald-400/10 border-emerald-400/25'
              : 'text-red-400 bg-red-400/10 border-red-400/20'
          }`}>{online ? (isAr ? 'متصل' : 'ONLINE') : (isAr ? 'غير متصل' : 'OFFLINE')}</span>
        </div>
        <div className="flex gap-1.5 overflow-x-auto pb-0.5" style={{ scrollbarWidth: 'none' }}>
          {NAV.map(n => (
            <button key={n.id} onClick={() => scrollTo(n.id)}
              className={`flex-shrink-0 text-[10px] font-semibold px-2.5 py-1 rounded-lg border transition-all whitespace-nowrap ${
                activeSection === n.id
                  ? 'bg-sky-500/15 border-sky-500/40 text-sky-300'
                  : 'bg-white/[0.02] border-white/[0.06] text-slate-500 hover:text-slate-300 hover:border-white/[0.12]'
              }`}>{n.label}</button>
          ))}
        </div>
      </div>

      {/* Dashboard sections */}
      <div className="space-y-6 pb-10">
        <ExecOverview
          events={events} incidents={incidents} devices={devices}
          audit={audit} patches={patches} agent={agent} isAr={isAr} />

        <ThreatFeed events={events} isAr={isAr} />

        <VulnMgmt scansData={scansData} isAr={isAr} />

        <AssetInventory devices={devices} inventory={inventory} isAr={isAr} />

        <NetworkTopology devices={devices} scansData={scansData} isAr={isAr} />

        <LiveEvents events={events} isAr={isAr} />

        <AttackTimeline events={events} isAr={isAr} />

        <AlertsCenter incidents={incidents} events={events} isAr={isAr} />

        <EndpointHealth agent={agent} inventory={inventory} devices={devices} isAr={isAr} />

        <AttackSurface scansData={scansData} devices={devices} patches={patches} isAr={isAr} />

        <RecentScans
          netScans={netScans} scansData={scansData}
          audit={audit} patches={patches} isAr={isAr} />

        <ComplianceDash audit={audit} isAr={isAr} />

        <ProcessMonitor processData={processData} isAr={isAr} />

        <LoginEvents loginData={loginData} loginEvents={loginEvents} isAr={isAr} />

        <SOCMetrics incidents={incidents} events={events} agent={agent} isAr={isAr} />

        <AIRecommendations incidents={incidents} audit={audit} patches={patches} isAr={isAr} />

        <QuickActions uid={uid} agentId={agentId} isAr={isAr} />
      </div>
    </div>
  );
}
