// components/SurfaceMapPanel.jsx
// Self-contained Attack Surface Map — loads monitor targets from storage.
// Copied from MonitoringDashboard's local SurfaceMap + data-loading wrapper.

import { useState, useEffect } from 'react';
import { getMonitorTargets } from '../lib/monitoringStore';
import { riskOrder } from '../lib/portInfo';

const RISK_COLOR = {
  critical: 'text-red-400',
  high:     'text-orange-400',
  medium:   'text-yellow-400',
  low:      'text-green-400',
};
const RISK_BG = {
  critical: 'bg-red-500/10 border-red-500/20',
  high:     'bg-orange-500/10 border-orange-500/20',
  medium:   'bg-yellow-500/10 border-yellow-500/20',
  low:      'bg-green-500/10 border-green-500/20',
};

function SurfaceMap({ targets, isAr }) {
  const scanned = targets.filter(t => t.lastScore !== null && t.lastScanData);

  if (scanned.length === 0) {
    return (
      <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-12 text-center">
        <div className="text-4xl mb-3 opacity-30">🗺️</div>
        <p className="text-slate-400 font-medium mb-1">
          {isAr ? 'لا بيانات بعد' : 'No surface data yet'}
        </p>
        <p className="text-slate-600 text-sm">
          {isAr
            ? 'افحص هدفاً في Monitor لتظهر خريطة السطح'
            : 'Scan a target in Monitor to populate the surface map'}
        </p>
      </div>
    );
  }

  // Aggregate ports
  const portMap = {};
  scanned.forEach(tgt => {
    (tgt.lastScanData?.openPorts || []).forEach(p => {
      if (!portMap[p.port]) portMap[p.port] = { ...p, targets: [] };
      portMap[p.port].targets.push(tgt.target);
    });
  });
  const allPorts = Object.values(portMap).sort((a, b) => riskOrder(a.risk) - riskOrder(b.risk));

  // Aggregate hostnames
  const allHostnames = [];
  scanned.forEach(tgt => {
    (tgt.lastHostnames || []).forEach(h => {
      allHostnames.push({ hostname: h, parent: tgt.target, ip: tgt.lastScanData?.ip });
    });
  });

  // SSL
  const allSSL = [];
  scanned.forEach(tgt => {
    (tgt.lastScanData?.sslCerts || []).forEach(cert => {
      allSSL.push({ ...cert, target: tgt.target });
    });
  });

  // DNS
  const dnsTargets = scanned.filter(t => t.lastScanData?.dns);

  const criticalPorts = allPorts.filter(p => p.risk === 'critical').length;
  const highPorts     = allPorts.filter(p => p.risk === 'high').length;
  const sslIssues     = allSSL.filter(c => c.expired || c.expiringSoon).length;

  return (
    <div className="space-y-4 animate-fade-in-up">

      {/* Summary stats */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
        {[
          { label: isAr ? 'أهداف مفحوصة' : 'Scanned Hosts',   value: scanned.length,  color: 'text-cyan-400'   },
          { label: isAr ? 'نطاقات فرعية'  : 'Subdomains',      value: allHostnames.length, color: 'text-purple-400' },
          { label: isAr ? 'منافذ حرجة'    : 'Critical Ports',  value: criticalPorts,   color: 'text-red-400'    },
          { label: isAr ? 'مشاكل SSL'     : 'SSL Issues',       value: sslIssues,       color: sslIssues > 0 ? 'text-yellow-400' : 'text-green-400' },
        ].map((s, i) => (
          <div key={i} className="rounded-xl border border-white/5 bg-white/[0.02] p-3 text-center">
            <div className="text-xs text-slate-500 mb-1">{s.label}</div>
            <div className={`text-xl font-bold ${s.color}`}>{s.value}</div>
          </div>
        ))}
      </div>

      {/* Exposed ports */}
      {allPorts.length > 0 && (
        <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-4">
          <div className="text-xs text-slate-500 uppercase tracking-widest mb-3">
            {isAr ? 'المنافذ المكشوفة' : 'Exposed Ports'} ({allPorts.length})
          </div>
          <div className="space-y-1.5">
            {allPorts.slice(0, 20).map((p, i) => (
              <div key={i} className={`flex items-center gap-3 px-3 py-2 rounded-lg border ${RISK_BG[p.risk] || 'bg-white/[0.02] border-white/5'}`}>
                <span className={`font-mono text-sm font-bold w-12 shrink-0 ${RISK_COLOR[p.risk] || 'text-slate-400'}`}>{p.port}</span>
                <span className="text-xs text-slate-300 flex-1 truncate">{p.label}</span>
                <div className="flex items-center gap-1.5 shrink-0">
                  {p.targets.map((tgt, j) => (
                    <span key={j} className="text-[9px] px-1.5 py-0.5 rounded bg-white/10 text-slate-400 font-mono truncate max-w-[80px]">{tgt}</span>
                  ))}
                  <span className={`text-[10px] font-semibold ${RISK_COLOR[p.risk] || 'text-slate-400'}`}>{p.risk?.toUpperCase()}</span>
                </div>
              </div>
            ))}
            {allPorts.length > 20 && (
              <p className="text-xs text-slate-600 text-center pt-1">+{allPorts.length - 20} {isAr ? 'منفذ إضافي' : 'more ports'}</p>
            )}
          </div>
        </div>
      )}

      {/* Subdomains */}
      {allHostnames.length > 0 && (
        <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-4">
          <div className="text-xs text-slate-500 uppercase tracking-widest mb-3">
            {isAr ? 'النطاقات الفرعية المكتشفة' : 'Discovered Subdomains & Hostnames'} ({allHostnames.length})
          </div>
          <div className="space-y-1">
            {allHostnames.map((h, i) => (
              <div key={i} className="flex items-center gap-3 px-3 py-2 rounded-lg bg-white/[0.02] border border-white/5 text-xs">
                <span className="w-2 h-2 rounded-full bg-purple-400 shrink-0" />
                <span className="font-mono text-slate-200 flex-1">{h.hostname}</span>
                <span className="text-slate-500">{isAr ? 'من' : 'via'}</span>
                <span className="font-mono text-cyan-500/70 text-[10px]">{h.parent}</span>
                {h.ip && <span className="font-mono text-slate-600 text-[10px]">{h.ip}</span>}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* DNS */}
      {dnsTargets.length > 0 && (
        <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-4">
          <div className="text-xs text-slate-500 uppercase tracking-widest mb-3">
            {isAr ? 'سجلات DNS' : 'DNS Records'}
          </div>
          {dnsTargets.map((tgt, i) => {
            const dns = tgt.lastScanData?.dns;
            if (!dns) return null;
            const records = [
              { type: 'A',     values: dns.A     || [] },
              { type: 'AAAA',  values: dns.AAAA  || [] },
              { type: 'MX',    values: dns.MX    || [] },
              { type: 'NS',    values: dns.NS    || [] },
              { type: 'CNAME', values: dns.CNAME || [] },
              { type: 'TXT',   values: dns.TXT   || [] },
            ].filter(r => r.values.length > 0);
            if (records.length === 0) return null;
            return (
              <div key={i} className={i > 0 ? 'mt-4 pt-4 border-t border-white/5' : ''}>
                <div className="text-xs font-semibold text-slate-300 mb-2 font-mono">{tgt.target}</div>
                <div className="space-y-1">
                  {records.map((r, j) => (
                    <div key={j} className="grid grid-cols-[48px_1fr] gap-2 text-xs">
                      <span className={`font-mono font-bold px-1.5 py-0.5 rounded text-[10px] text-center ${
                        r.type === 'NS'  ? 'bg-purple-500/10 text-purple-400' :
                        r.type === 'MX'  ? 'bg-blue-500/10 text-blue-400' :
                        r.type === 'A'   ? 'bg-cyan-500/10 text-cyan-400' :
                        r.type === 'TXT' ? 'bg-yellow-500/10 text-yellow-400' :
                        'bg-white/5 text-slate-400'
                      }`}>{r.type}</span>
                      <div className="space-y-0.5">
                        {r.values.slice(0, 3).map((v, k) => (
                          <div key={k} className="font-mono text-slate-300 truncate">{v}</div>
                        ))}
                        {r.values.length > 3 && <div className="text-slate-600">+{r.values.length - 3} more</div>}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* SSL certs */}
      {allSSL.length > 0 && (
        <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-4">
          <div className="text-xs text-slate-500 uppercase tracking-widest mb-3">
            {isAr ? 'شهادات SSL' : 'SSL Certificates'} ({allSSL.length})
          </div>
          <div className="space-y-1.5">
            {allSSL.map((cert, i) => {
              const status = cert.expired ? 'expired' : cert.expiringSoon ? 'expiring' : 'ok';
              const color  = status === 'expired' ? 'text-red-400' : status === 'expiring' ? 'text-yellow-400' : 'text-green-400';
              const label  = status === 'expired'
                ? (isAr ? 'منتهية' : 'Expired')
                : status === 'expiring'
                  ? (isAr ? 'تنتهي قريباً' : 'Expiring')
                  : (isAr ? 'سارية' : 'Valid');
              return (
                <div key={i} className="flex items-center gap-3 px-3 py-2 rounded-lg bg-white/[0.02] border border-white/5 text-xs">
                  <span className={`text-sm shrink-0 ${color}`}>{status === 'ok' ? '✓' : '⚠'}</span>
                  <span className="font-mono text-slate-300 flex-1 truncate">{cert.target}:{cert.port}</span>
                  {cert.subject && <span className="text-slate-500 truncate hidden sm:block">{cert.subject}</span>}
                  <span className={`font-semibold shrink-0 ${color}`}>{label}</span>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Warning banner */}
      {(criticalPorts > 0 || highPorts > 0) && (
        <div className="rounded-2xl border border-red-500/20 bg-red-500/[0.03] p-4">
          <div className="flex items-start gap-3">
            <span className="text-xl shrink-0">⚠️</span>
            <div>
              <div className="text-sm font-semibold text-red-400 mb-1">
                {isAr ? 'تحذير: منافذ عالية الخطورة مكشوفة' : 'Warning: High-Risk Ports Exposed'}
              </div>
              <p className="text-xs text-red-400/70 leading-relaxed">
                {isAr
                  ? `${criticalPorts} منفذ حرج و${highPorts} منفذ عالي الخطورة مكشوف. يُنصح بإغلاق المنافذ غير الضرورية وتقييد الوصول بـ firewall.`
                  : `${criticalPorts} critical and ${highPorts} high-risk ports exposed. Restrict unnecessary ports and enforce firewall rules.`}
              </p>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

// ── Public wrapper — loads targets from storage ───────────────────────────────

export default function SurfaceMapPanel({ isAr, uid }) {
  const [targets, setTargets] = useState([]);

  useEffect(() => {
    if (!uid) return;
    getMonitorTargets(uid).then(setTargets).catch(() => {});
  }, [uid]);

  return (
    <div className="max-w-5xl mx-auto px-4 py-8">
      <div className="mb-6">
        <h2 className="text-base font-semibold text-slate-200 mb-1">
          {isAr ? 'خريطة سطح الهجوم' : 'Attack Surface Map'}
        </h2>
        <p className="text-xs text-slate-500">
          {isAr
            ? 'بيانات مجمّعة من جميع الأهداف المراقبة'
            : 'Aggregated data across all monitored targets'}
        </p>
      </div>
      <SurfaceMap targets={targets}isAr={isAr} />
    </div>
  );
}
