import { useState, useEffect, useCallback } from 'react';
import {
  getMonitorTargets, addMonitorTarget, removeMonitorTarget, updateMonitorTarget,
  getMonitorHistory, addHistoryEvent, clearMonitorHistory,
  detectChanges, calcStatus, statusMeta,
} from '../lib/monitoringStore';
import { calculateSecurityScore, scoreGrade } from '../lib/scoring';
import { PORT_INFO, riskOrder } from '../lib/portInfo';
import ProtectionTool from './ProtectionTool';
import AssetManager from './AssetManager';
import VulnScanner from './VulnScanner';
import MDRDashboard from './MDRDashboard';

// ── Helpers ───────────────────────────────────────────────────────────────────

function isIPv4(s) { return /^(\d{1,3}\.){3}\d{1,3}$/.test(s?.trim()); }

async function quickScan(target) {
  const t = target.trim();
  let ip = t;

  // Resolve domain → IP
  if (!isIPv4(t)) {
    const r = await fetch(`/api/shodan?action=resolve&target=${encodeURIComponent(t)}`);
    const d = await r.json();
    if (!r.ok || d.error) throw new Error(d.error || 'DNS resolve failed');
    ip = d[t];
    if (!ip) throw new Error('Could not resolve domain to IP');
  }

  // Parallel: Shodan + Geo + OTX + DNS
  const [shodanRes, geoRes, otxRes, dnsRes] = await Promise.allSettled([
    fetch(`/api/shodan?action=host&target=${encodeURIComponent(ip)}`).then(r => r.json().then(d => ({ ok: r.ok, d }))),
    fetch(`/api/geo?ip=${encodeURIComponent(ip)}`).then(r => r.ok ? r.json() : null).catch(() => null),
    fetch(`/api/otx?target=${encodeURIComponent(isIPv4(t) ? ip : t)}`).then(r => r.ok ? r.json() : null).catch(() => null),
    !isIPv4(t)
      ? fetch(`/api/dns?domain=${encodeURIComponent(t)}`).then(r => r.ok ? r.json() : null).catch(() => null)
      : Promise.resolve(null),
  ]);

  const shodan = shodanRes.status === 'fulfilled' && shodanRes.value.ok ? shodanRes.value.d : null;
  const geo    = geoRes.status === 'fulfilled' ? geoRes.value : null;
  const otx    = otxRes.status === 'fulfilled' ? otxRes.value : null;
  const dns    = dnsRes.status === 'fulfilled' ? dnsRes.value : null;

  const ports    = shodan?.ports    || [];
  const vulns    = shodan?.vulns    || {};
  const services = shodan?.services || [];
  const sslIssues= shodan?.sslIssues|| [];
  const sslCerts = shodan?.sslCerts || [];
  // Hostnames/subdomains linked to this IP (from Shodan)
  const hostnames = (shodan?.hostnames || []).filter(h => h !== t);

  const score = calculateSecurityScore({ ports, vulns, sslIssues });
  const grade = scoreGrade(score);
  const openPorts = ports.map(p => {
    const info = PORT_INFO[p];
    const svc  = services.find(s => s.port === p);
    return { port: p, label: `${p} (${svc?.product || info?.name || 'Unknown'})`, risk: info?.risk || 'medium' };
  }).sort((a, b) => riskOrder(a.risk) - riskOrder(b.risk));

  return {
    ip, target: t,
    score, grade, ports, openPorts, vulns, services, sslCerts, sslIssues,
    org:      shodan?.org     || geo?.org     || '—',
    country:  shodan?.country || geo?.country || '—',
    isp:      shodan?.isp     || '—',
    asn:      shodan?.asn     || '—',
    os:       shodan?.os      || null,
    last_update: shodan?.last_update || null,
    geo, otx,
    dns,          // { A, AAAA, MX, NS, CNAME, TXT }
    hostnames,    // array of discovered hostnames
    scannedAt: new Date().toISOString(),
    noShodanData: !shodan,
  };
}

// ── Risk colour helpers ────────────────────────────────────────────────────────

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
const SEV_DOT = {
  critical: 'bg-red-400',
  high:     'bg-orange-400',
  medium:   'bg-yellow-400',
  info:     'bg-cyan-400',
};
const SEV_COLOR = {
  critical: 'text-red-400',
  high:     'text-orange-400',
  medium:   'text-yellow-400',
  info:     'text-cyan-400',
};

// ── Sub-components ────────────────────────────────────────────────────────────

function TargetCard({ target: tgt, isAr, onRescan, onRemove, onViewDetail }) {
  const meta       = statusMeta(tgt.status, isAr);
  const score      = tgt.lastScore;
  const scoreColor = score >= 75 ? '#22c55e' : score >= 55 ? '#eab308' : '#f97316';
  const lastScanTime = tgt.lastScanned
    ? new Date(tgt.lastScanned).toLocaleString(isAr ? 'ar-KW' : 'en-GB', { dateStyle: 'short', timeStyle: 'short' })
    : null;

  const hostnameCount = (tgt.lastHostnames || []).length;
  const sslIssues     = (tgt.lastScanData?.sslCerts || []).filter(c => c.expired || c.expiringSoon).length;

  return (
    <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-4 hover:bg-white/[0.03] transition-all">
      <div className="flex items-start gap-4">
        {/* Score ring */}
        <div className="shrink-0 w-14 h-14 relative flex items-center justify-center">
          {tgt.status === 'scanning' ? (
            <div className="w-10 h-10 border-2 border-cyan-500/30 border-t-cyan-500 rounded-full animate-spin" />
          ) : score !== null ? (
            <svg viewBox="0 0 56 56" className="w-14 h-14">
              <circle cx="28" cy="28" r="22" fill="none" stroke="#1e293b" strokeWidth="5"/>
              <circle cx="28" cy="28" r="22" fill="none" stroke={scoreColor} strokeWidth="5"
                strokeDasharray={`${(score / 100) * 138.2} 138.2`}
                strokeDashoffset="34.5" strokeLinecap="round"
                transform="rotate(-90 28 28)"/>
              <text x="28" y="32" textAnchor="middle" fontSize="11" fontWeight="700" fill={scoreColor}>{score}</text>
            </svg>
          ) : (
            <div className="w-10 h-10 rounded-full border-2 border-white/10 flex items-center justify-center text-slate-600 text-xs">—</div>
          )}
        </div>

        {/* Info */}
        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-2 flex-wrap mb-1">
            <span className="font-mono text-sm font-semibold text-white truncate">{tgt.target}</span>
            <span className={`text-[10px] px-2 py-0.5 rounded-full border font-semibold flex items-center gap-1 ${meta.bg} ${meta.color}`}>
              <span className={`w-1.5 h-1.5 rounded-full ${meta.dot}`} />
              {meta.label}
            </span>
          </div>

          {/* Attack surface chips */}
          <div className="flex flex-wrap gap-x-3 gap-y-0.5 text-xs text-slate-500 mb-2">
            {tgt.lastPorts?.length > 0 && (
              <span title={isAr ? 'منافذ مفتوحة' : 'Open ports'}>
                🔓 <span className="text-slate-300">{tgt.lastPorts.length}</span> {isAr ? 'منفذ' : 'ports'}
              </span>
            )}
            {tgt.lastCves?.length > 0 && (
              <span title="CVEs">
                ⚡ <span className="text-red-400">{tgt.lastCves.length}</span> CVEs
              </span>
            )}
            {hostnameCount > 0 && (
              <span title={isAr ? 'نطاقات فرعية' : 'Subdomains'}>
                🌐 <span className="text-cyan-400">{hostnameCount}</span> {isAr ? 'نطاق' : 'hosts'}
              </span>
            )}
            {sslIssues > 0 && (
              <span title={isAr ? 'مشاكل SSL' : 'SSL issues'}>
                🔒 <span className="text-yellow-400">{sslIssues}</span> SSL
              </span>
            )}
            {lastScanTime && (
              <span>{isAr ? 'آخر فحص:' : 'Scanned:'} <span className="text-slate-400">{lastScanTime}</span></span>
            )}
            {tgt.alertEnabled && tgt.alertEmail && (
              <span className="text-cyan-500/70">🔔 {isAr ? 'تنبيه فعّال' : 'Alerts on'}</span>
            )}
            {tgt.noShodanData && (
              <span className="text-yellow-500/70">⚠ {isAr ? 'بيانات جزئية' : 'Partial data'}</span>
            )}
          </div>

          {/* Actions */}
          <div className="flex gap-2 flex-wrap">
            <button onClick={() => onRescan(tgt)}
              disabled={tgt.status === 'scanning'}
              className="px-3 py-1 rounded-lg bg-cyan-500/10 border border-cyan-500/20 text-cyan-400 text-xs font-medium hover:bg-cyan-500/20 transition-all disabled:opacity-40">
              {tgt.status === 'scanning' ? (isAr ? 'يفحص...' : 'Scanning…') : (isAr ? '↻ إعادة فحص' : '↻ Re-scan')}
            </button>
            {tgt.lastScore !== null && (
              <button onClick={() => onViewDetail(tgt)}
                className="px-3 py-1 rounded-lg bg-white/5 border border-white/10 text-slate-300 text-xs hover:text-white hover:bg-white/10 transition-all">
                {isAr ? 'التفاصيل' : 'Details'}
              </button>
            )}
            <button onClick={() => onRemove(tgt.id)}
              className="px-3 py-1 rounded-lg text-slate-600 text-xs hover:text-red-400 transition-all">
              {isAr ? 'حذف' : 'Remove'}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

// ── Attack Surface Map (aggregated across all targets) ────────────────────────

function SurfaceMap({ targets, isAr }) {
  // Aggregate data across all scanned targets
  const scanned = targets.filter(t => t.lastScore !== null && t.lastScanData);

  if (scanned.length === 0) {
    return (
      <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-12 text-center">
        <div className="text-4xl mb-3 opacity-30">🗺️</div>
        <p className="text-slate-400 font-medium mb-1">{isAr ? 'لا بيانات بعد' : 'No surface data yet'}</p>
        <p className="text-slate-600 text-sm">{isAr ? 'افحص هدفاً لتظهر خريطة السطح' : 'Scan a target to populate the surface map'}</p>
      </div>
    );
  }

  // Aggregate ports across all targets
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

  // SSL status across all targets
  const allSSL = [];
  scanned.forEach(tgt => {
    (tgt.lastScanData?.sslCerts || []).forEach(cert => {
      allSSL.push({ ...cert, target: tgt.target });
    });
  });

  // DNS across all targets
  const dnsTargets = scanned.filter(t => t.lastScanData?.dns);

  // Summary stats
  const totalHostnames  = allHostnames.length;
  const criticalPorts   = allPorts.filter(p => p.risk === 'critical').length;
  const highPorts       = allPorts.filter(p => p.risk === 'high').length;
  const sslIssues       = allSSL.filter(c => c.expired || c.expiringSoon).length;

  return (
    <div className="space-y-4 animate-fade-in-up">

      {/* Surface summary stats */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
        {[
          { label: isAr ? 'أهداف مفحوصة' : 'Scanned Hosts',     value: scanned.length,    color: 'text-cyan-400'   },
          { label: isAr ? 'نطاقات فرعية' : 'Subdomains Found',   value: totalHostnames,    color: 'text-purple-400' },
          { label: isAr ? 'منافذ حرجة'   : 'Critical Ports',     value: criticalPorts,     color: 'text-red-400'    },
          { label: isAr ? 'مشاكل SSL'    : 'SSL Issues',          value: sslIssues,         color: sslIssues > 0 ? 'text-yellow-400' : 'text-green-400' },
        ].map((s, i) => (
          <div key={i} className="rounded-xl border border-white/5 bg-white/[0.02] p-3 text-center">
            <div className="text-xs text-slate-500 mb-1">{s.label}</div>
            <div className={`text-xl font-bold ${s.color}`}>{s.value}</div>
          </div>
        ))}
      </div>

      {/* Exposed Ports — Risk Heatmap */}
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

      {/* Discovered Hostnames / Subdomains */}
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

      {/* DNS Records */}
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
              <div key={i} className={`${i > 0 ? 'mt-4 pt-4 border-t border-white/5' : ''}`}>
                <div className="text-xs font-semibold text-slate-300 mb-2 font-mono">{tgt.target}</div>
                <div className="space-y-1">
                  {records.map((r, j) => (
                    <div key={j} className="grid grid-cols-[48px_1fr] gap-2 text-xs">
                      <span className={`font-mono font-bold px-1.5 py-0.5 rounded text-[10px] text-center ${
                        r.type === 'NS' ? 'bg-purple-500/10 text-purple-400' :
                        r.type === 'MX' ? 'bg-blue-500/10 text-blue-400' :
                        r.type === 'A'  ? 'bg-cyan-500/10 text-cyan-400' :
                        r.type === 'TXT'? 'bg-yellow-500/10 text-yellow-400' :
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

      {/* SSL Certificates across all targets */}
      {allSSL.length > 0 && (
        <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-4">
          <div className="text-xs text-slate-500 uppercase tracking-widest mb-3">
            {isAr ? 'شهادات SSL' : 'SSL Certificates'} ({allSSL.length})
          </div>
          <div className="space-y-1.5">
            {allSSL.map((cert, i) => {
              const status = cert.expired ? 'expired' : cert.expiringSoon ? 'expiring' : 'ok';
              const statusColor = status === 'expired' ? 'text-red-400' : status === 'expiring' ? 'text-yellow-400' : 'text-green-400';
              const statusLabel = status === 'expired'
                ? (isAr ? 'منتهية' : 'Expired')
                : status === 'expiring'
                  ? (isAr ? 'تنتهي قريباً' : 'Expiring')
                  : (isAr ? 'سارية' : 'Valid');
              return (
                <div key={i} className="flex items-center gap-3 px-3 py-2 rounded-lg bg-white/[0.02] border border-white/5 text-xs">
                  <span className={`text-sm shrink-0 ${statusColor}`}>{status === 'ok' ? '✓' : '⚠'}</span>
                  <span className="font-mono text-slate-300 flex-1 truncate">{cert.target}:{cert.port}</span>
                  {cert.subject && <span className="text-slate-500 truncate hidden sm:block">{cert.subject}</span>}
                  <span className={`font-semibold shrink-0 ${statusColor}`}>{statusLabel}</span>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Critical port warnings */}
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
                  : `${criticalPorts} critical and ${highPorts} high-risk ports exposed across monitored targets. Restrict unnecessary ports and enforce firewall rules.`}
              </p>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

// ── History Feed ──────────────────────────────────────────────────────────────

function HistoryFeed({ events, isAr, onClear }) {
  if (events.length === 0) return (
    <div className="text-center py-8 text-slate-600 text-sm">
      {isAr ? 'لا سجل بعد — ابدأ بمراقبة هدف' : 'No history yet — start monitoring a target'}
    </div>
  );

  return (
    <div className="space-y-1">
      <div className="flex items-center justify-between mb-2">
        <span className="text-xs text-slate-500">{events.length} {isAr ? 'حدث' : 'events'}</span>
        <button onClick={onClear} className="text-xs text-slate-600 hover:text-red-400 transition-colors">
          {isAr ? 'مسح' : 'Clear'}
        </button>
      </div>
      {events.slice(0, 50).map(ev => (
        <div key={ev.id} className="flex items-start gap-3 py-2 border-b border-white/5 last:border-0">
          <span className={`w-2 h-2 rounded-full mt-1.5 shrink-0 ${SEV_DOT[ev.severity] || 'bg-slate-500'}`} />
          <div className="flex-1 min-w-0">
            <div className={`text-xs font-medium ${SEV_COLOR[ev.severity] || 'text-slate-400'}`}>{ev.title}</div>
            {ev.detail && <div className="text-[10px] text-slate-600 mt-0.5 leading-relaxed">{ev.detail}</div>}
            <div className="text-[10px] text-slate-600 mt-0.5">{ev.target} · {new Date(ev.timestamp).toLocaleString(isAr ? 'ar-KW' : 'en-GB', { dateStyle: 'short', timeStyle: 'short' })}</div>
          </div>
        </div>
      ))}
    </div>
  );
}

// ── Detail View Components ────────────────────────────────────────────────────

function DNSPanel({ dns, hostnames, isAr }) {
  if (!dns && (!hostnames || hostnames.length === 0)) {
    return (
      <div className="text-center py-8 text-slate-600 text-sm">
        {isAr ? 'لا سجلات DNS — متاح للنطاقات فقط (ليس IPs)' : 'No DNS data — available for domains only (not raw IPs)'}
      </div>
    );
  }

  const records = dns ? [
    { type: 'A',     values: dns.A     || [], desc: isAr ? 'عناوين IPv4'       : 'IPv4 Addresses',  color: 'bg-cyan-500/10 text-cyan-400'   },
    { type: 'AAAA',  values: dns.AAAA  || [], desc: isAr ? 'عناوين IPv6'       : 'IPv6 Addresses',  color: 'bg-blue-500/10 text-blue-400'   },
    { type: 'MX',    values: dns.MX    || [], desc: isAr ? 'خوادم البريد'      : 'Mail Servers',    color: 'bg-indigo-500/10 text-indigo-400'},
    { type: 'NS',    values: dns.NS    || [], desc: isAr ? 'خوادم الأسماء'     : 'Name Servers',    color: 'bg-purple-500/10 text-purple-400'},
    { type: 'CNAME', values: dns.CNAME || [], desc: isAr ? 'اسم مستعار'        : 'Canonical Name',  color: 'bg-pink-500/10 text-pink-400'   },
    { type: 'TXT',   values: dns.TXT   || [], desc: isAr ? 'سجلات نصية (SPF…)' : 'Text (SPF, DKIM)',color: 'bg-yellow-500/10 text-yellow-400'},
  ].filter(r => r.values.length > 0) : [];

  return (
    <div className="space-y-4">
      {/* DNS Records */}
      {records.length > 0 && (
        <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-4">
          <div className="text-xs text-slate-500 uppercase tracking-widest mb-3">
            {isAr ? 'سجلات DNS' : 'DNS Records'}
          </div>
          <div className="space-y-3">
            {records.map((r, i) => (
              <div key={i}>
                <div className="flex items-center gap-2 mb-1.5">
                  <span className={`text-[10px] font-mono font-bold px-2 py-0.5 rounded ${r.color}`}>{r.type}</span>
                  <span className="text-[10px] text-slate-500">{r.desc}</span>
                </div>
                <div className="space-y-1 pl-4">
                  {r.values.map((v, j) => (
                    <div key={j} className="font-mono text-xs text-slate-300 break-all">{v}</div>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Subdomains / Hostnames */}
      {hostnames && hostnames.length > 0 && (
        <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-4">
          <div className="text-xs text-slate-500 uppercase tracking-widest mb-3">
            {isAr ? 'النطاقات الفرعية المكتشفة' : 'Discovered Subdomains'} ({hostnames.length})
          </div>
          <div className="flex flex-wrap gap-2">
            {hostnames.map((h, i) => (
              <span key={i} className="font-mono text-xs px-2.5 py-1 rounded-lg bg-purple-500/10 border border-purple-500/20 text-purple-300">
                {h}
              </span>
            ))}
          </div>
          <p className="text-[10px] text-slate-600 mt-3">
            {isAr ? 'مصدر: Shodan — نطاقات مرتبطة بهذا الـ IP' : 'Source: Shodan — hostnames linked to this IP'}
          </p>
        </div>
      )}
    </div>
  );
}

function ServicesPanel({ services, openPorts, isAr }) {
  if (!services || services.length === 0) {
    return (
      <div className="text-center py-8 text-slate-600 text-sm">
        {isAr ? 'لا معلومات عن الخدمات' : 'No service data available'}
      </div>
    );
  }

  return (
    <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-4">
      <div className="text-xs text-slate-500 uppercase tracking-widest mb-3">
        {isAr ? 'الخدمات والبرامج المكشوفة' : 'Exposed Services & Fingerprints'} ({services.length})
      </div>
      <div className="space-y-1.5">
        {services.map((svc, i) => {
          const portInfo = openPorts?.find(p => p.port === svc.port);
          const risk     = portInfo?.risk || 'medium';
          return (
            <div key={i} className={`flex items-center gap-3 px-3 py-2.5 rounded-xl border ${RISK_BG[risk] || 'bg-white/[0.02] border-white/5'}`}>
              <span className={`font-mono text-sm font-bold w-12 shrink-0 ${RISK_COLOR[risk] || 'text-slate-400'}`}>{svc.port}</span>
              <div className="flex-1 min-w-0">
                <div className="text-xs font-medium text-slate-200 truncate">
                  {svc.product || '—'} {svc.version && <span className="text-slate-400">{svc.version}</span>}
                </div>
                {svc.banner && (
                  <div className="text-[10px] text-slate-600 font-mono truncate mt-0.5">{svc.banner?.slice(0, 80)}</div>
                )}
              </div>
              <span className={`text-[10px] font-semibold shrink-0 ${RISK_COLOR[risk]}`}>{risk?.toUpperCase()}</span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

// ── Main Dashboard ────────────────────────────────────────────────────────────

export default function MonitoringDashboard({ lang, isAr, uid, onAutoIncident, mdrEnabled = true, onMdrToggle }) {
  const [targets,      setTargets]      = useState([]);
  const [history,      setHistory]      = useState([]);
  const [addInput,     setAddInput]     = useState('');
  const [alertEmail,   setAlertEmail]   = useState('');
  const [addError,     setAddError]     = useState('');
  const [detailTarget, setDetailTarget] = useState(null);
  const [detailTab,    setDetailTab]    = useState('overview'); // 'overview' | 'ports' | 'dns' | 'ssl'
  const [tab,          setTab]          = useState('targets');  // 'targets' | 'assets' | 'surface' | 'history'
  const [globalStatus, setGlobalStatus] = useState(null);

  // ── Digest Settings ─────────────────────────────────────────────────────────
  const [digestEmail,  setDigestEmail]  = useState('');
  const [digestFreq,   setDigestFreq]   = useState('weekly'); // 'daily' | 'weekly'
  const [digestState,  setDigestState]  = useState('idle');   // 'idle' | 'sending' | 'sent' | 'error'
  const [digestError,  setDigestError]  = useState('');
  const [digestOpen,   setDigestOpen]   = useState(false);

  const T = {
    en: {
      title: '24/7 Monitoring', sub: 'Continuous attack surface monitoring with instant alerts.',
      addPlaceholder: 'Domain or IP (e.g. company.com or 203.0.113.10)',
      emailPlaceholder: 'Alert email (optional)',
      addBtn: 'Monitor', noTargets: 'No targets monitored yet.',
      noTargetsSub: 'Add a domain or IP above to start monitoring.',
      scanAll: 'Scan All', targets: 'Targets', assets: 'Assets', surface: 'Surface Map', history: 'Change Log', vulnscan: 'Vuln Scanner', mdr: 'MDR',
      overallStatus: 'Overall Status', monitored: 'Monitored', alerts: 'Alerts Active',
      protection: 'Protection Plan', backToTargets: '← Back',
      autoScanNote: 'Targets older than 6 hours are auto-scanned when you open this page.',
      detailFor: 'Details —',
      digestTitle: 'Digest Settings', digestSub: 'Receive periodic security summaries by email.',
      digestEmail: 'Recipient email', digestFreqLabel: 'Frequency',
      digestDaily: 'Daily', digestWeekly: 'Weekly',
      digestSend: 'Send Digest Now', digestSending: 'Sending…', digestSent: '✓ Digest sent!',
      digestError: 'Send failed', digestEmailRequired: 'Enter a recipient email.',
    },
    ar: {
      title: 'مراقبة ٢٤/٧', sub: 'مراقبة مستمرة لسطح الهجوم مع تنبيهات فورية.',
      addPlaceholder: 'نطاق أو IP (مثال: company.com)',
      emailPlaceholder: 'إيميل التنبيه (اختياري)',
      addBtn: 'مراقبة', noTargets: 'لا أهداف قيد المراقبة.',
      noTargetsSub: 'أضف نطاقاً أو IP أعلاه لبدء المراقبة.',
      scanAll: 'فحص الكل', targets: 'الأهداف', assets: 'الأصول', surface: 'خريطة السطح', history: 'سجل التغييرات', vulnscan: 'فحص الثغرات', mdr: 'كشف واستجابة',
      overallStatus: 'الحالة الإجمالية', monitored: 'تحت المراقبة', alerts: 'تنبيهات فعّالة',
      protection: 'خطة الحماية', backToTargets: '→ رجوع',
      autoScanNote: 'الأهداف التي لم تُفحص منذ 6 ساعات تُفحص تلقائياً عند الفتح.',
      detailFor: 'تفاصيل —',
      digestTitle: 'إعدادات الملخص الدوري', digestSub: 'استلم ملخصات أمنية دورية على بريدك الإلكتروني.',
      digestEmail: 'البريد الإلكتروني', digestFreqLabel: 'التكرار',
      digestDaily: 'يومي', digestWeekly: 'أسبوعي',
      digestSend: 'أرسل الملخص الآن', digestSending: 'يُرسل…', digestSent: '✓ تم الإرسال!',
      digestError: 'فشل الإرسال', digestEmailRequired: 'أدخل بريداً إلكترونياً.',
    },
  }[lang];

  // Load from Firestore
  useEffect(() => {
    if (!uid) return;
    Promise.all([getMonitorTargets(uid), getMonitorHistory(uid)])
      .then(([t, h]) => { setTargets(t); setHistory(h); })
      .catch(() => {});
  }, [uid]);

  // Auto-scan stale targets (6+ hours)
  useEffect(() => {
    if (targets.length === 0) return;
    const SIX_HOURS = 6 * 60 * 60 * 1000;
    targets.forEach(tgt => {
      if (tgt.status === 'scanning') return;
      const lastScan = tgt.lastScanned ? new Date(tgt.lastScanned).getTime() : 0;
      if (Date.now() - lastScan > SIX_HOURS) setTimeout(() => runScan(tgt), 500);
    });
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Calculate global status
  useEffect(() => {
    if (targets.length === 0) { setGlobalStatus(null); return; }
    const scores = targets.filter(t => t.lastScore !== null).map(t => t.lastScore);
    if (scores.length === 0) { setGlobalStatus(null); return; }
    const avg = Math.round(scores.reduce((a, b) => a + b, 0) / scores.length);
    setGlobalStatus(calcStatus(avg));
  }, [targets]);

  const runScan = useCallback(async (tgt) => {
    setTargets(prev => prev.map(t => t.id === tgt.id ? { ...t, status: 'scanning' } : t));
    if (uid) await updateMonitorTarget(uid, tgt.id, { status: 'scanning' }).catch(() => {});

    try {
      const scan = await quickScan(tgt.target);
      const changes = detectChanges(tgt, scan, isAr);

      // Enhanced snapshot includes DNS, hostnames, services
      const snapshot = {
        ports:     scan.ports,
        vulns:     scan.vulns,
        score:     scan.score,
        sslCerts:  scan.sslCerts,
        scannedAt: scan.scannedAt,
        hostnames: scan.hostnames || [],
        dns:       scan.dns       || null,
        services:  scan.services  || [],
      };

      const newStatus = calcStatus(scan.score);
      const patch = {
        status:        newStatus,
        lastScanned:   scan.scannedAt,
        lastScore:     scan.score,
        lastPorts:     scan.ports,
        lastCves:      Object.keys(scan.vulns),
        lastSnapshot:  snapshot,
        lastScanData:  scan,
        lastHostnames: scan.hostnames || [],
        lastDns:       scan.dns       || null,
        noShodanData:  scan.noShodanData,
      };

      setTargets(prev => prev.map(t => t.id === tgt.id ? { ...t, ...patch } : t));
      if (uid) await updateMonitorTarget(uid, tgt.id, patch).catch(() => {});

      // Log change events
      if (changes.length > 0) {
        const newEvents = await Promise.all(
          changes.map(c => uid
            ? addHistoryEvent(uid, { targetId: tgt.id, target: tgt.target, ...c })
            : Promise.resolve({ id: Date.now().toString() + Math.random().toString(36).slice(2), targetId: tgt.id, target: tgt.target, ...c, timestamp: new Date().toISOString() })
          )
        );
        setHistory(prev => [...newEvents, ...prev]);

        // Alert email
        if (tgt.alertEnabled && tgt.alertEmail) {
          fetch('/api/alert', {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({
              target: tgt.target, changes,
              currentScore: scan.score, previousScore: tgt.lastScore,
              alertEmail: tgt.alertEmail, lang,
            }),
          }).catch(e => console.warn('[alert email]', e));
        }

        // Auto-create incident for critical security changes
        if (onAutoIncident) {
          const criticalChanges = changes.filter(c =>
            c.severity === 'critical' &&
            ['new_cve', 'ssl_expired', 'dns_ns_change'].includes(c.type)
          );
          if (criticalChanges.length > 0) {
            onAutoIncident({
              title:       isAr
                ? `تنبيه حرج: ${tgt.target}`
                : `Critical Alert: ${tgt.target}`,
              description: criticalChanges.map(c => c.title).join(' | '),
              severity:    'critical',
              type:        criticalChanges.some(c => c.type === 'dns_ns_change') ? 'intrusion'
                         : criticalChanges.some(c => c.type === 'new_cve')      ? 'vulnerability'
                         : 'other',
              source:      'auto_monitor',
              linkedAssets: [tgt.target],
              linkedIOCs:   [],
            });
          }
        }
      } else {
        const ev = uid
          ? await addHistoryEvent(uid, {
              targetId: tgt.id, target: tgt.target,
              type: 'scan_ok', severity: 'info',
              title: isAr ? `فحص مكتمل — الدرجة ${scan.score}/100` : `Scan complete — Score ${scan.score}/100`,
              detail: `${scan.ports.length} ${isAr ? 'منافذ' : 'ports'}, ${Object.keys(scan.vulns).length} CVEs, ${scan.hostnames?.length || 0} ${isAr ? 'نطاقات' : 'hostnames'}`,
            }).catch(() => null)
          : null;
        if (ev) setHistory(prev => [ev, ...prev]);
      }

    } catch (err) {
      setTargets(prev => prev.map(t => t.id === tgt.id ? { ...t, status: 'error' } : t));
      if (uid) {
        await updateMonitorTarget(uid, tgt.id, { status: 'error' }).catch(() => {});
        const ev = await addHistoryEvent(uid, {
          targetId: tgt.id, target: tgt.target,
          type: 'scan_error', severity: 'info',
          title: isAr ? `خطأ في الفحص: ${err.message}` : `Scan error: ${err.message}`,
          detail: '',
        }).catch(() => null);
        if (ev) setHistory(prev => [ev, ...prev]);
      }
    }
  }, [isAr, lang, uid, onAutoIncident]);

  // Called from AssetManager when user clicks "Start Monitoring" on an asset
  const startMonitoringTarget = async (value) => {
    const t = value?.trim();
    if (!t) return null;
    // Return existing target if already monitored
    const existing = targets.find(x => x.target === t);
    if (existing) return existing;
    const newTgt = uid
      ? await addMonitorTarget(uid, { target: t, alertEmail: '', alertEnabled: false })
      : { id: Date.now().toString(), target: t, addedAt: new Date().toISOString(), lastScanned: null, lastScore: null, lastPorts: [], lastCves: [], lastHostnames: [], lastDns: null, lastSnapshot: null, alertEmail: '', alertEnabled: false, status: 'pending' };
    setTargets(prev => [newTgt, ...prev]);
    setTimeout(() => runScan(newTgt), 200);
    return newTgt;
  };

  const handleAdd = async () => {
    const t = addInput.trim();
    if (!t) return;
    if (!/^[\w.-]+$/.test(t) && !isIPv4(t)) { setAddError(isAr ? 'هدف غير صالح' : 'Invalid target'); return; }
    if (targets.find(x => x.target === t)) { setAddError(isAr ? 'الهدف موجود بالفعل' : 'Target already monitored'); return; }
    const newTgt = uid
      ? await addMonitorTarget(uid, { target: t, alertEmail: alertEmail.trim(), alertEnabled: !!alertEmail.trim() })
      : {
          id: Date.now().toString(), target: t, addedAt: new Date().toISOString(),
          lastScanned: null, lastScore: null, lastPorts: [], lastCves: [],
          lastHostnames: [], lastDns: null, lastSnapshot: null,
          alertEmail: alertEmail.trim(), alertEnabled: !!alertEmail.trim(), status: 'pending',
        };
    setTargets(prev => [newTgt, ...prev]);
    setAddInput('');
    setAddError('');
    setTimeout(() => runScan(newTgt), 100);
  };

  const handleRemove = async (id) => {
    setTargets(prev => prev.filter(t => t.id !== id));
    if (uid) await removeMonitorTarget(uid, id).catch(() => {});
    if (detailTarget?.id === id) { setDetailTarget(null); setTab('targets'); }
  };

  const handleViewDetail = (tgt) => {
    setDetailTarget(tgt);
    setDetailTab('overview');
    setTab('detail');
  };

  const handleScanAll = () => {
    targets.filter(t => t.status !== 'scanning').forEach((tgt, i) => {
      setTimeout(() => runScan(tgt), i * 1500);
    });
  };

  const handleClearHistory = async () => {
    setHistory([]);
    if (uid) await clearMonitorHistory(uid).catch(() => {});
  };

  const alertsActive = targets.filter(t => t.alertEnabled && t.alertEmail).length;
  const gMeta        = globalStatus ? statusMeta(globalStatus, isAr) : null;

  // ── Send Digest ──────────────────────────────────────────────────────────────
  const sendDigest = async () => {
    if (!digestEmail.trim()) { setDigestError(T.digestEmailRequired); return; }
    setDigestState('sending');
    setDigestError('');
    try {
      const recentAlerts = targets.map(t => ({
        target:  t.target,
        changes: (t.recentChanges || []).slice(0, 5),
      })).filter(a => a.changes.length > 0);

      const r = await fetch('/api/digest', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          recipientEmail: digestEmail.trim(),
          period:         digestFreq,
          lang,
          incidents:      [],
          monitorAlerts:  recentAlerts,
          scanCount:      targets.filter(t => t.lastScanned).length,
          topThreats:     [],
        }),
      });
      const d = await r.json();
      if (!r.ok || d.error) throw new Error(d.error || 'Failed');
      setDigestState('sent');
      setTimeout(() => setDigestState('idle'), 4000);
    } catch (e) {
      setDigestError(e.message);
      setDigestState('error');
    }
  };

  // ── Detail View ──────────────────────────────────────────────────────────────
  if (tab === 'detail' && detailTarget) {
    const scan = detailTarget.lastScanData;
    const detailTabs = [
      { k: 'overview',  label: isAr ? 'نظرة عامة' : 'Overview'   },
      { k: 'ports',     label: isAr ? 'المنافذ'   : 'Ports & CVEs'},
      { k: 'dns',       label: isAr ? 'DNS & نطاقات' : 'DNS & Hosts'},
      { k: 'ssl',       label: 'SSL'                               },
    ];

    return (
      <div className="px-6 py-10 max-w-3xl mx-auto">
        <button onClick={() => { setTab('targets'); setDetailTarget(null); }}
          className="text-xs text-slate-500 hover:text-white mb-6 transition-colors flex items-center gap-1">
          {T.backToTargets}
        </button>

        <div className="flex items-center gap-3 mb-6">
          {(() => { const meta = statusMeta(detailTarget.status, isAr); return (
            <span className={`text-[10px] px-2.5 py-1 rounded-full border font-semibold flex items-center gap-1.5 ${meta.bg} ${meta.color}`}>
              <span className={`w-1.5 h-1.5 rounded-full ${meta.dot}`} />{meta.label}
            </span>
          ); })()}
          <h3 className="text-lg font-bold">
            {T.detailFor} <span className="text-cyan-400 font-mono">{detailTarget.target}</span>
          </h3>
        </div>

        {/* Detail sub-tabs */}
        <div className="flex gap-1.5 mb-6 flex-wrap">
          {detailTabs.map(({ k, label }) => (
            <button key={k} onClick={() => setDetailTab(k)}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-all ${
                detailTab === k
                  ? 'bg-cyan-500/20 text-cyan-400 border border-cyan-500/30'
                  : 'bg-white/5 border border-white/10 text-slate-400 hover:text-white'
              }`}>
              {label}
            </button>
          ))}
          <button onClick={() => runScan(detailTarget)}
            disabled={detailTarget.status === 'scanning'}
            className="ml-auto px-3 py-1.5 rounded-lg bg-cyan-500/10 border border-cyan-500/20 text-cyan-400 text-xs font-medium hover:bg-cyan-500/20 transition-all disabled:opacity-40">
            {detailTarget.status === 'scanning' ? (isAr ? 'يفحص...' : 'Scanning…') : (isAr ? '↻ إعادة فحص' : '↻ Re-scan')}
          </button>
        </div>

        {scan ? (
          <div className="space-y-4">

            {/* Overview tab */}
            {detailTab === 'overview' && (
              <div className="space-y-4 animate-fade-in-up">
                {/* Stats */}
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                  {[
                    { label: isAr ? 'الدرجة' : 'Score',      value: `${scan.score}/100`, color: scan.score >= 75 ? 'text-green-400' : scan.score >= 55 ? 'text-yellow-400' : 'text-red-400' },
                    { label: isAr ? 'المنافذ' : 'Ports',      value: scan.ports?.length || 0, color: 'text-slate-300' },
                    { label: 'CVEs',                            value: Object.keys(scan.vulns || {}).length, color: Object.keys(scan.vulns || {}).length > 0 ? 'text-red-400' : 'text-green-400' },
                    { label: isAr ? 'نطاقات' : 'Subdomains',  value: scan.hostnames?.length || 0, color: scan.hostnames?.length > 0 ? 'text-purple-400' : 'text-slate-500' },
                  ].map((s, i) => (
                    <div key={i} className="rounded-xl border border-white/5 bg-white/[0.02] p-3 text-center">
                      <div className="text-xs text-slate-500 mb-1">{s.label}</div>
                      <div className={`text-xl font-bold ${s.color}`}>{s.value}</div>
                    </div>
                  ))}
                </div>

                {/* Network info */}
                <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-4">
                  <div className="text-xs text-slate-500 uppercase tracking-widest mb-3">{isAr ? 'معلومات الشبكة' : 'Network Info'}</div>
                  <div className="grid grid-cols-2 gap-x-6 gap-y-2 text-xs">
                    {[
                      ['IP', scan.ip],
                      [isAr ? 'المنظمة' : 'Org', scan.org],
                      [isAr ? 'الدولة' : 'Country', scan.country],
                      ['ISP', scan.isp],
                      ['ASN', scan.asn],
                      [isAr ? 'نظام التشغيل' : 'OS', scan.os || '—'],
                    ].map(([label, val], i) => (
                      <div key={i} className="flex gap-2">
                        <span className="text-slate-500 shrink-0">{label}:</span>
                        <span className="text-slate-300 font-mono truncate">{val}</span>
                      </div>
                    ))}
                  </div>
                </div>

                {/* Protection Plan */}
                <div>
                  <div className="text-xs text-slate-500 uppercase tracking-widest mb-3">{T.protection}</div>
                  <ProtectionTool lang={lang} isAr={isAr} scanData={scan} />
                </div>
              </div>
            )}

            {/* Ports & CVEs tab */}
            {detailTab === 'ports' && (
              <div className="space-y-4 animate-fade-in-up">
                {/* Services fingerprint */}
                <ServicesPanel services={scan.services} openPorts={scan.openPorts} isAr={isAr} />

                {/* CVEs */}
                {Object.keys(scan.vulns || {}).length > 0 && (
                  <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-4">
                    <div className="text-xs text-slate-500 uppercase tracking-widest mb-3">
                      {isAr ? 'الثغرات الأمنية (CVEs)' : 'Vulnerabilities (CVEs)'}
                    </div>
                    <div className="space-y-2">
                      {Object.entries(scan.vulns).map(([cve, info]) => {
                        const cvss    = typeof info === 'object' ? (info.cvss || 0) : 0;
                        const summary = typeof info === 'object' ? (info.summary || '') : '';
                        const sev     = cvss >= 9 ? 'critical' : cvss >= 7 ? 'high' : cvss >= 4 ? 'medium' : 'low';
                        return (
                          <div key={cve} className="rounded-xl border border-white/5 bg-white/[0.02] p-3">
                            <div className="flex items-center gap-2 mb-1 flex-wrap">
                              <span className="font-mono text-xs text-blue-400">{cve}</span>
                              <span className={`text-xs font-bold ${RISK_COLOR[sev]}`}>CVSS {cvss}</span>
                              {typeof info === 'object' && info.verified && <span className="text-xs text-orange-400">⚡ Verified</span>}
                            </div>
                            {summary && <p className="text-xs text-slate-500 leading-relaxed line-clamp-2">{summary}</p>}
                          </div>
                        );
                      })}
                    </div>
                  </div>
                )}

                {Object.keys(scan.vulns || {}).length === 0 && (scan.services || []).length === 0 && (
                  <div className="text-center py-8 text-slate-600 text-sm">
                    {isAr ? 'لا منافذ أو ثغرات مكتشفة' : 'No ports or CVEs found'}
                  </div>
                )}
              </div>
            )}

            {/* DNS & Subdomains tab */}
            {detailTab === 'dns' && (
              <div className="animate-fade-in-up">
                <DNSPanel dns={scan.dns} hostnames={scan.hostnames} isAr={isAr} />
              </div>
            )}

            {/* SSL tab */}
            {detailTab === 'ssl' && (
              <div className="animate-fade-in-up">
                {(scan.sslCerts || []).length === 0 ? (
                  <div className="text-center py-8 text-slate-600 text-sm">
                    {isAr ? 'لا شهادات SSL مكتشفة' : 'No SSL certificates found'}
                  </div>
                ) : (
                  <div className="space-y-3">
                    {scan.sslCerts.map((cert, i) => {
                      const status = cert.expired ? 'expired' : cert.expiringSoon ? 'expiring' : 'ok';
                      const statusColor = { expired: 'text-red-400', expiring: 'text-yellow-400', ok: 'text-green-400' }[status];
                      const borderColor = { expired: 'border-red-500/20 bg-red-500/[0.03]', expiring: 'border-yellow-500/20 bg-yellow-500/[0.03]', ok: 'border-white/5 bg-white/[0.02]' }[status];
                      return (
                        <div key={i} className={`rounded-2xl border p-4 ${borderColor}`}>
                          <div className="flex items-center gap-3 mb-3">
                            <span className={`text-2xl ${statusColor}`}>{status === 'ok' ? '🔒' : '⚠️'}</span>
                            <div>
                              <div className={`text-sm font-semibold ${statusColor}`}>
                                {status === 'expired'  ? (isAr ? 'شهادة منتهية الصلاحية' : 'Certificate Expired') :
                                 status === 'expiring' ? (isAr ? 'شهادة ستنتهي قريباً'   : 'Certificate Expiring Soon') :
                                 (isAr ? 'شهادة سارية' : 'Valid Certificate')}
                              </div>
                              <div className="text-xs text-slate-500">{isAr ? 'المنفذ' : 'Port'} {cert.port}</div>
                            </div>
                          </div>
                          <div className="grid grid-cols-2 gap-x-6 gap-y-1.5 text-xs">
                            {cert.subject  && <><span className="text-slate-500">{isAr ? 'الاسم' : 'Subject'}:</span><span className="text-slate-300 font-mono truncate">{cert.subject}</span></>}
                            {cert.issuer   && <><span className="text-slate-500">{isAr ? 'المُصدِر' : 'Issuer'}:</span><span className="text-slate-300 truncate">{cert.issuer}</span></>}
                            {cert.expires  && <><span className="text-slate-500">{isAr ? 'ينتهي' : 'Expires'}:</span><span className={`font-semibold ${statusColor}`}>{new Date(cert.expires).toLocaleDateString()}</span></>}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            )}

          </div>
        ) : (
          <div className="text-center py-12 text-slate-600 text-sm">
            {isAr ? 'لا بيانات — افحص الهدف أولاً' : 'No scan data — run a scan first'}
          </div>
        )}
      </div>
    );
  }

  // ── Main View ────────────────────────────────────────────────────────────────
  return (
    <div className="px-6 py-10 max-w-4xl mx-auto">
      {/* Header */}
      <div className="flex items-start justify-between mb-6">
        <div>
          <h2 className="text-2xl font-bold">{T.title}</h2>
          <p className="text-slate-400 text-sm mt-1">{T.sub}</p>
        </div>
        {targets.length > 0 && (
          <button onClick={handleScanAll}
            className="px-4 py-2 rounded-xl bg-white/5 border border-white/10 text-sm text-slate-300 hover:text-white hover:bg-white/10 transition-all shrink-0 mt-1">
            ↻ {T.scanAll}
          </button>
        )}
      </div>

      {/* Global status bar */}
      {targets.length > 0 && (
        <div className="grid grid-cols-3 gap-3 mb-6">
          <div className={`rounded-xl border p-3 text-center ${gMeta?.bg || 'border-white/5 bg-white/[0.02]'}`}>
            <div className="text-xs text-slate-500 mb-1">{T.overallStatus}</div>
            <div className={`text-sm font-bold ${gMeta?.color || 'text-slate-400'}`}>{gMeta?.label || '—'}</div>
          </div>
          <div className="rounded-xl border border-white/5 bg-white/[0.02] p-3 text-center">
            <div className="text-xs text-slate-500 mb-1">{T.monitored}</div>
            <div className="text-sm font-bold text-cyan-400">{targets.length}</div>
          </div>
          <div className="rounded-xl border border-white/5 bg-white/[0.02] p-3 text-center">
            <div className="text-xs text-slate-500 mb-1">{T.alerts}</div>
            <div className="text-sm font-bold text-green-400">{alertsActive}</div>
          </div>
        </div>
      )}

      {/* Add target form */}
      <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-4 mb-6">
        <div className="space-y-2">
          <input
            type="text" value={addInput}
            onChange={e => { setAddInput(e.target.value); setAddError(''); }}
            onKeyDown={e => e.key === 'Enter' && handleAdd()}
            placeholder={T.addPlaceholder}
            className="w-full bg-white/[0.04] border border-white/10 rounded-xl px-4 py-2.5 text-sm text-white placeholder-slate-600 outline-none focus:border-cyan-500/50 transition-all"
          />
          <div className="flex gap-2">
            <input
              type="email" value={alertEmail} onChange={e => setAlertEmail(e.target.value)}
              placeholder={T.emailPlaceholder}
              className="flex-1 bg-white/[0.04] border border-white/10 rounded-xl px-4 py-2 text-sm text-white placeholder-slate-600 outline-none focus:border-cyan-500/50 transition-all"
            />
            <button onClick={handleAdd}
              className="px-5 py-2 rounded-xl bg-cyan-500 text-black font-semibold text-sm hover:bg-cyan-400 transition-all shrink-0">
              + {T.addBtn}
            </button>
          </div>
          {addError && <p className="text-red-400 text-xs">{addError}</p>}
          <p className="text-[10px] text-slate-600">{T.autoScanNote}</p>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex gap-1.5 mb-5 flex-wrap">
        {[
          ['targets',  T.targets],
          ['assets',   T.assets],
          ['surface',  T.surface],
          ['history',  T.history],
          ['vulnscan', T.vulnscan],
          ['mdr',      T.mdr],
        ].map(([k, label]) => (
          <button key={k} onClick={() => setTab(k)}
            className={`px-4 py-1.5 rounded-lg text-xs font-medium transition-all ${
              tab === k
                ? 'bg-cyan-500/20 text-cyan-400 border border-cyan-500/30'
                : 'bg-white/5 border border-white/10 text-slate-400 hover:text-white'
            }`}>
            {label}
            {k === 'history' && history.length > 0 && (
              <span className="ml-1.5 bg-white/10 px-1.5 py-0.5 rounded text-[10px]">{history.length}</span>
            )}
            {k === 'surface' && targets.some(t => (t.lastHostnames || []).length > 0) && (
              <span className="ml-1.5 bg-purple-500/20 text-purple-400 px-1.5 py-0.5 rounded text-[10px]">
                {targets.reduce((a, t) => a + (t.lastHostnames || []).length, 0)}
              </span>
            )}
          </button>
        ))}
      </div>

      {/* Targets list */}
      {tab === 'targets' && (
        targets.length === 0 ? (
          <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-12 text-center">
            <div className="text-4xl mb-3">👁️</div>
            <p className="text-slate-300 font-medium mb-1">{T.noTargets}</p>
            <p className="text-slate-500 text-sm">{T.noTargetsSub}</p>
          </div>
        ) : (
          <div className="space-y-3">
            {targets.map(tgt => (
              <TargetCard key={tgt.id} target={tgt} isAr={isAr}
                onRescan={runScan} onRemove={handleRemove} onViewDetail={handleViewDetail} />
            ))}
          </div>
        )
      )}

      {/* Assets tab */}
      {tab === 'assets' && (
        <AssetManager
          lang={lang} isAr={isAr} uid={uid}
          monitorTargets={targets}
          onStartMonitoring={startMonitoringTarget}
        />
      )}

      {/* Surface Map tab */}
      {tab === 'surface' && (
        <SurfaceMap targets={targets} isAr={isAr} />
      )}

      {/* History feed */}
      {tab === 'history' && (
        <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-4">
          <HistoryFeed events={history} isAr={isAr} onClear={handleClearHistory} />
        </div>
      )}

      {/* Vuln Scanner tab */}
      {tab === 'vulnscan' && (
        <VulnScanner lang={lang} isAr={isAr} monitorTargets={targets} />
      )}

      {/* MDR tab */}
      {tab === 'mdr' && (
        <MDRDashboard
          lang={lang} isAr={isAr} uid={uid}
          enabled={mdrEnabled}
          onToggle={onMdrToggle}
        />
      )}

      {/* ── Digest Settings ─────────────────────────────────────────────────── */}
      <div className="mt-6 rounded-2xl border border-white/5 bg-white/[0.02] overflow-hidden">
        <button onClick={() => setDigestOpen(o => !o)}
          className="w-full flex items-center justify-between px-5 py-3.5 hover:bg-white/[0.02] transition-colors">
          <div className="flex items-center gap-3">
            <span className="text-xl">📧</span>
            <div>
              <div className="text-sm font-semibold text-left rtl:text-right">{T.digestTitle}</div>
              <div className="text-xs text-slate-500">{T.digestSub}</div>
            </div>
          </div>
          <span className="text-xs text-slate-500">{digestOpen ? '▲' : '▼'}</span>
        </button>

        {digestOpen && (
          <div className="border-t border-white/5 p-5 space-y-4">
            {/* Email input */}
            <div>
              <label className="text-xs text-slate-400 mb-1.5 block">{T.digestEmail}</label>
              <input
                type="email"
                value={digestEmail}
                onChange={e => setDigestEmail(e.target.value)}
                placeholder="you@company.com"
                className="w-full bg-white/[0.04] border border-white/10 rounded-xl px-3 py-2.5 text-sm text-white placeholder-slate-600 outline-none focus:border-cyan-500/50 transition-all"
              />
            </div>

            {/* Frequency */}
            <div>
              <label className="text-xs text-slate-400 mb-1.5 block">{T.digestFreqLabel}</label>
              <div className="flex gap-2">
                {[
                  { k: 'daily',  label: T.digestDaily  },
                  { k: 'weekly', label: T.digestWeekly },
                ].map(({ k, label }) => (
                  <button key={k} onClick={() => setDigestFreq(k)}
                    className={`flex-1 py-2 rounded-xl text-sm font-medium border transition-all ${
                      digestFreq === k
                        ? 'bg-cyan-500/15 border-cyan-500/30 text-cyan-400'
                        : 'border-white/10 bg-white/[0.02] text-slate-400 hover:text-white'
                    }`}>
                    {label}
                  </button>
                ))}
              </div>
            </div>

            {/* Send button */}
            <button
              onClick={sendDigest}
              disabled={digestState === 'sending'}
              className={`w-full py-2.5 rounded-xl font-semibold text-sm transition-all ${
                digestState === 'sent'
                  ? 'bg-green-500/15 border border-green-500/30 text-green-400'
                  : 'bg-cyan-500 text-black hover:bg-cyan-400 disabled:opacity-50'
              }`}>
              {digestState === 'sending' ? T.digestSending
               : digestState === 'sent'    ? T.digestSent
               : T.digestSend}
            </button>

            {(digestError && digestState !== 'idle') && (
              <p className="text-xs text-red-400 text-center">{T.digestError}: {digestError}</p>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
