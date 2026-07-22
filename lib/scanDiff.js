/**
 * lib/scanDiff.js — Scan Comparison Engine
 *
 * Diffs two Shodan scan snapshots for the same asset.
 * Returns structured findings: new/closed ports, service version changes,
 * SSL cert changes, new/resolved CVEs, severity rating, bilingual summary.
 *
 * Used by:
 *   - pages/api/scheduled-scan.js  (Next.js manual trigger)
 *   - functions/index.js           (Cloud Functions — has its own CJS copy)
 *   - pages/api/monitor/check.js   (existing change-detection route)
 */

// ── Port risk classification ──────────────────────────────────────────────────

const HIGH_RISK_PORTS = new Set([
  23,    // Telnet
  3389,  // RDP
  5900,  // VNC
  4444,  // Metasploit default
  1433,  // MSSQL
  1521,  // Oracle DB
  27017, // MongoDB
  6379,  // Redis
  445,   // SMB
  135,   // RPC
  139,   // NetBIOS
  2375,  // Docker (unauthenticated)
  2376,  // Docker TLS
  9200,  // Elasticsearch
  9300,  // Elasticsearch cluster
  11211, // Memcached
  7001,  // WebLogic
]);

const MED_RISK_PORTS = new Set([
  21,    // FTP
  22,    // SSH
  25,    // SMTP
  53,    // DNS
  8080,  // HTTP-Alt
  8443,  // HTTPS-Alt
  8888,  // HTTP-Alt
  110,   // POP3
  143,   // IMAP
  111,   // RPC
  3306,  // MySQL
  5432,  // PostgreSQL
  2082,  // cPanel
  2083,  // cPanel SSL
  2086,  // WHM
  2087,  // WHM SSL
  10000, // Webmin
  8161,  // ActiveMQ
  61616, // ActiveMQ broker
]);

/**
 * Returns 'high' | 'medium' | 'low' for a given port number.
 */
export function portRisk(port) {
  if (HIGH_RISK_PORTS.has(port)) return 'high';
  if (MED_RISK_PORTS.has(port))  return 'medium';
  return 'low';
}

// ── Main compareScans ─────────────────────────────────────────────────────────

/**
 * Compare two scan snapshots for the same asset.
 *
 * @param {Object} prev  - Previous scan snapshot (Firestore doc or scan result)
 * @param {Object} curr  - Current scan result (raw from /api/shodan or saveScan entry)
 *
 * Expected shape for both prev and curr:
 *   {
 *     target?:     string,
 *     ip?:         string,
 *     timestamp?:  number | string,
 *     ports:       number[],
 *     services:    { port, product?, version?, banner?, ssl?, http?, tags? }[],
 *     sslCerts:    { port, subject?, issuer?, expires?, expired?, expiringSoon?, selfSigned? }[],
 *     vulns:       { [cve]: { cvss?, summary? } | any },
 *     hostnames?:  string[],
 *   }
 *
 * @returns {Object} Structured diff
 */
export function compareScans(prev, curr) {
  const diff = {
    target:        curr.target || curr.ip || prev.target || prev.ip || 'unknown',
    timestamp:     curr.timestamp  || new Date().toISOString(),
    prevTimestamp: prev.timestamp  || null,
    hasChanges:    false,
    severity:      'none',   // 'none' | 'low' | 'medium' | 'high' | 'critical'

    // Port-level changes
    newPorts:    [],  // { port, risk, product?, version?, banner? }
    closedPorts: [],  // { port }

    // Service-level changes (existing ports with changed product/version)
    changedServices: [],  // { port, prev: { product, version }, curr: { product, version } }

    // SSL certificate changes
    sslChanges: [],  // { port, type, detail }
    // type values:
    //   'newly_expired'   — was valid, now expired
    //   'expiring_soon'   — less than 30 days left (not previously flagged)
    //   'cert_rotated'    — subject changed (new certificate issued)
    //   'expiry_changed'  — expiry date changed (renewed)
    //   'new_cert'        — SSL appeared on a port that didn't have it before

    // CVE changes
    newCVEs:      [],  // { cve, cvss?, summary? }
    resolvedCVEs: [],  // { cve }

    // Hostname changes
    hostnameChanges: { added: [], removed: [] },

    // Human-readable summaries
    summary_en: '',
    summary_ar: '',
  };

  // ── Ports ─────────────────────────────────────────────────────────────────
  const prevPorts = new Set((prev.ports || []).map(Number));
  const currPorts = new Set((curr.ports || []).map(Number));

  for (const p of currPorts) {
    if (!prevPorts.has(p)) {
      const svc  = (curr.services || []).find(s => Number(s.port) === p);
      const risk = portRisk(p);
      diff.newPorts.push({
        port:    p,
        risk,
        product: svc?.product  || null,
        version: svc?.version  || null,
        banner:  svc?.banner?.slice(0, 200) || null,
      });
    }
  }

  for (const p of prevPorts) {
    if (!currPorts.has(p)) {
      diff.closedPorts.push({ port: p });
    }
  }

  // ── Service version changes (existing ports only) ─────────────────────────
  for (const cs of (curr.services || [])) {
    const p  = Number(cs.port);
    if (!prevPorts.has(p)) continue; // already captured as newPort
    const ps = (prev.services || []).find(s => Number(s.port) === p);
    if (!ps) continue;

    const prevSig = `${ps.product || ''}|${ps.version || ''}`;
    const currSig = `${cs.product || ''}|${cs.version || ''}`;

    if (prevSig !== currSig && currSig !== '|') {
      diff.changedServices.push({
        port: p,
        prev: { product: ps.product || null, version: ps.version || null },
        curr: { product: cs.product || null, version: cs.version || null },
      });
    }
  }

  // ── SSL changes ───────────────────────────────────────────────────────────
  const prevSSLMap = {};
  for (const c of (prev.sslCerts || [])) prevSSLMap[Number(c.port)] = c;

  for (const cert of (curr.sslCerts || [])) {
    const port = Number(cert.port);
    const old  = prevSSLMap[port];

    if (!old) {
      diff.sslChanges.push({
        port,
        type:   'new_cert',
        detail: { subject: cert.subject || null, expires: cert.expires || null },
      });
      continue;
    }

    if (!old.expired && cert.expired) {
      diff.sslChanges.push({ port, type: 'newly_expired',  detail: { expires: cert.expires } });
    }

    if (!old.expiringSoon && cert.expiringSoon && !cert.expired) {
      diff.sslChanges.push({ port, type: 'expiring_soon',  detail: { expires: cert.expires } });
    }

    if (old.subject && cert.subject && old.subject !== cert.subject) {
      diff.sslChanges.push({ port, type: 'cert_rotated',  detail: { prev: old.subject, curr: cert.subject } });
    } else if (old.expires && cert.expires && old.expires !== cert.expires
               && !cert.expired
               && !diff.sslChanges.find(s => s.port === port && s.type === 'newly_expired')) {
      diff.sslChanges.push({ port, type: 'expiry_changed', detail: { prev: old.expires, curr: cert.expires } });
    }
  }

  // ── CVEs ──────────────────────────────────────────────────────────────────
  const prevVulns = prev.vulns  || {};
  const currVulns = curr.vulns  || {};

  for (const [cve, data] of Object.entries(currVulns)) {
    if (!prevVulns[cve]) {
      const cvss = typeof data === 'object' && data !== null ? (data.cvss ?? null) : null;
      diff.newCVEs.push({
        cve,
        cvss,
        summary: typeof data === 'object' && data !== null ? (data.summary || null) : null,
      });
    }
  }

  for (const cve of Object.keys(prevVulns)) {
    if (!currVulns[cve]) diff.resolvedCVEs.push({ cve });
  }

  // ── Hostname changes ──────────────────────────────────────────────────────
  const pH = new Set(prev.hostnames || []);
  const cH = new Set(curr.hostnames || []);
  diff.hostnameChanges = {
    added:   [...cH].filter(h => !pH.has(h)),
    removed: [...pH].filter(h => !cH.has(h)),
  };

  // ── Severity rating ───────────────────────────────────────────────────────
  const critCVEs   = diff.newCVEs.filter(c => (c.cvss ?? 0) >= 9.0);
  const highCVEs   = diff.newCVEs.filter(c => (c.cvss ?? 0) >= 7.0 && (c.cvss ?? 0) < 9.0);
  const highPorts  = diff.newPorts.filter(p => p.risk === 'high');
  const medPorts   = diff.newPorts.filter(p => p.risk === 'medium');
  const expiredSSL = diff.sslChanges.filter(s => s.type === 'newly_expired');
  const expirSSL   = diff.sslChanges.filter(s => s.type === 'expiring_soon');

  if      (critCVEs.length || highPorts.length)                     diff.severity = 'critical';
  else if (highCVEs.length || expiredSSL.length)                     diff.severity = 'high';
  else if (medPorts.length || diff.newCVEs.length || expirSSL.length) diff.severity = 'medium';
  else if (diff.closedPorts.length || diff.changedServices.length ||
           diff.hostnameChanges.added.length)                         diff.severity = 'low';

  diff.hasChanges = diff.severity !== 'none';

  // ── Human-readable summaries ──────────────────────────────────────────────
  const en = [];
  const ar = [];

  if (diff.newPorts.length) {
    en.push(`${diff.newPorts.length} new open port${diff.newPorts.length > 1 ? 's' : ''}`);
    ar.push(`${diff.newPorts.length} منفذ جديد مفتوح`);
  }
  if (diff.newCVEs.length) {
    en.push(`${diff.newCVEs.length} new CVE${diff.newCVEs.length > 1 ? 's' : ''}`);
    ar.push(`${diff.newCVEs.length} ثغرة CVE جديدة`);
  }
  if (expiredSSL.length) {
    en.push('SSL certificate expired');
    ar.push('شهادة SSL انتهت صلاحيتها');
  }
  if (expirSSL.length) {
    en.push('SSL expiring within 30 days');
    ar.push('SSL ستنتهي خلال 30 يوم');
  }
  if (diff.changedServices.length) {
    en.push(`${diff.changedServices.length} service version change${diff.changedServices.length > 1 ? 's' : ''}`);
    ar.push(`${diff.changedServices.length} تغيير في إصدار خدمة`);
  }
  if (diff.closedPorts.length) {
    en.push(`${diff.closedPorts.length} port${diff.closedPorts.length > 1 ? 's' : ''} closed`);
    ar.push(`${diff.closedPorts.length} منفذ أُغلق`);
  }
  if (diff.resolvedCVEs.length) {
    en.push(`${diff.resolvedCVEs.length} CVE${diff.resolvedCVEs.length > 1 ? 's' : ''} resolved`);
    ar.push(`${diff.resolvedCVEs.length} ثغرة تم حلها`);
  }

  diff.summary_en = en.length ? en.join(', ')  : 'No significant changes detected';
  diff.summary_ar = ar.length ? ar.join('، ')   : 'لا تغييرات مهمة';

  return diff;
}

// ── Notification helpers ──────────────────────────────────────────────────────

/**
 * Returns true if this diff warrants sending an alert email.
 * Basic plan: only high/critical. Standard/Premium: medium and above.
 */
export function shouldNotify(diff, planId = 'standard') {
  if (planId === 'basic') return ['high', 'critical'].includes(diff.severity);
  return ['medium', 'high', 'critical'].includes(diff.severity);
}

/**
 * Builds a Firestore notification payload from a diff result.
 */
export function diffToNotification(diff) {
  const sevMap = { critical: 'critical', high: 'high', medium: 'medium', low: 'info', none: 'info' };
  return {
    type:       'scan_change',
    severity:   sevMap[diff.severity] || 'info',
    target:     diff.target,
    title_en:   `Security change detected on ${diff.target}`,
    title_ar:   `تغيير أمني على ${diff.target}`,
    message_en: diff.summary_en,
    message_ar: diff.summary_ar,
    diff,
    createdAt:  Date.now(),
    read:       false,
  };
}

/**
 * Formats a diff into plain-text for use in alert emails.
 */
export function diffToEmailHtml(diff, target) {
  const rows = [];

  if (diff.newPorts.length) {
    rows.push(`<tr><td style="padding:8px 12px;color:#ef4444;font-weight:600;">⚠ New Open Ports</td>
      <td style="padding:8px 12px;">${diff.newPorts.map(p => `${p.port} (${p.risk}${p.product ? ` — ${p.product}` : ''})`).join(', ')}</td></tr>`);
  }
  if (diff.newCVEs.length) {
    rows.push(`<tr><td style="padding:8px 12px;color:#f97316;font-weight:600;">🔴 New CVEs</td>
      <td style="padding:8px 12px;">${diff.newCVEs.map(c => `${c.cve}${c.cvss ? ` (CVSS ${c.cvss})` : ''}`).join(', ')}</td></tr>`);
  }
  if (diff.sslChanges.filter(s => s.type === 'newly_expired').length) {
    rows.push(`<tr><td style="padding:8px 12px;color:#f59e0b;font-weight:600;">🔒 SSL Expired</td>
      <td style="padding:8px 12px;">Expired on port(s) ${diff.sslChanges.filter(s=>s.type==='newly_expired').map(s=>s.port).join(', ')}</td></tr>`);
  }
  if (diff.changedServices.length) {
    rows.push(`<tr><td style="padding:8px 12px;color:#8b5cf6;font-weight:600;">🔄 Service Changes</td>
      <td style="padding:8px 12px;">${diff.changedServices.map(s => `Port ${s.port}: ${s.prev.product||'?'} ${s.prev.version||''} → ${s.curr.product||'?'} ${s.curr.version||''}`).join('<br>')}</td></tr>`);
  }
  if (diff.closedPorts.length) {
    rows.push(`<tr><td style="padding:8px 12px;color:#22d3ee;font-weight:600;">✓ Ports Closed</td>
      <td style="padding:8px 12px;">${diff.closedPorts.map(p => p.port).join(', ')}</td></tr>`);
  }

  const sevColor = { critical: '#ef4444', high: '#f97316', medium: '#f59e0b', low: '#22d3ee', none: '#64748b' };

  return `
    <div style="font-family:Arial,sans-serif;max-width:600px;margin:0 auto;background:#f8fafc;padding:24px;border-radius:12px;">
      <div style="background:#070d1a;border-radius:10px;padding:20px 24px;margin-bottom:20px;">
        <div style="display:flex;align-items:center;justify-content:space-between;">
          <h2 style="color:#22d3ee;margin:0;font-size:18px;">SEC Security Alert</h2>
          <span style="background:${sevColor[diff.severity]||'#64748b'}22;color:${sevColor[diff.severity]||'#64748b'};padding:4px 10px;border-radius:20px;font-size:12px;font-weight:700;text-transform:uppercase;">${diff.severity}</span>
        </div>
        <p style="color:#94a3b8;margin:8px 0 0;font-size:13px;">Changes detected on <strong style="color:#e2e8f0;">${target || diff.target}</strong></p>
      </div>

      <div style="background:#1e293b;border-radius:8px;padding:12px 16px;margin-bottom:16px;">
        <p style="color:#94a3b8;font-size:12px;margin:0 0 4px;">Summary</p>
        <p style="color:#f1f5f9;font-size:14px;margin:0;">${diff.summary_en}</p>
      </div>

      ${rows.length ? `
      <table style="width:100%;border-collapse:collapse;background:#fff;border-radius:8px;overflow:hidden;margin-bottom:16px;">
        ${rows.join('')}
      </table>` : ''}

      <p style="color:#94a3b8;font-size:11px;text-align:center;margin:0;">
        Automated alert from SEC Cybersecurity Platform · <a href="https://sec.kw/settings/notifications" style="color:#22d3ee;">Manage alerts</a>
      </p>
    </div>
  `;
}
