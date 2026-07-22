/**
 * /api/digest — Security Email Digest
 *
 * Sends a periodic security digest email using Resend.
 * Includes: summary stats, top alerts, compliance snapshot, top threats.
 *
 * POST body:
 * {
 *   recipientEmail : string,
 *   period         : 'daily' | 'weekly',
 *   lang           : 'en' | 'ar',
 *   incidents      : Incident[],
 *   monitorAlerts  : { target, changes }[],
 *   scanCount      : number,
 *   topThreats     : { type, severity, ip }[],
 *   scanTarget     : string | null,
 *   scanScore      : number | null,
 * }
 *
 * Returns: { success: true, id } | { error: string }
 */

const FROM_EMAIL = 'SEC Platform <noreply@sec-platform.com>';
const REPLY_TO   = process.env.TO_EMAIL || 'vso083565@gmail.com';

export default async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });

  const RESEND_KEY = process.env.RESEND_API_KEY;
  if (!RESEND_KEY) {
    return res.status(503).json({ error: 'RESEND_API_KEY not configured in .env.local' });
  }

  const {
    recipientEmail,
    period      = 'weekly',
    lang        = 'en',
    incidents   = [],
    monitorAlerts = [],
    scanCount   = 0,
    topThreats  = [],
    scanTarget  = null,
    scanScore   = null,
  } = req.body || {};

  if (!recipientEmail) return res.status(400).json({ error: 'recipientEmail is required' });

  const isAr = lang === 'ar';
  const now   = new Date();
  const dateStr = now.toLocaleDateString(isAr ? 'ar-KW' : 'en-GB', { dateStyle: 'full' });

  // Severity counts from incidents
  const incCritical = incidents.filter(i => i.severity === 'critical').length;
  const incHigh     = incidents.filter(i => i.severity === 'high').length;
  const incOpen     = incidents.filter(i => i.status === 'open' || i.status === 'investigating').length;
  const alertCount  = monitorAlerts.reduce((s, a) => s + (a.changes?.length || 0), 0);

  const subject = isAr
    ? `📊 ملخص الأمان ${period === 'daily' ? 'اليومي' : 'الأسبوعي'} — SEC Platform`
    : `📊 ${period === 'daily' ? 'Daily' : 'Weekly'} Security Digest — SEC Platform`;

  const html = buildHtml({
    isAr, dateStr, period, incidents, incCritical, incHigh, incOpen,
    monitorAlerts, alertCount, scanCount, topThreats, scanTarget, scanScore,
  });

  try {
    const r = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${RESEND_KEY}`,
        'Content-Type':  'application/json',
      },
      body: JSON.stringify({
        from:    FROM_EMAIL,
        to:      [recipientEmail],
        reply_to: REPLY_TO,
        subject,
        html,
      }),
    });

    const data = await r.json();
    if (!r.ok) return res.status(r.status).json({ error: data?.message || 'Resend API error' });
    return res.status(200).json({ success: true, id: data.id });

  } catch (err) {
    return res.status(500).json({ error: err.message || 'Internal server error' });
  }
}

// ── HTML Email Builder ────────────────────────────────────────────────────────

function sev(s) {
  return {
    critical: '#ef4444', high: '#f97316',
    medium:   '#eab308', low:  '#22c55e',
  }[s] || '#94a3b8';
}

function sevLabel(s, isAr) {
  const m = { critical: ['Critical','حرج'], high: ['High','عالي'], medium: ['Medium','متوسط'], low: ['Low','منخفض'] };
  const [en, ar] = m[s] || ['Unknown', 'غير معروف'];
  return isAr ? ar : en;
}

function statusLabel(s, isAr) {
  const m = { open: ['Open','مفتوح'], investigating: ['Investigating','قيد التحقيق'], resolved: ['Resolved','محلول'], closed: ['Closed','مغلق'] };
  const [en, ar] = m[s] || ['Unknown', 'غير معروف'];
  return isAr ? ar : en;
}

function buildHtml({ isAr, dateStr, period, incidents, incCritical, incHigh, incOpen, monitorAlerts, alertCount, scanCount, topThreats, scanTarget, scanScore }) {
  const T = isAr ? {
    headline:       `ملخص الأمان ${period === 'daily' ? 'اليومي' : 'الأسبوعي'}`,
    generated:      `تاريخ التقرير: ${dateStr}`,
    overview:       'نظرة عامة',
    openIncidents:  'حوادث مفتوحة',
    criticalInc:    'حوادث حرجة',
    highInc:        'حوادث عالية',
    monitorAlerts:  'تنبيهات المراقبة',
    scansRun:       'فحوصات مُجراة',
    recentInc:      'أحدث الحوادث',
    monitorSec:     'تغييرات المراقبة',
    noIncidents:    'لا حوادث مسجلة',
    noAlerts:       'لا تغييرات مرصودة',
    threats:        'أبرز التهديدات',
    lastScan:       'آخر فحص',
    score:          'درجة الأمان',
    footer:         'هذا البريد مُرسل تلقائياً من منصة SEC.',
    unsubscribe:    'لإلغاء الاشتراك يُرجى التواصل معنا.',
  } : {
    headline:       `${period === 'daily' ? 'Daily' : 'Weekly'} Security Digest`,
    generated:      `Report date: ${dateStr}`,
    overview:       'Overview',
    openIncidents:  'Open Incidents',
    criticalInc:    'Critical Incidents',
    highInc:        'High Incidents',
    monitorAlerts:  'Monitor Alerts',
    scansRun:       'Scans Run',
    recentInc:      'Recent Incidents',
    monitorSec:     'Monitor Changes',
    noIncidents:    'No incidents recorded.',
    noAlerts:       'No monitoring changes detected.',
    threats:        'Top Threats Detected',
    lastScan:       'Last Scan Target',
    score:          'Security Score',
    footer:         'This email was sent automatically by the SEC Platform.',
    unsubscribe:    'To unsubscribe, contact us.',
  };

  const incRows = incidents.slice(0, 5).map(inc => `
    <tr>
      <td style="padding:10px 12px;border-bottom:1px solid #1e293b;font-size:13px;color:#e2e8f0">${inc.title}</td>
      <td style="padding:10px 12px;border-bottom:1px solid #1e293b;text-align:center">
        <span style="background:${sev(inc.severity)}22;color:${sev(inc.severity)};border:1px solid ${sev(inc.severity)}44;border-radius:99px;padding:2px 10px;font-size:11px;font-weight:600">
          ${sevLabel(inc.severity, isAr)}
        </span>
      </td>
      <td style="padding:10px 12px;border-bottom:1px solid #1e293b;text-align:center;font-size:12px;color:#64748b">
        ${statusLabel(inc.status, isAr)}
      </td>
    </tr>`).join('');

  const alertRows = monitorAlerts.slice(0, 5).flatMap(a =>
    (a.changes || []).slice(0, 2).map(c => `
      <tr>
        <td style="padding:10px 12px;border-bottom:1px solid #1e293b;font-size:12px;color:#94a3b8;font-family:monospace">${a.target}</td>
        <td style="padding:10px 12px;border-bottom:1px solid #1e293b;font-size:13px;color:#e2e8f0">${c.title || c.type}</td>
        <td style="padding:10px 12px;border-bottom:1px solid #1e293b;text-align:center">
          <span style="background:${sev(c.severity || 'medium')}22;color:${sev(c.severity || 'medium')};border:1px solid ${sev(c.severity || 'medium')}44;border-radius:99px;padding:2px 8px;font-size:10px;font-weight:600">
            ${sevLabel(c.severity || 'medium', isAr)}
          </span>
        </td>
      </tr>`)
  ).join('');

  const threatRows = topThreats.slice(0, 5).map(th => `
    <tr>
      <td style="padding:10px 12px;border-bottom:1px solid #1e293b;font-size:13px;color:#e2e8f0">${th.type}</td>
      <td style="padding:10px 12px;border-bottom:1px solid #1e293b;font-family:monospace;font-size:12px;color:#06b6d4">${th.ip || '—'}</td>
      <td style="padding:10px 12px;border-bottom:1px solid #1e293b;text-align:center">
        <span style="background:${sev(th.severity?.toLowerCase())}22;color:${sev(th.severity?.toLowerCase())};border-radius:99px;padding:2px 8px;font-size:10px;font-weight:600">
          ${th.severity}
        </span>
      </td>
    </tr>`).join('');

  return `<!DOCTYPE html>
<html lang="${isAr ? 'ar' : 'en'}" dir="${isAr ? 'rtl' : 'ltr'}">
<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${T.headline}</title></head>
<body style="margin:0;padding:0;background:#030810;font-family:'Segoe UI',Arial,sans-serif">
<table width="100%" cellpadding="0" cellspacing="0" style="background:#030810;padding:32px 0">
<tr><td align="center">
<table width="600" cellpadding="0" cellspacing="0" style="max-width:600px;width:100%">

  <!-- Header -->
  <tr><td style="background:linear-gradient(135deg,#0a1628 0%,#0d1f3c 100%);border:1px solid #1e293b;border-radius:16px 16px 0 0;padding:32px 32px 28px">
    <table width="100%"><tr>
      <td>
        <div style="display:inline-block;background:linear-gradient(135deg,#06b6d4,#0891b2);border-radius:10px;width:36px;height:36px;text-align:center;line-height:36px;font-size:18px;font-weight:900;color:#000;margin-bottom:8px">S</div>
        <div style="font-size:22px;font-weight:800;color:#fff;letter-spacing:-0.5px">SEC Platform</div>
        <div style="font-size:13px;color:#64748b;margin-top:4px">${T.generated}</div>
      </td>
      <td align="right">
        <span style="background:#06b6d422;border:1px solid #06b6d444;color:#06b6d4;border-radius:99px;padding:6px 16px;font-size:12px;font-weight:600">${T.headline}</span>
      </td>
    </tr></table>
  </td></tr>

  <!-- Overview KPIs -->
  <tr><td style="background:#070d1a;border-left:1px solid #1e293b;border-right:1px solid #1e293b;padding:24px 32px">
    <div style="font-size:11px;color:#64748b;font-weight:700;text-transform:uppercase;letter-spacing:1.5px;margin-bottom:16px">${T.overview}</div>
    <table width="100%"><tr>
      ${[
        [incOpen,      T.openIncidents,  incOpen > 0     ? '#f97316' : '#22c55e'],
        [incCritical,  T.criticalInc,    incCritical > 0 ? '#ef4444' : '#22c55e'],
        [alertCount,   T.monitorAlerts,  alertCount > 0  ? '#eab308' : '#22c55e'],
        [scanCount,    T.scansRun,       '#06b6d4'],
      ].map(([v, l, c]) => `
        <td style="text-align:center;padding:0 8px">
          <div style="background:#0f1d30;border:1px solid #1e293b;border-radius:12px;padding:16px 8px">
            <div style="font-size:28px;font-weight:800;color:${c}">${v}</div>
            <div style="font-size:10px;color:#64748b;margin-top:4px">${l}</div>
          </div>
        </td>`).join('')}
    </tr></table>
    ${scanTarget && scanScore !== null ? `
    <div style="margin-top:16px;background:#0f1d30;border:1px solid #1e293b;border-radius:12px;padding:16px 20px;display:flex;align-items:center;justify-content:space-between">
      <div>
        <div style="font-size:11px;color:#64748b;margin-bottom:4px">${T.lastScan}</div>
        <div style="font-size:14px;color:#06b6d4;font-family:monospace">${scanTarget}</div>
      </div>
      <div style="text-align:right">
        <div style="font-size:11px;color:#64748b;margin-bottom:4px">${T.score}</div>
        <div style="font-size:24px;font-weight:800;color:${scanScore >= 70 ? '#22c55e' : scanScore >= 40 ? '#eab308' : '#ef4444'}">${scanScore}<span style="font-size:14px;color:#475569">/100</span></div>
      </div>
    </div>` : ''}
  </td></tr>

  <!-- Incidents -->
  <tr><td style="background:#070d1a;border-left:1px solid #1e293b;border-right:1px solid #1e293b;padding:0 32px 24px">
    <div style="font-size:11px;color:#64748b;font-weight:700;text-transform:uppercase;letter-spacing:1.5px;margin-bottom:12px">${T.recentInc}</div>
    ${incidents.length === 0 ? `<p style="color:#475569;font-size:13px">${T.noIncidents}</p>` : `
    <table width="100%" style="border:1px solid #1e293b;border-radius:10px;overflow:hidden;border-collapse:collapse">
      ${incRows}
    </table>`}
  </td></tr>

  <!-- Monitor Changes -->
  ${monitorAlerts.length > 0 ? `
  <tr><td style="background:#070d1a;border-left:1px solid #1e293b;border-right:1px solid #1e293b;padding:0 32px 24px">
    <div style="font-size:11px;color:#64748b;font-weight:700;text-transform:uppercase;letter-spacing:1.5px;margin-bottom:12px">${T.monitorSec}</div>
    <table width="100%" style="border:1px solid #1e293b;border-radius:10px;overflow:hidden;border-collapse:collapse">
      ${alertRows}
    </table>
  </td></tr>` : ''}

  <!-- Top Threats -->
  ${topThreats.length > 0 ? `
  <tr><td style="background:#070d1a;border-left:1px solid #1e293b;border-right:1px solid #1e293b;padding:0 32px 24px">
    <div style="font-size:11px;color:#64748b;font-weight:700;text-transform:uppercase;letter-spacing:1.5px;margin-bottom:12px">${T.threats}</div>
    <table width="100%" style="border:1px solid #1e293b;border-radius:10px;overflow:hidden;border-collapse:collapse">
      ${threatRows}
    </table>
  </td></tr>` : ''}

  <!-- Footer -->
  <tr><td style="background:#030810;border:1px solid #1e293b;border-radius:0 0 16px 16px;padding:20px 32px;text-align:center">
    <p style="color:#334155;font-size:11px;margin:0">${T.footer}</p>
    <p style="color:#1e293b;font-size:10px;margin:6px 0 0">${T.unsubscribe}</p>
  </td></tr>

</table>
</td></tr>
</table>
</body>
</html>`;
}
