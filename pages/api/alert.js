/**
 * SEC Platform — Monitoring Alert API
 * Sends email notifications when monitoring detects security changes.
 *
 * POST /api/alert
 * Body: { target, changes: [{ type, severity, title, detail }], currentScore, previousScore, alertEmail }
 */

import { Resend } from 'resend';

const FROM_EMAIL = 'SEC Monitor <onboarding@resend.dev>';

const SEV_COLOR = {
  critical: '#ef4444',
  high:     '#f97316',
  medium:   '#eab308',
  info:     '#22d3ee',
};
const SEV_BG = {
  critical: '#fef2f2',
  high:     '#fff7ed',
  medium:   '#fefce8',
  info:     '#ecfeff',
};
const SEV_LABEL_AR = { critical: 'حرج', high: 'عالٍ', medium: 'متوسط', info: 'معلومة' };
const SEV_LABEL_EN = { critical: 'Critical', high: 'High', medium: 'Medium', info: 'Info' };

function escHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

export default async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });

  const apiKey = process.env.RESEND_API_KEY;
  if (!apiKey) return res.status(503).json({ error: 'RESEND_API_KEY not configured' });

  const { target, changes = [], currentScore, previousScore, alertEmail, lang = 'ar' } = req.body || {};

  if (!target || !alertEmail || changes.length === 0) {
    return res.status(400).json({ error: 'Missing required fields: target, alertEmail, changes' });
  }

  const isAr    = lang === 'ar';
  const now      = new Date().toLocaleString(isAr ? 'ar-KW' : 'en-GB', { timeZone: 'Asia/Kuwait', dateStyle: 'full', timeStyle: 'short' });
  const hasCrit  = changes.some(c => c.severity === 'critical');
  const hasHigh  = changes.some(c => c.severity === 'high');
  const topSev   = hasCrit ? 'critical' : hasHigh ? 'high' : 'medium';

  const subject  = isAr
    ? `🔔 تنبيه أمني SEC — ${target} (${changes.length} تغيير)`
    : `🔔 SEC Security Alert — ${target} (${changes.length} change${changes.length !== 1 ? 's' : ''})`;

  const changeRows = changes.map(c => `
    <tr style="border-bottom:1px solid #f1f5f9;">
      <td style="padding:12px 14px;width:100px;">
        <span style="background:${SEV_BG[c.severity] || '#f8fafc'};color:${SEV_COLOR[c.severity] || '#64748b'};
          padding:3px 10px;border-radius:99px;font-size:11px;font-weight:600;
          border:1px solid ${SEV_COLOR[c.severity] || '#e2e8f0'}33;">
          ${isAr ? SEV_LABEL_AR[c.severity] || c.severity : SEV_LABEL_EN[c.severity] || c.severity}
        </span>
      </td>
      <td style="padding:12px 14px;">
        <div style="font-size:13px;font-weight:600;color:#0f172a;">${escHtml(c.title)}</div>
        ${c.detail ? `<div style="font-size:12px;color:#64748b;margin-top:2px;">${escHtml(c.detail)}</div>` : ''}
      </td>
    </tr>`).join('');

  const scoreSection = (previousScore !== null && previousScore !== undefined && currentScore !== null)
    ? `<div style="display:flex;gap:16px;margin-top:16px;">
        <div style="flex:1;background:#fff;border-radius:10px;padding:14px;border:1px solid #e2e8f0;text-align:center;">
          <div style="font-size:11px;color:#64748b;margin-bottom:4px;">${isAr ? 'الدرجة السابقة' : 'Previous Score'}</div>
          <div style="font-size:24px;font-weight:700;color:#94a3b8;">${previousScore}</div>
        </div>
        <div style="flex:1;background:#fff;border-radius:10px;padding:14px;border:1px solid #e2e8f0;text-align:center;">
          <div style="font-size:11px;color:#64748b;margin-bottom:4px;">${isAr ? 'الدرجة الحالية' : 'Current Score'}</div>
          <div style="font-size:24px;font-weight:700;color:${currentScore >= 75 ? '#22c55e' : currentScore >= 55 ? '#eab308' : '#ef4444'};">${currentScore}</div>
        </div>
      </div>` : '';

  const html = `
    <div dir="${isAr ? 'rtl' : 'ltr'}" style="font-family:${isAr ? 'Tahoma,Arial' : 'Arial'},sans-serif;max-width:560px;margin:0 auto;background:#f9fafb;padding:24px;border-radius:12px;">

      <!-- Header -->
      <div style="background:#070d1a;border-radius:10px;padding:20px 24px;margin-bottom:20px;position:relative;overflow:hidden;">
        <div style="display:flex;align-items:center;gap:12px;margin-bottom:16px;">
          <div style="width:36px;height:36px;background:#22d3ee;border-radius:8px;display:flex;align-items:center;justify-content:center;font-weight:800;font-size:16px;color:#000;flex-shrink:0;">S</div>
          <div>
            <div style="font-size:16px;font-weight:700;color:#fff;">SEC</div>
            <div style="font-size:11px;color:#94a3b8;">${isAr ? 'منصة الأمن السيبراني' : 'Cybersecurity Platform'}</div>
          </div>
          <div style="margin-${isAr ? 'right' : 'left'}:auto;background:${SEV_BG[topSev]};color:${SEV_COLOR[topSev]};
            font-size:11px;font-weight:700;padding:4px 12px;border-radius:99px;border:1px solid ${SEV_COLOR[topSev]}44;">
            ${isAr ? '⚠️ تنبيه مراقبة' : '⚠️ Monitoring Alert'}
          </div>
        </div>
        <div style="font-size:20px;font-weight:700;color:#fff;margin-bottom:6px;">
          ${isAr ? 'تغييرات أمنية مكتشفة' : 'Security Changes Detected'}
        </div>
        <div style="font-size:13px;color:#94a3b8;">
          ${isAr ? 'الهدف:' : 'Target:'} <strong style="color:#22d3ee;">${escHtml(target)}</strong> &nbsp;|&nbsp; ${now}
        </div>
      </div>

      <!-- Score comparison -->
      ${scoreSection}

      <!-- Changes table -->
      <div style="background:#fff;border-radius:10px;overflow:hidden;margin-top:16px;border:1px solid #e2e8f0;">
        <div style="padding:12px 14px;background:#f8fafc;border-bottom:1px solid #e2e8f0;">
          <span style="font-size:12px;font-weight:600;color:#64748b;text-transform:uppercase;letter-spacing:0.05em;">
            ${isAr ? `التغييرات المكتشفة (${changes.length})` : `Detected Changes (${changes.length})`}
          </span>
        </div>
        <table style="width:100%;border-collapse:collapse;">
          <tbody>${changeRows}</tbody>
        </table>
      </div>

      <!-- CTA -->
      <div style="margin-top:16px;background:#fff;border-radius:10px;padding:16px;border:1px solid #e2e8f0;text-align:center;">
        <p style="font-size:13px;color:#334155;margin:0 0 12px;">
          ${isAr ? 'افتح منصة SEC لمراجعة التفاصيل الكاملة واتخاذ الإجراءات اللازمة.' : 'Open the SEC platform to review full details and take action.'}
        </p>
      </div>

      <!-- Footer -->
      <p style="text-align:center;font-size:11px;color:#94a3b8;margin-top:20px;">
        ${isAr ? 'إشعار تلقائي من نظام مراقبة SEC • لإلغاء الاشتراك راجع إعدادات المراقبة' : 'Automated alert from SEC Monitoring System • Manage alerts in monitoring settings'}
      </p>
    </div>`;

  try {
    const resend = new Resend(apiKey);
    const result = await resend.emails.send({ from: FROM_EMAIL, to: alertEmail, subject, html });

    if (result.error) {
      console.error('[alert] Resend error:', result.error);
      return res.status(400).json({ error: result.error.message });
    }
    return res.status(200).json({ ok: true, id: result.data?.id });
  } catch (err) {
    console.error('[alert] Exception:', err.message);
    return res.status(500).json({ error: err.message });
  }
}
