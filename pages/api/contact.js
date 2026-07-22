/**
 * /api/contact — Interest form handler
 * Sends an email notification via Resend when a prospect submits the form.
 *
 * Setup (one-time):
 *  1. npm install resend
 *  2. Sign up at https://resend.com → get your API key (free: 3,000 emails/month)
 *  3. Add to .env.local:  RESEND_API_KEY=re_xxxxxxxxxxxx
 *
 * FROM address:
 *  - During testing: use "onboarding@resend.dev" (no domain setup needed)
 *  - In production:  add & verify your domain at resend.com/domains
 *    then change FROM to e.g. "SEC Platform <noreply@yourdomain.com>"
 */

import { Resend } from 'resend';

const TO_EMAIL   = 'vso083565@gmail.com';
const FROM_EMAIL = 'SEC Platform <onboarding@resend.dev>';  // change after verifying domain

export default async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  const apiKey = process.env.RESEND_API_KEY;
  if (!apiKey) {
    return res.status(503).json({ error: 'Email service not configured. Add RESEND_API_KEY to .env.local' });
  }

  const { name, phone, message, lang } = req.body || {};

  if (!name?.trim() || !phone?.trim()) {
    return res.status(400).json({ error: lang === 'ar' ? 'الاسم ورقم الجوال مطلوبان' : 'Name and phone are required' });
  }

  const submittedAt = new Date().toLocaleString('ar-KW', {
    timeZone: 'Asia/Kuwait',
    dateStyle: 'full',
    timeStyle: 'short',
  });

  const resend = new Resend(apiKey);

  try {
    const result = await resend.emails.send({
      from:    FROM_EMAIL,
      to:      TO_EMAIL,
      subject: `🔔 طلب انضمام جديد — ${name.trim()}`,
      html: `
        <div dir="rtl" style="font-family:Arial,sans-serif;max-width:520px;margin:0 auto;background:#f9fafb;padding:24px;border-radius:12px;">
          <div style="background:#070d1a;border-radius:10px;padding:20px 24px;margin-bottom:20px;">
            <h2 style="color:#22d3ee;margin:0 0 4px;font-size:18px;">طلب انضمام جديد</h2>
            <p style="color:#94a3b8;margin:0;font-size:13px;">منصة SEC — نموذج التواصل</p>
          </div>

          <table style="width:100%;border-collapse:collapse;background:#fff;border-radius:10px;overflow:hidden;">
            <tr style="border-bottom:1px solid #f1f5f9;">
              <td style="padding:14px 16px;color:#64748b;font-size:13px;width:130px;">الاسم</td>
              <td style="padding:14px 16px;color:#0f172a;font-weight:600;font-size:14px;">${escHtml(name.trim())}</td>
            </tr>
            <tr style="border-bottom:1px solid #f1f5f9;">
              <td style="padding:14px 16px;color:#64748b;font-size:13px;">رقم الجوال</td>
              <td style="padding:14px 16px;color:#0f172a;font-weight:600;font-size:14px;direction:ltr;">${escHtml(phone.trim())}</td>
            </tr>
            <tr style="border-bottom:${message?.trim() ? '1px solid #f1f5f9' : 'none'};">
              <td style="padding:14px 16px;color:#64748b;font-size:13px;">وقت الطلب</td>
              <td style="padding:14px 16px;color:#0f172a;font-size:13px;">${submittedAt}</td>
            </tr>
            ${message?.trim() ? `
            <tr>
              <td style="padding:14px 16px;color:#64748b;font-size:13px;vertical-align:top;">الرسالة</td>
              <td style="padding:14px 16px;color:#334155;font-size:13px;line-height:1.6;">${escHtml(message.trim())}</td>
            </tr>` : ''}
          </table>

          <p style="margin-top:20px;color:#94a3b8;font-size:12px;text-align:center;">
            هذا إشعار تلقائي من منصة SEC
          </p>
        </div>
      `,
    });

    // Resend returns { data: { id }, error: null } on success
    // or { data: null, error: { name, message, statusCode } } on failure
    if (result.error) {
      console.error('[contact] Resend API error:', result.error);
      return res.status(400).json({
        error: result.error.message || 'Resend rejected the request',
        resend_code: result.error.name,
      });
    }

    return res.status(200).json({ ok: true, id: result.data?.id });
  } catch (err) {
    console.error('[contact] Exception:', err?.message, err?.stack);
    return res.status(500).json({ error: err.message || 'Failed to send email' });
  }
}

function escHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}
