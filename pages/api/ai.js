/**
 * /api/ai — AI Security Assistant (Claude Haiku)
 *
 * POST body:
 *  { messages: [{role, content}], threats: [...], scanSummary: {...}, lang: 'en'|'ar' }
 *
 * Env var required:
 *  ANTHROPIC_API_KEY=sk-ant-...
 *
 * Returns:
 *  { reply: "..." }  or  { error: "..." }
 */

const SYSTEM_PROMPT_EN = `You are an expert cybersecurity advisor helping small business owners in Kuwait and the Gulf region understand their network security scan results.

Your role:
- Explain technical findings in simple, clear, non-technical language that a business owner can understand
- Prioritize what matters most and what action to take first
- Be concise and direct — no excessive jargon
- If a finding is serious, say so clearly but without causing panic
- Give practical, actionable advice
- When referencing specific ports or CVEs from the scan, explain what they mean for the business

Tone: professional, reassuring, and practical. You are a trusted advisor, not a robot.`;

const SYSTEM_PROMPT_AR = `أنت مستشار أمن سيبراني متخصص يساعد أصحاب الشركات الصغيرة في الكويت ومنطقة الخليج على فهم نتائج فحص أمان شبكاتهم.

دورك:
- اشرح النتائج التقنية بلغة بسيطة وواضحة يفهمها صاحب العمل
- رتّب الأولويات — ما الأهم وما يجب فعله أولاً
- كن موجزاً ومباشراً — تجنب المصطلحات التقنية المعقدة
- إذا كانت النتيجة خطيرة، صارحهم بذلك بوضوح دون إثارة ذعر مبالغ فيه
- قدّم نصائح عملية وقابلة للتنفيذ
- عند الإشارة لمنافذ أو ثغرات CVE محددة، اشرح ماذا تعني للشركة

الأسلوب: احترافي، مطمئن، وعملي. أنت مستشار موثوق وليس روبوتاً.`;

function buildSystemPrompt(lang, threats, scanSummary) {
  const base = lang === 'ar' ? SYSTEM_PROMPT_AR : SYSTEM_PROMPT_EN;

  const scanContext = scanSummary
    ? (lang === 'ar'
        ? `\n\n--- بيانات آخر فحص ---\nالهدف: ${scanSummary.target || 'غير محدد'}\nعنوان IP: ${scanSummary.ip || 'غير معروف'}\nدرجة الأمان: ${scanSummary.score ?? '—'}/100\nالتصنيف: ${scanSummary.grade || '—'}\nالمنافذ المفتوحة: ${scanSummary.portCount ?? 0}\nثغرات CVE: ${scanSummary.vulnCount ?? 0}\nالمنظمة/ISP: ${scanSummary.org || 'غير معروف'}\nالبلد: ${scanSummary.country || 'غير معروف'}`
        : `\n\n--- Latest Scan Data ---\nTarget: ${scanSummary.target || 'N/A'}\nIP: ${scanSummary.ip || 'Unknown'}\nSecurity Score: ${scanSummary.score ?? '—'}/100\nGrade: ${scanSummary.grade || '—'}\nOpen Ports: ${scanSummary.portCount ?? 0}\nCVE Vulnerabilities: ${scanSummary.vulnCount ?? 0}\nOrg/ISP: ${scanSummary.org || 'Unknown'}\nCountry: ${scanSummary.country || 'Unknown'}`)
    : '';

  const threatList = threats?.length
    ? (lang === 'ar'
        ? `\n\nالتهديدات المكتشفة:\n${threats.map((t, i) => `${i + 1}. [${t.severity}] ${t.type} — IP: ${t.ip}`).join('\n')}`
        : `\n\nDetected Threats:\n${threats.map((t, i) => `${i + 1}. [${t.severity}] ${t.type} — IP: ${t.ip}`).join('\n')}`)
    : '';

  return base + scanContext + threatList;
}

export default async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  const apiKey = process.env.ANTHROPIC_API_KEY;
  if (!apiKey) {
    return res.status(503).json({
      error: req.body?.lang === 'ar'
        ? 'مفتاح ANTHROPIC_API_KEY غير مضبوط في متغيرات البيئة.'
        : 'ANTHROPIC_API_KEY is not configured. Add it to your .env.local file.',
    });
  }

  const { messages = [], threats = [], scanSummary = null, lang = 'en' } = req.body || {};

  if (!messages.length) {
    return res.status(400).json({ error: 'No messages provided' });
  }

  // Cap conversation length to avoid large context costs
  const trimmed = messages.slice(-12);

  try {
    const response = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: {
        'x-api-key': apiKey,
        'anthropic-version': '2023-06-01',
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        model: 'claude-haiku-4-5-20251001',
        max_tokens: 600,
        system: buildSystemPrompt(lang, threats, scanSummary),
        messages: trimmed,
      }),
    });

    const data = await response.json();

    if (!response.ok) {
      const msg = data?.error?.message || `Claude API error (${response.status})`;
      return res.status(response.status).json({ error: msg });
    }

    const reply = data?.content?.[0]?.text || '';
    return res.status(200).json({ reply });

  } catch (err) {
    return res.status(500).json({ error: err.message || 'Internal server error' });
  }
}
