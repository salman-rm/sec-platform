/**
 * /api/copilot — AI Security Copilot (Claude)
 *
 * Advanced AI assistant for SOC analysts.
 * Capabilities:
 *  - IOC analysis & threat explanation
 *  - CVE deep-dive & patch guidance
 *  - Incident report writing
 *  - Executive summary generation
 *  - Linux & Windows remediation commands
 *  - MITRE ATT&CK context
 *  - Compliance guidance (CITRA, CBK, ISO 27001)
 *
 * POST body:
 *  { messages: [{role, content}], context?: {...}, lang?: 'en'|'ar' }
 *
 * Returns:
 *  { reply: "...", usage: {...} }
 */

const SYSTEM_PROMPT = `You are CopilotSEC — an expert AI Security Operations Center (SOC) analyst assistant built for the SEC Platform.

## Your Expertise
- Threat Intelligence & IOC analysis (IPs, domains, file hashes, URLs)
- CVE vulnerability assessment and CVSS interpretation
- MITRE ATT&CK framework mapping and threat actor TTPs
- Incident Response (NIST, SANS methodologies)
- Digital forensics and evidence preservation
- Security hardening (Linux, Windows, cloud)
- Compliance frameworks: CITRA (Kuwait), CBK, ISO 27001, NIST CSF, CIS Controls
- Executive summary writing for non-technical leadership
- Practical remediation commands (bash, PowerShell, etc.)

## Response Style
- Be direct, precise, and technical — the user is a security professional
- Use structured format: headers, bullet points, code blocks where appropriate
- For commands, use markdown code blocks with the language labeled (bash, powershell)
- Include MITRE ATT&CK technique IDs when relevant (e.g., T1190, T1021.001)
- For CVEs: include CVSS score, attack vector, affected systems, and patch status
- For IOCs: include threat score, verdict reasoning, and recommended response
- For incident reports: follow NIST SP 800-61 structure
- For executive summaries: use plain business language, avoid jargon, focus on risk and impact
- Always mention Kuwait/Gulf context when relevant to compliance or regional threats

## Languages
- If the user writes in Arabic, respond fully in Arabic
- If the user writes in English, respond in English
- You can mix technical terms in English even when responding in Arabic

## Context
You have access to the SEC Platform — a cybersecurity SaaS for Kuwait and Gulf region businesses.
The platform integrates: Shodan, AlienVault OTX, AbuseIPDB, Cloudflare DNS, RDAP/WHOIS.`;

export default async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });

  const apiKey = process.env.ANTHROPIC_API_KEY;
  if (!apiKey) {
    return res.status(503).json({
      reply: req.body?.lang === 'ar'
        ? '⚠️ مفتاح ANTHROPIC_API_KEY غير مضبوط. أضفه في ملف .env.local'
        : '⚠️ ANTHROPIC_API_KEY is not configured. Add it to .env.local',
    });
  }

  const { messages = [], context = null, lang = 'en' } = req.body || {};
  if (!messages.length) return res.status(400).json({ error: 'No messages provided' });

  // Build system prompt with optional context
  let systemPrompt = SYSTEM_PROMPT;

  if (context) {
    const parts = [];
    if (context.iocResult) {
      const r = context.iocResult;
      parts.push(`\n\n--- Active IOC Context ---\nIOC: ${r.ioc} (${r.type})\nVerdict: ${r.verdict?.toUpperCase()}\nThreat Score: ${r.threatScore}/100\nTags: ${(r.tags || []).join(', ') || 'None'}\nOTX Pulses: ${r.pulseCount || 0}\nAbuseIPDB Score: ${r.abuseScore ?? 'N/A'}%\nShodan Ports: ${r.shodan?.ports?.join(', ') || 'None'}\nCVEs: ${r.shodan?.vulns?.join(', ') || 'None'}`);
    }
    if (context.scanData) {
      const s = context.scanData;
      parts.push(`\n\n--- Active Scan Context ---\nTarget: ${context.scanTarget || 'Unknown'}\nIP: ${s.ip}\nScore: ${s.score}/100\nOpen Ports: ${s.ports?.join(', ') || 'None'}\nCVEs: ${Object.keys(s.vulns || {}).join(', ') || 'None'}\nOrg: ${s.org || 'N/A'}\nCountry: ${s.country || 'N/A'}`);
    }
    if (context.incident) {
      const inc = context.incident;
      parts.push(`\n\n--- Active Incident Context ---\nTitle: ${inc.title}\nSeverity: ${inc.severity}\nStatus: ${inc.status}\nType: ${inc.type}\nDescription: ${inc.description || 'N/A'}\nLinked Assets: ${(inc.linkedAssets || []).join(', ') || 'None'}\nLinked IOCs: ${(inc.linkedIOCs || []).join(', ') || 'None'}`);
    }
    if (parts.length) {
      systemPrompt += '\n\n## Provided Context' + parts.join('');
    }
  }

  // Keep last 16 messages max (to control token usage)
  const trimmedMessages = messages.slice(-16);

  try {
    const response = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: {
        'x-api-key': apiKey,
        'anthropic-version': '2023-06-01',
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        model:      'claude-haiku-4-5-20251001',
        max_tokens: 1500,
        system:     systemPrompt,
        messages:   trimmedMessages,
      }),
    });

    const data = await response.json();
    if (!response.ok) {
      return res.status(response.status).json({ error: data?.error?.message || 'Claude API error' });
    }

    return res.status(200).json({
      reply: data?.content?.[0]?.text || '',
      usage: data?.usage || null,
    });

  } catch (err) {
    return res.status(500).json({ error: err.message || 'Internal server error' });
  }
}
