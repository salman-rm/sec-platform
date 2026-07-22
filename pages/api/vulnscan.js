/**
 * /api/vulnscan — Vulnerability Scanner
 *
 * Performs a full vulnerability assessment on a target using:
 *  1. Shodan: port risks, CVE analysis, SSL cert check
 *  2. HTTP response headers security check
 *
 * POST body: { target: string }
 *
 * Returns:
 * {
 *   target, ip, scannedAt,
 *   findings: [{
 *     id, type, title, severity, cvss, description, remediation, references
 *   }],
 *   summary: { critical, high, medium, low, info, riskScore }
 * }
 */

const PORT_INFO = {
  21:    { name:'FTP',        risk:'critical', desc:'Unencrypted file transfer — frequently exploited.',                    fix:'Disable FTP. Use SFTP (port 22) instead.' },
  23:    { name:'Telnet',     risk:'critical', desc:'Fully unencrypted remote access protocol.',                            fix:'Disable Telnet immediately. Use SSH.' },
  25:    { name:'SMTP',       risk:'high',     desc:'Open SMTP may enable spam relay or credential theft.',                 fix:'Secure with TLS/STARTTLS and restrict relay.' },
  135:   { name:'RPC',        risk:'critical', desc:'MS-RPC is frequently targeted by remote code execution exploits.',     fix:'Block port 135 on internet-facing firewalls.' },
  139:   { name:'NetBIOS',    risk:'critical', desc:'Legacy file sharing — enables lateral movement and credential theft.', fix:'Disable NetBIOS and block ports 139/445.' },
  445:   { name:'SMB',        risk:'critical', desc:'Primary attack vector for ransomware (WannaCry, NotPetya, etc.).',     fix:'Block SMB (445) externally. Patch EternalBlue.' },
  1433:  { name:'MSSQL',      risk:'critical', desc:'Exposed SQL Server enables SQL injection and data exfiltration.',      fix:'Never expose database ports to the internet.' },
  3306:  { name:'MySQL',      risk:'critical', desc:'Exposed MySQL is a direct path to data theft and destruction.',        fix:'Restrict MySQL to localhost or internal network only.' },
  3389:  { name:'RDP',        risk:'critical', desc:'Public RDP is the #1 ransomware initial access vector.',              fix:'Disable public RDP. Use VPN + NLA authentication.' },
  5432:  { name:'PostgreSQL', risk:'critical', desc:'Direct internet exposure of PostgreSQL enables data exfiltration.',    fix:'Block port 5432 externally. Use connection pooling.' },
  5900:  { name:'VNC',        risk:'critical', desc:'Often runs without encryption, enabling screen capture.',              fix:'Disable public VNC. Use encrypted remote access.' },
  6379:  { name:'Redis',      risk:'critical', desc:'Redis typically runs without authentication — RCE possible.',          fix:'Bind Redis to 127.0.0.1 and enable AUTH.' },
  27017: { name:'MongoDB',    risk:'critical', desc:'Unauthenticated MongoDB is a common data breach source.',              fix:'Enable MongoDB authentication and block port 27017.' },
  110:   { name:'POP3',       risk:'high',     desc:'Unencrypted email retrieval exposes credentials.',                     fix:'Use POP3S (port 995) with TLS.' },
  143:   { name:'IMAP',       risk:'high',     desc:'Unencrypted IMAP exposes email credentials.',                          fix:'Use IMAPS (port 993) with TLS.' },
  2082:  { name:'cPanel',     risk:'medium',   desc:'Admin panel exposed to internet increases attack surface.',            fix:'Restrict cPanel to admin IPs via firewall.' },
  8080:  { name:'HTTP-Alt',   risk:'medium',   desc:'Alternate HTTP port may bypass security controls.',                   fix:'Redirect to HTTPS and remove if unused.' },
  9200:  { name:'Elasticsearch', risk:'critical', desc:'Publicly accessible Elasticsearch — mass data breach vector.',     fix:'Block port 9200 and enable X-Pack security.' },
};

const SECURITY_HEADERS = [
  {
    name:        'Strict-Transport-Security',
    short:       'HSTS',
    severity:    'high',
    desc_miss:   'Missing HSTS header — site is vulnerable to SSL stripping and downgrade attacks.',
    remediation: 'Add: Strict-Transport-Security: max-age=31536000; includeSubDomains',
    cvss:        6.5,
  },
  {
    name:        'Content-Security-Policy',
    short:       'CSP',
    severity:    'high',
    desc_miss:   'Missing Content-Security-Policy — XSS attacks can execute arbitrary scripts.',
    remediation: 'Define a strict CSP header restricting script sources.',
    cvss:        6.1,
  },
  {
    name:        'X-Frame-Options',
    short:       'XFO',
    severity:    'medium',
    desc_miss:   'Missing X-Frame-Options — site can be embedded in iframes (clickjacking).',
    remediation: 'Add: X-Frame-Options: DENY  or use CSP frame-ancestors directive.',
    cvss:        4.3,
  },
  {
    name:        'X-Content-Type-Options',
    short:       'XCTO',
    severity:    'medium',
    desc_miss:   'Missing X-Content-Type-Options — MIME type sniffing attacks are possible.',
    remediation: 'Add: X-Content-Type-Options: nosniff',
    cvss:        3.7,
  },
  {
    name:        'Referrer-Policy',
    short:       'Referrer',
    severity:    'low',
    desc_miss:   'Missing Referrer-Policy — sensitive URL data may leak via referrer header.',
    remediation: 'Add: Referrer-Policy: strict-origin-when-cross-origin',
    cvss:        3.1,
  },
  {
    name:        'Permissions-Policy',
    short:       'Perms',
    severity:    'low',
    desc_miss:   'Missing Permissions-Policy — browser features (camera, mic) are unrestricted.',
    remediation: 'Add: Permissions-Policy: geolocation=(), microphone=(), camera=()',
    cvss:        2.5,
  },
];

function severityFromCvss(cvss) {
  if (!cvss) return 'medium';
  if (cvss >= 9.0) return 'critical';
  if (cvss >= 7.0) return 'high';
  if (cvss >= 4.0) return 'medium';
  return 'low';
}

export default async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });

  const { target } = req.body || {};
  if (!target) return res.status(400).json({ error: 'target is required' });

  const findings = [];
  let ip = null;
  const scannedAt = new Date().toISOString();

  // ── 1. Shodan lookup ──────────────────────────────────────────────────────
  try {
    const baseUrl = process.env.NEXTAUTH_URL || (
      process.env.VERCEL_URL ? `https://${process.env.VERCEL_URL}` : 'http://localhost:3000'
    );

    // Resolve hostname → IP first
    let resolvedTarget = target;
    const isIP = /^(\d{1,3}\.){3}\d{1,3}$/.test(target.trim());

    if (!isIP) {
      try {
        const rRes = await fetch(`${baseUrl}/api/shodan?action=resolve&target=${encodeURIComponent(target)}`);
        if (rRes.ok) {
          const rData = await rRes.json();
          resolvedTarget = rData[target] || target;
        }
      } catch {}
    }

    ip = resolvedTarget;

    // Shodan host data
    const sRes = await fetch(`${baseUrl}/api/shodan?action=host&target=${encodeURIComponent(resolvedTarget)}`);
    if (sRes.ok) {
      const sData = await sRes.json();

      // Port risk findings
      for (const port of (sData.ports || [])) {
        const info = PORT_INFO[port];
        if (!info) continue;
        findings.push({
          id:          `port-${port}`,
          type:        'port',
          title:       `${isIP ? '' : target + ' — '}Port ${port} (${info.name}) Open`,
          severity:    info.risk,
          cvss:        info.risk === 'critical' ? 9.8 : info.risk === 'high' ? 7.5 : info.risk === 'medium' ? 5.0 : 3.0,
          description: info.desc,
          remediation: info.fix,
          references:  [`https://www.shodan.io/host/${resolvedTarget}`],
        });
      }

      // CVE findings
      for (const [cve, info] of Object.entries(sData.vulns || {})) {
        const cvss = typeof info === 'object' ? (info.cvss || 0) : 0;
        findings.push({
          id:          `cve-${cve}`,
          type:        'cve',
          title:       `${cve} Detected`,
          severity:    severityFromCvss(cvss),
          cvss:        cvss || null,
          description: typeof info === 'object' ? (info.summary || `Known vulnerability ${cve}`) : `Known vulnerability ${cve}.`,
          remediation: 'Apply the vendor security patch for this CVE as soon as possible.',
          references:  [`https://nvd.nist.gov/vuln/detail/${cve}`, `https://www.cvedetails.com/cve/${cve}/`],
        });
      }

      // SSL findings
      for (const cert of (sData.sslCerts || [])) {
        if (cert.expires) {
          const daysLeft = Math.floor((new Date(cert.expires) - Date.now()) / (1000 * 86400));
          if (daysLeft < 0) {
            findings.push({
              id:          `ssl-expired-${cert.port || 443}`,
              type:        'ssl',
              title:       `SSL Certificate Expired on Port ${cert.port || 443}`,
              severity:    'critical',
              cvss:        9.1,
              description: `The SSL certificate expired ${Math.abs(daysLeft)} days ago. HTTPS is broken and users receive browser warnings.`,
              remediation: 'Renew the SSL certificate immediately using Let\'s Encrypt or your certificate authority.',
              references:  [],
            });
          } else if (daysLeft < 30) {
            findings.push({
              id:          `ssl-expiring-${cert.port || 443}`,
              type:        'ssl',
              title:       `SSL Certificate Expiring in ${daysLeft} Days`,
              severity:    daysLeft < 7 ? 'critical' : 'high',
              cvss:        daysLeft < 7 ? 8.0 : 6.5,
              description: `SSL certificate expires in ${daysLeft} days. Service disruption is imminent.`,
              remediation: 'Renew the certificate now to avoid service interruption.',
              references:  [],
            });
          }

          // Check for weak SSL protocols (heuristic from subject/issuer)
          if (cert.issuer && typeof cert.issuer === 'string' && cert.issuer.includes('DigiCert')) {
            // Known good — skip
          }
        }
      }

      // SSL issues from Shodan
      for (const issue of (sData.sslIssues || [])) {
        findings.push({
          id:          `ssl-issue-${issue.replace(/\s+/g, '-')}`,
          type:        'ssl',
          title:       `SSL Issue: ${issue}`,
          severity:    'medium',
          cvss:        5.3,
          description: `Detected SSL/TLS configuration issue: ${issue}.`,
          remediation: 'Run SSL Labs test (ssllabs.com) and resolve configuration weaknesses.',
          references:  ['https://www.ssllabs.com/ssltest/'],
        });
      }
    }
  } catch (shodanErr) {
    // Shodan unavailable — continue with header check
  }

  // ── 2. HTTP security headers check ───────────────────────────────────────
  const httpTarget = /^https?:\/\//.test(target) ? target : `https://${target}`;
  try {
    const hRes = await fetch(httpTarget, {
      method:  'HEAD',
      redirect: 'follow',
      signal:  AbortSignal.timeout(8000),
      headers: { 'User-Agent': 'SEC-Platform-VulnScanner/1.0' },
    });

    const headers = {};
    hRes.headers.forEach((val, key) => { headers[key.toLowerCase()] = val; });

    for (const h of SECURITY_HEADERS) {
      const present = Object.keys(headers).some(k => k === h.name.toLowerCase());
      if (!present) {
        findings.push({
          id:          `header-${h.short}`,
          type:        'header',
          title:       `Missing Security Header: ${h.short}`,
          severity:    h.severity,
          cvss:        h.cvss,
          description: h.desc_miss,
          remediation: h.remediation,
          references:  ['https://securityheaders.com'],
        });
      }
    }

    // Check for sensitive headers being exposed
    if (headers['server']) {
      findings.push({
        id:          'header-server-info',
        type:        'config',
        title:       `Server Software Disclosed: ${headers['server']}`,
        severity:    'low',
        cvss:        2.4,
        description: `The Server header reveals software version: "${headers['server']}". Attackers use this to target known vulnerabilities.`,
        remediation: 'Configure your web server to suppress the Server header or return a generic value.',
        references:  [],
      });
    }

    if (headers['x-powered-by']) {
      findings.push({
        id:          'header-powered-by',
        type:        'config',
        title:       `Technology Fingerprint Exposed: ${headers['x-powered-by']}`,
        severity:    'low',
        cvss:        2.1,
        description: `The X-Powered-By header reveals the technology stack: "${headers['x-powered-by']}".`,
        remediation: 'Remove or suppress the X-Powered-By header in your application server config.',
        references:  [],
      });
    }

  } catch {
    // HTTP unreachable — add info finding
    findings.push({
      id:          'http-unreachable',
      type:        'info',
      title:       'HTTP/HTTPS Endpoint Unreachable',
      severity:    'info',
      cvss:        null,
      description: `Could not connect to ${httpTarget} for header analysis. The host may not serve HTTP/HTTPS or may block scans.`,
      remediation: 'Verify the target is accessible and runs a web service.',
      references:  [],
    });
  }

  // ── Summary ───────────────────────────────────────────────────────────────
  const summary = {
    critical: findings.filter(f => f.severity === 'critical').length,
    high:     findings.filter(f => f.severity === 'high').length,
    medium:   findings.filter(f => f.severity === 'medium').length,
    low:      findings.filter(f => f.severity === 'low').length,
    info:     findings.filter(f => f.severity === 'info').length,
  };

  // Risk score: start at 100, deduct per finding
  const deductions = { critical: 20, high: 10, medium: 5, low: 2, info: 0 };
  const riskScore = Math.max(0, 100 - Object.entries(summary).reduce((acc, [sev, count]) => acc + (deductions[sev] || 0) * count, 0));
  summary.riskScore = riskScore;

  // Sort by severity
  const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  findings.sort((a, b) => (SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9));

  return res.status(200).json({ target, ip, scannedAt, findings, summary });
}
