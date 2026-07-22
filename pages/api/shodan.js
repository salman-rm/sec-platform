/**
 * SEC Platform — Shodan Proxy API Route
 *
 * Endpoints:
 *   GET /api/shodan?action=resolve&target=example.com  → resolves domain → IP
 *   GET /api/shodan?action=host&target=1.2.3.4         → full host data from Shodan
 *
 * Key never reaches the browser. All calls are server-to-server.
 */

const SHODAN_KEY = process.env.SHODAN_API_KEY?.trim();

// ── Helpers ───────────────────────────────────────────────────────────────────

function parseSSL(sslData) {
  if (!sslData) return null;
  const cert = sslData.cert || {};
  const sub  = cert.subject || {};
  const iss  = cert.issuer  || {};

  let expired     = false;
  let expiringSoon = false;
  const expiresStr = cert.expires;
  if (expiresStr) {
    const exp = new Date(expiresStr);
    const now = new Date();
    expired      = exp < now;
    expiringSoon = !expired && (exp - now) < 30 * 24 * 60 * 60 * 1000; // 30 days
  }

  return {
    subject:      sub.CN || sub.O || null,
    issuer:       iss.CN || iss.O || null,
    expires:      expiresStr || null,
    expired,
    expiringSoon,
    selfSigned:   (sub.CN === iss.CN && !!sub.CN) || false,
    version:      sslData.version || null,
    cipher:       sslData.cipher?.name || null,
    bits:         sslData.cipher?.bits || null,
    altNames:     cert.extensions?.subjectAltName?.split(', ').map(s => s.replace(/^DNS:/, '')) || [],
    issues:       [
      expired       && 'expired',
      expiringSoon  && 'expiringSoon',
      (sslData.cipher?.bits < 128) && 'weakCipher',
    ].filter(Boolean),
  };
}

function parseService(svc) {
  return {
    port:      svc.port,
    transport: svc.transport || 'tcp',
    product:   svc.product   || null,
    version:   svc.version   || null,
    cpe:       Array.isArray(svc.cpe) ? svc.cpe : (svc.cpe ? [svc.cpe] : []),
    banner:    typeof svc.data === 'string' ? svc.data.slice(0, 300) : null,
    hostname:  svc.hostnames?.[0] || null,
    http: svc.http ? {
      title:      svc.http.title      || null,
      server:     svc.http.server     || null,
      statusCode: svc.http.status     || null,
      location:   svc.http.location   || null,
    } : null,
    ssl: parseSSL(svc.ssl),
    tags: svc.tags || [],
  };
}

// ── Handler ───────────────────────────────────────────────────────────────────

export default async function handler(req, res) {
  if (req.method !== 'GET') return res.status(405).json({ error: 'Method not allowed' });

  if (!SHODAN_KEY) {
    return res.status(500).json({
      error: 'SHODAN_API_KEY is not set. Add it in Project Settings → Environment Variables.',
    });
  }

  const { action, target } = req.query;
  if (!action || !target) return res.status(400).json({ error: 'Missing action or target' });

  res.setHeader('Content-Type', 'application/json');

  try {
    // ── DNS Resolution ──────────────────────────────────────────────────────
    if (action === 'resolve') {
      const providers = [
        `https://1.1.1.1/dns-query?name=${encodeURIComponent(target)}&type=A`,
        `https://8.8.8.8/resolve?name=${encodeURIComponent(target)}&type=A`,
        `https://dns.google/resolve?name=${encodeURIComponent(target)}&type=A`,
      ];

      let ip = null;
      for (const url of providers) {
        try {
          const r = await fetch(url, { headers: { Accept: 'application/dns-json' }, signal: AbortSignal.timeout(4000) });
          const d = await r.json();
          const record = (d.Answer || []).find(a => a.type === 1);
          if (record?.data) { ip = record.data; break; }
        } catch { /* try next */ }
      }

      if (!ip) {
        return res.status(404).json({
          error: `Cannot resolve "${target}". Enter the IP address directly instead.`,
        });
      }

      return res.status(200).json({ [target]: ip });
    }

    // ── Host Lookup ─────────────────────────────────────────────────────────
    if (action === 'host') {
      const shodanRes = await fetch(
        `https://api.shodan.io/shodan/host/${encodeURIComponent(target)}?key=${SHODAN_KEY}`,
        { signal: AbortSignal.timeout(15000) }
      );

      if (shodanRes.status === 404) {
        return res.status(404).json({ error: 'No Shodan data for this IP' });
      }

      if (shodanRes.status === 401) {
        const body = await shodanRes.text();
        // HTML response = free-tier restriction on this IP
        if (body.trim().startsWith('<')) {
          return res.status(401).json({ error: 'No Shodan data available for this IP on the free plan. Try a different target.' });
        }
        let detail = '';
        try { detail = JSON.parse(body)?.error || body; } catch { detail = body; }
        const msg = detail.toLowerCase().includes('credit')
          ? 'Shodan query credits exhausted — free tier allows 100/month. Check account.shodan.io'
          : `Shodan error: ${detail.slice(0, 120)}`;
        return res.status(401).json({ error: msg });
      }

      if (shodanRes.status === 429) {
        return res.status(429).json({ error: 'Shodan rate limit reached — wait a moment and try again' });
      }

      const text = await shodanRes.text();
      let raw;
      try { raw = JSON.parse(text); }
      catch { return res.status(502).json({ error: 'Shodan returned invalid JSON', status: shodanRes.status }); }

      if (raw.error) return res.status(400).json({ error: raw.error });

      // ── Parse services & SSL ──────────────────────────────────────────────
      const services = (raw.data || []).map(parseService);

      // Collect all SSL certs found across services
      const sslCerts = services
        .filter(s => s.ssl)
        .map(s => ({ port: s.port, ...s.ssl }));

      // Collect SSL issues for scoring
      const sslIssues = [...new Set(sslCerts.flatMap(c => c.issues || []))];

      // ── Build response ────────────────────────────────────────────────────
      return res.status(200).json({
        // Identity
        ip:          raw.ip_str,
        hostnames:   raw.hostnames  || [],
        domains:     raw.domains    || [],

        // Network
        org:         raw.org        || raw.isp || '—',
        isp:         raw.isp        || '—',
        asn:         raw.asn        || '—',

        // Location (Shodan)
        country:     raw.country_name  || '—',
        country_code:raw.country_code  || null,
        city:        raw.city          || null,
        latitude:    raw.latitude      || null,
        longitude:   raw.longitude     || null,

        // System
        os:          raw.os            || null,
        tags:        raw.tags          || [],

        // Ports & services
        ports:       raw.ports         || [],
        services,

        // SSL
        sslCerts,
        sslIssues,

        // Vulnerabilities (CVE → { cvss, verified, summary, references })
        vulns:       raw.vulns         || {},

        // Meta
        last_update: raw.last_update   || null,
        total_results: raw.total       || 1,
      });
    }

    return res.status(400).json({ error: `Unknown action: ${action}` });

  } catch (err) {
    console.error('[shodan proxy]', err);
    return res.status(500).json({ error: err.message || 'Internal server error' });
  }
}
