/**
 * /api/iocfeed — Live IOC Feed
 *
 * Aggregates recent malicious indicators from:
 *  1. AlienVault OTX — latest threat pulses & indicators
 *  2. AbuseIPDB      — top blacklisted IPs (if key available)
 *
 * GET /api/iocfeed?limit=50&type=all
 *   type: 'all' | 'ip' | 'domain' | 'hash' | 'url'
 *
 * Returns: { indicators: [...], pulses: [...], meta: { sources, fetchedAt } }
 */

export default async function handler(req, res) {
  if (req.method !== 'GET') return res.status(405).json({ error: 'Method not allowed' });

  const OTX_KEY     = process.env.OTX_API_KEY;
  const ABUSE_KEY   = process.env.ABUSEIPDB_API_KEY;
  const limit       = Math.min(parseInt(req.query.limit) || 50, 100);
  const typeFilter  = req.query.type || 'all';

  const indicators = [];
  const pulses     = [];
  const sources    = [];

  // ── 1. OTX Subscribed Pulses ──────────────────────────────────────────────
  if (OTX_KEY) {
    try {
      const since = new Date(Date.now() - 72 * 3600 * 1000).toISOString().split('T')[0]; // 72 hours ago
      const otxRes = await fetch(
        `https://otx.alienvault.com/api/v1/pulses/subscribed?modified_since=${since}&limit=15`,
        { headers: { 'X-OTX-API-KEY': OTX_KEY }, signal: AbortSignal.timeout(8000) }
      );
      if (otxRes.ok) {
        const otxData = await otxRes.json();
        const pulsesRaw = otxData.results || [];

        for (const pulse of pulsesRaw.slice(0, 10)) {
          pulses.push({
            id:       pulse.id,
            name:     pulse.name,
            modified: pulse.modified?.split('T')[0],
            tlp:      pulse.tlp || 'white',
            tags:     (pulse.tags || []).slice(0, 5),
            adversary:pulse.adversary || null,
            iocCount: pulse.indicator_count || 0,
            malwareFamilies: (pulse.malware_families || []).slice(0, 3).map(m => m.display_name || m),
          });

          // Extract indicators from this pulse
          for (const ind of (pulse.indicators || []).slice(0, 10)) {
            const type = normalizeOTXType(ind.type);
            if (!type) continue;
            if (typeFilter !== 'all' && type !== typeFilter) continue;
            indicators.push({
              ioc:       ind.indicator,
              type,
              source:    'OTX',
              pulse:     pulse.name,
              tlp:       pulse.tlp || 'white',
              tags:      (pulse.tags || []).slice(0, 4),
              severity:  getPulseSeverity(pulse),
              seenAt:    ind.created || pulse.modified,
            });
          }
        }
        sources.push('AlienVault OTX');
      }
    } catch (e) {
      // OTX unavailable — skip
    }
  }

  // If OTX key is available but no subscribed pulses, try activity feed
  if (OTX_KEY && indicators.length < 10) {
    try {
      const types = typeFilter === 'all'
        ? ['IPv4', 'domain', 'hostname', 'URL', 'FileHash-MD5']
        : [mapTypeToOTX(typeFilter)];

      for (const t of types.slice(0, 2)) {
        const feedRes = await fetch(
          `https://otx.alienvault.com/api/v1/indicators/types?type=${t}&limit=20`,
          { headers: { 'X-OTX-API-KEY': OTX_KEY }, signal: AbortSignal.timeout(5000) }
        );
        if (feedRes.ok) {
          const feedData = await feedRes.json();
          for (const ind of (feedData.results || []).slice(0, 8)) {
            const type = normalizeOTXType(t);
            if (!type) continue;
            if (indicators.some(i => i.ioc === ind.indicator)) continue;
            indicators.push({
              ioc:      ind.indicator,
              type,
              source:   'OTX Feed',
              tags:     [],
              severity: 'medium',
              seenAt:   ind.created,
            });
          }
        }
      }
    } catch (e) { /* skip */ }
  }

  // ── 2. AbuseIPDB Blacklist ────────────────────────────────────────────────
  if (ABUSE_KEY && (typeFilter === 'all' || typeFilter === 'ip')) {
    try {
      const abuseRes = await fetch(
        'https://api.abuseipdb.com/api/v2/blacklist?confidenceMinimum=85&limit=30',
        {
          headers: { 'Key': ABUSE_KEY, 'Accept': 'application/json' },
          signal: AbortSignal.timeout(8000),
        }
      );
      if (abuseRes.ok) {
        const abuseData = await abuseRes.json();
        for (const entry of (abuseData.data || []).slice(0, 25)) {
          if (indicators.some(i => i.ioc === entry.ipAddress)) continue;
          indicators.push({
            ioc:        entry.ipAddress,
            type:       'ip',
            source:     'AbuseIPDB',
            confidence: entry.abuseConfidenceScore,
            country:    entry.countryCode,
            reports:    entry.totalReports,
            severity:   entry.abuseConfidenceScore >= 90 ? 'critical' : 'high',
            seenAt:     entry.lastReportedAt,
            tags:       [],
          });
        }
        sources.push('AbuseIPDB');
      }
    } catch (e) { /* skip */ }
  }

  // ── Fallback: sample static feed (when no API keys) ──────────────────────
  if (indicators.length === 0 && pulses.length === 0) {
    indicators.push(
      { ioc: '45.95.147.102',        type: 'ip',     source: 'Demo',    severity: 'critical', tags: ['scanner', 'ssh-brute'], seenAt: new Date().toISOString() },
      { ioc: 'malware-c2.example.tk', type: 'domain', source: 'Demo',    severity: 'high',     tags: ['c2', 'malware'],        seenAt: new Date().toISOString() },
      { ioc: '194.165.16.89',         type: 'ip',     source: 'Demo',    severity: 'high',     tags: ['botnet'],               seenAt: new Date().toISOString() },
      { ioc: 'phishing-page.xyz',     type: 'domain', source: 'Demo',    severity: 'high',     tags: ['phishing'],             seenAt: new Date().toISOString() },
    );
    pulses.push({ name: 'Demo Mode — Add OTX_API_KEY for live feeds', tags: ['demo'], iocCount: 0, modified: new Date().toISOString().split('T')[0], tlp: 'white' });
    sources.push('Demo (No API keys configured)');
  }

  // Sort by severity
  const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };
  indicators.sort((a, b) => (SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9));

  return res.status(200).json({
    indicators: indicators.slice(0, limit),
    pulses:     pulses.slice(0, 10),
    meta: {
      sources,
      fetchedAt: new Date().toISOString(),
      total:     indicators.length,
    },
  });
}

// ── Helpers ───────────────────────────────────────────────────────────────────

function normalizeOTXType(t) {
  const map = {
    'IPv4': 'ip', 'IPv6': 'ip',
    'domain': 'domain', 'hostname': 'domain',
    'URL': 'url',
    'FileHash-MD5': 'hash', 'FileHash-SHA1': 'hash', 'FileHash-SHA256': 'hash',
    'email': 'email',
  };
  return map[t] || null;
}

function mapTypeToOTX(type) {
  const map = { ip: 'IPv4', domain: 'domain', url: 'URL', hash: 'FileHash-MD5' };
  return map[type] || 'IPv4';
}

function getPulseSeverity(pulse) {
  const tags = (pulse.tags || []).join(' ').toLowerCase();
  if (tags.includes('ransomware') || tags.includes('apt') || tags.includes('critical')) return 'critical';
  if (tags.includes('malware') || tags.includes('exploit') || (pulse.indicator_count || 0) > 50) return 'high';
  return 'medium';
}
