/**
 * SEC Platform — AlienVault OTX Proxy
 *
 * GET /api/otx?target=<ip|domain>
 *
 * Returns combined OTX intelligence:
 *   - pulseCount       : how many threat reports mention this indicator
 *   - malwareFamilies  : malware strains associated with this IP/domain
 *   - exploitedCves    : CVEs actively exploited (from OTX pulses)
 *   - relatedIndicators: related IPs, domains, URLs, file hashes
 *   - reputation       : OTX reputation score (if available)
 *   - tags             : community tags from pulses
 *   - firstSeen / lastSeen
 *   - threatScore      : 0-100 derived score (higher = more dangerous)
 *
 * Setup:
 *   1. Sign up free at https://otx.alienvault.com
 *   2. Go to Settings → API Key
 *   3. Add to .env.local: OTX_API_KEY=<your_key>
 */

const OTX_BASE = 'https://otx.alienvault.com/api/v1';
const OTX_KEY  = process.env.OTX_API_KEY?.trim();
const TIMEOUT  = 10000;

// ── Helpers ───────────────────────────────────────────────────────────────────

function isIPv4(s) {
  return /^(\d{1,3}\.){3}\d{1,3}$/.test(s);
}

async function otxFetch(path) {
  const res = await fetch(`${OTX_BASE}${path}`, {
    headers: {
      'X-OTX-API-KEY': OTX_KEY,
      'Accept': 'application/json',
    },
    signal: AbortSignal.timeout(TIMEOUT),
  });
  if (!res.ok) throw new Error(`OTX ${path} → HTTP ${res.status}`);
  return res.json();
}

// ── Handler ───────────────────────────────────────────────────────────────────

export default async function handler(req, res) {
  if (req.method !== 'GET') return res.status(405).json({ error: 'Method not allowed' });

  if (!OTX_KEY) {
    return res.status(503).json({
      error: 'OTX_API_KEY not set. Get a free key at https://otx.alienvault.com → Settings → API Key',
    });
  }

  const { target } = req.query;
  if (!target?.trim()) return res.status(400).json({ error: 'Missing target parameter' });

  const t          = target.trim();
  const indicatorType = isIPv4(t) ? 'IPv4' : 'domain';

  try {
    // ── Fetch all sections in parallel ────────────────────────────────────
    const sections = ['general', 'malware', 'url_list', 'passive_dns'];

    const results = await Promise.allSettled(
      sections.map(s => otxFetch(`/indicators/${indicatorType}/${encodeURIComponent(t)}/${s}`))
    );

    const [genRes, malRes, urlRes, dnsRes] = results.map(r =>
      r.status === 'fulfilled' ? r.value : null
    );

    // ── general: pulse count, reputation, tags, CVEs ─────────────────────
    const pulseInfo      = genRes?.pulse_info || {};
    const pulseCount     = pulseInfo.count || 0;
    const reputation     = genRes?.reputation ?? null;
    const asn            = genRes?.asn || null;
    const countryCode    = genRes?.country_code || null;

    // Extract tags from pulses
    const allTags = new Set();
    const allMalware = new Set();
    const exploitedCves = new Set();

    (pulseInfo.pulses || []).forEach(pulse => {
      (pulse.tags || []).forEach(t => allTags.add(t.toLowerCase()));
      (pulse.malware_families || []).forEach(m => allMalware.add(m.display_name || m.id || m));
      (pulse.attack_ids || []).forEach(a => {
        if (a.display_name?.toLowerCase().includes('cve-') || a.id?.toLowerCase().includes('cve-')) {
          exploitedCves.add(a.display_name || a.id);
        }
      });
      // Also extract CVEs from pulse name/description
      const cveMatches = ((pulse.name || '') + ' ' + (pulse.description || '')).match(/CVE-\d{4}-\d+/gi) || [];
      cveMatches.forEach(c => exploitedCves.add(c.toUpperCase()));
    });

    // ── malware section ───────────────────────────────────────────────────
    (malRes?.data || []).slice(0, 10).forEach(entry => {
      const family = entry.detections?.family || entry.hash || null;
      if (family && typeof family === 'string') allMalware.add(family);
    });

    // ── URL list (related URLs) ───────────────────────────────────────────
    const relatedUrls = (urlRes?.url_list || [])
      .slice(0, 8)
      .map(u => ({ url: u.url, result: u.result?.safebrowsing?.threat || null }))
      .filter(u => u.url);

    // ── Passive DNS (related hostnames) ──────────────────────────────────
    const relatedDns = (dnsRes?.passive_dns || [])
      .slice(0, 8)
      .map(d => ({ hostname: d.hostname, address: d.address, last: d.last }))
      .filter(d => d.hostname);

    // ── Threat score: 0-100 ───────────────────────────────────────────────
    // Formula: pulses carry most weight, malware and exploited CVEs add to it
    let threatScore = 0;
    if (pulseCount > 0)                  threatScore += Math.min(pulseCount * 5, 50);
    if (allMalware.size > 0)             threatScore += Math.min(allMalware.size * 10, 30);
    if (exploitedCves.size > 0)          threatScore += Math.min(exploitedCves.size * 5, 20);
    if (reputation !== null && reputation < 0) threatScore = Math.max(threatScore, 60);
    threatScore = Math.min(threatScore, 100);

    // ── Build response ────────────────────────────────────────────────────
    return res.status(200).json({
      target:             t,
      indicatorType,
      pulseCount,
      reputation,
      asn,
      countryCode,
      malwareFamilies:    [...allMalware].slice(0, 10),
      exploitedCves:      [...exploitedCves].slice(0, 15),
      tags:               [...allTags].slice(0, 20),
      relatedUrls,
      relatedDns,
      threatScore,
      // Raw pulse count breakdown for display
      pulseSources:       (pulseInfo.pulses || []).slice(0, 5).map(p => ({
        name:        p.name,
        author:      p.author_name,
        modified:    p.modified,
        tlp:         p.tlp,
        tagCount:    (p.tags || []).length,
      })),
    });

  } catch (err) {
    console.error('[otx]', err.message);
    return res.status(500).json({ error: err.message || 'OTX fetch failed' });
  }
}
