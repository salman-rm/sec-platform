/**
 * SEC Platform — Unified IOC Lookup API
 * Threat Hunting Layer 1: Multi-source IOC analysis
 *
 * GET /api/ioc?ioc=<value>
 *
 * Supported IOC types:
 *   - IPv4 address
 *   - Domain / hostname
 *   - File hash: MD5 (32), SHA1 (40), SHA256 (64)
 *
 * Sources:
 *   - AlienVault OTX  — all types (pulses, malware, passive_dns, url_list, file analysis)
 *   - Shodan          — IP only  (ports, services, vulns, org, ASN)
 *   - AbuseIPDB       — IP only  (abuse confidence score, reports, categories)
 *                       Requires ABUSEIPDB_API_KEY in .env.local
 */

const OTX_BASE   = 'https://otx.alienvault.com/api/v1';
const OTX_KEY    = process.env.OTX_API_KEY?.trim();
const SHODAN_KEY = process.env.SHODAN_API_KEY?.trim();
const ABUSE_KEY  = process.env.ABUSEIPDB_API_KEY?.trim();

// ── AbuseIPDB category map ────────────────────────────────────────────────────

const ABUSE_CATEGORIES = {
  1: 'DNS Compromise', 2: 'DNS Poisoning', 3: 'Fraud Orders', 4: 'DDoS Attack',
  5: 'FTP Brute-Force', 6: 'Ping of Death', 7: 'Phishing', 8: 'VoIP Fraud',
  9: 'Open Proxy', 10: 'Web Spam', 11: 'Email Spam', 12: 'Blog Spam',
  13: 'VPN IP', 14: 'Port Scan', 15: 'Hacking', 16: 'SQL Injection',
  17: 'Spoofing', 18: 'Brute-Force', 19: 'Bad Bot', 20: 'Exploited Host',
  21: 'Web App Attack', 22: 'SSH', 23: 'IoT Targeted',
};

// ── Type detection ─────────────────────────────────────────────────────────────

export function detectIOCType(s) {
  if (!s) return null;
  s = s.trim();
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(s))                                                  return 'ip';
  if (/^[0-9a-fA-F]{64}$/.test(s))                                                         return 'sha256';
  if (/^[0-9a-fA-F]{40}$/.test(s))                                                         return 'sha1';
  if (/^[0-9a-fA-F]{32}$/.test(s))                                                         return 'md5';
  if (/^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9\-]{2,})+$/.test(s))   return 'domain';
  return null;
}

function isHash(type) { return ['md5', 'sha1', 'sha256'].includes(type); }

// ── Fetch helpers ──────────────────────────────────────────────────────────────

async function otxFetch(path) {
  if (!OTX_KEY) return null;
  try {
    const r = await fetch(`${OTX_BASE}${path}`, {
      headers: { 'X-OTX-API-KEY': OTX_KEY },
      signal: AbortSignal.timeout(9000),
    });
    if (!r.ok) return null;
    return await r.json();
  } catch { return null; }
}

async function shodanHost(ip) {
  if (!SHODAN_KEY) return null;
  try {
    const r = await fetch(
      `https://api.shodan.io/shodan/host/${encodeURIComponent(ip)}?key=${SHODAN_KEY}`,
      { signal: AbortSignal.timeout(9000) }
    );
    if (r.status === 401 || r.status === 404) return null;
    if (!r.ok) return null;
    return await r.json();
  } catch { return null; }
}

async function abuseCheck(ip) {
  if (!ABUSE_KEY) return null;
  try {
    const r = await fetch(
      `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90&verbose`,
      {
        headers: { 'Key': ABUSE_KEY, 'Accept': 'application/json' },
        signal: AbortSignal.timeout(7000),
      }
    );
    if (!r.ok) return null;
    const d = await r.json();
    return d.data || null;
  } catch { return null; }
}

async function dnsResolve(domain) {
  try {
    const r = await fetch(
      `https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=A`,
      { signal: AbortSignal.timeout(5000) }
    );
    if (!r.ok) return [];
    const d = await r.json();
    return (d.Answer || []).filter(a => a.type === 1).map(a => a.data);
  } catch { return []; }
}

// ── Score helpers ──────────────────────────────────────────────────────────────

function calcThreatScore({ pulses = 0, malwareCount = 0, abuseScore = 0, avDetections = 0, avTotal = 0 }) {
  let score = 0;
  score += Math.min(pulses * 5, 40);
  score += Math.min(malwareCount * 10, 30);
  score += Math.round(abuseScore * 0.3);
  if (avTotal > 0) score += Math.round((avDetections / avTotal) * 30);
  return Math.min(Math.round(score), 100);
}

function calcVerdict(score) {
  if (score >= 65) return 'malicious';
  if (score >= 25) return 'suspicious';
  if (score > 0)   return 'suspicious';
  return 'clean';
}

// ── Pulse parser ───────────────────────────────────────────────────────────────

function parsePulses(pulseInfo) {
  if (!pulseInfo) return [];
  return (pulseInfo.pulses || []).slice(0, 8).map(p => ({
    id:              p.id,
    name:            p.name,
    author:          p.author_name,
    created:         p.created?.slice(0, 10),
    modified:        p.modified?.slice(0, 10),
    tlp:             p.tlp,
    tags:            (p.tags || []).slice(0, 8),
    malwareFamilies: (p.malware_families || []).map(f => f.display_name || f.id || String(f)).filter(Boolean),
    adversary:       p.adversary || null,
    targetedCountries: p.targeted_countries || [],
    description:     p.description ? p.description.slice(0, 200) : null,
  }));
}

// ── Main handler ───────────────────────────────────────────────────────────────

export default async function handler(req, res) {
  if (req.method !== 'GET') return res.status(405).json({ error: 'Method not allowed' });

  const ioc = req.query.ioc?.trim();
  if (!ioc) return res.status(400).json({ error: 'Missing ioc parameter' });

  const type = detectIOCType(ioc);
  if (!type) {
    return res.status(400).json({
      error: 'Unrecognized IOC format. Supported: IPv4, domain, MD5 (32 chars), SHA1 (40 chars), SHA256 (64 chars)',
    });
  }

  // ── IP Analysis ─────────────────────────────────────────────────────────────

  if (type === 'ip') {
    const [otxGen, otxMalware, otxDns, otxUrls, shodan, abuse] = await Promise.all([
      otxFetch(`/indicators/IPv4/${ioc}/general`),
      otxFetch(`/indicators/IPv4/${ioc}/malware`),
      otxFetch(`/indicators/IPv4/${ioc}/passive_dns`),
      otxFetch(`/indicators/IPv4/${ioc}/url_list`),
      shodanHost(ioc),
      abuseCheck(ioc),
    ]);

    const pulseCount   = otxGen?.pulse_info?.count || 0;
    const malwareCount = otxMalware?.result?.count || 0;
    const abuseScore   = abuse?.abuseConfidenceScore || 0;
    const threatScore  = calcThreatScore({ pulses: pulseCount, malwareCount, abuseScore });

    // Related domains: OTX passive_dns + Shodan hostnames (deduplicated)
    const dnsDomains = (otxDns?.passive_dns || []).map(d => ({
      hostname: d.hostname,
      first:    d.first?.slice(0, 10) || null,
      last:     d.last?.slice(0, 10)  || null,
      source:   'OTX',
    }));
    const shodanDomains = (shodan?.hostnames || []).map(h => ({
      hostname: h, first: null, last: null, source: 'Shodan',
    }));
    const seenHostnames = new Set();
    const relatedDomains = [...dnsDomains, ...shodanDomains]
      .filter(d => { if (seenHostnames.has(d.hostname)) return false; seenHostnames.add(d.hostname); return true; })
      .slice(0, 50);

    // Malware hashes associated with this IP
    const malwareSamples = (otxMalware?.result?.list || []).slice(0, 20).map(m => ({
      hash:  m.hash,
      date:  m.date_added?.slice(0, 10) || null,
      label: m.detections ? Object.values(m.detections).find(v => v) || null : null,
    }));

    // All tags across pulses
    const tags = [...new Set(
      (otxGen?.pulse_info?.pulses || []).flatMap(p => p.tags || [])
    )].slice(0, 20);

    // Abuse categories
    const abuseCategories = [...new Set(
      (abuse?.reports || []).flatMap(r => (r.categories || []).map(c => ABUSE_CATEGORIES[c] || `Cat ${c}`))
    )];

    // Shodan data
    const shodanData = shodan ? {
      ports:      shodan.ports || [],
      vulns:      Object.keys(shodan.vulns || {}),
      os:         shodan.os || null,
      lastUpdate: shodan.last_update || null,
      services:   (shodan.data || []).slice(0, 10).map(s => ({
        port:      s.port,
        transport: s.transport,
        product:   s.product || null,
        version:   s.version || null,
        banner:    s.data ? s.data.slice(0, 120) : null,
      })),
    } : null;

    return res.status(200).json({
      ioc, type,
      timestamp:     new Date().toISOString(),
      threatScore,
      verdict:       calcVerdict(threatScore),
      // OTX
      pulseCount,
      otxPulses:     parsePulses(otxGen?.pulse_info),
      tags,
      malwareSamples,
      malwareCount,
      relatedUrls:   (otxUrls?.url_list || []).slice(0, 15).map(u => u.url),
      // Geo
      country:       shodan?.country_name || otxGen?.country_name || null,
      countryCode:   shodan?.country_code || null,
      city:          shodan?.city || null,
      latitude:      shodan?.latitude || null,
      longitude:     shodan?.longitude || null,
      org:           shodan?.org || null,
      isp:           shodan?.isp || null,
      asn:           shodan?.asn || null,
      // Pivoting
      relatedDomains,
      // Shodan
      shodan:        shodanData,
      // AbuseIPDB
      abuseScore:      abuse ? abuseScore : null,
      abuseReports:    abuse?.totalReports || null,
      abuseLastReport: abuse?.lastReportedAt?.slice(0, 10) || null,
      abuseIsTor:      abuse?.isTor || false,
      abuseCategories,
      abuseHasKey:     !!ABUSE_KEY,
    });
  }

  // ── Domain Analysis ─────────────────────────────────────────────────────────

  if (type === 'domain') {
    const [otxGen, otxMalware, otxDns, otxUrls, currentIPs] = await Promise.all([
      otxFetch(`/indicators/domain/${ioc}/general`),
      otxFetch(`/indicators/domain/${ioc}/malware`),
      otxFetch(`/indicators/domain/${ioc}/passive_dns`),
      otxFetch(`/indicators/domain/${ioc}/url_list`),
      dnsResolve(ioc),
    ]);

    const pulseCount   = otxGen?.pulse_info?.count || 0;
    const malwareCount = otxMalware?.result?.count || 0;
    const threatScore  = calcThreatScore({ pulses: pulseCount, malwareCount });

    // Historical IPs (passive DNS: filter for A records)
    const seenIPs = new Set();
    const historicalIPs = (otxDns?.passive_dns || [])
      .filter(d => /^(\d{1,3}\.){3}\d{1,3}$/.test(d.address))
      .map(d => ({
        ip:    d.address,
        first: d.first?.slice(0, 10) || null,
        last:  d.last?.slice(0, 10)  || null,
      }))
      .filter(d => { if (seenIPs.has(d.ip)) return false; seenIPs.add(d.ip); return true; })
      .slice(0, 40);

    // Related subdomains from passive DNS
    const subdomains = [...new Set(
      (otxDns?.passive_dns || [])
        .filter(d => !/^(\d{1,3}\.){3}\d{1,3}$/.test(d.address) && d.hostname !== ioc)
        .map(d => d.hostname)
    )].slice(0, 20);

    const tags = [...new Set(
      (otxGen?.pulse_info?.pulses || []).flatMap(p => p.tags || [])
    )].slice(0, 20);

    const malwareSamples = (otxMalware?.result?.list || []).slice(0, 20).map(m => ({
      hash:  m.hash,
      date:  m.date_added?.slice(0, 10) || null,
    }));

    return res.status(200).json({
      ioc, type,
      timestamp:   new Date().toISOString(),
      threatScore,
      verdict:     calcVerdict(threatScore),
      // OTX
      pulseCount,
      otxPulses:   parsePulses(otxGen?.pulse_info),
      tags,
      malwareCount,
      malwareSamples,
      relatedUrls: (otxUrls?.url_list || []).slice(0, 15).map(u => u.url),
      // WHOIS / registrar
      whois:   otxGen?.whois || null,
      alexa:   otxGen?.alexa || null,
      // Pivoting
      currentIPs,
      historicalIPs,
      subdomains,
    });
  }

  // ── Hash Analysis ───────────────────────────────────────────────────────────

  if (isHash(type)) {
    const [otxGen, otxAnalysis] = await Promise.all([
      otxFetch(`/indicators/file/${ioc}/general`),
      otxFetch(`/indicators/file/${ioc}/analysis`),
    ]);

    const pulseCount = otxGen?.pulse_info?.count || 0;

    // AV results from OTX analysis plugins
    const plugins = otxAnalysis?.analysis?.plugins || {};
    const avResults = [];
    for (const [engine, data] of Object.entries(plugins)) {
      if (typeof data === 'object' && data?.results?.detection) {
        avResults.push({ engine, detection: data.results.detection, detected: true });
      }
    }
    const avDetections = avResults.length;
    const avTotal      = Object.keys(plugins).filter(k => k !== 'avg_detection' && typeof plugins[k] === 'object').length;
    const avgDetection = typeof plugins.avg_detection === 'number' ? plugins.avg_detection : 0;

    const threatScore = calcThreatScore({ pulses: pulseCount, avDetections, avTotal });

    // Malware families from pulses
    const familySet = new Set();
    const malwareFamilies = (otxGen?.pulse_info?.pulses || [])
      .flatMap(p => p.malware_families || [])
      .map(f => f.display_name || f.id || null)
      .filter(f => { if (!f || familySet.has(f)) return false; familySet.add(f); return true; });

    const tags = [...new Set(
      (otxGen?.pulse_info?.pulses || []).flatMap(p => p.tags || [])
    )].slice(0, 20);

    // File info
    const fileInfo = otxAnalysis?.analysis?.info?.results || {};
    const verdict = pulseCount > 0 || avDetections > 0
      ? calcVerdict(threatScore)
      : 'unknown';

    return res.status(200).json({
      ioc, type,
      timestamp:     new Date().toISOString(),
      threatScore,
      verdict,
      // OTX
      pulseCount,
      otxPulses:     parsePulses(otxGen?.pulse_info),
      tags,
      malwareFamilies,
      // File hashes
      md5:           fileInfo.md5    || (type === 'md5'    ? ioc : null),
      sha1:          fileInfo.sha1   || (type === 'sha1'   ? ioc : null),
      sha256:        fileInfo.sha256 || (type === 'sha256' ? ioc : null),
      fileType:      fileInfo.file_type || null,
      fileSize:      fileInfo.file_size || null,
      // AV
      avResults:     avResults.slice(0, 30),
      avDetections,
      avTotal,
      avgDetection:  Math.round(avgDetection * 100),
    });
  }

  return res.status(400).json({ error: 'Unsupported type' });
}
