/**
 * SEC Platform — DNS Records API Route
 * Uses Cloudflare DNS-over-HTTPS (free, no key required)
 * Returns A, AAAA, MX, NS, TXT, CNAME, SOA records.
 */

const DOH_URL = 'https://cloudflare-dns.com/dns-query';
const RECORD_TYPES = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA'];

async function queryDNS(domain, type) {
  try {
    const r = await fetch(
      `${DOH_URL}?name=${encodeURIComponent(domain)}&type=${type}`,
      { headers: { Accept: 'application/dns-json' }, signal: AbortSignal.timeout(5000) }
    );
    const data = await r.json();
    return (data.Answer || []).map(a => ({ ttl: a.TTL, value: a.data, type }));
  } catch {
    return [];
  }
}

export default async function handler(req, res) {
  if (req.method !== 'GET') return res.status(405).json({ error: 'Method not allowed' });

  const { domain } = req.query;
  if (!domain) return res.status(400).json({ error: 'Missing domain parameter' });

  res.setHeader('Content-Type', 'application/json');

  try {
    const results = await Promise.all(
      RECORD_TYPES.map(type => queryDNS(domain, type).then(records => [type, records]))
    );

    const dns = Object.fromEntries(results);
    const hasAny = results.some(([, records]) => records.length > 0);

    if (!hasAny) {
      return res.status(404).json({ error: `No DNS records found for "${domain}"` });
    }

    return res.status(200).json(dns);
  } catch (err) {
    return res.status(500).json({ error: `DNS lookup failed: ${err.message}` });
  }
}
