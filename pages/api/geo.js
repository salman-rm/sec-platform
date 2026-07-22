/**
 * SEC Platform — IP Geolocation API Route
 * Uses ipapi.co (free, no key required, 1000 req/day)
 * Firebase note: cache results in Firestore to avoid rate limits.
 */

export default async function handler(req, res) {
  if (req.method !== 'GET') return res.status(405).json({ error: 'Method not allowed' });

  const { ip } = req.query;
  if (!ip) return res.status(400).json({ error: 'Missing ip parameter' });

  res.setHeader('Content-Type', 'application/json');

  try {
    const r = await fetch(`https://ipapi.co/${encodeURIComponent(ip)}/json/`, {
      headers: { 'User-Agent': 'SEC-CyberPlatform/1.0' },
      signal: AbortSignal.timeout(8000),
    });

    const data = await r.json();

    if (data.error) {
      return res.status(404).json({ error: data.reason || 'IP lookup failed' });
    }

    return res.status(200).json({
      ip:           data.ip,
      city:         data.city        || null,
      region:       data.region      || null,
      country:      data.country_name || null,
      country_code: data.country_code || null,
      latitude:     data.latitude    || null,
      longitude:    data.longitude   || null,
      timezone:     data.timezone    || null,
      isp:          data.org         || null,
      asn:          data.asn         || null,
    });
  } catch (err) {
    return res.status(500).json({ error: `Geolocation failed: ${err.message}` });
  }
}
