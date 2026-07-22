/**
 * SEC Platform — Whois / RDAP API Route
 * Uses RDAP.org (free, no key required) — covers both IPs and domains.
 */

function parseEntity(entity) {
  if (!entity) return null;
  const vcard = entity.vcardArray?.[1] || [];
  const find  = (key) => vcard.find(v => v[0] === key)?.[3] ?? null;
  return {
    roles: entity.roles || [],
    name:  find('fn'),
    org:   find('org'),
    email: find('email'),
    phone: find('tel'),
  };
}

export default async function handler(req, res) {
  if (req.method !== 'GET') return res.status(405).json({ error: 'Method not allowed' });

  const { target } = req.query;
  if (!target) return res.status(400).json({ error: 'Missing target parameter' });

  res.setHeader('Content-Type', 'application/json');

  const isIP = /^(\d{1,3}\.){3}\d{1,3}$/.test(target);
  const url  = isIP
    ? `https://rdap.org/ip/${encodeURIComponent(target)}`
    : `https://rdap.org/domain/${encodeURIComponent(target)}`;

  try {
    const r = await fetch(url, {
      headers: { Accept: 'application/json', 'User-Agent': 'SEC-CyberPlatform/1.0' },
      signal: AbortSignal.timeout(8000),
    });

    if (!r.ok) {
      return res.status(404).json({ error: `Whois data not available for "${target}"` });
    }

    const data = await r.json();

    const events   = (data.events || []).map(e => ({ action: e.eventAction, date: e.eventDate }));
    const entities = (data.entities || []).map(parseEntity).filter(Boolean);
    const registrar = entities.find(e => e.roles?.includes('registrar'));
    const registrant = entities.find(e => e.roles?.includes('registrant'));
    const abuse      = entities.find(e => e.roles?.includes('abuse'));

    const created  = events.find(e => e.action === 'registration')?.date   || null;
    const updated  = events.find(e => e.action === 'last changed')?.date   || null;
    const expires  = events.find(e => e.action === 'expiration')?.date     || null;

    return res.status(200).json({
      handle:      data.handle    || null,
      name:        data.name      || null,
      type:        data.objectClassName || (isIP ? 'ip network' : 'domain'),
      status:      data.status    || [],
      country:     data.country   || null,
      startAddress:data.startAddress || null,
      endAddress:  data.endAddress   || null,
      created,
      updated,
      expires,
      registrar:  registrar  || null,
      registrant: registrant || null,
      abuse:      abuse      || null,
      nameservers: (data.nameservers || []).map(ns => ns.ldhName || ns.unicodeName || null).filter(Boolean),
      entities,
    });
  } catch (err) {
    return res.status(500).json({ error: `Whois lookup failed: ${err.message}` });
  }
}
