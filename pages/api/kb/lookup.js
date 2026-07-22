/**
 * pages/api/kb/lookup.js — Vulnerability KB Lookup
 *
 * Query the embedded knowledge base by vulnerability type or port.
 *
 * GET  /api/kb/lookup?type=port_23_telnet
 * GET  /api/kb/lookup?port=23
 * GET  /api/kb/lookup?severity=high
 * GET  /api/kb/lookup  → returns all entries (paginated)
 */

import { KB, lookupKB, portToKBKey, kbBySeverity } from '../../../lib/vulnKB';

export default function handler(req, res) {
  if (req.method !== 'GET') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  const { type, port, severity, q } = req.query;

  // ── Lookup by exact type ───────────────────────────────────────────────────
  if (type) {
    const entry = lookupKB(type);
    if (!entry) return res.status(404).json({ error: `No KB entry for type: ${type}` });
    return res.status(200).json({ ok: true, entry });
  }

  // ── Lookup by port number ──────────────────────────────────────────────────
  if (port) {
    const portNum = parseInt(port, 10);
    if (isNaN(portNum)) return res.status(400).json({ error: 'Invalid port number' });
    const kbKey = portToKBKey(portNum);
    const entry = kbKey ? lookupKB(kbKey) : null;
    return res.status(200).json({ ok: true, port: portNum, kbKey, entry });
  }

  // ── Filter by severity ────────────────────────────────────────────────────
  if (severity) {
    const valid = ['low', 'medium', 'high', 'critical'];
    if (!valid.includes(severity)) {
      return res.status(400).json({ error: `Invalid severity. Use: ${valid.join(', ')}` });
    }
    const entries = kbBySeverity(severity);
    return res.status(200).json({ ok: true, severity, count: entries.length, entries });
  }

  // ── Full-text search ─────────────────────────────────────────────────────
  if (q) {
    const term    = q.toLowerCase();
    const entries = Object.values(KB).filter(e =>
      e.title_en.toLowerCase().includes(term)     ||
      e.title_ar.includes(term)                   ||
      e.description_en.toLowerCase().includes(term) ||
      e.vulnerabilityType.toLowerCase().includes(term)
    );
    return res.status(200).json({ ok: true, query: q, count: entries.length, entries });
  }

  // ── Return all entries ────────────────────────────────────────────────────
  const entries = Object.values(KB);
  return res.status(200).json({
    ok:      true,
    count:   entries.length,
    entries,
  });
}
