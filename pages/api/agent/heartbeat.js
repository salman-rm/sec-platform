/**
 * POST /api/agent/heartbeat
 *
 * Accepts heartbeat pings from both the Python agent and the Go agent.
 * Validates uid + agentId + token, then writes the heartbeat map to:
 *   users/{uid}/agent_config/{agentId}  →  { heartbeat, lastCheckin, status }
 *
 * Token accepted from JSON body (Python) or Authorization: Bearer header (Go).
 * Returns: { ok: true, lastSeen: <epoch_ms> }
 */

import { adminDb } from '../../../lib/firebaseAdmin';

async function verifyToken(uid, agentId, bearerToken) {
  const snap = await adminDb.doc(`users/${uid}/agent_config/${agentId}`).get();
  if (!snap.exists) return false;
  return snap.data().token === bearerToken;
}

export default async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });

  const {
    uid, agentId, token: bodyToken, timestamp,
    hostname, ip, os: agentOS, status, version,
    cpu_percent, ram_percent, uptime_secs, deviceId,
  } = req.body;

  const authHeader  = req.headers.authorization || '';
  const headerToken = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;
  const token       = bodyToken || headerToken;

  if (!uid || !agentId || !token) return res.status(400).json({ error: 'Missing uid, agentId, or token' });

  try {
    if (!await verifyToken(uid, agentId, token)) return res.status(401).json({ error: 'Invalid token' });

    const now = Date.now();

    const heartbeat = {
      status:    status    || 'online',
      lastSeen:  now,
      timestamp: timestamp || new Date().toISOString(),
      hostname:  hostname  || '',
      ip:        ip        || '',
      cpu:       typeof cpu_percent === 'number' ? cpu_percent : 0,
      ram:       typeof ram_percent === 'number' ? ram_percent : 0,
    };
    if (deviceId)                        heartbeat.deviceId    = deviceId;
    if (agentOS)                         heartbeat.os          = agentOS;
    if (version)                         heartbeat.agentVersion = version;
    if (typeof uptime_secs === 'number') heartbeat.uptimeSecs  = uptime_secs;

    await adminDb.doc(`users/${uid}/agent_config/${agentId}`).set({
      heartbeat,
      lastCheckin: now,
      status:      'online',
      updatedAt:   now,
    }, { merge: true });

    return res.status(200).json({ ok: true, lastSeen: now });
  } catch (err) {
    console.error('[heartbeat] error:', err);
    return res.status(500).json({ error: 'Server error' });
  }
}
