/**
 * POST /api/agent/logins
 * Body: { uid, agentId, token, events:[...], failures, collectedAt }
 * Stores in: users/{uid}/agent_logins/{agentId} (latest, replaced each run)
 *            users/{uid}/agent_login_events/{id} (cumulative event log)
 */

import { adminDb } from '../../../lib/firebaseAdmin';

async function verifyToken(uid, agentId, token) {
  const snap = await adminDb.doc(`users/${uid}/agent_config/${agentId}`).get();
  if (!snap.exists) return false;
  return snap.data().token === token;
}

export default async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });

  const { uid, agentId, token, events: rawEvents, failures = 0, collectedAt } = req.body || {};
  if (!uid || !agentId || !token) return res.status(400).json({ error: 'Missing required fields' });

  try {
    const valid = await verifyToken(uid, agentId, token);
    if (!valid) return res.status(401).json({ error: 'Invalid token' });

    const now = Date.now();

    // Latest snapshot
    const evts = rawEvents || [];
    await adminDb.doc(`users/${uid}/agent_logins/${agentId}`).set({
      agentId,
      events: evts.slice(0, 100),
      eventCount: evts.length,
      failures,
      collectedAt: collectedAt || now,
      updatedAt: now,
    });

    // Append to cumulative log (keep last 500 across all polls via limiting later)
    const batch = adminDb.batch();
    for (const evt of evts.slice(0, 50)) {
      const evtId = `${(collectedAt || now).toString(36)}_${Math.random().toString(36).slice(2, 7)}`;
      const ref = adminDb.doc(`users/${uid}/agent_login_events/${evtId}`);
      batch.set(ref, { ...evt, agentId, receivedAt: now });
    }
    await batch.commit();

    return res.status(200).json({ ok: true, events: evts.length, failures });
  } catch (err) {
    console.error('[agent/logins] Error:', err.message);
    return res.status(500).json({ error: 'Failed to store login events' });
  }
}
