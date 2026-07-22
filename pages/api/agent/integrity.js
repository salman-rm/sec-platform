/**
 * POST /api/agent/integrity
 * Body: { uid, agentId, token, changes:[{path, event, oldHash, newHash}], collectedAt }
 * Stores in: users/{uid}/agent_fim/{agentId} (latest changes)
 *            users/{uid}/agent_fim_events/{id} (cumulative change log)
 */

import { adminDb } from '../../../lib/firebaseAdmin';

async function verifyToken(uid, agentId, token) {
  const snap = await adminDb.doc(`users/${uid}/agent_config/${agentId}`).get();
  if (!snap.exists) return false;
  return snap.data().token === token;
}

export default async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });

  const { uid, agentId, token, changes: rawChanges, collectedAt } = req.body || {};
  const changes = rawChanges || [];
  if (!uid || !agentId || !token) return res.status(400).json({ error: 'Missing required fields' });

  try {
    const valid = await verifyToken(uid, agentId, token);
    if (!valid) return res.status(401).json({ error: 'Invalid token' });

    const now = Date.now();

    // Latest FIM state
    await adminDb.doc(`users/${uid}/agent_fim/${agentId}`).set({
      agentId,
      changes,
      changeCount: changes.length,
      collectedAt: collectedAt || now,
      updatedAt: now,
    });

    // Cumulative change log
    const batch = adminDb.batch();
    for (const change of changes) {
      const id = `${(collectedAt || now).toString(36)}_${change.path.replace(/[^a-zA-Z0-9]/g, '_').slice(-20)}`;
      const ref = adminDb.doc(`users/${uid}/agent_fim_events/${id}`);
      batch.set(ref, { ...change, agentId, detectedAt: collectedAt || now, receivedAt: now });
    }
    if (changes.length > 0) await batch.commit();

    // Alert if any changes detected
    if (changes.length > 0) {
      await adminDb.doc(`users/${uid}/agent_config/${agentId}`).set(
        { lastFIMAlert: now, lastFIMChangeCount: changes.length, updatedAt: now },
        { merge: true }
      );
    }

    return res.status(200).json({ ok: true, changes: changes.length });
  } catch (err) {
    console.error('[agent/integrity] Error:', err.message);
    return res.status(500).json({ error: 'Failed to store FIM data' });
  }
}
