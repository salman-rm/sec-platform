/**
 * POST /api/agent/command-result
 * Body: { uid, agentId, token, commandId, result, error, completedAt }
 *
 * Agent posts the result of a dispatched command.
 */

import { adminDb } from '../../../lib/firebaseAdmin';

async function verifyToken(uid, agentId, token) {
  const snap = await adminDb.doc(`users/${uid}/agent_config/${agentId}`).get();
  if (!snap.exists) return false;
  return snap.data().token === token;
}

export default async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });

  const { uid, agentId, token, commandId, result, error, completedAt } = req.body || {};
  if (!uid || !agentId || !token || !commandId) return res.status(400).json({ error: 'Missing required fields' });

  const valid = await verifyToken(uid, agentId, token);
  if (!valid) return res.status(401).json({ error: 'Invalid token' });

  const now = Date.now();
  await adminDb.doc(`users/${uid}/agent_commands/${commandId}`).set(
    {
      status:      error ? 'failed' : 'completed',
      result:      result || null,
      error:       error || null,
      completedAt: completedAt || now,
      updatedAt:   now,
    },
    { merge: true }
  );

  return res.status(200).json({ ok: true });
}
