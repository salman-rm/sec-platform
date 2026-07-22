/**
 * POST /api/agent/refresh-token
 * Body: { uid, agentId, token }
 *
 * Issues a new token when the existing one is still valid.
 * Used by the transport layer to rotate tokens on 401.
 */

import { adminDb } from '../../../lib/firebaseAdmin';
import crypto from 'crypto';

export default async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });

  const { uid, agentId, token } = req.body || {};
  if (!uid || !agentId || !token) return res.status(400).json({ error: 'Missing required fields' });

  try {
    const snap = await adminDb.doc(`users/${uid}/agent_config/${agentId}`).get();
    if (!snap.exists || snap.data().token !== token) {
      return res.status(401).json({ error: 'Invalid token' });
    }

    const newToken = crypto.randomBytes(32).toString('hex');
    const now = Date.now();

    await adminDb.doc(`users/${uid}/agent_config/${agentId}`).set(
      { token: newToken, tokenRotatedAt: now, updatedAt: now },
      { merge: true }
    );

    return res.status(200).json({ token: newToken });
  } catch (err) {
    console.error('[agent/refresh-token] Error:', err.message);
    return res.status(500).json({ error: 'Failed to rotate token' });
  }
}
