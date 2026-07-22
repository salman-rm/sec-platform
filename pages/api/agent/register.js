/**
 * POST /api/agent/register
 * Body: { uid }
 * Returns: { ok, agentId, token, uid }
 *
 * Creates a new agent registration for the user.
 * Uses Firebase Admin SDK to bypass Firestore security rules.
 * The plaintext token is returned once — store it securely.
 */

import { randomBytes }  from 'crypto';
import { adminDb }      from '../../../lib/firebaseAdmin';

function genToken() {
  return randomBytes(32).toString('hex');
}

function genAgentId(uid) {
  return `agent_${uid.slice(0, 8)}_${Date.now().toString(36)}`;
}

export default async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  const { uid } = req.body;
  if (!uid || typeof uid !== 'string') {
    return res.status(400).json({ error: 'Missing uid' });
  }

  try {
    // Delete any existing agents (one agent per user)
    const existing = await adminDb.collection(`users/${uid}/agent_config`).get();
    await Promise.all(existing.docs.map(d => d.ref.delete()));

    // Create new agent
    const agentId = genAgentId(uid);
    const token   = genToken();
    const config  = {
      agentId,
      uid,
      token,
      subnet:      '192.168.1.0/24',
      interval:    3600,
      status:      'pending',
      lastCheckin: null,
      totalScans:  0,
      createdAt:   Date.now(),
      updatedAt:   Date.now(),
    };

    await adminDb.doc(`users/${uid}/agent_config/${agentId}`).set(config);

    return res.status(200).json({ ok: true, agentId, token, uid });
  } catch (err) {
    console.error('[agent/register] Error:', err.message);
    return res.status(500).json({ error: 'Failed to register agent' });
  }
}
