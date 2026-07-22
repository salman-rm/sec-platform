/**
 * GET  /api/agent/commands?uid=&agentId=&token=
 *   Returns pending commands for the agent.
 *
 * POST /api/agent/commands
 *   Body: { uid, adminToken, agentId, command, params }
 *   Dispatches a command to the agent (platform → agent).
 *   adminToken is checked against users/{uid}.adminToken
 */

import { adminDb } from '../../../lib/firebaseAdmin';

async function verifyToken(uid, agentId, token) {
  const snap = await adminDb.doc(`users/${uid}/agent_config/${agentId}`).get();
  if (!snap.exists) return false;
  return snap.data().token === token;
}

const ALLOWED_COMMANDS = new Set(['scan_now', 'restart', 'update', 'fim_baseline', 'clear_queue']);

export default async function handler(req, res) {
  // ── GET — agent polls for pending commands ──────────────────────────────────
  if (req.method === 'GET') {
    const { uid, agentId, token } = req.query;
    if (!uid || !agentId || !token) return res.status(400).json({ error: 'Missing required query params' });

    const valid = await verifyToken(uid, agentId, token);
    if (!valid) return res.status(401).json({ error: 'Invalid token' });

    const snap = await adminDb
      .collection(`users/${uid}/agent_commands`)
      .where('agentId', '==', agentId)
      .where('status', '==', 'pending')
      .limit(10)
      .get();

    const commands = snap.docs.map(d => ({ id: d.id, ...d.data() }));
    return res.status(200).json({ commands });
  }

  // ── POST — platform dispatches a command ────────────────────────────────────
  if (req.method === 'POST') {
    const { uid, agentId, command, params = {}, adminToken } = req.body || {};
    if (!uid || !agentId || !command) return res.status(400).json({ error: 'Missing required fields' });
    if (!ALLOWED_COMMANDS.has(command)) return res.status(400).json({ error: `Unknown command: ${command}` });

    // Verify admin token (platform-side, separate from agent token)
    if (adminToken) {
      const userSnap = await adminDb.doc(`users/${uid}`).get();
      if (!userSnap.exists || userSnap.data().adminToken !== adminToken) {
        return res.status(401).json({ error: 'Invalid admin token' });
      }
    }

    const now = Date.now();
    const cmdRef = adminDb.collection(`users/${uid}/agent_commands`).doc();
    await cmdRef.set({
      agentId,
      command,
      params,
      status:    'pending',
      createdAt: now,
    });

    return res.status(200).json({ ok: true, commandId: cmdRef.id });
  }

  return res.status(405).json({ error: 'Method not allowed' });
}
