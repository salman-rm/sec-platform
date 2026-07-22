/**
 * POST /api/agent/processes
 * Body: { uid, agentId, token, processes:[...], suspicious:[...], collectedAt }
 * Stores in: users/{uid}/agent_processes (latest snapshot, replaced each run)
 *            users/{uid}/agent_process_alerts/{id} (suspicious only, cumulative)
 */

import { adminDb } from '../../../lib/firebaseAdmin';

async function verifyToken(uid, agentId, token) {
  const snap = await adminDb.doc(`users/${uid}/agent_config/${agentId}`).get();
  if (!snap.exists) return false;
  return snap.data().token === token;
}

export default async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });

  const { uid, agentId, token, processes = [], suspicious = [], collectedAt } = req.body || {};
  if (!uid || !agentId || !token) return res.status(400).json({ error: 'Missing required fields' });

  try {
    const valid = await verifyToken(uid, agentId, token);
    if (!valid) return res.status(401).json({ error: 'Invalid token' });

    const now = Date.now();

    // Latest snapshot (top 200 by memory, keep payload manageable)
    const procs = processes || [];
    const sus = suspicious || [];
    const sorted = [...procs]
      .sort((a, b) => (b.memoryMB || 0) - (a.memoryMB || 0))
      .slice(0, 200);

    await adminDb.doc(`users/${uid}/agent_processes/${agentId}`).set({
      agentId,
      processes: sorted,
      processCount: procs.length,
      suspiciousCount: sus.length,
      collectedAt: collectedAt || now,
      updatedAt: now,
    });

    // Append suspicious processes as alerts
    const batch = adminDb.batch();
    for (const proc of sus) {
      const alertId = `${now.toString(36)}_${proc.pid}`;
      const ref = adminDb.doc(`users/${uid}/agent_process_alerts/${alertId}`);
      batch.set(ref, {
        ...proc,
        agentId,
        detectedAt: collectedAt || now,
        receivedAt: now,
      });
    }
    if (sus.length > 0) await batch.commit();

    return res.status(200).json({ ok: true, processes: procs.length, suspicious: sus.length });
  } catch (err) {
    console.error('[agent/processes] Error:', err.message);
    return res.status(500).json({ error: 'Failed to store process data' });
  }
}
