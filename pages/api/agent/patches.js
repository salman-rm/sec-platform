/**
 * POST /api/agent/patches
 * Body: { uid, agentId, token, os, installedCount, pendingCount,
 *         installed: [{id, description, installedOn, status, severity}],
 *         pending:   [{id, severity, status}],
 *         collectedAt }
 *
 * Stores in:
 *   users/{uid}/agents/{agentId}/patches/latest   — latest snapshot
 *   users/{uid}/agent_patches_history/{timestamp} — history entry
 */

import { adminDb } from '../../../lib/firebaseAdmin';

async function verifyToken(uid, agentId, token) {
  const snap = await adminDb.doc(`users/${uid}/agent_config/${agentId}`).get();
  if (!snap.exists) return false;
  return snap.data().token === token;
}

export default async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  const { uid, agentId, token, ...data } = req.body || {};
  if (!uid || !agentId || !token) {
    return res.status(400).json({ error: 'Missing uid, agentId, or token' });
  }

  try {
    const valid = await verifyToken(uid, agentId, token);
    if (!valid) return res.status(401).json({ error: 'Invalid token' });

    const now = Date.now();
    const doc = { ...data, uid, agentId, receivedAt: now };

    // Latest snapshot (sub-document pattern)
    await adminDb
      .doc(`users/${uid}/agents/${agentId}`)
      .collection('patches')
      .doc('latest')
      .set(doc);

    // History: summary only (avoid huge installed list duplication)
    const histId = now.toString(36);
    await adminDb.doc(`users/${uid}/agent_patches_history/${histId}`).set({
      agentId,
      os:             data.os,
      installedCount: data.installedCount || 0,
      pendingCount:   data.pendingCount   || 0,
      collectedAt:    data.collectedAt    || now,
      receivedAt:     now,
      // Include only pending patches in history (the actionable ones)
      pending: Array.isArray(data.pending) ? data.pending.slice(0, 50) : [],
    });

    // Mark timestamp on agent_config
    await adminDb.doc(`users/${uid}/agent_config/${agentId}`).set(
      { lastPatchScan: now, pendingPatches: data.pendingCount || 0, updatedAt: now },
      { merge: true }
    );

    return res.status(200).json({ ok: true });
  } catch (err) {
    console.error('[agent/patches] Error:', err.message);
    return res.status(500).json({ error: 'Failed to store patch data' });
  }
}
