/**
 * POST /api/agent/audit
 * Body: { uid, agentId, token, os, complianceScore, passed, failed, total,
 *         checks: [{id, category, name, passed, detail, severity}], collectedAt }
 *
 * Stores in:
 *   users/{uid}/agents/{agentId}/audit/latest   — latest full audit
 *   users/{uid}/agent_audit_history/{timestamp} — history with score trend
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

    // Full audit under agents/{agentId}/audit/latest
    await adminDb
      .doc(`users/${uid}/agents/${agentId}`)
      .collection('audit')
      .doc('latest')
      .set({ ...data, uid, agentId, receivedAt: now });

    // History: compact summary for trend charts
    const histId = now.toString(36);
    const failedChecks = Array.isArray(data.checks)
      ? data.checks.filter(c => !c.passed).map(c => ({ id: c.id, name: c.name, severity: c.severity }))
      : [];

    await adminDb.doc(`users/${uid}/agent_audit_history/${histId}`).set({
      agentId,
      os:              data.os,
      complianceScore: data.complianceScore || 0,
      passed:          data.passed          || 0,
      failed:          data.failed          || 0,
      total:           data.total           || 0,
      failedChecks,
      collectedAt:     data.collectedAt     || now,
      receivedAt:      now,
    });

    // Expose compliance score on agent_config for the dashboard
    await adminDb.doc(`users/${uid}/agent_config/${agentId}`).set(
      { lastAudit: now, complianceScore: data.complianceScore || 0, updatedAt: now },
      { merge: true }
    );

    return res.status(200).json({ ok: true, score: data.complianceScore });
  } catch (err) {
    console.error('[agent/audit] Error:', err.message);
    return res.status(500).json({ error: 'Failed to store audit results' });
  }
}
