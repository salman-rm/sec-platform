/**
 * POST /api/agent/ioc-alert
 * Body: { uid, agentId, token, hits:[{ip, confidenceScore, countryCode, isp, ...}],
 *         scannedIPs, alertedAt }
 *
 * Each hit → auto-generated incident in users/{uid}/incidents/{id}
 * All hits stored together in users/{uid}/agent_ioc_hits/{hitId}
 */

import { adminDb } from '../../../lib/firebaseAdmin';

async function verifyToken(uid, agentId, token) {
  const snap = await adminDb.doc(`users/${uid}/agent_config/${agentId}`).get();
  if (!snap.exists) return false;
  return snap.data().token === token;
}

function severityFromScore(score) {
  if (score >= 90) return 'critical';
  if (score >= 70) return 'high';
  if (score >= 50) return 'medium';
  return 'low';
}

export default async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });

  const { uid, agentId, token, hits = [], scannedIPs = 0, alertedAt } = req.body || {};
  if (!uid || !agentId || !token) return res.status(400).json({ error: 'Missing required fields' });
  if (!Array.isArray(hits) || hits.length === 0) return res.status(200).json({ ok: true, incidents: 0 });

  try {
    const valid = await verifyToken(uid, agentId, token);
    if (!valid) return res.status(401).json({ error: 'Invalid token' });

    const now = Date.now();
    const batch = adminDb.batch();
    let incidentCount = 0;

    for (const hit of hits) {
      const severity = severityFromScore(hit.confidenceScore || 0);
      const hitId = `${(alertedAt || now).toString(36)}_${(hit.ip || '').replace(/\./g, '_')}`;

      // Store raw IOC hit
      batch.set(
        adminDb.doc(`users/${uid}/agent_ioc_hits/${hitId}`),
        { ...hit, agentId, scannedIPs, receivedAt: now }
      );

      // Auto-generate incident
      const incidentId = `ioc_${hitId}`;
      batch.set(
        adminDb.doc(`users/${uid}/incidents/${incidentId}`),
        {
          type:        'ioc',
          severity,
          title:       `Malicious IP detected: ${hit.ip}`,
          description: `IP ${hit.ip} has AbuseIPDB confidence score ${hit.confidenceScore}% (${hit.totalReports} reports). ISP: ${hit.isp || 'Unknown'}. Country: ${hit.countryCode || '?'}.`,
          ip:          hit.ip,
          confidenceScore: hit.confidenceScore,
          countryCode: hit.countryCode,
          isp:         hit.isp,
          source:      'agent_ioc',
          agentId,
          status:      'open',
          detectedAt:  hit.detectedAt || alertedAt || now,
          receivedAt:  now,
        }
      );
      incidentCount++;
    }

    await batch.commit();

    // Update agent_config with last IOC check time
    await adminDb.doc(`users/${uid}/agent_config/${agentId}`).set(
      { lastIOCCheck: now, lastIOCHits: hits.length, updatedAt: now },
      { merge: true }
    );

    return res.status(200).json({ ok: true, incidents: incidentCount });
  } catch (err) {
    console.error('[agent/ioc-alert] Error:', err.message);
    return res.status(500).json({ error: 'Failed to store IOC alerts' });
  }
}
