/**
 * POST /api/agent/scan
 * Body: { uid, agentId, token, hosts: [{ip, hostname, status, ports:[...]}], scannedAt }
 *
 * Each host's scan is stored under:
 *   users/{uid}/agent_scans/{safeIP}    — latest scan result per IP (upsert)
 *
 * Also writes a scan run summary to:
 *   users/{uid}/agent_scan_runs/{runId}
 *
 * Auth: Bearer token validated against agent_config in Firestore.
 */

import { adminDb } from '../../../lib/firebaseAdmin';

async function verifyToken(uid, agentId, token) {
  const snap = await adminDb.doc(`users/${uid}/agent_config/${agentId}`).get();
  if (!snap.exists) return false;
  return snap.data().token === token;
}

function safeIP(ip) {
  return (ip || 'unknown').replace(/\./g, '_').replace(/[^a-zA-Z0-9_-]/g, '');
}

export default async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  const { uid, agentId, token, hosts: rawHosts, scannedAt } = req.body || {};
  const hosts = rawHosts || [];
  if (!uid || !agentId || !token) {
    return res.status(400).json({ error: 'Missing uid, agentId, or token' });
  }

  try {
    const valid = await verifyToken(uid, agentId, token);
    if (!valid) return res.status(401).json({ error: 'Invalid token' });

    const now = Date.now();

    // Batch upsert — one doc per scanned IP
    // Firestore batch max = 500 ops; nmap won't realistically return >500 hosts in one scan
    const batch = adminDb.batch();
    for (const host of hosts) {
      if (!host.ip) continue;
      const ref = adminDb.doc(`users/${uid}/agent_scans/${safeIP(host.ip)}`);
      batch.set(ref, {
        ip:         host.ip,
        hostname:   host.hostname || null,
        status:     host.status   || 'up',
        ports:      Array.isArray(host.ports) ? host.ports : [],
        openPorts:  Array.isArray(host.ports) ? host.ports.length : 0,
        agentId,
        scannedAt:  scannedAt || now,
        updatedAt:  now,
      }, { merge: true });
    }
    await batch.commit();

    // Scan run summary
    const runId = (scannedAt || now).toString(36) + '_' + agentId.slice(-6);
    await adminDb.doc(`users/${uid}/agent_scan_runs/${runId}`).set({
      agentId,
      hostCount:  hosts.length,
      scannedAt:  scannedAt || now,
      receivedAt: now,
    });

    return res.status(200).json({ ok: true, hosts: hosts.length });
  } catch (err) {
    console.error('[agent/scan] Error:', err.message);
    return res.status(500).json({ error: 'Failed to store scan results' });
  }
}
