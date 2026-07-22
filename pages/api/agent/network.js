/**
 * POST /api/agent/network
 * Body: { uid, agentId, token, subnet, devices: [{ip, mac, hostname, respondedAt}],
 *         scannedAt, durationSec }
 *
 * Stores each discovered device in:
 *   users/{uid}/device_inventory/{safeIP}   — one doc per IP (upsert)
 *
 * Also writes a scan summary to:
 *   users/{uid}/network_scans/{scanId}
 *
 * Auth: Bearer token validated against agent_config in Firestore.
 */

import { adminDb } from '../../../lib/firebaseAdmin';

async function verifyToken(uid, agentId, token) {
  const snap = await adminDb.doc(`users/${uid}/agent_config/${agentId}`).get();
  if (!snap.exists) return false;
  return snap.data().token === token;
}

// Converts "192.168.1.1" → "192_168_1_1" for use as a Firestore doc ID.
function safeIP(ip) {
  return ip.replace(/\./g, '_');
}

export default async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  const { uid, agentId, token, subnet, devices = [], scannedAt, durationSec } = req.body || {};
  if (!uid || !agentId || !token) {
    return res.status(400).json({ error: 'Missing uid, agentId, or token' });
  }
  if (!Array.isArray(devices)) {
    return res.status(400).json({ error: 'devices must be an array' });
  }

  try {
    const valid = await verifyToken(uid, agentId, token);
    if (!valid) return res.status(401).json({ error: 'Invalid token' });

    const now = Date.now();

    // Upsert one Firestore doc per device (merge preserves MAC if ARP missed it)
    const batch = adminDb.batch();

    for (const dev of devices) {
      if (!dev.ip) continue;
      const ref = adminDb.doc(`users/${uid}/device_inventory/${safeIP(dev.ip)}`);
      batch.set(ref, {
        ip:          dev.ip,
        mac:         dev.mac         || null,
        hostname:    dev.hostname    || null,
        lastSeenAt:  dev.respondedAt || now,
        agentId,
        subnet,
        updatedAt:   now,
      }, { merge: true });
    }

    // Commit device docs (Firestore batch limit is 500 ops)
    await batch.commit();

    // Write scan summary
    const scanId = (scannedAt || now).toString(36) + '_' + agentId.slice(-6);
    await adminDb.doc(`users/${uid}/network_scans/${scanId}`).set({
      agentId,
      subnet,
      deviceCount:  devices.length,
      durationSec:  durationSec || 0,
      scannedAt:    scannedAt   || now,
      receivedAt:   now,
    });

    // Update agent_config with last network scan timestamp
    await adminDb.doc(`users/${uid}/agent_config/${agentId}`).set(
      { lastNetworkScan: now, updatedAt: now },
      { merge: true }
    );

    return res.status(200).json({ ok: true, devices: devices.length });
  } catch (err) {
    console.error('[agent/network] Error:', err.message);
    return res.status(500).json({ error: 'Failed to store network scan' });
  }
}
