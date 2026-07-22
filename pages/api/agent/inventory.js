/**
 * POST /api/agent/inventory
 * Body: { uid, agentId, token, hostname, os, osVersion, buildNumber,
 *         architecture, cpu, ram, disks, interfaces, installedSoftware,
 *         runningBrowsers, antivirus, firewall, serialNumber, collectedAt }
 *
 * Stores snapshot in:
 *   users/{uid}/agent_inventory/{agentId}          — latest full snapshot
 *   users/{uid}/agent_inventory_history/{timestamp} — immutable history entry
 *
 * Auth: Bearer token validated against agent_config in Firestore.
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

  const { uid, agentId, token, ...payload } = req.body || {};
  if (!uid || !agentId || !token) {
    return res.status(400).json({ error: 'Missing uid, agentId, or token' });
  }

  try {
    const valid = await verifyToken(uid, agentId, token);
    if (!valid) return res.status(401).json({ error: 'Invalid token' });

    const now = Date.now();
    const doc = {
      ...payload,
      uid,
      agentId,
      receivedAt: now,
    };

    // Upsert latest snapshot (overwrite each run)
    await adminDb.doc(`users/${uid}/agent_inventory/${agentId}`).set(doc);

    // Append to history (keep ~24 entries = 6 hours at 15-min cadence)
    const histId = now.toString(36);
    await adminDb.doc(`users/${uid}/agent_inventory_history/${histId}`).set({
      agentId,
      collectedAt: payload.collectedAt || now,
      receivedAt: now,
      hostname: payload.hostname,
      os: payload.os,
      osVersion: payload.osVersion,
      cpu: payload.cpu,
      ram: payload.ram,
      antivirus: payload.antivirus,
      firewall: payload.firewall,
      softwareCount: Array.isArray(payload.installedSoftware) ? payload.installedSoftware.length : 0,
    });

    // Bump totalScans on agent_config
    await adminDb.doc(`users/${uid}/agent_config/${agentId}`).set(
      { lastInventory: now, updatedAt: now },
      { merge: true }
    );

    return res.status(200).json({ ok: true });
  } catch (err) {
    console.error('[agent/inventory] Error:', err.message);
    return res.status(500).json({ error: 'Failed to store inventory' });
  }
}
