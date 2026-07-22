/**
 * pages/api/agent/assets.js
 * Accepts asset inventory data from the Python agent.
 * Saves/upserts to users/{uid}/agent_asset_inventory/{agentId}_host
 */

import { adminDb } from '../../../lib/firebaseAdmin';

async function verifyToken(uid, agentId, token) {
  const snap = await adminDb.doc(`users/${uid}/agent_config/${agentId}`).get();
  if (!snap.exists) return null;
  if (snap.data().token !== token) return null;
  return snap.data();
}

export default async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });

  const { uid, agentId, token, hostIp, assets } = req.body || {};
  if (!uid || !agentId || !token) return res.status(400).json({ error: 'Missing required fields' });

  const config = await verifyToken(uid, agentId, token);
  if (!config) return res.status(401).json({ error: 'Invalid credentials' });

  try {
    const now   = Date.now();
    const docId = agentId + '_host';

    await adminDb.doc(`users/${uid}/agent_asset_inventory/${docId}`).set({
      id:        docId,
      agentId,
      ip:        hostIp || (assets && assets.ip) || '',
      hostname:  (assets && assets.hostname) || '',
      os:        assets ? ((assets.os || '') + ' ' + (assets.os_release || '')).trim() : '',
      mac:       (assets && assets.mac) || '',
      openPorts: [],
      ram_gb:    (assets && assets.ram_gb) || null,
      cpu:       (assets && assets.cpu) || '',
      software:  (assets && assets.software) || [],
      lastSeen:  now,
      status:    'online',
      savedAt:   now,
    });

    await adminDb.doc(`users/${uid}/agent_config/${agentId}`).set({
      lastCheckin: now,
      status:      'online',
      updatedAt:   now,
    }, { merge: true });

    return res.status(200).json({ ok: true });
  } catch (err) {
    console.error('[agent/assets]', err);
    return res.status(500).json({ error: 'Internal error' });
  }
}
