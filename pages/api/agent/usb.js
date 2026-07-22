/**
 * POST /api/agent/usb
 * Body: { uid, agentId, token, drives:[...], newDrives:[...], collectedAt }
 * Stores in: users/{uid}/agent_usb/{agentId} (current drive state)
 *            users/{uid}/agent_usb_events/{id} (cumulative insertions)
 */

import { adminDb } from '../../../lib/firebaseAdmin';

async function verifyToken(uid, agentId, token) {
  const snap = await adminDb.doc(`users/${uid}/agent_config/${agentId}`).get();
  if (!snap.exists) return false;
  return snap.data().token === token;
}

export default async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });

  const { uid, agentId, token, drives: rawDrives, newDrives: rawNewDrives, collectedAt } = req.body || {};
  const drives = rawDrives || [];
  const newDrives = rawNewDrives || [];
  if (!uid || !agentId || !token) return res.status(400).json({ error: 'Missing required fields' });

  try {
    const valid = await verifyToken(uid, agentId, token);
    if (!valid) return res.status(401).json({ error: 'Invalid token' });

    const now = Date.now();

    // Current drive state
    await adminDb.doc(`users/${uid}/agent_usb/${agentId}`).set({
      agentId,
      drives,
      driveCount: drives.length,
      collectedAt: collectedAt || now,
      updatedAt: now,
    });

    // Log each new insertion as an event
    const batch = adminDb.batch();
    for (const drive of newDrives) {
      const id = `${(collectedAt || now).toString(36)}_${(drive.deviceId || '').replace(/[^a-zA-Z0-9]/g, '')}`;
      const ref = adminDb.doc(`users/${uid}/agent_usb_events/${id}`);
      batch.set(ref, {
        ...drive,
        agentId,
        insertedAt: drive.insertedAt || collectedAt || now,
        receivedAt: now,
      });
    }
    if (newDrives.length > 0) {
      await batch.commit();
      // Alert on agent_config
      await adminDb.doc(`users/${uid}/agent_config/${agentId}`).set(
        { lastUSBAlert: now, updatedAt: now },
        { merge: true }
      );
    }

    return res.status(200).json({ ok: true, drives: drives.length, new: newDrives.length });
  } catch (err) {
    console.error('[agent/usb] Error:', err.message);
    return res.status(500).json({ error: 'Failed to store USB data' });
  }
}
