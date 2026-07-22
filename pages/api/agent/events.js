/**
 * POST /api/agent/events
 * Body: { uid, agentId, token, events:[AgentEvent...], sentAt }
 *
 * Stores each event in users/{uid}/agent_events/{id}
 * Automatically promotes critical/high events to users/{uid}/incidents/{id}
 */

import { adminDb } from '../../../lib/firebaseAdmin';

async function verifyToken(uid, agentId, token) {
  const snap = await adminDb.doc(`users/${uid}/agent_config/${agentId}`).get();
  if (!snap.exists) return false;
  return snap.data().token === token;
}

const INCIDENT_SEVERITIES = new Set(['critical', 'high']);

export default async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });

  const { uid, agentId, token, events = [], sentAt } = req.body || {};
  if (!uid || !agentId || !token) return res.status(400).json({ error: 'Missing required fields' });
  if (!Array.isArray(events) || events.length === 0) return res.status(200).json({ ok: true, stored: 0 });

  try {
    const valid = await verifyToken(uid, agentId, token);
    if (!valid) return res.status(401).json({ error: 'Invalid token' });

    const now = Date.now();
    const batch = adminDb.batch();
    let stored = 0;

    for (const ev of events) {
      const ts = ev.occurredAt || now;
      const eventId = `${ts}_${agentId}_${Math.random().toString(36).slice(2, 7)}`;

      // Always store the event
      batch.set(
        adminDb.doc(`users/${uid}/agent_events/${eventId}`),
        {
          ...ev,
          agentId,
          receivedAt: now,
        }
      );
      stored++;

      // Promote to incident if severity warrants it
      if (INCIDENT_SEVERITIES.has(ev.severity)) {
        const incId = `evt_${eventId}`;
        batch.set(
          adminDb.doc(`users/${uid}/incidents/${incId}`),
          {
            type:        ev.category || 'agent_event',
            severity:    ev.severity,
            title:       ev.title,
            description: ev.detail || '',
            source:      'agent_event',
            agentId,
            status:      'open',
            detectedAt:  ts,
            receivedAt:  now,
          }
        );
      }
    }

    await batch.commit();

    // Update last-seen on agent doc
    await adminDb.doc(`users/${uid}/agent_config/${agentId}`).set(
      { lastEventFlush: now, updatedAt: now },
      { merge: true }
    );

    return res.status(200).json({ ok: true, stored });
  } catch (err) {
    console.error('[agent/events] Error:', err.message);
    return res.status(500).json({ error: 'Failed to store events' });
  }
}
