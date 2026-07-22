/**
 * pages/api/kb/seed.js — Seed KB to Firestore (Optional Admin Route)
 *
 * Writes the embedded KB from lib/vulnKB.js into the Firestore
 * `vulnerability_kb` collection. This is optional — the app uses the
 * embedded KB directly (zero latency). Use this only if you want to
 * query/search the KB from Firestore directly or serve it to other apps.
 *
 * POST /api/kb/seed
 * Headers: Authorization: Bearer <ADMIN_SECRET>
 *
 * Requires ADMIN_SECRET env var.
 */

import { KB } from '../../../lib/vulnKB';
import { db } from '../../../lib/firebase';
import { doc, setDoc, writeBatch } from 'firebase/firestore';

export default async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  // Admin-only route
  const secret = process.env.ADMIN_SECRET;
  if (!secret) {
    return res.status(503).json({ error: 'ADMIN_SECRET not configured' });
  }

  const auth = req.headers.authorization || '';
  if (auth !== `Bearer ${secret}`) {
    return res.status(401).json({ error: 'Unauthorized' });
  }

  try {
    const entries = Object.values(KB);
    const batch   = writeBatch(db);

    for (const entry of entries) {
      const ref = doc(db, 'vulnerability_kb', entry.vulnerabilityType);
      batch.set(ref, {
        ...entry,
        seededAt: new Date().toISOString(),
      }, { merge: true });
    }

    await batch.commit();

    return res.status(200).json({
      ok:      true,
      seeded:  entries.length,
      types:   entries.map(e => e.vulnerabilityType),
    });

  } catch (err) {
    console.error('[kb/seed] Error:', err.message);
    return res.status(500).json({ error: err.message });
  }
}
