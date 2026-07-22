/**
 * pages/api/scheduled-scan.js — Manual Scan Trigger (Dev/Testing)
 *
 * Replicates what the Cloud Function does, but as a Next.js API route
 * so you can trigger it from a browser or curl without deploying Cloud Functions.
 *
 * Usage:
 *   POST /api/scheduled-scan
 *   Body: { uid, target, planId? }
 *
 *   Or with a bearer token (for secure use):
 *   Headers: Authorization: Bearer <CRON_SECRET>
 *
 * Security:
 *   - Requires CRON_SECRET env var to match Authorization header
 *   - Only works in development (NODE_ENV !== 'production') OR with valid secret
 *
 * In production, scheduled scans run via Firebase Cloud Functions (functions/index.js).
 */

import { compareScans, shouldNotify, diffToEmailHtml } from '../../lib/scanDiff';
import { enrichFindings, enrichDiff }                   from '../../lib/vulnKB';
import { db }                                           from '../../lib/firebase';
import {
  collection, doc, setDoc, updateDoc, addDoc,
  query, where, orderBy, limit, getDocs, getDoc,
} from 'firebase/firestore';
import { Resend } from 'resend';

const resend = new Resend(process.env.RESEND_API_KEY);

// ── Auth check ────────────────────────────────────────────────────────────────

function isAuthorized(req) {
  // Allow in dev with no secret
  if (process.env.NODE_ENV !== 'production') return true;

  const secret = process.env.CRON_SECRET;
  if (!secret) return false;

  const auth = req.headers.authorization || '';
  return auth === `Bearer ${secret}`;
}

// ── Shodan fetch ──────────────────────────────────────────────────────────────

async function fetchShodan(target) {
  const apiKey = process.env.SHODAN_API_KEY;
  if (!apiKey) throw new Error('SHODAN_API_KEY not configured');

  const res = await fetch(`https://api.shodan.io/shodan/host/${encodeURIComponent(target)}?key=${apiKey}`, {
    signal: AbortSignal.timeout(20000),
  });

  if (!res.ok) {
    const text = await res.text().catch(() => '');
    throw new Error(`Shodan ${res.status}: ${text.slice(0, 200)}`);
  }

  const raw = await res.json();

  const ports    = raw.ports || [];
  const services = (raw.data || []).map(d => ({
    port:      d.port,
    product:   d.product   || null,
    version:   d.version   || null,
    banner:    (d.banner || d.data || '').slice(0, 500),
    transport: d.transport || 'tcp',
    tags:      d.tags || [],
  }));

  const sslCerts = [];
  for (const d of (raw.data || [])) {
    const ssl = d.ssl || null;
    if (!ssl) continue;
    const cert = ssl.cert || {};
    const expires  = cert.expires || cert.validity?.expires || null;
    const now      = new Date();
    const expDate  = expires ? new Date(expires) : null;
    const expired      = expDate ? expDate < now : false;
    const expiringSoon = expDate ? (!expired && (expDate - now) < 30 * 24 * 60 * 60 * 1000) : false;
    const subject = cert.subject?.CN || (typeof cert.subject === 'string' ? cert.subject : null);
    const issuer  = cert.issuer?.CN  || (typeof cert.issuer  === 'string' ? cert.issuer  : null);
    sslCerts.push({ port: d.port, subject, issuer, expires, expired, expiringSoon, selfSigned: !!(subject && issuer && subject === issuer) });
  }

  return {
    ip:        raw.ip_str || target,
    target,
    ports,
    services,
    sslCerts,
    vulns:     raw.vulns || {},
    hostnames: raw.hostnames || [],
    org:       raw.org          || null,
    country:   raw.country_name || null,
    timestamp: new Date().toISOString(),
  };
}

// ── Save scan to Firestore ────────────────────────────────────────────────────

async function saveScan(uid, scanData) {
  const scanId   = Date.now().toString(36) + Math.random().toString(36).slice(2, 7);
  const scanRef  = doc(db, 'users', uid, 'scans', scanId);

  const record = {
    ...scanData,
    id:        scanId,
    timestamp: Date.now(),
    source:    'scheduled',
    customerId: uid,
  };

  await setDoc(scanRef, record);
  return { ...record };
}

// ── Main handler ──────────────────────────────────────────────────────────────

export default async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  if (!isAuthorized(req)) {
    return res.status(401).json({ error: 'Unauthorized. Set CRON_SECRET env var.' });
  }

  const { uid, target, planId = 'standard', dry = false } = req.body || {};

  if (!uid)    return res.status(400).json({ error: 'uid is required' });
  if (!target) return res.status(400).json({ error: 'target is required' });

  try {
    // 1. Verify user exists + get monitor target
    const targetsQuery = query(
      collection(db, 'users', uid, 'monitor_targets'),
      where('target', '==', target),
      limit(1)
    );
    const targetsSnap = await getDocs(targetsQuery);
    const targetDoc   = targetsSnap.docs[0] ? { id: targetsSnap.docs[0].id, ...targetsSnap.docs[0].data() } : null;

    if (!targetDoc) {
      return res.status(404).json({ error: `No monitor target '${target}' found for user ${uid}` });
    }

    // 2. Fetch current scan
    const currScan = await fetchShodan(target);

    // 3. Enrich with KB
    const enriched = enrichFindings(currScan);

    if (dry) {
      return res.status(200).json({ ok: true, dry: true, scan: enriched, message: 'Dry run — nothing saved' });
    }

    // 4. Get previous snapshot
    const prevSnapshot = targetDoc.lastSnapshot || null;

    // 5. Diff
    const diff    = prevSnapshot ? compareScans(prevSnapshot, currScan) : null;
    const richDiff = diff ? enrichDiff(diff) : null;

    // 6. Save scan
    const scanRecord = await saveScan(uid, { ...enriched, diff: richDiff || null, planId, assetId: targetDoc.id });

    // 7. Update monitor target snapshot
    await updateDoc(doc(db, 'users', uid, 'monitor_targets', targetDoc.id), {
      lastScanned:  Date.now(),
      lastPorts:    currScan.ports,
      lastCves:     Object.keys(currScan.vulns || {}),
      lastSnapshot: { ...currScan, timestamp: new Date().toISOString() },
      status:       'active',
    });

    // 8. Save history + notification if changes detected
    if (richDiff?.hasChanges) {
      const histId  = Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
      await setDoc(doc(db, 'users', uid, 'monitor_history', histId), {
        id:        histId,
        targetId:  targetDoc.id,
        target,
        timestamp: Date.now(),
        severity:  richDiff.severity,
        summary:   richDiff.summary_en,
        diff:      richDiff,
        scanId:    scanRecord.id,
      });

      const notifId = Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
      await setDoc(doc(db, 'users', uid, 'notifications', notifId), {
        id:         notifId,
        type:       'scan_change',
        severity:   richDiff.severity,
        target,
        title_en:   `Security change on ${target}`,
        title_ar:   `تغيير أمني على ${target}`,
        message_en: richDiff.summary_en,
        message_ar: richDiff.summary_ar,
        read:       false,
        createdAt:  Date.now(),
        scanId:     scanRecord.id,
      });

      // Email alert
      const shouldEmail = targetDoc.alertEnabled && targetDoc.alertEmail;
      const sevOk = shouldNotify(richDiff, planId);

      if (shouldEmail && sevOk && process.env.RESEND_API_KEY) {
        const emailHtml = diffToEmailHtml(richDiff, target);
        await resend.emails.send({
          from:    'SEC Platform <onboarding@resend.dev>',
          to:      targetDoc.alertEmail,
          subject: `🔔 SEC Alert [${richDiff.severity.toUpperCase()}] — ${target}`,
          html:    emailHtml,
        }).catch(err => console.error('[scheduled-scan] Email error:', err.message));
      }
    }

    return res.status(200).json({
      ok:         true,
      scanId:     scanRecord.id,
      target,
      severity:   richDiff?.severity || 'none',
      hasChanges: richDiff?.hasChanges || false,
      summary:    richDiff?.summary_en || 'First scan — no previous snapshot to compare',
      findings:   enriched.findings?.length || 0,
    });

  } catch (err) {
    console.error('[scheduled-scan] Error:', err.message, err.stack);
    return res.status(500).json({ error: err.message || 'Scan failed' });
  }
}
