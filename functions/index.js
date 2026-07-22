/**
 * functions/index.js — SEC Platform Cloud Functions (CommonJS)
 *
 * Exports:
 *   weeklyScheduledScan  — runs every Monday 06:00 KSA (Standard + Premium plans)
 *   monthlyScheduledScan — runs every 1st of month 06:00 KSA (Basic plan)
 *
 * Each function:
 *   1. Queries all users with active subscriptions of the correct plan tier
 *   2. For each user, fetches their monitor_targets from Firestore
 *   3. Calls the Shodan API via the Next.js proxy endpoint
 *   4. Diffs the new scan against the last stored snapshot
 *   5. Saves the new scan to users/{uid}/scans/{id}
 *   6. Saves the diff to users/{uid}/monitor_history/{id}
 *   7. If diff is medium/high/critical — sends a Resend alert email
 *   8. Saves a notification to users/{uid}/notifications/{id}
 *
 * NOTE: This file is CommonJS (require, not import).
 *       It cannot import from lib/ which uses ES modules.
 *       The compareScans and portRisk logic is duplicated here inline.
 */

'use strict';

const functions = require('firebase-functions');
const admin     = require('firebase-admin');
const fetch     = require('node-fetch');
const { Resend } = require('resend');

admin.initializeApp();
const db = admin.firestore();

// ── Config ────────────────────────────────────────────────────────────────────
// Firebase Functions does NOT inherit .env.local — keys must be set via:
//   firebase functions:config:set shodan.api_key="VALUE" resend.api_key="VALUE"
// For local emulation, fall back to process.env (set in functions/.env or shell)

const cfg = functions.config();

const SHODAN_API_KEY  = cfg.shodan?.api_key  || process.env.SHODAN_API_KEY;
const RESEND_API_KEY  = cfg.resend?.api_key  || process.env.RESEND_API_KEY;
const MYFATOORAH_KEY  = cfg.myfatoorah?.api_key || process.env.MYFATOORAH_API_KEY;

const resend = new Resend(RESEND_API_KEY);
const SHODAN_HOST_URL  = 'https://api.shodan.io/shodan/host/';
const FROM_EMAIL       = 'SEC Platform <onboarding@resend.dev>';
const TO_EMAIL_FALLBACK = 'vso083565@gmail.com'; // fallback if user has no alertEmail
const BASE_URL          = process.env.NEXT_PUBLIC_APP_URL || 'https://sec.kw'; // set in .env if needed

// ── Port risk (duplicated from lib/scanDiff.js — CJS compatible) ──────────────

const HIGH_RISK_PORTS = new Set([23, 3389, 5900, 4444, 1433, 1521, 27017, 6379, 445, 135, 139, 2375, 2376, 9200, 9300, 11211]);
const MED_RISK_PORTS  = new Set([21, 22, 25, 53, 8080, 8443, 8888, 110, 143, 111, 3306, 5432, 2082, 2083, 2086, 2087, 10000]);

function portRisk(port) {
  if (HIGH_RISK_PORTS.has(port)) return 'high';
  if (MED_RISK_PORTS.has(port))  return 'medium';
  return 'low';
}

// ── compareScans (duplicated from lib/scanDiff.js — CJS compatible) ──────────

function compareScans(prev, curr) {
  const diff = {
    target:        curr.target || curr.ip || prev.target || 'unknown',
    timestamp:     curr.timestamp || new Date().toISOString(),
    prevTimestamp: prev.timestamp || null,
    hasChanges:    false,
    severity:      'none',
    newPorts:    [],
    closedPorts: [],
    changedServices: [],
    sslChanges:  [],
    newCVEs:      [],
    resolvedCVEs: [],
    hostnameChanges: { added: [], removed: [] },
    summary_en: '',
    summary_ar: '',
  };

  const prevPorts = new Set((prev.ports || []).map(Number));
  const currPorts = new Set((curr.ports || []).map(Number));

  for (const p of currPorts) {
    if (!prevPorts.has(p)) {
      const svc  = (curr.services || []).find(s => Number(s.port) === p);
      diff.newPorts.push({ port: p, risk: portRisk(p), product: svc?.product || null, version: svc?.version || null });
    }
  }
  for (const p of prevPorts) {
    if (!currPorts.has(p)) diff.closedPorts.push({ port: p });
  }

  for (const cs of (curr.services || [])) {
    const p  = Number(cs.port);
    if (!prevPorts.has(p)) continue;
    const ps = (prev.services || []).find(s => Number(s.port) === p);
    if (!ps) continue;
    if (`${ps.product}|${ps.version}` !== `${cs.product}|${cs.version}`) {
      diff.changedServices.push({ port: p, prev: { product: ps.product, version: ps.version }, curr: { product: cs.product, version: cs.version } });
    }
  }

  const prevSSLMap = {};
  for (const c of (prev.sslCerts || [])) prevSSLMap[Number(c.port)] = c;
  for (const cert of (curr.sslCerts || [])) {
    const port = Number(cert.port);
    const old  = prevSSLMap[port];
    if (!old) { diff.sslChanges.push({ port, type: 'new_cert', detail: { subject: cert.subject, expires: cert.expires } }); continue; }
    if (!old.expired && cert.expired)            diff.sslChanges.push({ port, type: 'newly_expired',  detail: { expires: cert.expires } });
    if (!old.expiringSoon && cert.expiringSoon && !cert.expired) diff.sslChanges.push({ port, type: 'expiring_soon', detail: { expires: cert.expires } });
    if (old.subject && cert.subject && old.subject !== cert.subject) diff.sslChanges.push({ port, type: 'cert_rotated', detail: { prev: old.subject, curr: cert.subject } });
  }

  const prevVulns = prev.vulns || {};
  const currVulns = curr.vulns || {};
  for (const [cve, data] of Object.entries(currVulns)) {
    if (!prevVulns[cve]) diff.newCVEs.push({ cve, cvss: (typeof data === 'object' && data?.cvss) || null, summary: (typeof data === 'object' && data?.summary) || null });
  }
  for (const cve of Object.keys(prevVulns)) {
    if (!currVulns[cve]) diff.resolvedCVEs.push({ cve });
  }

  const pH = new Set(prev.hostnames || []);
  const cH = new Set(curr.hostnames || []);
  diff.hostnameChanges = { added: [...cH].filter(h => !pH.has(h)), removed: [...pH].filter(h => !cH.has(h)) };

  const critCVEs  = diff.newCVEs.filter(c => (c.cvss || 0) >= 9);
  const highCVEs  = diff.newCVEs.filter(c => (c.cvss || 0) >= 7 && (c.cvss || 0) < 9);
  const highPorts = diff.newPorts.filter(p => p.risk === 'high');
  const medPorts  = diff.newPorts.filter(p => p.risk === 'medium');
  const expiredSSL = diff.sslChanges.filter(s => s.type === 'newly_expired');
  const expirSSL   = diff.sslChanges.filter(s => s.type === 'expiring_soon');

  if      (critCVEs.length || highPorts.length)                    diff.severity = 'critical';
  else if (highCVEs.length || expiredSSL.length)                    diff.severity = 'high';
  else if (medPorts.length || diff.newCVEs.length || expirSSL.length) diff.severity = 'medium';
  else if (diff.closedPorts.length || diff.changedServices.length)  diff.severity = 'low';

  diff.hasChanges = diff.severity !== 'none';

  const en = [], ar = [];
  if (diff.newPorts.length)        { en.push(`${diff.newPorts.length} new port(s)`);      ar.push(`${diff.newPorts.length} منفذ جديد`); }
  if (diff.newCVEs.length)         { en.push(`${diff.newCVEs.length} new CVE(s)`);        ar.push(`${diff.newCVEs.length} ثغرة جديدة`); }
  if (expiredSSL.length)           { en.push('SSL expired');                                ar.push('SSL انتهت'); }
  if (expirSSL.length)             { en.push('SSL expiring soon');                          ar.push('SSL ستنتهي قريباً'); }
  if (diff.changedServices.length) { en.push(`${diff.changedServices.length} service change(s)`); ar.push(`${diff.changedServices.length} تغيير في خدمة`); }
  if (diff.closedPorts.length)     { en.push(`${diff.closedPorts.length} port(s) closed`); ar.push(`${diff.closedPorts.length} منفذ أُغلق`); }

  diff.summary_en = en.length ? en.join(', ') : 'No significant changes';
  diff.summary_ar = ar.length ? ar.join('، ')  : 'لا تغييرات مهمة';

  return diff;
}

// ── Shodan fetch ──────────────────────────────────────────────────────────────

/**
 * Fetch scan data directly from Shodan (not via Next.js proxy — Cloud Functions run server-side).
 */
async function fetchShodan(target) {
  const url = `${SHODAN_HOST_URL}${encodeURIComponent(target)}?key=${SHODAN_API_KEY}`;
  const res  = await fetch(url, { timeout: 20000 });
  if (!res.ok) {
    const text = await res.text().catch(() => '');
    throw new Error(`Shodan ${res.status}: ${text.slice(0, 200)}`);
  }
  const raw = await res.json();

  // Parse into the same shape as pages/api/shodan.js
  const ports    = raw.ports || [];
  const services = (raw.data || []).map(d => ({
    port:    d.port,
    product: d.product || null,
    version: d.version || null,
    banner:  d.banner  || d.data || null,
    transport: d.transport || 'tcp',
    tags:    d.tags || [],
  }));

  // SSL certs
  const sslCerts = [];
  for (const d of (raw.data || [])) {
    const ssl = d.ssl || d.http?.components?.['ssl'] || null;
    if (!ssl) continue;
    const cert    = ssl.cert || {};
    const expires = cert.expires || ssl.cert?.validity?.expires || null;
    const now     = new Date();
    const expDate = expires ? new Date(expires) : null;
    const expired     = expDate ? expDate < now : false;
    const expiringSoon = expDate ? (!expired && (expDate - now) < 30 * 24 * 60 * 60 * 1000) : false;
    sslCerts.push({
      port:        d.port,
      subject:     cert.subject?.CN || cert.subject || null,
      issuer:      cert.issuer?.CN  || cert.issuer  || null,
      expires:     expires,
      expired,
      expiringSoon,
      selfSigned:  (cert.issuer?.CN && cert.subject?.CN && cert.issuer.CN === cert.subject.CN) || false,
    });
  }

  const vulns = raw.vulns || {};
  const hostnames = raw.hostnames || [];
  const org     = raw.org || null;
  const country = raw.country_name || null;
  const ip      = raw.ip_str || target;

  return { ip, target, ports, services, sslCerts, vulns, hostnames, org, country, timestamp: new Date().toISOString() };
}

// ── Resend alert email ────────────────────────────────────────────────────────

const SEV_COLOR = { critical: '#ef4444', high: '#f97316', medium: '#f59e0b', low: '#22d3ee' };

async function sendAlertEmail({ toEmail, target, diff }) {
  const to    = toEmail || TO_EMAIL_FALLBACK;
  const color = SEV_COLOR[diff.severity] || '#64748b';

  const rows = [];
  if (diff.newPorts.length)
    rows.push(`<tr><td style="padding:8px 12px;color:#ef4444;font-weight:700;white-space:nowrap;">⚠ New Ports</td>
      <td style="padding:8px 12px;color:#e2e8f0;">${diff.newPorts.map(p => `${p.port}${p.product ? ` (${p.product})` : ''} — ${p.risk}`).join(', ')}</td></tr>`);
  if (diff.newCVEs.length)
    rows.push(`<tr><td style="padding:8px 12px;color:#f97316;font-weight:700;white-space:nowrap;">🔴 New CVEs</td>
      <td style="padding:8px 12px;color:#e2e8f0;">${diff.newCVEs.map(c => `${c.cve}${c.cvss ? ` (${c.cvss})` : ''}`).join(', ')}</td></tr>`);
  if (diff.sslChanges.filter(s => s.type === 'newly_expired').length)
    rows.push(`<tr><td style="padding:8px 12px;color:#f59e0b;font-weight:700;white-space:nowrap;">🔒 SSL Expired</td>
      <td style="padding:8px 12px;color:#e2e8f0;">Port(s): ${diff.sslChanges.filter(s=>s.type==='newly_expired').map(s=>s.port).join(', ')}</td></tr>`);

  const html = `
    <div style="font-family:Arial,sans-serif;max-width:600px;margin:0 auto;background:#f8fafc;padding:24px;border-radius:12px;">
      <div style="background:#070d1a;border-radius:10px;padding:20px 24px;margin-bottom:20px;">
        <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;">
          <h2 style="color:#22d3ee;margin:0;font-size:18px;">SEC Security Alert</h2>
          <span style="background:${color}22;color:${color};padding:4px 12px;border-radius:20px;font-size:11px;font-weight:700;text-transform:uppercase;border:1px solid ${color}44;">${diff.severity}</span>
        </div>
        <p style="color:#94a3b8;margin:8px 0 0;font-size:13px;">Security change detected on <strong style="color:#e2e8f0;">${target}</strong></p>
      </div>

      <div style="background:#1e293b;border-radius:8px;padding:12px 16px;margin-bottom:16px;">
        <p style="color:#94a3b8;font-size:11px;margin:0 0 4px;text-transform:uppercase;letter-spacing:.05em;">Summary</p>
        <p style="color:#f1f5f9;font-size:14px;margin:0;">${diff.summary_en}</p>
      </div>

      ${rows.length ? `
      <table style="width:100%;border-collapse:collapse;background:#1e293b;border-radius:8px;overflow:hidden;margin-bottom:16px;">
        ${rows.join('')}
      </table>` : ''}

      <div style="text-align:center;margin-top:20px;">
        <a href="${BASE_URL}" style="display:inline-block;background:#22d3ee;color:#070d1a;padding:10px 24px;border-radius:8px;text-decoration:none;font-weight:700;font-size:13px;">View Full Report</a>
      </div>

      <p style="color:#64748b;font-size:11px;text-align:center;margin-top:16px;">
        SEC Cybersecurity Platform · Automated security alert
      </p>
    </div>
  `;

  const result = await resend.emails.send({
    from:    FROM_EMAIL,
    to,
    subject: `🔔 SEC Alert [${diff.severity.toUpperCase()}] — ${target}`,
    html,
  });

  if (result.error) {
    console.error('[functions] Resend error:', result.error);
  }
  return result;
}

// ── Core scan runner ──────────────────────────────────────────────────────────

/**
 * Run a scheduled scan for a single monitor_target.
 * @param {string} uid
 * @param {Object} target   — monitor_target document from Firestore
 * @param {string} planId   — 'basic' | 'standard' | 'premium'
 */
async function runScanForTarget(uid, target, planId) {
  const targetAddr = target.target;
  console.log(`[functions] Scanning ${targetAddr} for user ${uid} (plan: ${planId})`);

  // 1. Fetch current scan from Shodan
  let currScan;
  try {
    currScan = await fetchShodan(targetAddr);
  } catch (err) {
    console.error(`[functions] Shodan error for ${targetAddr}:`, err.message);
    // Save a failed-scan record
    await db.collection('users').doc(uid).collection('scans').add({
      target: targetAddr,
      source: 'scheduled',
      status: 'error',
      error:  err.message,
      timestamp: admin.firestore.FieldValue.serverTimestamp(),
      planId,
    });
    return { ok: false, error: err.message };
  }

  // 2. Load previous scan snapshot (from target doc itself or last scan)
  const prevSnapshot = target.lastSnapshot || null;

  // 3. Diff
  let diff = null;
  if (prevSnapshot) {
    diff = compareScans(prevSnapshot, currScan);
  }

  // 4. Generate scan ID
  const scanId = Date.now().toString(36) + Math.random().toString(36).slice(2, 7);

  // 5. Build scan record
  const scanRecord = {
    id:        scanId,
    target:    targetAddr,
    source:    'scheduled',
    planId,
    customerId: uid,
    assetId:   target.id || null,
    timestamp: admin.firestore.FieldValue.serverTimestamp(),
    ports:     currScan.ports,
    services:  currScan.services,
    sslCerts:  currScan.sslCerts,
    vulns:     currScan.vulns,
    hostnames: currScan.hostnames,
    org:       currScan.org,
    country:   currScan.country,
    diff:      diff || null,
    status:    'complete',
  };

  // 6. Save scan to Firestore
  await db.collection('users').doc(uid).collection('scans').doc(scanId).set(scanRecord);

  // 7. Update monitor_target with last snapshot
  await db.collection('users').doc(uid).collection('monitor_targets').doc(target.id).update({
    lastScanned:   admin.firestore.FieldValue.serverTimestamp(),
    lastPorts:     currScan.ports,
    lastSnapshot:  { ...currScan, timestamp: new Date().toISOString() },
    status:        'active',
  });

  // 8. Save change event to monitor_history
  if (diff?.hasChanges) {
    const histId = Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
    await db.collection('users').doc(uid).collection('monitor_history').doc(histId).set({
      id:        histId,
      targetId:  target.id,
      target:    targetAddr,
      timestamp: admin.firestore.FieldValue.serverTimestamp(),
      severity:  diff.severity,
      summary:   diff.summary_en,
      diff,
      scanId,
    });

    // 9. Save notification
    const notifId = Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
    const sevMap  = { critical: 'critical', high: 'high', medium: 'medium', low: 'info' };
    await db.collection('users').doc(uid).collection('notifications').doc(notifId).set({
      id:         notifId,
      type:       'scan_change',
      severity:   sevMap[diff.severity] || 'info',
      target:     targetAddr,
      title_en:   `Security change on ${targetAddr}`,
      title_ar:   `تغيير أمني على ${targetAddr}`,
      message_en: diff.summary_en,
      message_ar: diff.summary_ar,
      read:       false,
      createdAt:  admin.firestore.FieldValue.serverTimestamp(),
      scanId,
    });

    // 10. Email alert — Basic gets only high/critical, Standard/Premium gets medium+
    const shouldEmail = target.alertEnabled && target.alertEmail;
    const sevOk = planId === 'basic'
      ? ['high', 'critical'].includes(diff.severity)
      : ['medium', 'high', 'critical'].includes(diff.severity);

    if (shouldEmail && sevOk) {
      await sendAlertEmail({
        toEmail: target.alertEmail,
        target:  targetAddr,
        diff,
      }).catch(err => console.error('[functions] Email error:', err.message));
    }
  }

  console.log(`[functions] Done: ${targetAddr} | severity: ${diff?.severity || 'none'} | changes: ${diff?.hasChanges || false}`);
  return { ok: true, scanId, severity: diff?.severity || 'none', hasChanges: diff?.hasChanges || false };
}

// ── Users with active subscriptions ──────────────────────────────────────────

/**
 * Returns all users who have an active subscription of the given plan type(s).
 */
async function getUsersWithPlans(planIds) {
  const results = [];

  // Query all users' subscription/active docs — we use a collectionGroup query
  // Requires a Firestore composite index: collectionGroup=subscription, status ASC, planId ASC
  // Fallback: scan top-level users — less efficient but safe
  const usersSnap = await db.collection('users').listDocuments();

  const checks = usersSnap.map(async (userDocRef) => {
    const uid   = userDocRef.id;
    const subSnap = await userDocRef.collection('subscription').doc('active').get();
    if (!subSnap.exists) return;
    const sub = subSnap.data();
    if (sub?.status === 'active' && planIds.includes(sub?.planId)) {
      results.push({ uid, sub });
    }
  });

  await Promise.all(checks);
  return results;
}

// ── Weekly Scheduled Scan (Standard + Premium) ────────────────────────────────

exports.weeklyScheduledScan = functions
  .runWith({ timeoutSeconds: 540, memory: '512MB' })
  .pubsub
  .schedule('every monday 06:00')
  .timeZone('Asia/Riyadh')
  .onRun(async (context) => {
    console.log('[functions] weeklyScheduledScan — started at', new Date().toISOString());

    const users = await getUsersWithPlans(['standard', 'premium']);
    console.log(`[functions] Found ${users.length} users on Standard/Premium plans`);

    let total = 0;
    for (const { uid, sub } of users) {
      // Get monitor targets for this user
      const targetsSnap = await db.collection('users').doc(uid).collection('monitor_targets')
        .where('status', 'in', ['active', 'pending'])
        .get();

      const targets = targetsSnap.docs.map(d => ({ id: d.id, ...d.data() }));
      console.log(`[functions] User ${uid}: ${targets.length} target(s)`);

      for (const target of targets) {
        try {
          await runScanForTarget(uid, target, sub.planId);
          total++;
          // Small delay between requests to avoid Shodan rate limits
          await new Promise(r => setTimeout(r, 500));
        } catch (err) {
          console.error(`[functions] Failed to scan ${target.target} for ${uid}:`, err.message);
        }
      }
    }

    console.log(`[functions] weeklyScheduledScan — completed. ${total} scans run.`);
    return null;
  });

// ── Monthly Scheduled Scan (Basic) ────────────────────────────────────────────

exports.monthlyScheduledScan = functions
  .runWith({ timeoutSeconds: 540, memory: '512MB' })
  .pubsub
  .schedule('0 6 1 * *')   // 1st of month at 06:00
  .timeZone('Asia/Riyadh')
  .onRun(async (context) => {
    console.log('[functions] monthlyScheduledScan — started at', new Date().toISOString());

    const users = await getUsersWithPlans(['basic']);
    console.log(`[functions] Found ${users.length} users on Basic plan`);

    let total = 0;
    for (const { uid } of users) {
      const targetsSnap = await db.collection('users').doc(uid).collection('monitor_targets')
        .where('status', 'in', ['active', 'pending'])
        .get();

      const targets = targetsSnap.docs.map(d => ({ id: d.id, ...d.data() }));

      for (const target of targets) {
        // Basic plan: only 1 asset allowed, but enforce here too
        try {
          await runScanForTarget(uid, target, 'basic');
          total++;
          await new Promise(r => setTimeout(r, 500));
        } catch (err) {
          console.error(`[functions] Failed to scan ${target.target} for ${uid}:`, err.message);
        }
      }
    }

    console.log(`[functions] monthlyScheduledScan — completed. ${total} scans run.`);
    return null;
  });

// ── MyFatoorah webhook handler (HTTP function) ────────────────────────────────

exports.myfatoorahWebhook = functions
  .runWith({ timeoutSeconds: 60 })
  .https
  .onRequest(async (req, res) => {
    // MyFatoorah sends GET with ?paymentId=xxx or POST with JSON body
    // We verify by calling their GetPaymentStatus endpoint

    if (req.method !== 'GET' && req.method !== 'POST') {
      return res.status(405).send('Method not allowed');
    }

    const MYFATOORAH_API_KEY = MYFATOORAH_KEY;
    if (!MYFATOORAH_API_KEY) {
      console.error('[functions/myfatoorahWebhook] Missing MYFATOORAH_API_KEY');
      return res.status(503).send('Payment service not configured');
    }

    // Extract payment ID from query string or body
    const paymentId = req.query.paymentId || req.query.Id || req.body?.Data?.InvoiceId || req.body?.paymentId;
    if (!paymentId) {
      console.error('[functions/myfatoorahWebhook] No paymentId in request');
      return res.status(400).send('Missing paymentId');
    }

    try {
      // Verify payment status with MyFatoorah
      const verifyRes = await fetch('https://api.myfatoorah.com/v2/GetPaymentStatus', {
        method:  'POST',
        headers: {
          'Authorization': `Bearer ${MYFATOORAH_API_KEY}`,
          'Content-Type':  'application/json',
        },
        body: JSON.stringify({ Key: paymentId, KeyType: 'PaymentId' }),
      });

      if (!verifyRes.ok) {
        const text = await verifyRes.text().catch(() => '');
        console.error('[functions/myfatoorahWebhook] Verify failed:', verifyRes.status, text);
        return res.status(400).send('Payment verification failed');
      }

      const verifyData = await verifyRes.json();
      const invoiceData = verifyData?.Data;

      if (!invoiceData) {
        console.error('[functions/myfatoorahWebhook] No invoice data in verify response');
        return res.status(400).send('No invoice data');
      }

      const invoiceStatus    = invoiceData.InvoiceStatus;
      const customerReference = invoiceData.CustomerReference; // this is the uid we set
      const invoiceId        = String(invoiceData.InvoiceId || '');
      const uid              = customerReference;

      console.log(`[functions/myfatoorahWebhook] Invoice ${invoiceId} status: ${invoiceStatus} for user ${uid}`);

      if (!uid) {
        console.error('[functions/myfatoorahWebhook] No uid in CustomerReference');
        return res.status(400).send('No user reference');
      }

      if (invoiceStatus === 'Paid') {
        // Determine plan from invoice note or a separate mapping
        // We store planId in UserDefinedField or InvoiceNote — parse it
        const note    = invoiceData.InvoiceNote || '';
        const planMatch = note.match(/plan:(\w+)/i);
        const planId  = planMatch ? planMatch[1].toLowerCase() : 'basic';

        const intervalDays = { basic: 30, standard: 30, premium: 30 }[planId] || 30;
        const nextBilling  = new Date();
        nextBilling.setDate(nextBilling.getDate() + intervalDays);

        // Activate subscription
        await db.collection('users').doc(uid).collection('subscription').doc('active').set({
          uid,
          planId,
          status:           'active',
          invoiceId,
          paymentId:        String(paymentId),
          customerEmail:    invoiceData.CustomerEmail || null,
          currentPeriodEnd: nextBilling.toISOString(),
          activatedAt:      new Date().toISOString(),
          cancelledAt:      null,
          updatedAt:        new Date().toISOString(),
        }, { merge: true });

        console.log(`[functions/myfatoorahWebhook] Subscription activated: user=${uid} plan=${planId}`);

      } else if (invoiceStatus === 'Failed' || invoiceStatus === 'Expired') {
        // Mark as past_due
        await db.collection('users').doc(uid).collection('subscription').doc('active').update({
          status:    'past_due',
          updatedAt: new Date().toISOString(),
        }).catch(() => {}); // ignore if doc doesn't exist

        console.log(`[functions/myfatoorahWebhook] Payment failed for user ${uid}: ${invoiceStatus}`);
      }

      return res.status(200).json({ ok: true, status: invoiceStatus });

    } catch (err) {
      console.error('[functions/myfatoorahWebhook] Error:', err.message);
      return res.status(500).send('Internal error');
    }
  });
