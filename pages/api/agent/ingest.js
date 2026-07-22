/**
 * POST /api/agent/ingest
 *
 * Receives findings from the Python network agent.
 * Authenticates via token, diffs against last scan, enriches with KB,
 * saves to Firestore, and returns a summary.
 */

import { adminDb }              from '../../../lib/firebaseAdmin';
import { lookupKB, portToKBKey } from '../../../lib/vulnKB';

async function verifyToken(uid, agentId, token) {
  const snap = await adminDb.doc(`users/${uid}/agent_config/${agentId}`).get();
  if (!snap.exists) return null;
  const config = snap.data();
  if (config.token !== token) return null;
  return config;
}

function enrichFinding(finding) {
  const kbKey = finding.vulnerabilityType || portToKBKey(finding.port) || null;
  const kb    = kbKey ? lookupKB(kbKey) : null;
  return {
    ...finding,
    vulnerabilityType: kbKey || finding.vulnerabilityType || null,
    kb: kb ? {
      key: kbKey, severity: kb.severity,
      title_en: kb.title_en, title_ar: kb.title_ar,
      description_en: kb.description_en, description_ar: kb.description_ar,
      remediationSteps: kb.remediationSteps, remediationSteps_ar: kb.remediationSteps_ar,
      citraControl: kb.citraControl, cbkControl: kb.cbkControl,
    } : null,
  };
}

function diffFindings(prevFindings = [], currFindings = []) {
  const prevKeys     = new Set(prevFindings.map(f => `${f.assetIp}:${f.port}:${f.source || 'nmap'}`));
  const currKeys     = new Set(currFindings.map(f => `${f.assetIp}:${f.port}:${f.source || 'nmap'}`));
  const newFindings  = currFindings.filter(f => !prevKeys.has(`${f.assetIp}:${f.port}:${f.source || 'nmap'}`));
  const resolvedFindings = prevFindings.filter(f => !currKeys.has(`${f.assetIp}:${f.port}:${f.source || 'nmap'}`));
  const criticalNew  = newFindings.filter(f => f.severity === 'high' || f.severity === 'critical');
  const highNew      = newFindings.filter(f => f.severity === 'medium');
  const severity     = criticalNew.length ? 'critical' : highNew.length ? 'medium' : newFindings.length ? 'low' : 'none';
  return { newFindings, resolvedFindings, severity };
}

export default async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });

  const { uid, agentId, token, timestamp, findings: rawFindings = [] } = req.body;
  if (!uid || !agentId || !token) return res.status(400).json({ error: 'Missing uid, agentId, or token' });

  let agentConfig;
  try {
    agentConfig = await verifyToken(uid, agentId, token);
  } catch (err) {
    console.error('[agent/ingest] Token verification error:', err.message);
    return res.status(500).json({ error: 'Internal error' });
  }
  if (!agentConfig) return res.status(401).json({ error: 'Invalid token' });

  const enrichedFindings = rawFindings.map(enrichFinding);

  let prevFindings = [];
  try {
    const snap = await adminDb.collection(`users/${uid}/internal_scans`)
      .orderBy('savedAt', 'desc').limit(1).get();
    if (!snap.empty) prevFindings = snap.docs[0].data().findings || [];
  } catch (err) {
    console.warn('[agent/ingest] Could not load previous scan:', err.message);
  }

  const diff   = diffFindings(prevFindings, enrichedFindings);
  const scanId = Date.now().toString(36) + Math.random().toString(36).slice(2, 7);
  const scan   = {
    id: scanId, agentId, uid,
    timestamp:        timestamp || new Date().toISOString(),
    savedAt:          Date.now(),
    subnet:           agentConfig.subnet || 'unknown',
    findings:         enrichedFindings,
    newFindings:      diff.newFindings,
    resolvedFindings: diff.resolvedFindings,
    totalFindings:    enrichedFindings.length,
    newFindingsCount: diff.newFindings.length,
    severity:         diff.severity,
    criticalCount: enrichedFindings.filter(f => f.severity === 'critical').length,
    highCount:     enrichedFindings.filter(f => f.severity === 'high').length,
    mediumCount:   enrichedFindings.filter(f => f.severity === 'medium').length,
    lowCount:      enrichedFindings.filter(f => f.severity === 'low').length,
  };

  try {
    await adminDb.doc(`users/${uid}/internal_scans/${scanId}`).set(scan);
  } catch (err) {
    console.error('[agent/ingest] Save scan error:', err.message);
    return res.status(500).json({ error: 'Failed to save scan' });
  }

  try {
    await adminDb.doc(`users/${uid}/agent_config/${agentId}`).set({
      status:      'online',
      lastCheckin: Date.now(),
      totalScans:  (agentConfig.totalScans || 0) + 1,
      updatedAt:   Date.now(),
    }, { merge: true });
  } catch (err) {
    console.warn('[agent/ingest] Failed to update agent status:', err.message);
  }

  if (diff.newFindings.filter(f => f.severity === 'high' || f.severity === 'critical').length > 0) {
    try {
      const notifId = Date.now().toString(36) + Math.random().toString(36).slice(2, 5);
      await adminDb.doc(`users/${uid}/notifications/${notifId}`).set({
        id: notifId, type: 'agent_alert', severity: diff.severity,
        target:     agentConfig.subnet,
        title_en:   `${diff.newFindings.length} new internal finding(s) detected`,
        title_ar:   `تم اكتشاف ${diff.newFindings.length} نتيجة داخلية جديدة`,
        message_en: 'High-risk ports or vulnerabilities found on your internal network',
        message_ar: 'منافذ أو ثغرات عالية الخطورة على شبكتك الداخلية',
        read: false, createdAt: Date.now(), scanId,
      });
    } catch (err) {
      console.warn('[agent/ingest] Failed to save notification:', err.message);
    }
  }

  return res.status(200).json({
    ok:            true,
    savedId:       scanId,
    totalFindings: enrichedFindings.length,
    newFindings:   diff.newFindings.length,
    severity:      diff.severity,
  });
}
