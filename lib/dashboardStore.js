/**
 * lib/dashboardStore.js
 * Aggregates security data from all Firestore sources into one dashboard object.
 * All queries are wrapped in try/catch so missing collections degrade gracefully.
 */

import { db } from './firebase';
import { collection, getDocs, query, orderBy, limit } from 'firebase/firestore';

async function safeGet(uid, col, ...constraints) {
  try {
    const q = constraints.length
      ? query(collection(db, 'users', uid, col), ...constraints)
      : collection(db, 'users', uid, col);
    const snap = await getDocs(q);
    return snap.docs.map(d => d.data());
  } catch {
    return [];
  }
}

export async function getDashboardData(uid) {
  const [monitorHistory, internalScans, agentDocs, incidents, notifications] =
    await Promise.all([
      safeGet(uid, 'monitor_history', orderBy('timestamp', 'desc'), limit(10)),
      safeGet(uid, 'internal_scans',  orderBy('savedAt',   'desc'), limit(5)),
      safeGet(uid, 'agent_config'),
      safeGet(uid, 'incidents',       orderBy('createdAt', 'desc'), limit(20)),
      safeGet(uid, 'notifications',   orderBy('createdAt', 'desc'), limit(10)),
    ]);

  const agentConfig = agentDocs.length
    ? agentDocs.sort((a, b) => b.createdAt - a.createdAt)[0]
    : null;

  const agentOnline = !!(
    agentConfig?.lastCheckin &&
    Date.now() - agentConfig.lastCheckin < 10 * 60 * 1000
  );

  const latestMonitor  = monitorHistory[0] || null;
  const latestInternal = internalScans[0]  || null;

  const externalFindings = latestMonitor?.threats || latestMonitor?.findings || [];
  const internalFindings = latestInternal?.findings || [];
  const allFindings      = [...externalFindings, ...internalFindings];

  const criticalCount = allFindings.filter(f => f.severity === 'critical').length;
  const highCount     = allFindings.filter(f => f.severity === 'high').length;
  const mediumCount   = allFindings.filter(f => f.severity === 'medium').length;

  const priorityFindings = allFindings
    .filter(f => f.severity === 'critical' || f.severity === 'high')
    .slice(0, 6);

  const openIncidents = incidents.filter(
    i => i.status !== 'resolved' && i.status !== 'closed'
  );

  // Asset counts
  const externalAssets = latestMonitor?.totalHosts || 0;
  const internalIPs    = latestInternal
    ? new Set((latestInternal.findings || []).map(f => f.assetIp)).size
    : 0;
  const totalAssets = externalAssets + internalIPs;

  const score = calcSecurityScore({
    latestMonitor, internalFindings, openIncidents, agentConfig,
  });

  const trend = buildTrend(monitorHistory);

  return {
    score,
    trend,
    monitorHistory,
    internalScans,
    incidents,
    openIncidents,
    agentConfig,
    agentOnline,
    notifications,
    latestMonitor,
    latestInternal,
    allFindings,
    priorityFindings,
    criticalCount,
    highCount,
    mediumCount,
    totalFindings: allFindings.length,
    totalAssets,
    agentCount: agentConfig ? 1 : 0,
  };
}

export function calcSecurityScore({ latestMonitor, internalFindings = [], openIncidents = [], agentConfig }) {
  let score = 100;

  if (!latestMonitor) {
    score -= 20;
  } else {
    const threats = latestMonitor.threats || latestMonitor.findings || [];
    score -= Math.min(35,
      threats.filter(t => t.severity === 'critical').length * 12 +
      threats.filter(t => t.severity === 'high').length     *  7 +
      threats.filter(t => t.severity === 'medium').length   *  2
    );
    const ageDays = (Date.now() - (latestMonitor.timestamp || 0)) / 86400000;
    if (ageDays > 7) score -= 8;
  }

  score -= Math.min(20,
    internalFindings.filter(f => f.severity === 'critical').length * 8 +
    internalFindings.filter(f => f.severity === 'high').length     * 4
  );

  score -= Math.min(15, openIncidents.length * 5);

  if (!agentConfig)                                                          score -= 5;
  else if (!agentConfig.lastCheckin ||
           Date.now() - agentConfig.lastCheckin > 10 * 60 * 1000)           score -= 3;

  return Math.max(0, Math.min(100, Math.round(score)));
}

export function buildTrend(monitorHistory) {
  if (!monitorHistory.length) return [];
  return monitorHistory
    .slice(0, 7)
    .reverse()
    .map(scan => {
      const threats = scan.threats || scan.findings || [];
      const pts = 100 - Math.min(80,
        threats.filter(t => t.severity === 'critical').length * 12 +
        threats.filter(t => t.severity === 'high').length     *  7 +
        threats.filter(t => t.severity === 'medium').length   *  2
      );
      const d = new Date(scan.timestamp || Date.now());
      return {
        label: d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' }),
        score: Math.round(pts),
      };
    });
}
