/**
 * lib/mdrEngine.js — MDR Lite Engine
 *
 * Manages auto-detection + auto-response logic for the MDR Lite feature.
 * Firestore: users/{uid}/mdr_log/{id}
 *
 * MDR Event structure:
 * {
 *   id          : string,
 *   triggeredAt : ISO string,
 *   source      : 'ioc' | 'monitor' | 'manual',
 *   severity    : 'critical' | 'high' | 'medium',
 *   title       : string,
 *   description : string,
 *   actions     : string[],   // 'incident_created' | 'ip_blocked' | 'notified'
 *   linkedIOCs  : string[],
 *   linkedAssets: string[],
 *   ruleId      : string,
 *   ruleName    : string,
 *   status      : 'handled' | 'pending',
 * }
 */

import { db } from './firebase';
import {
  collection, addDoc, getDocs, deleteDoc, query, orderBy, limit, doc,
} from 'firebase/firestore';

// ── MDR Detection Rules ───────────────────────────────────────────────────────

export const MDR_RULES = [
  {
    id:          'malicious_ioc',
    name_en:     'Malicious IOC Detected',
    name_ar:     'IOC خبيث مكتشف',
    desc_en:     'IOC lookup returned a malicious verdict with high threat score.',
    desc_ar:     'كشف فحص IOC عن تهديد خبيث بدرجة تهديد مرتفعة.',
    trigger:     (e) => e.source === 'auto_ioc' && e.severity === 'critical',
    actions:     ['incident_created', 'ip_blocked', 'notified'],
    playbook:    'block-ip',
    severity:    'critical',
  },
  {
    id:          'high_ioc',
    name_en:     'High-Risk IOC Detected',
    name_ar:     'IOC عالي الخطر',
    desc_en:     'IOC lookup returned a malicious or suspicious verdict.',
    desc_ar:     'كشف فحص IOC عن تهديد مشبوه أو خبيث.',
    trigger:     (e) => e.source === 'auto_ioc' && e.severity === 'high',
    actions:     ['incident_created', 'notified'],
    playbook:    'malware-response',
    severity:    'high',
  },
  {
    id:          'critical_cve',
    name_en:     'Critical CVE Detected in Monitoring',
    name_ar:     'ثغرة CVE حرجة مكتشفة في المراقبة',
    desc_en:     'Monitoring detected a new critical CVE on a monitored asset.',
    desc_ar:     'رصدت المراقبة ثغرة CVE حرجة جديدة على أصل مراقب.',
    trigger:     (e) => e.source === 'auto_monitor' && e.type === 'vulnerability',
    actions:     ['incident_created', 'notified'],
    playbook:    'intrusion-response',
    severity:    'critical',
  },
  {
    id:          'dns_change',
    name_en:     'Suspicious DNS Change Detected',
    name_ar:     'تغيير DNS مشبوه',
    desc_en:     'Monitoring detected an unexpected DNS nameserver change.',
    desc_ar:     'رصدت المراقبة تغييراً غير متوقع في خوادم DNS.',
    trigger:     (e) => e.source === 'auto_monitor' && e.type === 'intrusion',
    actions:     ['incident_created', 'notified'],
    playbook:    'intrusion-response',
    severity:    'high',
  },
  {
    id:          'phishing_ioc',
    name_en:     'Phishing IOC Detected',
    name_ar:     'IOC تصيد احتيالي مكتشف',
    desc_en:     'A phishing domain or URL was identified during IOC analysis.',
    desc_ar:     'تم رصد نطاق أو رابط تصيد احتيالي خلال تحليل IOC.',
    trigger:     (e) => e.source === 'auto_ioc' && e.type === 'phishing',
    actions:     ['incident_created', 'notified'],
    playbook:    'phishing-response',
    severity:    'high',
  },
];

// ── Rule Matcher ──────────────────────────────────────────────────────────────

/**
 * Match an auto-incident data object against MDR rules.
 * Returns the first matching rule or null.
 */
export function matchMDRRule(incidentData) {
  return MDR_RULES.find(r => {
    try { return r.trigger(incidentData); } catch { return false; }
  }) || null;
}

// ── Firestore log ─────────────────────────────────────────────────────────────

function mdrCol(uid) {
  return collection(db, 'users', uid, 'mdr_log');
}

export async function logMDREvent(uid, incidentData, rule) {
  const entry = {
    triggeredAt:  new Date().toISOString(),
    source:       incidentData.source || 'unknown',
    severity:     incidentData.severity || 'high',
    title:        incidentData.title || 'Unknown Threat',
    description:  incidentData.description || '',
    actions:      rule?.actions || ['incident_created'],
    linkedIOCs:   incidentData.linkedIOCs || [],
    linkedAssets: incidentData.linkedAssets || [],
    ruleId:       rule?.id || 'manual',
    ruleName_en:  rule?.name_en || 'Manual',
    ruleName_ar:  rule?.name_ar || 'يدوي',
    playbook:     rule?.playbook || null,
    status:       'handled',
    type:         incidentData.type || 'other',
  };
  const ref = await addDoc(mdrCol(uid), entry);
  return { id: ref.id, ...entry };
}

export async function getMDRLog(uid, maxEntries = 50) {
  const q    = query(mdrCol(uid), orderBy('triggeredAt', 'desc'), limit(maxEntries));
  const snap = await getDocs(q);
  return snap.docs.map(d => ({ id: d.id, ...d.data() }));
}

export async function clearMDRLog(uid) {
  const q    = query(mdrCol(uid));
  const snap = await getDocs(q);
  await Promise.all(snap.docs.map(d => deleteDoc(doc(db, 'users', uid, 'mdr_log', d.id))));
}

// ── Blocked IPs (in-memory + localStorage) ───────────────────────────────────
// We store blocked IPs in localStorage for simplicity
// In production this would integrate with a firewall API

const BLOCKED_KEY = 'sec_blocked_ips';

export function getBlockedIPs() {
  try {
    return JSON.parse(localStorage.getItem(BLOCKED_KEY) || '[]');
  } catch { return []; }
}

export function blockIP(ip, reason = '', severity = 'high') {
  if (typeof window === 'undefined') return;
  const existing = getBlockedIPs();
  if (existing.find(e => e.ip === ip)) return; // already blocked
  const updated = [{ ip, reason, severity, blockedAt: new Date().toISOString() }, ...existing];
  localStorage.setItem(BLOCKED_KEY, JSON.stringify(updated.slice(0, 100)));
}

export function unblockIP(ip) {
  if (typeof window === 'undefined') return;
  const updated = getBlockedIPs().filter(e => e.ip !== ip);
  localStorage.setItem(BLOCKED_KEY, JSON.stringify(updated));
}

export function clearBlockedIPs() {
  if (typeof window === 'undefined') return;
  localStorage.removeItem(BLOCKED_KEY);
}
