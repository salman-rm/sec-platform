/**
 * SEC Platform — Monitoring Store (Firestore-backed)
 * Async storage functions require uid. Pure utility functions remain sync.
 *
 * Firestore paths:
 *   users/{uid}/monitor_targets/{targetId}
 *   users/{uid}/monitor_history/{eventId}
 */

import { db } from './firebase';
import {
  collection, doc, setDoc, getDoc, getDocs, deleteDoc,
  query, orderBy, limit, writeBatch, updateDoc,
} from 'firebase/firestore';

// ── Firestore helpers ─────────────────────────────────────────────────────────

const col    = (uid, name)     => collection(db, 'users', uid, name);
const docRef = (uid, name, id) => doc(db, 'users', uid, name, id);

// ── Async: Monitor Targets ────────────────────────────────────────────────────

export async function getMonitorTargets(uid) {
  const q    = query(col(uid, 'monitor_targets'), orderBy('addedAt', 'desc'));
  const snap = await getDocs(q);
  return snap.docs.map(d => d.data());
}

/**
 * Add a new monitoring target.
 * @returns {object} the new target object
 */
export async function addMonitorTarget(uid, { target, alertEmail = '', alertEnabled = true }) {
  const id         = Date.now().toString();
  const newTarget  = {
    id,
    target,
    addedAt:      new Date().toISOString(),
    lastScanned:  null,
    lastScore:    null,
    lastPorts:    [],
    lastCves:     [],
    lastSnapshot: null,
    alertEmail,
    alertEnabled,
    status:       'pending',
  };
  await setDoc(docRef(uid, 'monitor_targets', id), newTarget);
  return newTarget;
}

export async function removeMonitorTarget(uid, id) {
  await deleteDoc(docRef(uid, 'monitor_targets', id));
}

/**
 * Patch a target document.
 * Also updates local state in the caller via optimistic update pattern.
 */
export async function updateMonitorTarget(uid, id, patch) {
  await updateDoc(docRef(uid, 'monitor_targets', id), patch);
}

// ── Async: Change History ─────────────────────────────────────────────────────

export async function getMonitorHistory(uid) {
  const q    = query(col(uid, 'monitor_history'), orderBy('timestamp', 'desc'), limit(200));
  const snap = await getDocs(q);
  return snap.docs.map(d => d.data());
}

/**
 * Append a change event to the history.
 * @returns {object} the saved event
 */
export async function addHistoryEvent(uid, { targetId, target, type, severity, title, detail }) {
  const id    = Date.now().toString() + Math.random().toString(36).slice(2, 6);
  const event = {
    id, targetId, target, type, severity, title, detail,
    timestamp: new Date().toISOString(),
  };
  await setDoc(docRef(uid, 'monitor_history', id), event);
  return event;
}

export async function clearMonitorHistory(uid) {
  const snap  = await getDocs(col(uid, 'monitor_history'));
  const batch = writeBatch(db);
  snap.docs.forEach(d => batch.delete(d.ref));
  await batch.commit();
}

// ── Sync: Pure utility functions (no Firestore) ───────────────────────────────

/**
 * Compare a new scan to the stored snapshot and return change events.
 * Detects: new/closed ports, new CVEs, score change, SSL expiry,
 *          new hostnames/subdomains, DNS record changes, service fingerprint changes.
 */
export function detectChanges(target, scanData, isAr) {
  const changes = [];
  if (!target.lastSnapshot) return changes;
  const prev = target.lastSnapshot;

  // ── Open Ports ──────────────────────────────────────────────────────────────
  const prevPorts = new Set(prev.ports || []);
  const currPorts = new Set(scanData.ports || []);

  currPorts.forEach(p => {
    if (!prevPorts.has(p)) changes.push({
      type: 'new_port', severity: 'high',
      title:  isAr ? `منفذ جديد مكتشف: ${p}` : `New Port Detected: ${p}`,
      detail: isAr ? `المنفذ ${p} لم يكن مفتوحاً في الفحص السابق.` : `Port ${p} was not open in the previous scan.`,
    });
  });

  prevPorts.forEach(p => {
    if (!currPorts.has(p)) changes.push({
      type: 'port_closed', severity: 'info',
      title:  isAr ? `منفذ أُغلق: ${p}` : `Port Closed: ${p}`,
      detail: isAr ? `المنفذ ${p} لم يعد مفتوحاً.` : `Port ${p} is no longer open.`,
    });
  });

  // ── CVEs ────────────────────────────────────────────────────────────────────
  const prevCves = new Set(Object.keys(prev.vulns || {}));
  const currCves = new Set(Object.keys(scanData.vulns || {}));

  currCves.forEach(cve => {
    if (!prevCves.has(cve)) {
      const cvss = typeof scanData.vulns[cve] === 'object' ? (scanData.vulns[cve].cvss || 0) : 0;
      changes.push({
        type: 'new_cve', severity: cvss >= 9 ? 'critical' : cvss >= 7 ? 'high' : 'medium',
        title:  isAr ? `ثغرة جديدة: ${cve} (CVSS ${cvss})` : `New CVE Detected: ${cve} (CVSS ${cvss})`,
        detail: isAr ? `الثغرة ${cve} لم تكن موجودة في الفحص السابق.` : `${cve} was not present in the previous scan.`,
      });
    }
  });

  // ── Score Change ────────────────────────────────────────────────────────────
  const scoreDelta = (scanData.score || 0) - (prev.score || 0);
  if (Math.abs(scoreDelta) >= 10) changes.push({
    type: 'score_change', severity: scoreDelta < 0 ? 'high' : 'info',
    title:  isAr
      ? `درجة الأمان ${scoreDelta > 0 ? 'تحسّنت' : 'تراجعت'}: ${prev.score} → ${scanData.score}`
      : `Security Score ${scoreDelta > 0 ? 'Improved' : 'Decreased'}: ${prev.score} → ${scanData.score}`,
    detail: isAr ? `تغيّر بمقدار ${Math.abs(scoreDelta)} نقطة.` : `Changed by ${Math.abs(scoreDelta)} points.`,
  });

  // ── SSL Expiry ──────────────────────────────────────────────────────────────
  (scanData.sslCerts || []).forEach(cert => {
    if (cert.expired) {
      const prevCert = (prev.sslCerts || []).find(c => c.port === cert.port);
      if (!prevCert?.expired) changes.push({
        type: 'ssl_expired', severity: 'critical',
        title:  isAr ? `شهادة SSL انتهت — المنفذ ${cert.port}` : `SSL Certificate Expired — Port ${cert.port}`,
        detail: isAr ? `شهادة SSL على المنفذ ${cert.port} انتهت صلاحيتها.` : `SSL cert on port ${cert.port} has expired.`,
      });
    } else if (cert.expiringSoon) {
      const prevCert = (prev.sslCerts || []).find(c => c.port === cert.port);
      if (!prevCert?.expiringSoon) changes.push({
        type: 'ssl_expiring', severity: 'high',
        title:  isAr ? `شهادة SSL ستنتهي قريباً — المنفذ ${cert.port}` : `SSL Certificate Expiring Soon — Port ${cert.port}`,
        detail: isAr ? `شهادة SSL على المنفذ ${cert.port} ستنتهي خلال 30 يوماً.` : `SSL cert on port ${cert.port} expires within 30 days.`,
      });
    }
  });

  // ── NEW: Hostnames / Subdomains ─────────────────────────────────────────────
  const prevHostnames = new Set(prev.hostnames || []);
  const currHostnames = new Set(scanData.hostnames || []);
  currHostnames.forEach(h => {
    if (!prevHostnames.has(h)) changes.push({
      type: 'new_hostname', severity: 'medium',
      title:  isAr ? `نطاق فرعي جديد: ${h}` : `New Hostname Discovered: ${h}`,
      detail: isAr ? `النطاق ${h} مرتبط بهذا الـ IP ولم يكن مسجّلاً من قبل.` : `Hostname ${h} linked to this IP — not seen in previous scan.`,
    });
  });

  // ── NEW: DNS Record Changes (A records) ─────────────────────────────────────
  const prevA = [...(prev.dns?.A || [])].sort().join(',');
  const currA = [...(scanData.dns?.A || [])].sort().join(',');
  if (prevA && currA && prevA !== currA) changes.push({
    type: 'dns_change', severity: 'high',
    title:  isAr ? 'تغيير في سجلات DNS (A)' : 'DNS A Records Changed',
    detail: isAr ? `كان: ${prevA} — أصبح: ${currA}` : `Was: ${prevA} → Now: ${currA}`,
  });

  // MX record changes
  const prevMX = [...(prev.dns?.MX || [])].sort().join(',');
  const currMX = [...(scanData.dns?.MX || [])].sort().join(',');
  if (prevMX && currMX && prevMX !== currMX) changes.push({
    type: 'dns_mx_change', severity: 'medium',
    title:  isAr ? 'تغيير في سجلات MX (البريد)' : 'DNS MX Records Changed',
    detail: isAr ? `سجلات البريد تغيّرت.` : `Mail exchange records have changed.`,
  });

  // NS record changes
  const prevNS = [...(prev.dns?.NS || [])].sort().join(',');
  const currNS = [...(scanData.dns?.NS || [])].sort().join(',');
  if (prevNS && currNS && prevNS !== currNS) changes.push({
    type: 'dns_ns_change', severity: 'critical',
    title:  isAr ? 'تغيير في سجلات NS (الخوادم)' : 'DNS NS Records Changed',
    detail: isAr ? `خوادم الأسماء تغيّرت — قد يشير لاستيلاء على النطاق.` : `Name servers changed — possible domain hijacking.`,
  });

  // ── NEW: Service Fingerprint Changes ────────────────────────────────────────
  const prevSvcMap = {};
  (prev.services || []).forEach(s => {
    if (s.port && s.product) prevSvcMap[s.port] = `${s.product}${s.version ? ` ${s.version}` : ''}`;
  });
  (scanData.services || []).forEach(s => {
    if (!s.port || !s.product) return;
    const fp = `${s.product}${s.version ? ` ${s.version}` : ''}`;
    if (prevSvcMap[s.port] && prevSvcMap[s.port] !== fp) {
      changes.push({
        type: 'service_changed', severity: 'medium',
        title:  isAr ? `تغيير في خدمة المنفذ ${s.port}` : `Service Changed on Port ${s.port}`,
        detail: isAr
          ? `${prevSvcMap[s.port]} → ${fp}`
          : `${prevSvcMap[s.port]} → ${fp}`,
      });
    }
  });

  return changes;
}

export function calcStatus(score) {
  if (score === null || score === undefined) return 'pending';
  if (score >= 75) return 'ok';
  if (score >= 55) return 'warning';
  if (score >= 35) return 'high';
  return 'critical';
}

export function statusMeta(status, isAr) {
  const map = {
    ok:       { label: isAr ? 'آمن'        : 'Secure',   color: 'text-green-400',  bg: 'bg-green-500/10 border-green-500/20',   dot: 'bg-green-400'  },
    warning:  { label: isAr ? 'تحذير'      : 'Warning',  color: 'text-yellow-400', bg: 'bg-yellow-500/10 border-yellow-500/20', dot: 'bg-yellow-400' },
    high:     { label: isAr ? 'خطر عالٍ'   : 'At Risk',  color: 'text-orange-400', bg: 'bg-orange-500/10 border-orange-500/20', dot: 'bg-orange-400' },
    critical: { label: isAr ? 'حرج'        : 'Critical', color: 'text-red-400',    bg: 'bg-red-500/10 border-red-500/20',       dot: 'bg-red-400'    },
    pending:  { label: isAr ? 'في الانتظار': 'Pending',  color: 'text-slate-400',  bg: 'bg-white/5 border-white/10',            dot: 'bg-slate-400'  },
    scanning: { label: isAr ? 'يفحص...'    : 'Scanning…',color: 'text-cyan-400',   bg: 'bg-cyan-500/10 border-cyan-500/20',     dot: 'bg-cyan-400 animate-pulse' },
    error:    { label: isAr ? 'خطأ'        : 'Error',    color: 'text-slate-500',  bg: 'bg-white/5 border-white/10',            dot: 'bg-slate-500'  },
  };
  return map[status] || map.pending;
}
