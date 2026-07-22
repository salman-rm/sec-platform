/**
 * SEC Platform — Firestore storage helpers
 * Manages scan history, notifications, and attack surface targets per user.
 *
 * All functions are async and require a `uid` (Firebase Auth user ID).
 * Data structure: users/{uid}/{collection}/{docId}
 */

import { db } from './firebase';
import {
  collection, doc, setDoc, getDoc, getDocs, deleteDoc,
  query, orderBy, limit, where, writeBatch,
} from 'firebase/firestore';

// ── Collection helpers ────────────────────────────────────────────────────────

const col    = (uid, name)     => collection(db, 'users', uid, name);
const docRef = (uid, name, id) => doc(db, 'users', uid, name, id);

// ── Scan History ──────────────────────────────────────────────────────────────

export async function saveScan(uid, entry) {
  const id    = Date.now().toString(36) + Math.random().toString(36).slice(2, 7);
  const saved = { ...entry, id, timestamp: Date.now() };
  await setDoc(docRef(uid, 'scans', id), saved);
  return saved;
}

export async function getScans(uid) {
  const q    = query(col(uid, 'scans'), orderBy('timestamp', 'desc'), limit(100));
  const snap = await getDocs(q);
  return snap.docs.map(d => d.data());
}

export async function getScan(uid, id) {
  const snap = await getDoc(docRef(uid, 'scans', id));
  return snap.exists() ? snap.data() : null;
}

export async function getScansForTarget(uid, target) {
  // Requires composite index: scans (target ASC, timestamp DESC)
  const q    = query(col(uid, 'scans'), where('target', '==', target), orderBy('timestamp', 'desc'), limit(10));
  const snap = await getDocs(q);
  return snap.docs.map(d => d.data());
}

export async function deleteScan(uid, id) {
  await deleteDoc(docRef(uid, 'scans', id));
}

export async function clearScans(uid) {
  const snap  = await getDocs(col(uid, 'scans'));
  const batch = writeBatch(db);
  snap.docs.forEach(d => batch.delete(d.ref));
  await batch.commit();
}

// ── Notifications ─────────────────────────────────────────────────────────────

export async function saveNotification(uid, { type, title, message, severity = 'info', target = null }) {
  const id    = Date.now().toString(36) + Math.random().toString(36).slice(2);
  const notif = { id, type, title, message, severity, target, read: false, timestamp: Date.now() };
  await setDoc(docRef(uid, 'notifications', id), notif);
  return notif;
}

export async function getNotifications(uid) {
  const q    = query(col(uid, 'notifications'), orderBy('timestamp', 'desc'), limit(50));
  const snap = await getDocs(q);
  return snap.docs.map(d => d.data());
}

export async function markAllRead(uid) {
  const notifs = await getNotifications(uid);
  const unread = notifs.filter(n => !n.read);
  if (unread.length === 0) return;
  const batch = writeBatch(db);
  unread.forEach(n => batch.update(docRef(uid, 'notifications', n.id), { read: true }));
  await batch.commit();
}

export async function deleteNotification(uid, id) {
  await deleteDoc(docRef(uid, 'notifications', id));
}

export async function clearNotifications(uid) {
  const snap  = await getDocs(col(uid, 'notifications'));
  const batch = writeBatch(db);
  snap.docs.forEach(d => batch.delete(d.ref));
  await batch.commit();
}

// ── Attack Surface Targets ────────────────────────────────────────────────────

export async function getSurfaceTargets(uid) {
  const q    = query(col(uid, 'surface_targets'), orderBy('addedAt', 'desc'));
  const snap = await getDocs(q);
  return snap.docs.map(d => d.data());
}

export async function upsertSurfaceTarget(uid, { target, ip, score, grade, portCount, vulnCount, country, lat, lon }) {
  // Use target as doc id (dots are valid in Firestore doc ids)
  const id        = encodeURIComponent(target);
  const snap      = await getDoc(docRef(uid, 'surface_targets', id));
  const scanEntry = { score, grade, portCount, vulnCount, country, date: Date.now() };

  if (snap.exists()) {
    const existing = snap.data();
    await setDoc(docRef(uid, 'surface_targets', id), {
      ...existing,
      ip:        ip       ?? existing.ip,
      lat:       lat      ?? existing.lat,
      lon:       lon      ?? existing.lon,
      prevScore: existing.lastScan?.score ?? null,
      lastScan:  scanEntry,
      scanCount: (existing.scanCount || 1) + 1,
    });
  } else {
    await setDoc(docRef(uid, 'surface_targets', id), {
      target, ip, lat, lon,
      addedAt:   Date.now(),
      scanCount: 1,
      lastScan:  scanEntry,
      prevScore: null,
    });
  }
}

export async function removeSurfaceTarget(uid, target) {
  await deleteDoc(docRef(uid, 'surface_targets', encodeURIComponent(target)));
}

export async function clearSurface(uid) {
  const snap  = await getDocs(col(uid, 'surface_targets'));
  const batch = writeBatch(db);
  snap.docs.forEach(d => batch.delete(d.ref));
  await batch.commit();
}

// ── Stats helper ──────────────────────────────────────────────────────────────

export async function getStats(uid) {
  const scans = await getScans(uid);
  if (!scans.length) return { total: 0, avgScore: 0, criticalVulns: 0, activeThreats: 0 };
  return {
    total:        scans.length,
    avgScore:     Math.round(scans.reduce((s, sc) => s + (sc.score || 0), 0) / scans.length),
    criticalVulns: scans.reduce((s, sc) => s + (sc.vulnCount || 0), 0),
    activeThreats: scans.reduce((s, sc) => s + (sc.threatCount || 0), 0),
  };
}
