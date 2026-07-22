/**
 * SEC Platform — IOC History Store (Firestore-backed)
 * Async storage functions require uid. Pure utility functions are sync.
 *
 * Firestore path: users/{uid}/ioc_history/{docId}
 * Max entries: 500 (enforced client-side; FIFO via updatedAt ordering)
 */

import { db } from './firebase';
import {
  collection, doc, setDoc, deleteDoc, getDocs,
  query, orderBy, limit, writeBatch,
} from 'firebase/firestore';

// ── Sync utility functions ────────────────────────────────────────────────────

export function detectIOCType(s) {
  if (!s) return null;
  s = s.trim();
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(s))                                                  return 'ip';
  if (/^[0-9a-fA-F]{64}$/.test(s))                                                         return 'sha256';
  if (/^[0-9a-fA-F]{40}$/.test(s))                                                         return 'sha1';
  if (/^[0-9a-fA-F]{32}$/.test(s))                                                         return 'md5';
  if (/^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9\-]{2,})+$/.test(s))   return 'domain';
  return null;
}

export function isHashType(type) {
  return ['md5', 'sha1', 'sha256'].includes(type);
}

/** Filter an already-fetched list client-side. */
export function searchIOCHistory(list, query) {
  if (!query) return list;
  const q = query.toLowerCase();
  return list.filter(h =>
    h.ioc.toLowerCase().includes(q) ||
    (h.tags || []).some(t => t.toLowerCase().includes(q))
  );
}

export function getIOCsByVerdict(list, verdict) { return list.filter(h => h.verdict === verdict); }
export function getIOCsByType(list, type)       { return list.filter(h => h.type === type); }

// ── Firestore helpers ─────────────────────────────────────────────────────────

const col    = (uid)     => collection(db, 'users', uid, 'ioc_history');
const docRef = (uid, id) => doc(db, 'users', uid, 'ioc_history', id);

/** Safe Firestore doc ID from any IOC string. */
function iocToId(ioc) {
  return btoa(ioc).replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 100);
}

// ── Async Firestore functions ─────────────────────────────────────────────────

export async function getIOCHistory(uid) {
  const q    = query(col(uid), orderBy('updatedAt', 'desc'), limit(500));
  const snap = await getDocs(q);
  return snap.docs.map(d => d.data());
}

/**
 * Add or update an IOC entry (upsert by IOC value).
 * @returns {object} the saved entry
 */
export async function addIOCEntry(uid, { ioc, type, verdict, threatScore, tags = [], timestamp }) {
  const entry = {
    ioc,
    type,
    verdict:     verdict     || 'unknown',
    threatScore: threatScore || 0,
    tags,
    timestamp:   timestamp   || new Date().toISOString(),
    updatedAt:   Date.now(),
  };
  await setDoc(docRef(uid, iocToId(ioc)), entry);
  return entry;
}

export async function removeIOCEntry(uid, ioc) {
  await deleteDoc(docRef(uid, iocToId(ioc)));
}

export async function clearIOCHistory(uid) {
  const snap  = await getDocs(col(uid));
  const batch = writeBatch(db);
  snap.docs.forEach(d => batch.delete(d.ref));
  await batch.commit();
}
