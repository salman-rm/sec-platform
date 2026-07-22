/**
 * SEC Platform — Asset Store (Firestore-backed)
 * Manages digital assets: IPs, Domains, Servers, Websites
 *
 * Firestore path: users/{uid}/assets/{assetId}
 */

import { db } from './firebase';
import {
  collection, doc, setDoc, getDocs, deleteDoc,
  updateDoc, query, orderBy,
} from 'firebase/firestore';

const col    = (uid)     => collection(db, 'users', uid, 'assets');
const docRef = (uid, id) => doc(db, 'users', uid, 'assets', id);

// ── CRUD ──────────────────────────────────────────────────────────────────────

export async function getAssets(uid) {
  const q    = query(col(uid), orderBy('addedAt', 'desc'));
  const snap = await getDocs(q);
  return snap.docs.map(d => d.data());
}

export async function addAsset(uid, {
  name, type, value, criticality, environment, owner, tags, notes,
}) {
  const id    = Date.now().toString() + Math.random().toString(36).slice(2, 5);
  const asset = {
    id,
    name:            (name || value).trim(),
    type:            type        || 'domain',
    value:           value.trim(),
    criticality:     criticality || 'medium',
    environment:     environment || 'production',
    owner:           owner       || '',
    tags:            Array.isArray(tags) ? tags : [],
    notes:           notes       || '',
    linkedMonitorId: null,
    addedAt:         new Date().toISOString(),
    updatedAt:       new Date().toISOString(),
  };
  await setDoc(docRef(uid, id), asset);
  return asset;
}

export async function updateAsset(uid, id, patch) {
  const data = { ...patch, updatedAt: new Date().toISOString() };
  await updateDoc(docRef(uid, id), data);
}

export async function removeAsset(uid, id) {
  await deleteDoc(docRef(uid, id));
}
