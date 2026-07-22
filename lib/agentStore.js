/**
 * lib/agentStore.js — Internal Network Agent Store
 *
 * Firestore paths:
 *   users/{uid}/agent_config/{agentId}   — agent registration + status
 *   users/{uid}/internal_scans/{id}      — findings from the Python agent
 *
 * All operations run client-side (browser Firebase SDK with user auth),
 * so Firestore security rules are satisfied automatically.
 */

import { db } from './firebase';
import {
  collection, doc, setDoc, getDoc, getDocs, getDocsFromServer,
  query, orderBy, limit, deleteDoc, where,
} from 'firebase/firestore';

// ── Collection helpers ────────────────────────────────────────────────────────

const col    = (uid, name)       => collection(db, 'users', uid, name);
const docRef = (uid, name, id)   => doc(db, 'users', uid, name, id);

// ── Token generation (browser crypto.getRandomValues) ────────────────────────

function genToken() {
  const arr = new Uint8Array(32);
  crypto.getRandomValues(arr);
  return Array.from(arr, b => b.toString(16).padStart(2, '0')).join('');
}

function genAgentId(uid) {
  return `agent_${uid.slice(0, 8)}_${Date.now().toString(36)}`;
}

// ── Agent Config ──────────────────────────────────────────────────────────────

/**
 * Create a new agent registration for a user.
 * Deletes any existing agents first (one agent per user).
 * Returns the full config doc including the plaintext token (show once).
 */
export async function registerAgent(uid, { subnet = '192.168.1.0/24', interval = 3600 } = {}) {
  // Delete any existing agent configs (one agent per user for simplicity)
  const existing = await getDocs(col(uid, 'agent_config'));
  await Promise.all(existing.docs.map(d => deleteDoc(d.ref)));

  const agentId = genAgentId(uid);
  const token   = genToken();
  const config  = {
    agentId,
    uid,
    token,
    subnet,
    interval,
    status:      'pending',
    lastCheckin: null,
    totalScans:  0,
    createdAt:   Date.now(),
    updatedAt:   Date.now(),
  };
  await setDoc(docRef(uid, 'agent_config', agentId), config);
  return config;
}

/**
 * Get the user's most recent agent config (most users have only one agent).
 * Uses getDocsFromServer to bypass the Firestore client cache so that
 * the 30-second polling in AgentTab always reflects the latest heartbeat.
 */
export async function getAgentConfig(uid) {
  const snap = await getDocsFromServer(col(uid, 'agent_config'));
  if (snap.empty) return null;
  const docs = snap.docs.map(d => d.data()).sort((a, b) => b.createdAt - a.createdAt);
  return docs[0];
}

/**
 * Verify a token for a given uid + agentId.
 * Returns the agent config if valid, null otherwise.
 */
export async function verifyAgentToken(uid, agentId, token) {
  const snap = await getDoc(docRef(uid, 'agent_config', agentId));
  if (!snap.exists()) return null;
  const config = snap.data();
  if (config.token !== token) return null;
  return config;
}

/**
 * Update agent status and lastCheckin timestamp.
 */
export async function updateAgentCheckin(uid, agentId, { status = 'online', totalScans } = {}) {
  const update = {
    status,
    lastCheckin: Date.now(),
    updatedAt:   Date.now(),
  };
  if (typeof totalScans === 'number') update.totalScans = totalScans;
  await setDoc(docRef(uid, 'agent_config', agentId), update, { merge: true });
}

/**
 * Update agent settings (subnet, interval).
 */
export async function updateAgentSettings(uid, agentId, { subnet, interval }) {
  await setDoc(docRef(uid, 'agent_config', agentId), {
    subnet,
    interval,
    updatedAt: Date.now(),
  }, { merge: true });
}

/**
 * Delete an agent registration (revoke).
 */
export async function deleteAgent(uid, agentId) {
  await deleteDoc(docRef(uid, 'agent_config', agentId));
}

// ── Internal Scans ────────────────────────────────────────────────────────────

/**
 * Save a processed internal scan result.
 */
export async function saveInternalScan(uid, scan) {
  const id    = Date.now().toString(36) + Math.random().toString(36).slice(2, 7);
  const saved = { ...scan, id, savedAt: Date.now() };
  await setDoc(docRef(uid, 'internal_scans', id), saved);
  return saved;
}

/**
 * Get the N most recent internal scans for a user.
 */
export async function getInternalScans(uid, limitCount = 20) {
  const q    = query(col(uid, 'internal_scans'), orderBy('savedAt', 'desc'), limit(limitCount));
  const snap = await getDocs(q);
  return snap.docs.map(d => d.data());
}

/**
 * Get the most recent internal scan (for diffing).
 */
export async function getLastInternalScan(uid) {
  const scans = await getInternalScans(uid, 1);
  return scans[0] || null;
}

// ── Status helpers ────────────────────────────────────────────────────────────

/**
 * Returns 'online' | 'offline' | 'pending'.
 *
 * Priority:
 *  1. heartbeat.lastSeen  — Go agent / Python daemon (60 s cadence).
 *     Threshold: 2 minutes.  If present but stale → 'offline' immediately.
 *     Do NOT fall through to lastCheckin — heartbeat is authoritative once set.
 *  2. lastCheckin          — Python one-shot scan (no regular heartbeat).
 *     Threshold: 10 minutes.
 *  3. Neither present      → 'pending'.
 */
export function agentOnlineStatus(config) {
  if (!config) return 'pending';
  const now = Date.now();

  // Heartbeat path (daemon agents) — exclusive; don't fall through to lastCheckin
  if (config.heartbeat?.lastSeen) {
    const hbAge = now - config.heartbeat.lastSeen;
    return hbAge < 2 * 60 * 1000 ? 'online' : 'offline';
  }

  // Fallback: scan-based check-in (Python one-shot, no heartbeat)
  if (config.lastCheckin) {
    return (now - config.lastCheckin) < 10 * 60 * 1000 ? 'online' : 'offline';
  }

  return 'pending';
}

/**
 * Human-readable "last seen X ago" string.
 * Uses heartbeat.lastSeen when available (more precise for daemon agents).
 */
export function lastSeenLabel(config, isAr = false) {
  const ts = config?.heartbeat?.lastSeen || config?.lastCheckin;
  if (!ts) return isAr ? 'لم يتصل بعد' : 'Never connected';
  const age   = Date.now() - ts;
  const mins  = Math.floor(age / 60000);
  const hours = Math.floor(age / 3600000);
  const days  = Math.floor(age / 86400000);

  if (isAr) {
    if (mins < 1)   return 'منذ لحظات';
    if (mins < 60)  return 'منذ ' + mins + ' دقيقة';
    if (hours < 24) return 'منذ ' + hours + ' ساعة';
    return 'منذ ' + days + ' يوم';
  }
  if (mins < 1)   return 'Just now';
  if (mins < 60)  return mins + 'm ago';
  if (hours < 24) return hours + 'h ago';
  return days + 'd ago';
}

// ── Agent Telemetry Collections ───────────────────────────────────────────────

/** Save/upsert asset inventory snapshot for this agent's host. */
export async function saveAssets(uid, agentId, assetData) {
  const id   = agentId + '_host';
  const saved = { ...assetData, id, agentId, savedAt: Date.now() };
  await setDoc(docRef(uid, 'agent_asset_inventory', id), saved);
  return saved;
}

/** Get all asset inventory records for this user. */
export async function getAssets(uid) {
  const snap = await getDocs(col(uid, 'agent_asset_inventory'));
  return snap.docs.map(d => d.data());
}

/** Replace process list for this agent and save each process as a separate doc. */
export async function saveProcesses(uid, agentId, processes) {
  const now = Date.now();
  const existing = await getDocs(query(col(uid, 'agent_processes'), where('agentId', '==', agentId)));
  await Promise.all(existing.docs.map(d => deleteDoc(d.ref)));
  await Promise.all(processes.slice(0, 100).map((p, i) => {
    const id = agentId + '_p_' + i;
    return setDoc(docRef(uid, 'agent_processes', id), { ...p, id, agentId, savedAt: now });
  }));
}

/** Get recent process docs for this user. */
export async function getProcesses(uid, limitCount = 200) {
  const q    = query(col(uid, 'agent_processes'), orderBy('savedAt', 'desc'), limit(limitCount));
  const snap = await getDocs(q);
  return snap.docs.map(d => d.data());
}

/** Replace login events for this agent. */
export async function saveLogins(uid, agentId, logins) {
  const now = Date.now();
  const existing = await getDocs(query(col(uid, 'agent_logins'), where('agentId', '==', agentId)));
  await Promise.all(existing.docs.map(d => deleteDoc(d.ref)));
  await Promise.all(logins.slice(0, 50).map((l, i) => {
    const id = agentId + '_login_' + i;
    return setDoc(docRef(uid, 'agent_logins', id), { ...l, id, agentId, savedAt: now });
  }));
}

/** Get recent login event docs for this user. */
export async function getLogins(uid, limitCount = 100) {
  const q    = query(col(uid, 'agent_logins'), orderBy('savedAt', 'desc'), limit(limitCount));
  const snap = await getDocs(q);
  return snap.docs.map(d => d.data());
}

/** Replace file integrity records for this agent. */
export async function saveIntegrity(uid, agentId, files) {
  const now = Date.now();
  const existing = await getDocs(query(col(uid, 'agent_fim'), where('agentId', '==', agentId)));
  await Promise.all(existing.docs.map(d => deleteDoc(d.ref)));
  await Promise.all(files.map((f, i) => {
    const id = agentId + '_fim_' + i;
    return setDoc(docRef(uid, 'agent_fim', id), { ...f, id, agentId, savedAt: now });
  }));
}

/** Get file integrity records for this user. */
export async function getIntegrity(uid, limitCount = 100) {
  const q    = query(col(uid, 'agent_fim'), orderBy('savedAt', 'desc'), limit(limitCount));
  const snap = await getDocs(q);
  return snap.docs.map(d => d.data());
}

/** Replace patch records for this agent. */
export async function savePatches(uid, agentId, patches) {
  const now = Date.now();
  const existing = await getDocs(query(col(uid, 'agent_patches'), where('agentId', '==', agentId)));
  await Promise.all(existing.docs.map(d => deleteDoc(d.ref)));
  await Promise.all(patches.slice(0, 100).map((p, i) => {
    const id = agentId + '_patch_' + i;
    return setDoc(docRef(uid, 'agent_patches', id), { ...p, id, agentId, savedAt: now });
  }));
}

/** Get patch records for this agent. */
export async function getPatches(uid, agentId, count = 100) {
  const snap = await getDocs(
    query(col(uid, 'agent_patches'), where('agentId', '==', agentId), orderBy('savedAt', 'desc'), limit(count))
  );
  return snap.docs.map(d => d.data());
}

// ── Go Agent Collections ───────────────────────────────────────────────────────

/** All discovered devices from the network scanner (Go agent). */
export async function getDeviceInventory(uid, limitCount = 100) {
  const snap = await getDocsFromServer(
    query(col(uid, 'device_inventory'), orderBy('lastSeen', 'desc'), limit(limitCount))
  );
  return snap.docs.map(d => ({ id: d.id, ...d.data() }));
}

/** Port scan results per host (Go agent nmap results). */
export async function getAgentScans(uid, limitCount = 100) {
  const snap = await getDocsFromServer(
    query(col(uid, 'agent_scans'), orderBy('scannedAt', 'desc'), limit(limitCount))
  );
  return snap.docs.map(d => ({ id: d.id, ...d.data() }));
}

/** Recent agent events from the events bus. */
export async function getAgentEvents(uid, limitCount = 50) {
  const snap = await getDocsFromServer(
    query(col(uid, 'agent_events'), orderBy('occurredAt', 'desc'), limit(limitCount))
  );
  return snap.docs.map(d => ({ id: d.id, ...d.data() }));
}

/** Open incidents (IOC alerts, audit findings, critical events). */
export async function getIncidents(uid, limitCount = 50) {
  const snap = await getDocsFromServer(
    query(col(uid, 'incidents'), orderBy('detectedAt', 'desc'), limit(limitCount))
  );
  return snap.docs.map(d => ({ id: d.id, ...d.data() }));
}

/** Full hardware/software inventory for a single agent. */
export async function getAgentInventory(uid, agentId) {
  const snap = await getDocsFromServer(doc(db, 'users', uid, 'agent_inventory', agentId));
  if (!snap.exists()) return null;
  return snap.data();
}

/** Latest running-process snapshot for a single agent. */
export async function getAgentProcessSnapshot(uid, agentId) {
  const snap = await getDocsFromServer(doc(db, 'users', uid, 'agent_processes', agentId));
  if (!snap.exists()) return null;
  return snap.data();
}

/** Recent process alert events. */
export async function getAgentProcessAlerts(uid, limitCount = 50) {
  const snap = await getDocsFromServer(
    query(col(uid, 'agent_process_alerts'), orderBy('detectedAt', 'desc'), limit(limitCount))
  );
  return snap.docs.map(d => ({ id: d.id, ...d.data() }));
}

/** Latest login snapshot for a single agent. */
export async function getAgentLoginSnapshot(uid, agentId) {
  const snap = await getDocsFromServer(doc(db, 'users', uid, 'agent_logins', agentId));
  if (!snap.exists()) return null;
  return snap.data();
}

/** Recent login events (successes + failures). */
export async function getAgentLoginEvents(uid, limitCount = 100) {
  const snap = await getDocsFromServer(
    query(col(uid, 'agent_login_events'), orderBy('eventTime', 'desc'), limit(limitCount))
  );
  return snap.docs.map(d => ({ id: d.id, ...d.data() }));
}
