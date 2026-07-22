/**
 * SEC Platform — Incident Store (Firestore-backed)
 * Manages security incidents with full timeline.
 *
 * Firestore path: users/{uid}/incidents/{incidentId}
 *
 * Timeline stored as embedded array inside each incident document.
 */

import { db } from './firebase';
import {
  collection, doc, setDoc, getDocs, deleteDoc,
  updateDoc, query, orderBy,
} from 'firebase/firestore';

const col    = (uid)     => collection(db, 'users', uid, 'incidents');
const docRef = (uid, id) => doc(db, 'users', uid, 'incidents', id);

// ── CRUD ──────────────────────────────────────────────────────────────────────

export async function getIncidents(uid) {
  const q    = query(col(uid), orderBy('createdAt', 'desc'));
  const snap = await getDocs(q);
  return snap.docs.map(d => d.data());
}

export async function addIncident(uid, {
  title, description, severity, type,
  linkedAssets = [], linkedIOCs = [],
  assignee = '', source = 'manual',
  affectedSystems = '', impact = '',
}) {
  const id  = Date.now().toString() + Math.random().toString(36).slice(2, 5);
  const now = new Date().toISOString();

  const firstEvent = {
    id:        `ev_${Date.now()}`,
    type:      'created',
    content:   source === 'manual'
      ? (description || 'Incident created manually.')
      : description || 'Auto-detected.',
    timestamp: now,
  };

  const incident = {
    id,
    title:           title || 'Untitled Incident',
    description:     description || '',
    severity:        severity || 'medium',
    status:          'open',
    type:            type || 'other',
    linkedAssets,
    linkedIOCs,
    assignee,
    source,
    affectedSystems,
    impact,
    createdAt:       now,
    updatedAt:       now,
    resolvedAt:      null,
    closedAt:        null,
    timeline:        [firstEvent],
  };

  await setDoc(docRef(uid, id), incident);
  return incident;
}

export async function updateIncident(uid, id, patch) {
  await updateDoc(docRef(uid, id), { ...patch, updatedAt: new Date().toISOString() });
}

/**
 * Append an event to the incident's timeline array and update Firestore.
 * @param {string} uid
 * @param {object} incident - full incident object (to get current timeline)
 * @param {object} event - { type, content }
 * @returns {object} updated incident
 */
export async function addTimelineEvent(uid, incident, event) {
  const ev = {
    id:        `ev_${Date.now()}_${Math.random().toString(36).slice(2, 5)}`,
    type:      event.type  || 'note',
    content:   event.content,
    timestamp: new Date().toISOString(),
  };
  const newTimeline = [...(incident.timeline || []), ev];
  await updateDoc(docRef(uid, incident.id), {
    timeline:  newTimeline,
    updatedAt: new Date().toISOString(),
  });
  return { ...incident, timeline: newTimeline, updatedAt: new Date().toISOString() };
}

export async function removeIncident(uid, id) {
  await deleteDoc(docRef(uid, id));
}

// ── Status transition helper ──────────────────────────────────────────────────

export function nextStatus(current) {
  const flow = { open: 'investigating', investigating: 'resolved', resolved: 'closed' };
  return flow[current] || null;
}

export function statusMeta(status, isAr) {
  const map = {
    open:          { label: isAr ? 'مفتوح'      : 'Open',          color: 'text-red-400',    bg: 'bg-red-500/10 border-red-500/20',       dot: 'bg-red-400'    },
    investigating: { label: isAr ? 'قيد التحقيق': 'Investigating',  color: 'text-orange-400', bg: 'bg-orange-500/10 border-orange-500/20', dot: 'bg-orange-400' },
    resolved:      { label: isAr ? 'محلول'      : 'Resolved',       color: 'text-green-400',  bg: 'bg-green-500/10 border-green-500/20',   dot: 'bg-green-400'  },
    closed:        { label: isAr ? 'مغلق'       : 'Closed',         color: 'text-slate-400',  bg: 'bg-white/5 border-white/10',            dot: 'bg-slate-400'  },
  };
  return map[status] || map.open;
}

export function severityMeta(severity, isAr) {
  const map = {
    critical: { label: isAr ? 'حرج'    : 'Critical', color: 'text-red-400',    bg: 'bg-red-500/10 border-red-500/20'       },
    high:     { label: isAr ? 'عالٍ'   : 'High',     color: 'text-orange-400', bg: 'bg-orange-500/10 border-orange-500/20' },
    medium:   { label: isAr ? 'متوسط'  : 'Medium',   color: 'text-yellow-400', bg: 'bg-yellow-500/10 border-yellow-500/20' },
    low:      { label: isAr ? 'منخفض'  : 'Low',      color: 'text-green-400',  bg: 'bg-green-500/10 border-green-500/20'   },
  };
  return map[severity] || map.medium;
}
