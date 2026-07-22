/**
 * lib/teamStore.js — Team Management
 *
 * Firestore path: users/{uid}/team_members/{memberId}
 *
 * Member structure:
 * {
 *   id           : string (auto),
 *   email        : string,
 *   displayName  : string | null,
 *   role         : 'owner' | 'admin' | 'analyst' | 'viewer',
 *   status       : 'active' | 'invited' | 'removed',
 *   invitedAt    : ISO string,
 *   lastActiveAt : ISO string | null,
 *   notes        : string,
 * }
 *
 * Role permissions:
 *   owner   — full access, manage team
 *   admin   — manage assets/incidents/playbooks, can invite members
 *   analyst — run scans, manage incidents, view all
 *   viewer  — read-only access to reports and dashboards
 */

import { db } from './firebase';
import {
  collection, doc, addDoc, getDoc, getDocs,
  updateDoc, deleteDoc, serverTimestamp, query, orderBy,
} from 'firebase/firestore';

// ── Role definitions ──────────────────────────────────────────────────────────

export const ROLES = {
  owner: {
    key: 'owner',
    label_en: 'Owner',
    label_ar: 'المالك',
    color: 'text-cyan-400',
    bg:    'bg-cyan-500/10 border-cyan-500/20',
    permissions: ['all'],
  },
  admin: {
    key: 'admin',
    label_en: 'Admin',
    label_ar: 'مدير',
    color: 'text-purple-400',
    bg:    'bg-purple-500/10 border-purple-500/20',
    permissions: ['scan', 'incidents', 'assets', 'playbooks', 'reports', 'invite'],
  },
  analyst: {
    key: 'analyst',
    label_en: 'Analyst',
    label_ar: 'محلل',
    color: 'text-blue-400',
    bg:    'bg-blue-500/10 border-blue-500/20',
    permissions: ['scan', 'incidents', 'assets', 'playbooks', 'reports'],
  },
  viewer: {
    key: 'viewer',
    label_en: 'Viewer',
    label_ar: 'مشاهد',
    color: 'text-slate-400',
    bg:    'bg-slate-500/10 border-slate-500/20',
    permissions: ['reports'],
  },
};

export const ROLE_KEYS = Object.keys(ROLES);

// ── Firestore helpers ─────────────────────────────────────────────────────────

function teamCol(uid) {
  return collection(db, 'users', uid, 'team_members');
}

// ── CRUD ──────────────────────────────────────────────────────────────────────

/**
 * Get all team members for this account (ordered by invitedAt desc).
 */
export async function getTeamMembers(uid) {
  const q   = query(teamCol(uid), orderBy('invitedAt', 'desc'));
  const snap = await getDocs(q);
  return snap.docs.map(d => ({ id: d.id, ...d.data() }));
}

/**
 * Invite/add a team member.
 * In a real product this would send an email — here it just adds to Firestore.
 */
export async function inviteMember(uid, { email, role = 'viewer', displayName = null, notes = '' }) {
  if (!email?.trim()) throw new Error('Email is required');
  const role_meta = ROLES[role] || ROLES.viewer;

  const data = {
    email:       email.trim().toLowerCase(),
    displayName: displayName || null,
    role:        role_meta.key,
    status:      'invited',
    notes:       notes || '',
    invitedAt:   new Date().toISOString(),
    lastActiveAt: null,
  };

  const ref = await addDoc(teamCol(uid), data);
  return { id: ref.id, ...data };
}

/**
 * Update member role.
 */
export async function updateMemberRole(uid, memberId, newRole) {
  if (!ROLES[newRole]) throw new Error(`Invalid role: ${newRole}`);
  const ref = doc(db, 'users', uid, 'team_members', memberId);
  await updateDoc(ref, { role: newRole });
}

/**
 * Update member status or any fields.
 */
export async function updateMember(uid, memberId, patch) {
  const ref = doc(db, 'users', uid, 'team_members', memberId);
  await updateDoc(ref, patch);
}

/**
 * Remove/deactivate a team member.
 */
export async function removeTeamMember(uid, memberId) {
  const ref = doc(db, 'users', uid, 'team_members', memberId);
  await deleteDoc(ref);
}
