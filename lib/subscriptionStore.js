/**
 * lib/subscriptionStore.js — Subscription Firestore Helpers
 *
 * Firestore path: users/{uid}/subscription/active  (single document)
 *
 * Document shape:
 *   {
 *     uid:             string,
 *     planId:          'basic' | 'standard' | 'premium' | null,
 *     status:          'active' | 'inactive' | 'cancelled' | 'past_due' | 'trial',
 *     invoiceId:       string | null,   // MyFatoorah InvoiceId
 *     paymentId:       string | null,   // MyFatoorah PaymentId
 *     recurringId:     string | null,   // MyFatoorah RecurringId (for management)
 *     customerEmail:   string | null,
 *     currentPeriodEnd: ISO string | null,
 *     activatedAt:     ISO string | null,
 *     cancelledAt:     ISO string | null,
 *     updatedAt:       ISO string,
 *     assetCount:      number,          // cached count from assets collection
 *   }
 */

import { db } from './firebase';
import {
  doc, getDoc, setDoc, updateDoc, serverTimestamp,
} from 'firebase/firestore';

// ── Path helper ───────────────────────────────────────────────────────────────

const subRef = (uid) => doc(db, 'users', uid, 'subscription', 'active');

// ── Read ──────────────────────────────────────────────────────────────────────

/**
 * Fetch the current subscription for a user.
 * Returns null if none exists (free/no subscription).
 */
export async function getSubscription(uid) {
  if (!uid) return null;
  try {
    const snap = await getDoc(subRef(uid));
    return snap.exists() ? snap.data() : null;
  } catch (err) {
    console.error('[subscriptionStore] getSubscription error:', err);
    return null;
  }
}

/**
 * Returns true if the user has an active paid subscription.
 */
export async function isSubscribed(uid) {
  const sub = await getSubscription(uid);
  return sub?.status === 'active' && sub?.planId != null;
}

/**
 * Returns the active plan ID or null.
 */
export async function getActivePlanId(uid) {
  const sub = await getSubscription(uid);
  if (sub?.status !== 'active') return null;
  return sub?.planId || null;
}

// ── Write ─────────────────────────────────────────────────────────────────────

/**
 * Activate or update a subscription after successful payment.
 * Called from the MyFatoorah webhook handler.
 *
 * @param {string} uid
 * @param {Object} opts
 * @param {string} opts.planId
 * @param {string} opts.invoiceId          - MyFatoorah InvoiceId
 * @param {string} opts.paymentId          - MyFatoorah PaymentId
 * @param {string} [opts.recurringId]      - MyFatoorah RecurringId
 * @param {string} [opts.customerEmail]
 * @param {string} [opts.currentPeriodEnd] - ISO date string
 */
export async function activateSubscription(uid, {
  planId,
  invoiceId,
  paymentId,
  recurringId = null,
  customerEmail = null,
  currentPeriodEnd = null,
}) {
  if (!uid || !planId) throw new Error('activateSubscription: uid and planId are required');

  const now = new Date().toISOString();
  const data = {
    uid,
    planId,
    status:           'active',
    invoiceId:        invoiceId || null,
    paymentId:        paymentId || null,
    recurringId:      recurringId || null,
    customerEmail:    customerEmail || null,
    currentPeriodEnd: currentPeriodEnd || null,
    activatedAt:      now,
    cancelledAt:      null,
    updatedAt:        now,
  };

  await setDoc(subRef(uid), data, { merge: true });
  return data;
}

/**
 * Mark a subscription as cancelled.
 * The plan remains readable until currentPeriodEnd.
 */
export async function cancelSubscription(uid) {
  if (!uid) throw new Error('cancelSubscription: uid is required');

  const now = new Date().toISOString();
  await updateDoc(subRef(uid), {
    status:      'cancelled',
    cancelledAt: now,
    updatedAt:   now,
  });
}

/**
 * Mark a subscription as past_due (failed payment).
 */
export async function markPastDue(uid) {
  if (!uid) throw new Error('markPastDue: uid is required');

  await updateDoc(subRef(uid), {
    status:    'past_due',
    updatedAt: new Date().toISOString(),
  });
}

/**
 * Mark a subscription as inactive (expired or explicitly deactivated).
 */
export async function deactivateSubscription(uid) {
  if (!uid) throw new Error('deactivateSubscription: uid is required');

  await updateDoc(subRef(uid), {
    status:    'inactive',
    updatedAt: new Date().toISOString(),
  });
}

/**
 * Update just the asset count cached on the subscription doc.
 * Called whenever assets are added/removed.
 */
export async function updateAssetCount(uid, count) {
  if (!uid) return;
  try {
    await updateDoc(subRef(uid), {
      assetCount: count,
      updatedAt:  new Date().toISOString(),
    });
  } catch {
    // doc may not exist yet — ignore
  }
}

// ── Feature gates ─────────────────────────────────────────────────────────────

/**
 * Returns an object of feature flags based on the subscription.
 * Used in UI and API routes to gate features.
 */
export function getFeatureFlags(subscription) {
  const planId = subscription?.status === 'active' ? subscription?.planId : null;

  return {
    isActive:         subscription?.status === 'active',
    planId:           planId || null,
    maxAssets:        planId === 'premium' ? Infinity : planId === 'standard' ? 5 : planId === 'basic' ? 1 : 0,
    weeklyScans:      ['standard', 'premium'].includes(planId),
    monthlyScans:     planId === 'basic',
    emailAlerts:      planId != null,
    mediumAlerts:     ['standard', 'premium'].includes(planId),
    compliancePDF:    planId === 'premium',
    teamAccess:       planId === 'premium',
    remediationKB:    planId != null,
    diffHistory:      ['standard', 'premium'].includes(planId),
  };
}
