/**
 * pages/api/myfatoorah/callback.js — MyFatoorah Payment Return URL
 *
 * MyFatoorah redirects the user here after the payment flow (success or failure).
 * This is a GET redirect handler — verify payment status, update Firestore, redirect user.
 *
 * GET /api/myfatoorah/callback?paymentId=xxx&uid=xxx&planId=xxx
 * GET /api/myfatoorah/callback?paymentId=xxx&uid=xxx&planId=xxx&error=true
 *
 * After processing, redirects to:
 *   /  + ?payment=success&plan=standard
 *   /  + ?payment=failed
 */

import { activateSubscription, markPastDue } from '../../../lib/subscriptionStore';
import { getPlan } from '../../../lib/plans';

const MF_BASE_URL = process.env.MYFATOORAH_TEST_MODE === 'true'
  ? 'https://apitest.myfatoorah.com'
  : 'https://api.myfatoorah.com';

export default async function handler(req, res) {
  if (req.method !== 'GET') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  const { paymentId, Id, uid, planId, error } = req.query;

  // If MyFatoorah redirected with error=true
  if (error === 'true') {
    console.log('[myfatoorah/callback] Payment error for user:', uid);
    return res.redirect(302, '/?payment=failed&reason=user_cancelled');
  }

  const pid = paymentId || Id;
  if (!pid || !uid) {
    return res.redirect(302, '/?payment=failed&reason=missing_params');
  }

  const apiKey = process.env.MYFATOORAH_API_KEY;
  if (!apiKey) {
    console.error('[myfatoorah/callback] Missing MYFATOORAH_API_KEY');
    return res.redirect(302, '/?payment=failed&reason=config_error');
  }

  try {
    // Verify payment status with MyFatoorah
    const verifyRes = await fetch(`${MF_BASE_URL}/v2/GetPaymentStatus`, {
      method:  'POST',
      headers: {
        'Authorization': `Bearer ${apiKey}`,
        'Content-Type':  'application/json',
      },
      body: JSON.stringify({ Key: pid, KeyType: 'PaymentId' }),
    });

    if (!verifyRes.ok) {
      console.error('[myfatoorah/callback] Verify failed:', verifyRes.status);
      return res.redirect(302, '/?payment=failed&reason=verify_error');
    }

    const verifyData  = await verifyRes.json();
    const invoiceData = verifyData?.Data;
    const status      = invoiceData?.InvoiceStatus;

    console.log(`[myfatoorah/callback] Invoice ${invoiceData?.InvoiceId} status: ${status} for uid: ${uid}`);

    if (status === 'Paid') {
      const plan = getPlan(planId);
      if (!plan) {
        console.error('[myfatoorah/callback] Unknown planId:', planId);
        return res.redirect(302, '/?payment=failed&reason=unknown_plan');
      }

      const intervalDays = plan.myfatoorah_interval_days || 30;
      const nextBilling  = new Date();
      nextBilling.setDate(nextBilling.getDate() + intervalDays);

      await activateSubscription(uid, {
        planId,
        invoiceId:        String(invoiceData.InvoiceId || pid),
        paymentId:        String(pid),
        customerEmail:    invoiceData.CustomerEmail || null,
        currentPeriodEnd: nextBilling.toISOString(),
      });

      console.log(`[myfatoorah/callback] Subscription activated: uid=${uid} plan=${planId}`);
      return res.redirect(302, `/?payment=success&plan=${planId}&tab=subscription`);

    } else if (status === 'Failed' || status === 'Expired') {
      await markPastDue(uid).catch(() => {}); // ignore if no sub exists
      return res.redirect(302, `/?payment=failed&reason=${status.toLowerCase()}`);

    } else {
      // Pending or other status
      console.log(`[myfatoorah/callback] Invoice status: ${status} — redirecting to pending page`);
      return res.redirect(302, `/?payment=pending`);
    }

  } catch (err) {
    console.error('[myfatoorah/callback] Error:', err.message, err.stack);
    return res.redirect(302, '/?payment=failed&reason=server_error');
  }
}
