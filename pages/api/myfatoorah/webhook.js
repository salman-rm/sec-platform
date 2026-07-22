/**
 * pages/api/myfatoorah/webhook.js — MyFatoorah Webhook Handler
 *
 * MyFatoorah sends payment events here for recurring billing:
 *   - Payment success (recurring charge)
 *   - Payment failure
 *   - Subscription cancellation
 *
 * This is a server-side backup to the callback route.
 * Configure this URL in your MyFatoorah dashboard under Webhooks/Notifications.
 *
 * POST or GET /api/myfatoorah/webhook?paymentId=xxx
 * or POST with JSON body containing invoice data
 *
 * Security: MyFatoorah doesn't sign webhooks with HMAC — we verify by
 * calling GetPaymentStatus to confirm the payment is real.
 */

import { activateSubscription, markPastDue, cancelSubscription } from '../../../lib/subscriptionStore';
import { getPlan } from '../../../lib/plans';

const MF_BASE_URL = process.env.MYFATOORAH_TEST_MODE === 'true'
  ? 'https://apitest.myfatoorah.com'
  : 'https://api.myfatoorah.com';

export default async function handler(req, res) {
  if (req.method !== 'GET' && req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  const apiKey = process.env.MYFATOORAH_API_KEY;
  if (!apiKey) {
    console.error('[myfatoorah/webhook] Missing MYFATOORAH_API_KEY');
    return res.status(503).json({ error: 'Payment service not configured' });
  }

  // MyFatoorah sends paymentId as query param (GET) or in body (POST)
  const paymentId = req.query.paymentId
    || req.query.Id
    || req.body?.Data?.InvoiceId
    || req.body?.paymentId
    || req.body?.Id;

  if (!paymentId) {
    console.error('[myfatoorah/webhook] No paymentId in request:', {
      query: req.query,
      body:  typeof req.body === 'object' ? JSON.stringify(req.body).slice(0, 200) : req.body,
    });
    return res.status(400).json({ error: 'Missing paymentId' });
  }

  try {
    // Verify with MyFatoorah to prevent fake webhook abuse
    const verifyRes = await fetch(`${MF_BASE_URL}/v2/GetPaymentStatus`, {
      method:  'POST',
      headers: {
        'Authorization': `Bearer ${apiKey}`,
        'Content-Type':  'application/json',
      },
      body: JSON.stringify({ Key: String(paymentId), KeyType: 'PaymentId' }),
    });

    if (!verifyRes.ok) {
      const text = await verifyRes.text().catch(() => '');
      console.error('[myfatoorah/webhook] Verify failed:', verifyRes.status, text.slice(0, 200));
      return res.status(400).json({ error: 'Payment verification failed' });
    }

    const verifyData  = await verifyRes.json();
    const invoiceData = verifyData?.Data;

    if (!invoiceData) {
      console.error('[myfatoorah/webhook] No data in verify response');
      return res.status(400).json({ error: 'No invoice data' });
    }

    const invoiceStatus    = invoiceData.InvoiceStatus;
    const customerReference = invoiceData.CustomerReference; // uid
    const invoiceId        = String(invoiceData.InvoiceId || '');
    const uid              = customerReference;

    console.log(`[myfatoorah/webhook] Invoice ${invoiceId} | status: ${invoiceStatus} | uid: ${uid}`);

    if (!uid) {
      console.error('[myfatoorah/webhook] No uid in CustomerReference');
      return res.status(400).json({ error: 'No user reference in invoice' });
    }

    // Parse planId from InvoiceNote (we embed it as "plan:standard")
    const note     = invoiceData.InvoiceNote || '';
    const planMatch = note.match(/plan:(\w+)/i);
    const planId   = planMatch ? planMatch[1].toLowerCase() : 'basic';
    const plan     = getPlan(planId);

    if (invoiceStatus === 'Paid') {
      const intervalDays = plan?.myfatoorah_interval_days || 30;
      const nextBilling  = new Date();
      nextBilling.setDate(nextBilling.getDate() + intervalDays);

      await activateSubscription(uid, {
        planId,
        invoiceId,
        paymentId: String(paymentId),
        customerEmail: invoiceData.CustomerEmail || null,
        currentPeriodEnd: nextBilling.toISOString(),
      });

      console.log(`[myfatoorah/webhook] ✓ Subscription activated: uid=${uid} plan=${planId}`);
      return res.status(200).json({ ok: true, action: 'activated', planId });

    } else if (invoiceStatus === 'Failed') {
      await markPastDue(uid).catch(() => {});
      console.log(`[myfatoorah/webhook] ✗ Payment failed: uid=${uid}`);
      return res.status(200).json({ ok: true, action: 'past_due', uid });

    } else if (invoiceStatus === 'Cancelled' || invoiceStatus === 'Expired') {
      await cancelSubscription(uid).catch(() => {});
      console.log(`[myfatoorah/webhook] ✗ Subscription cancelled/expired: uid=${uid}`);
      return res.status(200).json({ ok: true, action: 'cancelled', uid });

    } else {
      console.log(`[myfatoorah/webhook] Unhandled status: ${invoiceStatus}`);
      return res.status(200).json({ ok: true, action: 'ignored', status: invoiceStatus });
    }

  } catch (err) {
    console.error('[myfatoorah/webhook] Error:', err.message, err.stack);
    return res.status(500).json({ error: err.message || 'Webhook processing failed' });
  }
}

// Next.js: disable body parsing to allow raw body if needed
export const config = {
  api: {
    bodyParser: true,
  },
};
