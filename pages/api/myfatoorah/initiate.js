/**
 * pages/api/myfatoorah/initiate.js — Initiate MyFatoorah Payment
 *
 * Creates a recurring payment session for a subscription plan.
 *
 * POST /api/myfatoorah/initiate
 * Body: {
 *   uid:          string,     // Firebase user ID (used as CustomerReference)
 *   planId:       string,     // 'basic' | 'standard' | 'premium'
 *   customerName: string,
 *   customerEmail: string,
 *   customerPhone: string,    // e.g. "+96599123456"
 *   lang?:        'AR' | 'EN'
 * }
 *
 * Returns: { ok: true, paymentUrl: string, invoiceId: string }
 *
 * MyFatoorah API docs: https://docs.myfatoorah.com/docs/execute-payment
 */

import { getPlan } from '../../../lib/plans';

const MF_BASE_URL = process.env.MYFATOORAH_TEST_MODE === 'true'
  ? 'https://apitest.myfatoorah.com'
  : 'https://api.myfatoorah.com';

const APP_URL = process.env.NEXT_PUBLIC_APP_URL || 'https://sec.kw';

export default async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  const apiKey = process.env.MYFATOORAH_API_KEY;
  if (!apiKey) {
    return res.status(503).json({
      error: 'Payment service not configured. Add MYFATOORAH_API_KEY to .env.local',
    });
  }

  const {
    uid,
    planId,
    customerName,
    customerEmail,
    customerPhone,
    lang = 'AR',
  } = req.body || {};

  // Validate
  if (!uid)            return res.status(400).json({ error: 'uid is required' });
  if (!planId)         return res.status(400).json({ error: 'planId is required' });
  if (!customerName)   return res.status(400).json({ error: 'customerName is required' });
  if (!customerEmail)  return res.status(400).json({ error: 'customerEmail is required' });

  const plan = getPlan(planId);
  if (!plan) {
    return res.status(400).json({ error: `Invalid planId: ${planId}. Use basic, standard, or premium` });
  }

  try {
    // Step 1: Initiate Payment — get available payment methods for the amount
    const initiateRes = await fetch(`${MF_BASE_URL}/v2/InitiatePayment`, {
      method:  'POST',
      headers: {
        'Authorization': `Bearer ${apiKey}`,
        'Content-Type':  'application/json',
      },
      body: JSON.stringify({
        InvoiceAmount:      plan.price_kwd,
        CurrencyIso:        'KWD',
      }),
    });

    if (!initiateRes.ok) {
      const text = await initiateRes.text().catch(() => '');
      console.error('[myfatoorah/initiate] InitiatePayment failed:', initiateRes.status, text);
      return res.status(502).json({ error: 'Failed to connect to payment provider' });
    }

    const initiateData = await initiateRes.json();

    // Pick KNET as default for Kuwait (PaymentMethodId 2), or fallback to first method
    const methods    = initiateData?.Data?.PaymentMethods || [];
    const knet       = methods.find(m => m.PaymentMethodEn?.toLowerCase().includes('knet'));
    const methodId   = knet?.PaymentMethodId || methods[0]?.PaymentMethodId || 2;

    // Step 2: Execute Payment with recurring model
    const executeRes = await fetch(`${MF_BASE_URL}/v2/ExecutePayment`, {
      method:  'POST',
      headers: {
        'Authorization': `Bearer ${apiKey}`,
        'Content-Type':  'application/json',
      },
      body: JSON.stringify({
        PaymentMethodId:   methodId,
        CustomerName:      customerName,
        DisplayCurrencyIso:'KWD',
        MobileCountryCode: '+965',
        CustomerMobile:    customerPhone || '',
        CustomerEmail:     customerEmail,
        InvoiceValue:      plan.price_kwd,
        CallBackUrl:       `${APP_URL}/api/myfatoorah/callback?uid=${uid}&planId=${planId}`,
        ErrorUrl:          `${APP_URL}/api/myfatoorah/callback?uid=${uid}&planId=${planId}&error=true`,
        Language:          lang,
        CustomerReference: uid,                   // THIS IS THE UID — used in webhook to find user
        InvoiceNote:       `SEC Platform - ${plan.name_en} plan:${planId}`,
        SourceInfo:        'SEC Platform',
        RecurringModel: {
          IntervalDays: plan.myfatoorah_interval_days || 30,
          Iteration:    0,    // 0 = unlimited recurring
          RetryCount:   3,    // retry 3 times on failure
        },
      }),
    });

    if (!executeRes.ok) {
      const text = await executeRes.text().catch(() => '');
      console.error('[myfatoorah/initiate] ExecutePayment failed:', executeRes.status, text);
      return res.status(502).json({ error: 'Failed to create payment session' });
    }

    const executeData = await executeRes.json();
    const paymentData = executeData?.Data;

    if (!paymentData?.PaymentURL) {
      console.error('[myfatoorah/initiate] No PaymentURL in response:', JSON.stringify(executeData));
      return res.status(502).json({ error: 'No payment URL returned' });
    }

    return res.status(200).json({
      ok:          true,
      paymentUrl:  paymentData.PaymentURL,
      invoiceId:   String(paymentData.InvoiceId || ''),
      paymentId:   String(paymentData.InvoiceId || ''), // same as invoiceId at this stage
      planId,
      amount:      plan.price_kwd,
      currency:    'KWD',
    });

  } catch (err) {
    console.error('[myfatoorah/initiate] Exception:', err.message, err.stack);
    return res.status(500).json({ error: err.message || 'Payment initiation failed' });
  }
}
