/**
 * components/SubscriptionDashboard.jsx
 *
 * Customer-facing subscription management page.
 * Shows: current plan, billing status, asset limit, upgrade/downgrade options.
 *
 * Props:
 *   lang        — 'en' | 'ar'
 *   isAr        — boolean
 *   uid         — Firebase user ID (string)
 *   userEmail   — string
 *   userName    — string
 *   subscription — object from subscriptionStore.getSubscription() or null
 *   onSubscribe  — fn(planId) called when user clicks subscribe
 *   onCancel     — fn() called when user clicks cancel
 *   onNavigate   — fn(tab) for navigation
 */

'use client';

import { useState, useEffect } from 'react';
import { PLANS, PLAN_ORDER, getPlan, planLimitsText } from '../lib/plans';

// ── Colour maps ───────────────────────────────────────────────────────────────

const SEV_COLORS = {
  active:   { bg: 'bg-emerald-500/10 border-emerald-500/20', text: 'text-emerald-400', dot: 'bg-emerald-400' },
  inactive: { bg: 'bg-slate-500/10 border-slate-500/20',    text: 'text-slate-400',   dot: 'bg-slate-400'   },
  past_due: { bg: 'bg-orange-500/10 border-orange-500/20',  text: 'text-orange-400',  dot: 'bg-orange-400'  },
  cancelled:{ bg: 'bg-red-500/10 border-red-500/20',        text: 'text-red-400',     dot: 'bg-red-400'     },
  trial:    { bg: 'bg-cyan-500/10 border-cyan-500/20',      text: 'text-cyan-400',    dot: 'bg-cyan-400'    },
};

const PLAN_STYLES = {
  basic:    { border: 'border-slate-700',     accent: 'text-slate-300',  ring: 'ring-slate-500/30',   badge: 'bg-slate-700/60 text-slate-300'     },
  standard: { border: 'border-cyan-500/50',   accent: 'text-cyan-400',   ring: 'ring-cyan-500/30',    badge: 'bg-cyan-500/15 text-cyan-300'        },
  premium:  { border: 'border-violet-500/50', accent: 'text-violet-400', ring: 'ring-violet-500/30',  badge: 'bg-violet-500/15 text-violet-300'    },
};

// ── Translations ──────────────────────────────────────────────────────────────

const T = {
  en: {
    title:       'Subscription',
    subtitle:    'Manage your plan, billing, and scanning limits.',
    currentPlan: 'Current Plan',
    noPlan:      'No active plan',
    noPlanSub:   'Choose a plan to enable automated scanning, alerts, and remediation guidance.',
    status:      'Status',
    statusLabel: {
      active:   'Active',
      inactive: 'Inactive',
      past_due: 'Past Due',
      cancelled:'Cancelled',
      trial:    'Trial',
    },
    nextBilling: 'Next Billing',
    noBilling:   '—',
    features:    'Features',
    choosePlan:  'Choose a Plan',
    upgrade:     'Upgrade',
    downgrade:   'Downgrade',
    subscribe:   'Subscribe',
    cancel:      'Cancel Plan',
    cancelConfirm:'Cancel subscription?',
    cancelDesc:  'Your plan will remain active until the end of the billing period.',
    cancelYes:   'Yes, cancel',
    cancelNo:    'Keep plan',
    mostPopular: 'Most Popular',
    mo:          '/mo',
    unlimited:   'Unlimited',
    assets:      'assets',
    pastDueWarn: 'Your last payment failed. Please update your payment method to avoid service interruption.',
    cancelledWarn: 'Your subscription has been cancelled. It remains active until',
    checkingOut:  'Redirecting to payment…',
    perMonth:    'per month',
    kwd:         'KWD',
  },
  ar: {
    title:       'الاشتراك',
    subtitle:    'إدارة خطتك والفوترة وحدود الفحص.',
    currentPlan: 'الخطة الحالية',
    noPlan:      'لا توجد خطة فعّالة',
    noPlanSub:   'اختر خطة لتفعيل الفحص التلقائي والتنبيهات وإرشادات الإصلاح.',
    status:      'الحالة',
    statusLabel: {
      active:   'فعّالة',
      inactive: 'غير فعّالة',
      past_due: 'دفعة متأخرة',
      cancelled:'ملغاة',
      trial:    'تجريبية',
    },
    nextBilling: 'الفوترة القادمة',
    noBilling:   '—',
    features:    'المزايا',
    choosePlan:  'اختر خطة',
    upgrade:     'ترقية',
    downgrade:   'تخفيض',
    subscribe:   'اشترك',
    cancel:      'إلغاء الخطة',
    cancelConfirm:'إلغاء الاشتراك؟',
    cancelDesc:  'ستبقى الخطة فعّالة حتى نهاية فترة الفوترة.',
    cancelYes:   'نعم، أُلغي',
    cancelNo:    'احتفظ بالخطة',
    mostPopular: 'الأكثر شعبية',
    mo:          '/شهر',
    unlimited:   'غير محدود',
    assets:      'أصول',
    pastDueWarn: 'فشل آخر دفع. يرجى تحديث طريقة الدفع لتجنب انقطاع الخدمة.',
    cancelledWarn: 'تم إلغاء اشتراكك. يبقى فعّالاً حتى',
    checkingOut:  'جارٍ التوجيه للدفع…',
    perMonth:    'شهرياً',
    kwd:         'د.ك',
  },
};

// ── Sub-components ────────────────────────────────────────────────────────────

function StatusBadge({ status, t }) {
  const style = SEV_COLORS[status] || SEV_COLORS.inactive;
  return (
    <span className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full border text-[11px] font-semibold ${style.bg} ${style.text}`}>
      <span className={`w-1.5 h-1.5 rounded-full ${style.dot}`} />
      {t.statusLabel[status] || status}
    </span>
  );
}

function PlanCard({ plan, isAr, t, isCurrent, isHigher, isLower, onSubscribe, loadingPlan }) {
  const style     = PLAN_STYLES[plan.id];
  const isLoading = loadingPlan === plan.id;
  const label     = isCurrent ? null : isHigher ? t.upgrade : isLower ? t.downgrade : t.subscribe;

  return (
    <div className={`relative rounded-xl border p-5 transition-all duration-200
      ${isCurrent ? `${style.border} ring-1 ${style.ring}` : 'border-white/8 hover:border-white/15'}
      ${plan.highlight && !isCurrent ? 'bg-cyan-500/[0.03]' : 'bg-white/[0.015]'}`}>

      {plan.highlight && !isCurrent && (
        <div className="absolute -top-2.5 left-1/2 -translate-x-1/2">
          <span className="px-3 py-0.5 rounded-full bg-cyan-500 text-[#070d1a] text-[10px] font-bold uppercase tracking-wide">
            {t.mostPopular}
          </span>
        </div>
      )}

      {isCurrent && (
        <div className="absolute -top-2.5 right-4">
          <span className={`px-2.5 py-0.5 rounded-full text-[10px] font-bold uppercase tracking-wide ${style.badge}`}>
            ✓ {isAr ? 'خطتك الحالية' : 'Current'}
          </span>
        </div>
      )}

      {/* Header */}
      <div className="mb-4">
        <h3 className={`text-base font-bold mb-0.5 ${isCurrent ? style.accent : 'text-white'}`}>
          {isAr ? plan.name_ar : plan.name_en}
        </h3>
        <p className="text-[11px] text-slate-500">{planLimitsText(plan.id, isAr ? 'ar' : 'en')}</p>
      </div>

      {/* Price */}
      <div className={`flex items-end gap-1 mb-4 ${isCurrent ? style.accent : 'text-white'}`}>
        <span className="text-2xl font-black">{plan.price_display}</span>
        <span className="text-slate-500 text-xs mb-1">{t.mo}</span>
      </div>

      {/* Features */}
      <ul className="space-y-2 mb-5">
        {(isAr ? plan.features_ar : plan.features_en).map((f, i) => (
          <li key={i} className="flex items-start gap-2 text-xs text-slate-400">
            <span className={`mt-0.5 shrink-0 ${isCurrent ? style.accent : 'text-slate-500'}`}>✓</span>
            {f}
          </li>
        ))}
      </ul>

      {/* CTA */}
      {!isCurrent && (
        <button
          onClick={() => onSubscribe(plan.id)}
          disabled={isLoading}
          className={`w-full py-2 rounded-lg text-sm font-semibold transition-all duration-150
            ${plan.highlight
              ? 'bg-cyan-500 text-[#070d1a] hover:bg-cyan-400 disabled:opacity-60'
              : 'border border-white/15 text-slate-300 hover:border-white/30 hover:text-white disabled:opacity-60'
            }`}>
          {isLoading ? (
            <span className="inline-flex items-center gap-2">
              <span className="w-3 h-3 border-2 border-current border-t-transparent rounded-full animate-spin" />
              {t.checkingOut}
            </span>
          ) : label}
        </button>
      )}
    </div>
  );
}

// ── Main Component ────────────────────────────────────────────────────────────

export default function SubscriptionDashboard({
  lang         = 'en',
  isAr         = false,
  uid,
  userEmail,
  userName,
  subscription = null,
  onSubscribe,
  onCancel,
  onNavigate,
}) {
  const t = T[lang] || T.en;

  const [showCancelConfirm, setShowCancelConfirm] = useState(false);
  const [loadingPlan, setLoadingPlan]             = useState(null);
  const [paymentError, setPaymentError]           = useState(null);

  const activePlanId = subscription?.status === 'active' ? subscription?.planId : null;
  const activePlan   = activePlanId ? getPlan(activePlanId) : null;
  const planOrder    = ['basic', 'standard', 'premium'];
  const activeIdx    = activePlanId ? planOrder.indexOf(activePlanId) : -1;

  // ── Handle URL payment result params ────────────────────────────────────────
  useEffect(() => {
    if (typeof window === 'undefined') return;
    const params = new URLSearchParams(window.location.search);
    const payment = params.get('payment');
    if (payment === 'failed') {
      setPaymentError(params.get('reason') || 'unknown');
    }
  }, []);

  // ── Subscribe handler ────────────────────────────────────────────────────────
  const handleSubscribe = async (planId) => {
    if (!uid) {
      onNavigate?.('scan'); // prompt login
      return;
    }

    setLoadingPlan(planId);
    setPaymentError(null);

    try {
      if (onSubscribe) {
        await onSubscribe(planId);
        return;
      }

      // Default: call the initiate API route
      const res  = await fetch('/api/myfatoorah/initiate', {
        method:  'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          uid,
          planId,
          customerName:  userName  || 'SEC Customer',
          customerEmail: userEmail || '',
          lang: isAr ? 'AR' : 'EN',
        }),
      });

      const data = await res.json();

      if (!res.ok || !data.paymentUrl) {
        setPaymentError(data.error || 'Payment initiation failed');
        setLoadingPlan(null);
        return;
      }

      // Redirect to MyFatoorah payment page
      window.location.href = data.paymentUrl;

    } catch (err) {
      setPaymentError(err.message || 'Network error');
      setLoadingPlan(null);
    }
  };

  // ── Cancel handler ───────────────────────────────────────────────────────────
  const handleCancel = async () => {
    setShowCancelConfirm(false);
    onCancel?.();
  };

  // ── Date helper ──────────────────────────────────────────────────────────────
  const formatDate = (iso) => {
    if (!iso) return t.noBilling;
    try {
      return new Date(iso).toLocaleDateString(isAr ? 'ar-KW' : 'en-US', {
        year: 'numeric', month: 'long', day: 'numeric',
      });
    } catch {
      return iso;
    }
  };

  return (
    <div className="max-w-4xl mx-auto px-4 py-8 animate-fade-in-up">

      {/* ── Page header ───────────────────────────────────────────────────── */}
      <div className="mb-8">
        <h1 className="text-2xl font-black mb-1" style={{ letterSpacing: '-0.01em' }}>
          {t.title}
        </h1>
        <p className="text-slate-400 text-sm">{t.subtitle}</p>
      </div>

      {/* ── Warning banners ───────────────────────────────────────────────── */}
      {subscription?.status === 'past_due' && (
        <div className="mb-6 p-4 rounded-xl border border-orange-500/30 bg-orange-500/10 text-orange-300 text-sm">
          ⚠ {t.pastDueWarn}
        </div>
      )}

      {subscription?.status === 'cancelled' && subscription?.currentPeriodEnd && (
        <div className="mb-6 p-4 rounded-xl border border-red-500/30 bg-red-500/10 text-red-300 text-sm">
          ✕ {t.cancelledWarn} {formatDate(subscription.currentPeriodEnd)}.
        </div>
      )}

      {paymentError && (
        <div className="mb-6 p-4 rounded-xl border border-red-500/30 bg-red-500/10 text-red-300 text-sm">
          ✕ {isAr ? 'فشلت عملية الدفع' : 'Payment failed'} — {paymentError}
        </div>
      )}

      {/* ── Current plan summary ──────────────────────────────────────────── */}
      {subscription && (
        <div className="glass-card p-5 mb-8">
          <div className="flex items-start justify-between gap-4 flex-wrap">
            <div>
              <p className="text-[11px] text-slate-500 uppercase tracking-wider mb-1">{t.currentPlan}</p>
              <div className="flex items-center gap-3 flex-wrap">
                <h2 className={`text-xl font-black ${activePlan ? PLAN_STYLES[activePlan.id]?.accent : 'text-slate-400'}`}>
                  {activePlan
                    ? (isAr ? activePlan.name_ar : activePlan.name_en)
                    : t.noPlan
                  }
                </h2>
                <StatusBadge status={subscription.status} t={t} />
              </div>
              {activePlan && (
                <p className="text-xs text-slate-500 mt-1">
                  {planLimitsText(activePlanId, isAr ? 'ar' : 'en')}
                </p>
              )}
            </div>

            <div className="text-right">
              <p className="text-[11px] text-slate-500 uppercase tracking-wider mb-1">{t.nextBilling}</p>
              <p className="text-sm text-slate-300 font-medium">
                {formatDate(subscription.currentPeriodEnd)}
              </p>
              {subscription.status === 'active' && (
                <button
                  onClick={() => setShowCancelConfirm(true)}
                  className="mt-2 text-[11px] text-red-400 hover:text-red-300 underline underline-offset-2">
                  {t.cancel}
                </button>
              )}
            </div>
          </div>
        </div>
      )}

      {!subscription && (
        <div className="glass-card p-6 mb-8 text-center">
          <div className="w-12 h-12 rounded-2xl bg-white/[0.04] border border-white/8 flex items-center justify-center text-2xl mx-auto mb-3">
            🔒
          </div>
          <h2 className="text-lg font-bold mb-1">{t.noPlan}</h2>
          <p className="text-sm text-slate-400 max-w-sm mx-auto">{t.noPlanSub}</p>
        </div>
      )}

      {/* ── Plan cards ───────────────────────────────────────────────────── */}
      <div>
        <h3 className="text-sm font-semibold text-slate-400 uppercase tracking-wider mb-4">
          {t.choosePlan}
        </h3>

        <div className="grid sm:grid-cols-3 gap-4">
          {PLAN_ORDER.map((planId) => {
            const plan    = PLANS[planId];
            const myIdx   = planOrder.indexOf(planId);
            const isCurr  = planId === activePlanId;
            const isHigher = !isCurr && myIdx > activeIdx;
            const isLower  = !isCurr && activeIdx >= 0 && myIdx < activeIdx;

            return (
              <PlanCard
                key={planId}
                plan={plan}
                isAr={isAr}
                t={t}
                isCurrent={isCurr}
                isHigher={isHigher}
                isLower={isLower}
                onSubscribe={handleSubscribe}
                loadingPlan={loadingPlan}
              />
            );
          })}
        </div>
      </div>

      {/* ── Cancel confirm modal ──────────────────────────────────────────── */}
      {showCancelConfirm && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4"
          style={{ background: 'rgba(7,13,26,0.85)', backdropFilter: 'blur(4px)' }}>
          <div className="glass-card p-6 max-w-sm w-full animate-fade-in-up">
            <h3 className="text-lg font-bold mb-2">{t.cancelConfirm}</h3>
            <p className="text-sm text-slate-400 mb-6">{t.cancelDesc}</p>
            <div className="flex gap-3">
              <button
                onClick={handleCancel}
                className="flex-1 py-2 rounded-lg border border-red-500/40 text-red-400 text-sm font-semibold hover:bg-red-500/10">
                {t.cancelYes}
              </button>
              <button
                onClick={() => setShowCancelConfirm(false)}
                className="flex-1 py-2 rounded-lg bg-white/[0.05] text-sm font-semibold hover:bg-white/10">
                {t.cancelNo}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
