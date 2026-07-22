/**
 * lib/plans.js — Subscription Plan Definitions
 *
 * Single source of truth for all plan data.
 * Used by: SubscriptionDashboard, subscriptionStore, MyFatoorah routes, Cloud Functions.
 *
 * Pricing in KWD (Kuwaiti Dinar).
 */

export const PLANS = {
  basic: {
    id:               'basic',
    name_en:          'Basic',
    name_ar:          'الأساسية',
    price_kwd:        4.9,
    price_display:    '4.9 د.ك',
    billing:          'monthly',
    billing_ar:       'شهرياً',
    scan_frequency:   'monthly',
    scan_interval_days: 30,
    max_assets:       1,
    features_en: [
      'Monthly automated scan for 1 asset',
      'Email alert on high/critical findings',
      'Vulnerability Knowledge Base access',
      'Basic PDF security report',
    ],
    features_ar: [
      'فحص تلقائي شهري لأصل واحد',
      'تنبيه بريدي عند اكتشاف مشاكل خطيرة',
      'الوصول لقاعدة معرفة الثغرات',
      'تقرير PDF أساسي',
    ],
    highlight: false,
    color: 'slate',
    myfatoorah_interval_days: 30,
  },

  standard: {
    id:               'standard',
    name_en:          'Standard',
    name_ar:          'المتقدمة',
    price_kwd:        14.9,
    price_display:    '14.9 د.ك',
    billing:          'monthly',
    billing_ar:       'شهرياً',
    scan_frequency:   'weekly',
    scan_interval_days: 7,
    max_assets:       5,
    features_en: [
      'Weekly automated scan for up to 5 assets',
      'Email alert on medium/high/critical findings',
      'Change detection — diff reports between scans',
      'Vulnerability Knowledge Base access',
      'Full PDF security report',
      'Priority support',
    ],
    features_ar: [
      'فحص تلقائي أسبوعي لحتى 5 أصول',
      'تنبيه بريدي على المشاكل المتوسطة والعالية',
      'كشف التغييرات — مقارنة بين الفحصين',
      'الوصول لقاعدة معرفة الثغرات',
      'تقرير PDF كامل',
      'دعم ذو أولوية',
    ],
    highlight: true,
    color: 'cyan',
    myfatoorah_interval_days: 30,
  },

  premium: {
    id:               'premium',
    name_en:          'Premium',
    name_ar:          'المميزة',
    price_kwd:        39.9,
    price_display:    '39.9 د.ك',
    billing:          'monthly',
    billing_ar:       'شهرياً',
    scan_frequency:   'weekly',
    scan_interval_days: 7,
    max_assets:       -1,   // unlimited
    features_en: [
      'Weekly automated scan for unlimited assets',
      'Email alert on all severity levels',
      'Change detection with full diff history',
      'Compliance PDF — CITRA & CBK sections',
      'Remediation KB with step-by-step guides',
      '24/7 priority support',
      'Team access (up to 5 members)',
    ],
    features_ar: [
      'فحص تلقائي أسبوعي لعدد غير محدود من الأصول',
      'تنبيه بريدي على جميع مستويات الخطورة',
      'تاريخ كامل لتغييرات الفحوصات',
      'تقرير PDF بامتثال CITRA وCBK',
      'قاعدة معرفة الثغرات مع خطوات علاج تفصيلية',
      'دعم ذو أولوية 24/7',
      'وصول الفريق (حتى 5 أعضاء)',
    ],
    highlight: false,
    color: 'violet',
    myfatoorah_interval_days: 30,
  },
};

/**
 * Get a plan by ID. Returns null for invalid IDs.
 */
export function getPlan(planId) {
  return PLANS[planId] || null;
}

/**
 * Returns true if the plan allows the given number of assets.
 */
export function canAddAsset(planId, currentAssetCount) {
  const plan = getPlan(planId);
  if (!plan) return false;
  if (plan.max_assets === -1) return true; // unlimited
  return currentAssetCount < plan.max_assets;
}

/**
 * Returns true if this plan includes weekly scans.
 */
export function isWeeklyPlan(planId) {
  return ['standard', 'premium'].includes(planId);
}

/**
 * Returns true if this plan includes monthly scans (Basic).
 */
export function isMonthlyPlan(planId) {
  return planId === 'basic';
}

/**
 * Returns true if the plan should notify on medium-severity findings.
 * Basic only gets high/critical.
 */
export function notifiesOnMedium(planId) {
  return ['standard', 'premium'].includes(planId);
}

/**
 * Returns true if the plan includes compliance PDF sections.
 */
export function hasCompliancePDF(planId) {
  return planId === 'premium';
}

/**
 * Human-readable display of plan limits (Arabic or English).
 */
export function planLimitsText(planId, lang = 'en') {
  const plan = getPlan(planId);
  if (!plan) return '';
  const isAr = lang === 'ar';

  const assets = plan.max_assets === -1
    ? (isAr ? 'غير محدود' : 'Unlimited')
    : String(plan.max_assets);

  const freq = {
    monthly: isAr ? 'شهري' : 'Monthly',
    weekly:  isAr ? 'أسبوعي' : 'Weekly',
  }[plan.scan_frequency] || plan.scan_frequency;

  return isAr
    ? `${freq} • ${assets} أصل`
    : `${freq} • ${assets} asset${plan.max_assets !== 1 ? 's' : ''}`;
}

export const PLAN_ORDER = ['basic', 'standard', 'premium'];
