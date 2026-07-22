/**
 * SEC Platform — Security Score Calculator
 * Computes a 0–100 score and grade from scan data.
 */

import { PORT_INFO } from './portInfo';

export function calculateSecurityScore({ ports = [], vulns = {}, sslIssues = [], blacklisted = false }) {
  let score = 100;

  // Port deductions
  ports.forEach(p => {
    score += PORT_INFO[p]?.pts ?? -3;
  });

  // CVE deductions (based on CVSS score)
  Object.values(vulns).forEach(vuln => {
    const cvss = typeof vuln === 'object' ? (vuln.cvss || 5) : 5;
    score -= Math.min(cvss * 1.5, 15);
  });

  // SSL issue deductions
  sslIssues.forEach(issue => {
    if (issue === 'expired')    score -= 20;
    if (issue === 'selfSigned') score -= 15;
    if (issue === 'weakCipher') score -= 10;
    if (issue === 'expiringSoon') score -= 5;
  });

  // Blacklist deduction
  if (blacklisted) score -= 30;

  return Math.max(5, Math.min(100, Math.round(score)));
}

export function scoreGrade(score) {
  if (score >= 90) return { label_en: 'Excellent',  label_ar: 'ممتاز',    color: 'text-green-400' };
  if (score >= 75) return { label_en: 'Good',       label_ar: 'جيد',      color: 'text-cyan-400'  };
  if (score >= 55) return { label_en: 'Medium',     label_ar: 'متوسط',   color: 'text-yellow-400' };
  if (score >= 35) return { label_en: 'High Risk',  label_ar: 'خطر عالٍ', color: 'text-orange-400' };
  return              { label_en: 'Critical',   label_ar: 'حرج',     color: 'text-red-500'   };
}

export function generateRecommendations(ports, vulnCount, isAr) {
  const { PORT_INFO } = require('./portInfo');
  const recs = [];
  const sorted = [...ports].sort((a, b) => {
    const o = { critical: 0, high: 1, medium: 2, low: 3 };
    return (o[PORT_INFO[a]?.risk] ?? 2) - (o[PORT_INFO[b]?.risk] ?? 2);
  });
  sorted.slice(0, 4).forEach(p => {
    const info = PORT_INFO[p];
    if (info) recs.push(isAr ? info.rec_ar : info.rec_en);
  });
  if (vulnCount > 0) {
    recs.push(isAr
      ? `تحديث الأنظمة — ${vulnCount} ثغرة CVE مكتشفة تتطلب تصحيحاً`
      : `Patch ${vulnCount} known CVE${vulnCount > 1 ? 's' : ''} — update affected services`);
  }
  if (recs.length === 0) {
    recs.push(isAr
      ? 'لا توجد ثغرات بارزة — حافظ على تحديث الأنظمة دورياً'
      : 'No critical findings — keep all systems updated regularly');
  }
  return recs;
}
