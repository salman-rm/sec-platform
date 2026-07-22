/**
 * SEC Platform — Main Application
 * Cybersecurity SaaS Platform for Kuwait & Gulf markets.
 *
 * Architecture:
 *  - SPA with tab routing (no page reload)
 *  - State managed here, passed as props to page components
 *  - API calls via /api/* routes (server-side, keys never in browser)
 *  - Storage: localStorage (Firebase-ready — swap storage.js calls)
 *
 * Active APIs: Shodan, ipapi.co (geo), rdap.org (whois), Cloudflare DoH (dns)
 * Planned APIs: VirusTotal, AbuseIPDB, AlienVault OTX, Claude (AI assistant)
 */

import { useState, useEffect, useCallback, useRef } from 'react';
import Head from 'next/head';

// Components
import Dashboard            from '../components/Dashboard';
import ScanSection          from '../components/ScanSection';
import HistorySection       from '../components/HistorySection';
import ReportsSection       from '../components/ReportsSection';
import MonitoringDashboard  from '../components/MonitoringDashboard';
import ThreatHunting        from '../components/ThreatHunting';
import IncidentManager      from '../components/IncidentManager';
import Playbooks            from '../components/Playbooks';
import CopilotChat          from '../components/CopilotChat';
import TeamManager          from '../components/TeamManager';
import AttackLabs            from '../components/AttackLabs';
import AuthModal             from '../components/AuthModal';
import SubscriptionDashboard from '../components/SubscriptionDashboard';
import AgentTab              from '../components/AgentTab';
import SurfaceMapPanel       from '../components/SurfaceMapPanel';

// Lib
import { PORT_INFO, riskOrder } from '../lib/portInfo';
import { calculateSecurityScore, scoreGrade, generateRecommendations } from '../lib/scoring';
import { saveScan, getScans, clearScans, saveNotification, getNotifications, markAllRead, deleteNotification, clearNotifications, upsertSurfaceTarget } from '../lib/storage';
import { onAuthChange, signOut } from '../lib/firebaseAuth';
import { addIncident } from '../lib/incidentStore';
import { matchMDRRule, logMDREvent, blockIP } from '../lib/mdrEngine';
import ContactModal from '../components/ContactModal';

// ── Utilities ─────────────────────────────────────────────────────────────────

function isIPv4(s) {
  return /^(\d{1,3}\.){3}\d{1,3}$/.test(s.trim());
}

// ── API Calls ─────────────────────────────────────────────────────────────────

async function apiResolve(hostname) {
  const r = await fetch(`/api/shodan?action=resolve&target=${encodeURIComponent(hostname)}`);
  const d = await r.json();
  if (!r.ok || d.error) throw new Error(d.error || `DNS failed (${r.status})`);
  const ip = d[hostname];
  if (!ip) throw new Error('Could not resolve hostname to IP');
  return ip;
}

async function apiShodan(ip) {
  const r = await fetch(`/api/shodan?action=host&target=${encodeURIComponent(ip)}`);
  // 404 = IP not in Shodan, 401 = free plan restriction → both treated as "no data"
  if (r.status === 404 || r.status === 401) return null;
  const d = await r.json();
  if (!r.ok || d.error) throw new Error(d.error || `Shodan error (${r.status})`);
  return d;
}

async function apiGeo(ip) {
  try {
    const r = await fetch(`/api/geo?ip=${encodeURIComponent(ip)}`);
    const d = await r.json();
    return r.ok ? d : null;
  } catch { return null; }
}

async function apiDns(domain) {
  try {
    const r = await fetch(`/api/dns?domain=${encodeURIComponent(domain)}`);
    const d = await r.json();
    return r.ok ? d : null;
  } catch { return null; }
}

async function apiWhois(target) {
  try {
    const r = await fetch(`/api/whois?target=${encodeURIComponent(target)}`);
    const d = await r.json();
    return r.ok ? d : null;
  } catch { return null; }
}

async function apiOtx(target) {
  try {
    const r = await fetch(`/api/otx?target=${encodeURIComponent(target)}`);
    const d = await r.json();
    return r.ok ? d : null;
  } catch { return null; }
}

// ── Data Processing ───────────────────────────────────────────────────────────

function processShodan(raw, isAr) {
  const ports    = raw.ports || [];
  const vulns    = raw.vulns || {};
  const services = raw.services || [];

  // Score
  const sslIssues = raw.sslIssues || [];
  const score = calculateSecurityScore({ ports, vulns, sslIssues });
  const grade = scoreGrade(score);

  // Open ports list with risk info
  const openPorts = ports.map(p => {
    const info = PORT_INFO[p];
    const svc  = services.find(s => s.port === p);
    const name = svc?.product || info?.name || 'Unknown';
    return { port: p, label: `${p} (${name})`, risk: info?.risk || 'medium' };
  }).sort((a, b) => riskOrder(a.risk) - riskOrder(b.risk));

  // Recommendations
  const recs = generateRecommendations(ports, Object.keys(vulns).length, isAr);

  return {
    // Raw fields passed through
    ip:          raw.ip,
    hostnames:   raw.hostnames || [],
    domains:     raw.domains   || [],
    org:         raw.org,
    isp:         raw.isp,
    asn:         raw.asn,
    country:     raw.country,
    country_code:raw.country_code,
    city:        raw.city,
    latitude:    raw.latitude,
    longitude:   raw.longitude,
    os:          raw.os,
    tags:        raw.tags || [],
    last_update: raw.last_update,
    services:    raw.services || [],
    sslCerts:    raw.sslCerts || [],
    sslIssues,
    vulns,
    // Computed
    ports,
    openPorts,
    score,
    grade,
    recs,
  };
}

function generateThreats(scanData, isAr) {
  const threats = [];
  const now = isAr ? 'للتو' : 'Just now';

  scanData.openPorts.forEach(p => {
    if (p.risk === 'critical') {
      threats.push({ type: isAr ? `منفذ حرج مكشوف: ${p.label}` : `Critical port exposed: ${p.label}`, ip: scanData.ip, severity: isAr ? 'حرج' : 'Critical', time: now });
    } else if (p.risk === 'high') {
      threats.push({ type: isAr ? `منفذ عالي الخطر: ${p.label}` : `High-risk port open: ${p.label}`, ip: scanData.ip, severity: isAr ? 'عالي' : 'High', time: now });
    }
  });

  Object.entries(scanData.vulns || {}).slice(0, 5).forEach(([cve, info]) => {
    const cvss = typeof info === 'object' ? (info.cvss || 0) : 0;
    const sev  = cvss >= 9 ? (isAr ? 'حرج' : 'Critical') : cvss >= 7 ? (isAr ? 'عالي' : 'High') : (isAr ? 'متوسط' : 'Medium');
    threats.push({ type: isAr ? `ثغرة أمنية: ${cve} (CVSS ${cvss})` : `Vulnerability: ${cve} (CVSS ${cvss})`, ip: scanData.ip, severity: sev, time: now });
  });

  if (threats.length === 0) {
    threats.push({ type: isAr ? 'فحص مكتمل — لا تهديدات عالية المخاطر' : 'Scan complete — no high-risk threats', ip: scanData.ip, severity: isAr ? 'متوسط' : 'Medium', time: now });
  }

  return threats;
}

// ── Minimal scan data when Shodan has no results ─────────────────────────────

function buildMinimalScanData(ip, geo, isAr) {
  const score = 70; // neutral — no port/vuln data to deduct from
  const grade = scoreGrade(score);
  return {
    ip,
    hostnames:    [],
    domains:      [],
    org:          geo?.org     || '—',
    isp:          geo?.isp     || '—',
    asn:          '—',
    country:      geo?.country || '—',
    country_code: geo?.country_code || null,
    city:         geo?.city    || null,
    latitude:     geo?.latitude  || null,
    longitude:    geo?.longitude || null,
    os:           null,
    tags:         [],
    last_update:  null,
    services:     [],
    sslCerts:     [],
    sslIssues:    [],
    vulns:        {},
    ports:        [],
    openPorts:    [],
    score,
    grade,
    recs:         isAr
      ? ['تحقق من جدار الحماية وأغلق المنافذ غير الضرورية', 'فعّل SSL/TLS على جميع الخدمات', 'راجع سياسات الوصول بانتظام']
      : ['Review firewall rules and close unused ports', 'Enable SSL/TLS on all services', 'Regularly review access policies'],
    noShodanData: true,
  };
}

// ── Compliance Data ───────────────────────────────────────────────────────────

function buildComplianceData(scanData) {
  if (!scanData) return null;
  const hasCritical = scanData.openPorts.some(p => p.risk === 'critical');
  const hasHigh     = scanData.openPorts.some(p => p.risk === 'high');
  const hasVulns    = Object.keys(scanData.vulns || {}).length > 0;
  const goodScore   = scanData.score > 75;

  return {
    citra: [
      { en: 'Network Security',            ar: 'أمن الشبكة',                 s: hasCritical ? 'fail' : hasHigh ? 'warn' : 'pass' },
      { en: 'Vulnerability Management',    ar: 'إدارة الثغرات',               s: hasVulns ? 'fail' : 'pass' },
      { en: 'Information Security Policy', ar: 'سياسة أمن المعلومات',        s: 'review' },
      { en: 'Access Control',              ar: 'إدارة الصلاحيات',             s: 'review' },
      { en: 'Incident Response Plan',      ar: 'خطة الاستجابة للحوادث',       s: 'review' },
      { en: 'Data Protection',             ar: 'حماية البيانات',              s: 'review' },
    ],
    cbk: [
      { en: 'Cybersecurity Framework',     ar: 'إطار الأمن السيبراني',        s: goodScore ? 'pass' : 'warn' },
      { en: 'Risk Assessment',             ar: 'تقييم المخاطر',               s: hasCritical || hasVulns ? 'fail' : 'pass' },
      { en: 'Network Segregation',         ar: 'عزل الشبكة',                  s: hasCritical ? 'fail' : 'pass' },
      { en: 'Vulnerability Management',    ar: 'إدارة الثغرات',               s: hasVulns ? 'fail' : 'pass' },
      { en: 'Incident Reporting (24h)',    ar: 'الإبلاغ عن الحوادث (24 ساعة)', s: 'review' },
      { en: 'Business Continuity Plan',    ar: 'خطة استمرارية الأعمال',       s: 'review' },
    ],
  };
}

// ── Translations ──────────────────────────────────────────────────────────────

const T = {
  en: {
    brand: 'SEC', tagline: 'Cybersecurity',
    nav: { home: 'Home', agent: 'Agent', scan: 'Scan', compliance: 'Compliance', copilot: 'Copilot', team: 'Team', labs: 'Attack Labs', services: 'Add-ons', pricing: 'Pricing' },
    notifEmpty: 'No notifications', notifMarkRead: 'Mark all read', notifClear: 'Clear all',
    services: {
      title: 'Add-ons',
      sub: 'Additional security tools and services to extend your platform capabilities.',
      items: [
        { icon: '🧭', name: 'Guidance', desc: 'Strategic cybersecurity direction tailored to your business size, sector, and threat environment.', features: ['CISO advisory and virtual security leadership', 'Security architecture review and design', 'Vendor and technology evaluation', 'Regulatory readiness consulting (CITRA, CBK)', 'Customized security roadmap development'] },
        { icon: '⚙️', name: 'Workflows', desc: 'Structured processes and automation that keep your security operations consistent and your team ready.', features: ['Incident response playbooks and runbooks', 'Alert triage and escalation procedures', 'Security operations standard procedures (SOPs)', 'Integration with existing IT and business workflows', 'Periodic security drill and simulation planning'] },
        { icon: '🔍', name: 'Cyber Intelligence Analysis', desc: 'Actionable intelligence on threats targeting your industry and region — before they reach you.', features: ['Real-time threat feed monitoring and analysis', 'Dark web surveillance (Arabic & English sources)', 'Adversary profiling and TTP mapping', 'IOC (Indicators of Compromise) tracking', 'Regional threat landscape reports (Kuwait & Gulf)'] },
        { icon: '🕵️', name: 'Threat Intelligence', desc: 'Aggregate and correlate threat data from multiple sources to identify who is targeting your infrastructure and how.', features: ['Multi-source threat aggregation (Shodan, VirusTotal, AbuseIPDB, AlienVault OTX)', 'IP reputation scoring and blacklist monitoring', 'Malware hash and domain reputation lookup', 'Phishing and credential leak detection', 'Automated alerts when your IP/domain appears in threat feeds'] },
        { icon: '📊', name: 'Risk Assessment & Management', desc: 'Know your risks, prioritize what matters, and track improvement over time.', features: ['Asset discovery and classification', 'Threat modeling and attack surface analysis', 'Risk scoring with prioritized mitigation plans', 'Third-party and supply chain risk evaluation', 'Continuous risk monitoring and re-assessment'] },
        { icon: '📜', name: 'Cyber Policy', desc: 'Policies and frameworks that align your organization with best practices and local regulations.', features: ['Information security policy drafting and review', 'Alignment with CITRA, CBK, NCA, and ISO 27001', 'Policy gap analysis against current practices', 'Staff awareness and acceptable use policies', 'Compliance documentation and evidence preparation'] },
        { icon: '🏛️', name: 'Compliance (CITRA / CBK)', desc: 'Track your compliance status against Kuwait\'s key regulatory frameworks — updated with every scan.', features: ['CITRA cybersecurity requirements tracking', 'CBK financial sector compliance checklist', 'Automated status based on your latest scan', 'Identifies gaps requiring manual review', 'Ready for audit documentation export'] },
      ],
      cta: 'Request Service',
      complianceBadges: { pass: 'Compliant', warn: 'Needs Attention', fail: 'Non-compliant', review: 'Manual Review' },
      complianceTitle: 'Regulatory Compliance Dashboard',
      complianceNote: 'Items marked "Manual Review" require assessment by a qualified security professional.',
      compliancePrompt: 'Run a scan first to generate your compliance status.',
    },
    pricing: {
      title: 'Simple Pricing', sub: 'One flexible plan, everything included.',
      plans: [
        { name: 'SEC Business', priceRange: true, priceLabel: 'From $150 to $1,500', period: '/month', highlight: true, cta: 'Express Interest',
          features: ['Monthly to Weekly Network Scanning', 'Threat Alerts & Real-time Monitoring', 'Security Reports', 'Up to unlimited devices', 'Email & WhatsApp Support', 'Incident Response'] },
      ],
    },
    footer: '© 2026 SEC. Protecting Kuwait businesses.',
  },
  ar: {
    brand: 'SEC', tagline: 'أمن سيبراني',
    nav: { home: 'الرئيسية', agent: 'عميل الشبكة', scan: 'فحص', compliance: 'الامتثال', copilot: 'المساعد الذكي', team: 'الفريق', labs: 'مختبرات الهجوم', services: 'خدمات إضافية', pricing: 'الأسعار' },
    notifEmpty: 'لا توجد إشعارات', notifMarkRead: 'تعيين الكل كمقروء', notifClear: 'مسح الكل',
    services: {
      title: 'خدمات إضافية',
      sub: 'أدوات وخدمات أمنية إضافية لتوسيع قدرات المنصة.',
      items: [
        { icon: '🧭', name: 'التوجيه والإرشاد', desc: 'توجيه أمني استراتيجي مصمم لحجم مؤسستك وقطاعها وبيئة التهديدات المحيطة بها.', features: ['استشارات CISO وقيادة أمنية افتراضية', 'مراجعة وتصميم البنية الأمنية', 'تقييم الموردين والتقنيات', 'الاستعداد التنظيمي (CITRA، CBK)', 'تطوير خارطة طريق أمنية مخصصة'] },
        { icon: '⚙️', name: 'سير العمل', desc: 'إجراءات منظمة وأتمتة تُبقي عمليات الأمن متسقة وفريقك جاهزاً في كل وقت.', features: ['دفاتر تشغيل الاستجابة للحوادث', 'إجراءات فرز التنبيهات والتصعيد', 'إجراءات التشغيل الأمنية الموحدة (SOPs)', 'التكامل مع سير العمل الحالية لتقنية المعلومات', 'تخطيط التدريبات الأمنية الدورية'] },
        { icon: '🔍', name: 'تحليل الاستخبارات السيبرانية', desc: 'معلومات استخباراتية قابلة للتنفيذ حول التهديدات التي تستهدف قطاعك ومنطقتك — قبل أن تصلك.', features: ['مراقبة وتحليل تغذيات التهديدات الفورية', 'مراقبة الإنترنت المظلم (مصادر عربية وإنجليزية)', 'تحديد ملفات المهاجمين وتحليل أساليبهم', 'تتبع مؤشرات الاختراق (IOC)', 'تقارير مشهد التهديدات الإقليمية (الكويت والخليج)'] },
        { icon: '🕵️', name: 'استخبارات التهديدات', desc: 'تجميع وتحليل بيانات التهديدات من مصادر متعددة لمعرفة من يستهدف بنيتك التحتية وكيف.', features: ['تجميع متعدد المصادر (Shodan، VirusTotal، AbuseIPDB، AlienVault OTX)', 'تقييم سمعة IP ومراقبة القوائم السوداء', 'فحص سمعة الدومينات والهاشات الضارة', 'كشف التصيد الاحتيالي وتسريبات البيانات', 'تنبيهات فورية عند ظهور IP أو دومينك في تغذيات التهديدات'] },
        { icon: '📊', name: 'تقييم وإدارة المخاطر', desc: 'اعرف مخاطرك، رتّب الأولويات، وتابع التحسن بمرور الوقت.', features: ['اكتشاف الأصول وتصنيفها', 'نمذجة التهديدات وتحليل سطح الهجوم', 'تسجيل المخاطر مع خطط تخفيف مرتبة بالأولوية', 'تقييم مخاطر الأطراف الثالثة وسلسلة التوريد', 'مراقبة مستمرة وإعادة تقييم دورية للمخاطر'] },
        { icon: '📜', name: 'السياسة السيبرانية', desc: 'سياسات وأطر عمل تُوائم مؤسستك مع أفضل الممارسات والأنظمة المحلية.', features: ['صياغة ومراجعة سياسات أمن المعلومات', 'التوافق مع CITRA وCBK وNCA وISO 27001', 'تحليل الفجوات بين السياسات والممارسات الحالية', 'سياسات التوعية الأمنية والاستخدام المقبول', 'إعداد وثائق الامتثال وأدلة التدقيق'] },
        { icon: '🏛️', name: 'الامتثال (CITRA / CBK)', desc: 'تابع حالة امتثالك لأطر الكويت التنظيمية الرئيسية — تتحدث مع كل فحص.', features: ['تتبع متطلبات CITRA للأمن السيبراني', 'قائمة فحص امتثال CBK للقطاع المالي', 'حالة آلية مبنية على آخر فحص شبكي', 'تحديد الثغرات التي تتطلب مراجعة يدوية', 'جاهز للتصدير في وثائق التدقيق'] },
      ],
      cta: 'اطلب الخدمة',
      complianceBadges: { pass: 'ممتثل', warn: 'يحتاج مراجعة', fail: 'غير ممتثل', review: 'يتطلب تدقيقاً' },
      complianceTitle: 'لوحة الامتثال التنظيمي',
      complianceNote: 'البنود المصنّفة "يتطلب تدقيقاً" تحتاج مراجعة يدوية من فريق متخصص.',
      compliancePrompt: 'أجرِ فحصاً أولاً لعرض حالة الامتثال.',
    },
    pricing: {
      title: 'أسعار بسيطة وواضحة', sub: 'باقة مرنة واحدة، كل شيء مشمول.',
      plans: [
        { name: 'باقة SEC', priceRange: true, priceLabel: 'يبدأ من $150 إلى $1,500', period: '/شهر', highlight: true, cta: 'أُبدي رغبة',
          features: ['فحص شهري إلى أسبوعي للشبكة', 'تنبيهات ومراقبة فورية للتهديدات', 'تقارير أمنية', 'أجهزة تصل إلى غير محدودة', 'دعم بالبريد والواتساب', 'استجابة للحوادث'] },
      ],
    },
    footer: '© ٢٠٢٦ SEC. نحمي شركات الكويت.',
  },
};

// ── Notification helpers ──────────────────────────────────────────────────────

function notifSeverityClass(sev) {
  return { critical: 'text-red-400', high: 'text-orange-400', medium: 'text-yellow-400', info: 'text-cyan-400' }[sev] || 'text-slate-400';
}

// ── Main App ──────────────────────────────────────────────────────────────────

export default function App() {
  // UI state
  const [lang, setLang]             = useState('en');
  const [activeTab, setActiveTab]   = useState('home');
  const [pulse, setPulse]           = useState(false);
  const [notifOpen, setNotifOpen]   = useState(false);
  const notifRef = useRef(null);

  // Scan state
  const [scanInput, setScanInput]   = useState('');
  const [scanning, setScanning]     = useState(false);
  const [scanStatus, setScanStatus] = useState('');
  const [scanDone, setScanDone]     = useState(false);
  const [scanData, setScanData]     = useState(null);
  const [geoData, setGeoData]       = useState(null);
  const [dnsData, setDnsData]       = useState(null);
  const [whoisData, setWhoisData]   = useState(null);
  const [scanError, setScanError]   = useState('');
  const [noData, setNoData]         = useState(false);
  const [scanThreats, setScanThreats] = useState(null);
  const [scanTarget, setScanTarget]   = useState('');
  const [otxData, setOtxData]         = useState(null);

  // Auth state
  const [user,        setUser]        = useState(null);
  const [authLoading, setAuthLoading] = useState(true);
  const [showAuth,    setShowAuth]    = useState(false); // manual open/close

  // Subscription state
  const [subscription, setSubscription] = useState(null);

  // Persistent state
  const [scanHistory, setScanHistory]     = useState([]);
  const [notifications, setNotifications] = useState([]);

  // Incident Management
  const [incidentRefreshKey, setIncidentRefreshKey] = useState(0);

  // MDR Lite
  const [mdrEnabled, setMdrEnabled] = useState(true);

  // Sub-tab navigation states
  const [scanSubTab,      setScanSubTab]      = useState('external');
  const [incidentsSubTab, setIncidentsSubTab] = useState('incidents');
  const [servicesSubTab,  setServicesSubTab]  = useState('overview');

  // Contact / interest form modal
  const [showContact, setShowContact]   = useState(false);
  const [contactForm, setContactForm]   = useState({ name: '', phone: '', message: '' });
  const [contactState, setContactState] = useState('idle'); // 'idle' | 'sending' | 'sent' | 'error'
  const [contactError, setContactError] = useState('');

  const t    = T[lang];
  const isAr = lang === 'ar';

  // Auth state listener — loads Firestore data on sign-in
  useEffect(() => {
    const unsub = onAuthChange(async u => {
      setUser(u);
      setAuthLoading(false);
      if (u) {
        setShowAuth(false); // close modal when user signs in
        const [scans, notifs] = await Promise.all([
          getScans(u.uid),
          getNotifications(u.uid),
        ]);
        setScanHistory(scans);
        setNotifications(notifs);
        // Load subscription — lazy import to keep bundle small
        import('../lib/subscriptionStore').then(({ getSubscription }) => {
          getSubscription(u.uid).then(sub => setSubscription(sub));
        }).catch(() => {});
      }
      // don't wipe local state on sign-out — guest keeps their session data
    });
    return unsub;
  }, []);

  // Pulse animation
  useEffect(() => {
    const i = setInterval(() => setPulse(p => !p), 2000);
    return () => clearInterval(i);
  }, []);

  // Close notif dropdown on outside click
  useEffect(() => {
    function handler(e) {
      if (notifRef.current && !notifRef.current.contains(e.target)) setNotifOpen(false);
    }
    document.addEventListener('mousedown', handler);
    return () => document.removeEventListener('mousedown', handler);
  }, []);

  // ── Scan ──────────────────────────────────────────────────────────────────

  const runScan = useCallback(async (overrideTarget) => {
    const target = (overrideTarget || scanInput).trim();
    if (!target) return;
    if (overrideTarget) setScanInput(overrideTarget);

    setScanning(true);
    setScanDone(false);
    setScanError('');
    setScanData(null);
    setGeoData(null);
    setDnsData(null);
    setWhoisData(null);
    setOtxData(null);
    setNoData(false);
    setScanThreats(null);

    try {
      // 1. Resolve domain → IP
      let ip = target;
      if (!isIPv4(target)) {
        setScanStatus(isAr ? 'جاري تحليل النطاق...' : 'Resolving hostname...');
        ip = await apiResolve(target);
        setScanStatus(isAr ? `تم التحليل → ${ip}` : `Resolved → ${ip}`);
      }

      // 2. Shodan (primary) — failure is non-fatal, we fall back to partial data
      setScanStatus(isAr ? 'جاري جلب بيانات Shodan...' : 'Fetching Shodan data...');
      const raw = await apiShodan(ip);

      // 3. Parallel: Geo + DNS + Whois + OTX (always run, Shodan or not)
      setScanStatus(isAr ? 'جاري جمع بيانات استخباراتية...' : 'Gathering threat intelligence...');
      const [geo, dns, whois, otx] = await Promise.all([
        apiGeo(ip),
        !isIPv4(target) ? apiDns(target) : null,
        apiWhois(target),
        apiOtx(isIPv4(target) ? ip : target), // prefer domain for OTX if available
      ]);
      setGeoData(geo);
      setDnsData(dns);
      setWhoisData(whois);
      setOtxData(otx);

      // 4. Build scan data (full from Shodan, or minimal from geo)
      const processed = raw
        ? processShodan(raw, isAr)
        : buildMinimalScanData(ip, geo, isAr);

      setScanData(processed);
      setScanDone(true);
      setScanTarget(target);
      if (!raw) setNoData(true); // flag for UI banner "limited data"

      // 5. Generate threats
      const threats = generateThreats(processed, isAr);
      setScanThreats(threats);

      // 6. Save to history (include lat/lon for Threat Map)
      const lat = processed.latitude  ?? geo?.latitude  ?? null;
      const lon = processed.longitude ?? geo?.longitude ?? null;

      const historyEntry = {
        target,
        ip,
        score:       processed.score,
        grade:       processed.grade,
        portCount:   processed.openPorts.length,
        vulnCount:   Object.keys(processed.vulns).length,
        threatCount: threats.filter(th => th.severity === 'Critical' || th.severity === 'حرج').length,
        country:     processed.country || geo?.country || null,
        os:          processed.os || null,
        vulns:       processed.vulns,
        org:         processed.org,
        lat,
        lon,
      };
      // Helper: create a notification object (local or Firestore)
      const makeNotif = async (data) => {
        if (user) return await saveNotification(user.uid, data);
        return { id: Date.now().toString(36) + Math.random().toString(36).slice(2), ...data, read: false, timestamp: Date.now() };
      };

      // 6. Save to scan history
      if (user) {
        await saveScan(user.uid, historyEntry);
        setScanHistory(await getScans(user.uid));
        // Update attack surface
        upsertSurfaceTarget(user.uid, {
          target, ip,
          score:     processed.score,
          grade:     isAr ? processed.grade?.label_ar : processed.grade?.label_en,
          portCount: processed.openPorts.length,
          vulnCount: Object.keys(processed.vulns).length,
          country:   processed.country || geo?.country || null,
          lat, lon,
        });
      } else {
        // Guest: update local state only (no persistence)
        const guestEntry = { ...historyEntry, id: Date.now().toString(36), timestamp: Date.now() };
        setScanHistory(prev => [guestEntry, ...prev].slice(0, 100));
      }

      // 7. Notifications
      const criticalPorts = processed.openPorts.filter(p => p.risk === 'critical');
      const vulnCount     = Object.keys(processed.vulns).length;

      const newNotifs = [];
      if (criticalPorts.length > 0) {
        newNotifs.push(await makeNotif({
          type: 'critical_port',
          title: isAr ? 'منافذ حرجة مكتشفة' : 'Critical Ports Detected',
          message: isAr
            ? `${criticalPorts.length} منفذ حرج مكشوف على ${target}`
            : `${criticalPorts.length} critical port(s) exposed on ${target}`,
          severity: 'critical', target,
        }));
      }
      if (vulnCount > 0) {
        newNotifs.push(await makeNotif({
          type: 'vulnerability',
          title: isAr ? 'ثغرات CVE مكتشفة' : 'CVEs Detected',
          message: isAr
            ? `${vulnCount} ثغرة CVE مكتشفة على ${target}`
            : `${vulnCount} CVE(s) found on ${target}`,
          severity: vulnCount >= 5 ? 'critical' : 'high', target,
        }));
      }
      newNotifs.push(await makeNotif({
        type: 'scan_complete',
        title: isAr ? 'اكتمل الفحص' : 'Scan Complete',
        message: isAr
          ? `فحص ${target} اكتمل — الدرجة: ${processed.score}/100`
          : `Scan of ${target} complete — Score: ${processed.score}/100`,
        severity: processed.score > 75 ? 'info' : processed.score > 55 ? 'medium' : 'high',
        target,
      }));
      setNotifications(prev => [...newNotifs.reverse(), ...prev].slice(0, 50));

    } catch (e) {
      setScanError(e.message || (isAr ? 'خطأ غير متوقع' : 'Unexpected error'));
    } finally {
      setScanning(false);
      setScanStatus('');
    }
  }, [scanInput, isAr, user]);

  // ── Notification actions ──────────────────────────────────────────────────

  const handleMarkAllRead = async () => {
    setNotifications(prev => prev.map(n => ({ ...n, read: true })));
    if (user) await markAllRead(user.uid);
  };

  const handleClearNotifications = async () => {
    setNotifications([]);
    if (user) await clearNotifications(user.uid);
  };

  const unread = notifications.filter(n => !n.read).length;

  // ── History actions ───────────────────────────────────────────────────────

  const handleClearHistory = async () => {
    setScanHistory([]);
    if (user) await clearScans(user.uid);
  };

  // ── Auto-Incident (from Monitor / Threat Hunt) ────────────────────────────

  const handleAutoIncident = useCallback(async (data) => {
    if (!user) return; // guests: silently ignore
    try {
      await addIncident(user.uid, { ...data, source: data.source || 'auto_monitor' });
      setIncidentRefreshKey(k => k + 1);
      const notif = await saveNotification(user.uid, {
        type:     'auto_incident',
        title:    isAr ? '🚨 حادث جديد تلقائي' : '🚨 Auto Incident Created',
        message:  data.title || (isAr ? 'حادث أمني مكتشف' : 'Security incident detected'),
        severity: data.severity || 'high',
        target:   (data.linkedAssets || [])[0] || '',
      });
      setNotifications(prev => [notif, ...prev].slice(0, 50));

      // ── MDR Lite: match rule + log + block if enabled ─────────────────────
      if (mdrEnabled) {
        const rule = matchMDRRule(data);
        if (rule) {
          // Log MDR event to Firestore
          logMDREvent(user.uid, data, rule).catch(() => {});
          // Auto-block IPs if rule action includes 'ip_blocked'
          if (rule.actions.includes('ip_blocked')) {
            (data.linkedIOCs || []).filter(ioc => /^(\d{1,3}\.){3}\d{1,3}$/.test(ioc)).forEach(ip => {
              blockIP(ip, data.title || 'MDR auto-block', data.severity || 'high');
            });
          }
        }
      }
    } catch (e) { /* non-fatal */ }
  }, [user, isAr, mdrEnabled]);

  // ── Compliance ────────────────────────────────────────────────────────────

  const complianceData = buildComplianceData(scanData);

  // ── Contact form ──────────────────────────────────────────────────────────

  const openContact = () => {
    setContactForm({ name: '', phone: '', message: '' });
    setContactState('idle');
    setContactError('');
    setShowContact(true);
  };

  const submitContact = async (e) => {
    e.preventDefault();
    if (!contactForm.name.trim() || !contactForm.phone.trim()) return;
    setContactState('sending');
    setContactError('');
    try {
      const res  = await fetch('/api/contact', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ ...contactForm, lang }),
      });
      const data = await res.json();
      if (!res.ok || data.error) { setContactState('error'); setContactError(data.error || 'Error'); }
      else setContactState('sent');
    } catch (err) {
      setContactState('error');
      setContactError(err.message || 'Network error');
    }
  };

  // ── Render ────────────────────────────────────────────────────────────────

  const navigate = (tab) => {
    setActiveTab(tab);
    setNotifOpen(false);
  };

  return (
    <>
      <Head>
        <title>SEC — Cybersecurity Platform</title>
        <meta name="viewport" content="width=device-width, initial-scale=1" />
        <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet" />
      </Head>

      {/* Auth modal — optional, triggered by user action */}
      {showAuth && (
        <AuthModal isAr={isAr} onClose={() => setShowAuth(false)} />
      )}

      <div dir={isAr ? 'rtl' : 'ltr'}
        style={{ fontFamily: isAr ? "'Segoe UI',Tahoma,sans-serif" : "'Inter',sans-serif" }}
        className="min-h-screen bg-[#070d1a] text-white">

        {/* ── NAV ───────────────────────────────────────────────────────────── */}
        <nav className="sticky top-0 z-50 px-4 py-0 bg-[#070d1a]/90 backdrop-blur-xl border-b border-white/[0.06]"
          style={{ boxShadow: '0 1px 0 rgba(255,255,255,0.04), 0 4px 24px rgba(0,0,0,0.4)' }}>
          <div className="max-w-screen-xl mx-auto flex items-center h-14 gap-6">

            {/* Logo */}
            <button onClick={() => navigate('home')} className="flex items-center gap-2.5 shrink-0 group">
              <div className="relative w-8 h-8 flex items-center justify-center">
                <div className="absolute inset-0 rounded-lg bg-cyan-500 opacity-20 group-hover:opacity-30 transition-opacity" />
                <div className="w-8 h-8 rounded-lg bg-gradient-to-br from-cyan-400 to-cyan-600 flex items-center justify-center font-black text-black text-sm shadow-lg shadow-cyan-500/20">S</div>
              </div>
              <div className="hidden sm:block">
                <span className="font-black text-base tracking-tight gradient-text-cyan">SEC</span>
                <span className="text-[10px] text-slate-500 block -mt-0.5 leading-none">{t.tagline}</span>
              </div>
            </button>

            {/* Nav links */}
            <div className="flex items-center gap-0.5 flex-1 overflow-x-auto scrollbar-none">
              {Object.entries(t.nav).map(([k, v]) => (
                <button key={k} onClick={() => navigate(k)}
                  className={`relative px-3.5 py-1.5 rounded-lg text-xs font-medium whitespace-nowrap transition-all duration-200 border ${
                    activeTab === k
                      ? 'text-cyan-400 bg-cyan-500/10 border-cyan-500/30 shadow-[0_0_16px_rgba(34,211,238,0.08)]'
                      : 'text-slate-400 bg-white/[0.03] border-white/[0.08] hover:text-slate-200 hover:bg-white/[0.06] hover:border-white/[0.14]'
                  }`}>
                  {v}
                  {activeTab === k && (
                    <span className="absolute bottom-0 left-1/2 -translate-x-1/2 w-3/5 h-[2px] rounded-full bg-gradient-to-r from-transparent via-cyan-400 to-transparent" />
                  )}
                </button>
              ))}
            </div>

            {/* Right actions */}
            <div className="flex items-center gap-1.5 shrink-0">

              {/* Notifications */}
              <div className="relative" ref={notifRef}>
                <button
                  onClick={() => { setNotifOpen(o => !o); if (!notifOpen) handleMarkAllRead(); }}
                  className="relative w-8 h-8 flex items-center justify-center rounded-lg text-slate-400 hover:text-white hover:bg-white/[0.06] transition-all text-base">
                  🔔
                  {unread > 0 && (
                    <span className="absolute -top-0.5 -right-0.5 w-4 h-4 rounded-full bg-red-500 text-white text-[9px] flex items-center justify-center font-bold leading-none animate-fade-in">
                      {unread > 9 ? '9+' : unread}
                    </span>
                  )}
                </button>

                {notifOpen && (
                  <div className={`absolute ${isAr ? 'left-0' : 'right-0'} top-11 w-80 bg-[#0a1628] border border-white/10 rounded-2xl shadow-2xl z-50 overflow-hidden animate-fade-in-down`}
                    style={{ boxShadow: '0 24px 64px rgba(0,0,0,0.6), 0 0 0 1px rgba(255,255,255,0.06)' }}>
                    <div className="flex items-center justify-between px-4 py-3 border-b border-white/5">
                      <span className="text-sm font-semibold">{isAr ? 'الإشعارات' : 'Notifications'}</span>
                      {notifications.length > 0 && (
                        <div className="flex items-center gap-3">
                          <button onClick={handleMarkAllRead} className="text-[10px] text-slate-500 hover:text-cyan-400 transition-colors">{t.notifMarkRead}</button>
                          <button onClick={handleClearNotifications} className="text-[10px] text-slate-500 hover:text-red-400 transition-colors">{t.notifClear}</button>
                        </div>
                      )}
                    </div>
                    <div className="max-h-80 overflow-y-auto">
                      {notifications.length === 0
                        ? (
                          <div className="py-10 text-center">
                            <div className="text-2xl mb-2 opacity-40">🔔</div>
                            <p className="text-xs text-slate-500">{t.notifEmpty}</p>
                          </div>
                        )
                        : notifications.map(n => (
                          <div key={n.id}
                            className={`px-4 py-3 border-b border-white/5 last:border-0 hover:bg-white/[0.02] transition-colors ${!n.read ? 'bg-cyan-500/[0.03]' : ''}`}>
                            <div className="flex items-start gap-2.5">
                              <div className={`w-1.5 h-1.5 rounded-full mt-1.5 shrink-0 ${!n.read ? 'bg-cyan-400' : 'bg-slate-700'}`} />
                              <div className="flex-1 min-w-0">
                                <div className={`text-xs font-semibold ${notifSeverityClass(n.severity)}`}>{n.title}</div>
                                <div className="text-[11px] text-slate-400 mt-0.5 leading-relaxed">{n.message}</div>
                                <div className="text-[10px] text-slate-600 mt-1">{new Date(n.timestamp).toLocaleString()}</div>
                              </div>
                            </div>
                          </div>
                        ))
                      }
                    </div>
                  </div>
                )}
              </div>

              {/* Language toggle */}
              <button
                onClick={() => setLang(l => l === 'en' ? 'ar' : 'en')}
                className="px-3 py-1.5 rounded-lg border border-white/8 bg-white/[0.03] text-[11px] font-medium text-slate-400 hover:text-white hover:border-cyan-500/30 hover:bg-cyan-500/[0.05] transition-all">
                {lang === 'en' ? 'عربي' : 'EN'}
              </button>

              {/* User avatar + sign out */}
              {user ? (
                <div className="flex items-center gap-2">
                  <div className="w-7 h-7 rounded-full bg-gradient-to-br from-cyan-500 to-cyan-700 flex items-center justify-center text-[11px] font-bold text-black shrink-0 overflow-hidden">
                    {user.photoURL
                      ? <img src={user.photoURL} alt="" className="w-full h-full object-cover" referrerPolicy="no-referrer" />
                      : (user.displayName || user.email || '?')[0].toUpperCase()
                    }
                  </div>
                  <button onClick={() => signOut()}
                    className="hidden sm:block px-2.5 py-1 rounded-lg border border-white/8 text-[10px] text-slate-500 hover:text-red-400 hover:border-red-500/20 transition-all">
                    {isAr ? 'خروج' : 'Sign out'}
                  </button>
                </div>
              ) : (
                <button onClick={() => setShowAuth(true)}
                  className="hidden sm:flex px-3.5 py-1.5 rounded-lg bg-cyan-500 text-black text-[11px] font-bold hover:bg-cyan-400 transition-all items-center gap-1 shadow-lg shadow-cyan-500/20">
                  {isAr ? 'تسجيل الدخول' : 'Sign In'}
                </button>
              )}
            </div>
          </div>
        </nav>

        {/* ── PAGES ─────────────────────────────────────────────────────────── */}

        {activeTab === 'home' && (
          <Dashboard
            lang={lang} isAr={isAr} pulse={pulse}
            scanHistory={scanHistory}
            scanThreats={scanThreats}
            onNavigate={navigate}
          />
        )}

        {activeTab === 'agent' && (
          <AgentTab
            uid={user?.uid || null}
            isAr={isAr}
            lang={lang}
            onNavigate={navigate}
          />
        )}



        


        {/* ── SERVICES / FEATURES SECTION (Home only) ─────────────────────── */}
        {activeTab === 'home' && (
          <section className="max-w-5xl mx-auto px-6 py-16">
            {/* Section header */}
            <div className="text-center mb-12">
              <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-cyan-500/10 border border-cyan-500/20 text-cyan-400 text-xs font-medium mb-4">
                {isAr ? '🚀 ما نقدمه' : '🚀 What We Offer'}
              </div>
              <h2 className="text-2xl sm:text-3xl font-black mb-3">
                {isAr ? 'الميزات والخدمات' : 'Features & Services'}
              </h2>
              <p className="text-slate-400 text-sm max-w-xl mx-auto">
                {isAr
                  ? 'أدوات أمن سيبراني احترافية — كل ما تحتاجه في منصة واحدة.'
                  : 'Professional cybersecurity tools — everything you need in one platform.'}
              </p>
            </div>

            {/* 3-column grid */}
            <div className="grid sm:grid-cols-3 gap-6">

              {/* PRODUCT column */}
              <div className="rounded-2xl border border-white/[0.07] bg-white/[0.02] p-6 flex flex-col gap-4">
                <div className="flex items-center gap-2 mb-1">
                  <span className="text-xl">🔬</span>
                  <h3 className="font-bold text-sm text-white">{isAr ? 'المنتج' : 'Product'}</h3>
                </div>
                {[
                  { en: 'Network Scan',      ar: 'فحص الشبكة',      tab: 'scan',    icon: '🌐' },
                  { en: 'Reports',           ar: 'التقارير',          tab: 'reports', icon: '📋' },
                  { en: '24/7 Monitoring',   ar: 'مراقبة ٢٤/٧',      tab: 'monitor', icon: '👁️' },
                  { en: 'Threat Hunting',    ar: 'صيد التهديدات',     tab: 'hunt',    icon: '🎯' },
                ].map(item => (
                  <button key={item.tab} onClick={() => navigate(item.tab)}
                    className="flex items-center gap-3 text-left p-3 rounded-xl bg-white/[0.03] border border-white/[0.06] hover:border-cyan-500/25 hover:bg-cyan-500/[0.05] transition-all group">
                    <span className="text-base">{item.icon}</span>
                    <div>
                      <div className="text-xs font-semibold text-slate-200 group-hover:text-cyan-400 transition-colors">
                        {isAr ? item.ar : item.en}
                      </div>
                    </div>
                    <span className="ml-auto text-slate-600 group-hover:text-cyan-500 transition-colors text-xs">{isAr ? '←' : '→'}</span>
                  </button>
                ))}
              </div>

              {/* SERVICES column */}
              <div className="rounded-2xl border border-white/[0.07] bg-white/[0.02] p-6 flex flex-col gap-4">
                <div className="flex items-center gap-2 mb-1">
                  <span className="text-xl">🛡️</span>
                  <h3 className="font-bold text-sm text-white">{isAr ? 'الخدمات' : 'Services'}</h3>
                </div>
                {[
                  { en: 'Add-ons',                  ar: 'خدمات إضافية',          tab: 'services', icon: '⚙️' },
                  { en: 'Threat Intelligence',      ar: 'استخبارات التهديدات',    tab: 'services', icon: '🔍' },
                  { en: 'CITRA / CBK Compliance',   ar: 'الامتثال CITRA/CBK',     tab: 'compliance', icon: '🏛️' },
                  { en: 'Risk Assessment',           ar: 'تقييم المخاطر',          tab: 'services', icon: '📊' },
                ].map((item, i) => (
                  <button key={i} onClick={() => navigate(item.tab)}
                    className="flex items-center gap-3 text-left p-3 rounded-xl bg-white/[0.03] border border-white/[0.06] hover:border-violet-500/25 hover:bg-violet-500/[0.05] transition-all group">
                    <span className="text-base">{item.icon}</span>
                    <div>
                      <div className="text-xs font-semibold text-slate-200 group-hover:text-violet-400 transition-colors">
                        {isAr ? item.ar : item.en}
                      </div>
                    </div>
                    <span className="ml-auto text-slate-600 group-hover:text-violet-500 transition-colors text-xs">{isAr ? '←' : '→'}</span>
                  </button>
                ))}
              </div>

              {/* COMPANY column */}
              <div className="rounded-2xl border border-white/[0.07] bg-white/[0.02] p-6 flex flex-col gap-4">
                <div className="flex items-center gap-2 mb-1">
                  <span className="text-xl">🏢</span>
                  <h3 className="font-bold text-sm text-white">{isAr ? 'الشركة' : 'Company'}</h3>
                </div>
                {[
                  { en: 'Pricing',      ar: 'الأسعار',       tab: 'pricing', icon: '💳' },
                  { en: 'Contact Us',   ar: 'تواصل معنا',    tab: null,      icon: '✉️' },
                ].map((item, i) => (
                  <button key={i} onClick={() => item.tab ? navigate(item.tab) : openContact()}
                    className="flex items-center gap-3 text-left p-3 rounded-xl bg-white/[0.03] border border-white/[0.06] hover:border-emerald-500/25 hover:bg-emerald-500/[0.05] transition-all group">
                    <span className="text-base">{item.icon}</span>
                    <div>
                      <div className="text-xs font-semibold text-slate-200 group-hover:text-emerald-400 transition-colors">
                        {isAr ? item.ar : item.en}
                      </div>
                    </div>
                    <span className="ml-auto text-slate-600 group-hover:text-emerald-500 transition-colors text-xs">{isAr ? '←' : '→'}</span>
                  </button>
                ))}

                {/* CTA */}
                <div className="mt-auto pt-2">
                  <button onClick={openContact}
                    className="w-full py-2.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-black text-xs font-bold transition-all shadow-lg shadow-cyan-500/20">
                    {isAr ? 'ابدأ الآن ←' : 'Get Started →'}
                  </button>
                </div>
              </div>
            </div>
          </section>
        )}

        {activeTab === 'scan' && (
          <>
            {/* Sub-tab nav */}
            <div className="flex gap-1.5 px-6 pt-6 max-w-screen-xl mx-auto flex-wrap">
              {[
                ['external',  isAr ? 'فحص خارجي'      : 'External Scan'],
                ['monitor',   isAr ? 'المراقبة'        : 'Monitor'],
                ['hunt',      isAr ? 'صيد التهديدات'  : 'Threat Hunt'],
                ['reports',   isAr ? 'التقارير'        : 'Reports'],
                ['history',   isAr ? 'السجل'           : 'History'],
              ].map(([k, label]) => (
                <button key={k} onClick={() => setScanSubTab(k)}
                  className={`px-4 py-1.5 rounded-lg text-xs font-medium transition-all ${
                    scanSubTab === k
                      ? 'bg-cyan-500/20 text-cyan-400 border border-cyan-500/30'
                      : 'bg-white/5 border border-white/10 text-slate-400 hover:text-white'
                  }`}>
                  {label}
                </button>
              ))}
            </div>

            {/* External Scan — Shodan */}
            {scanSubTab === 'external' && (
              <ScanSection
                lang={lang} isAr={isAr}
                scanInput={scanInput} setScanInput={setScanInput}
                scanning={scanning} scanStatus={scanStatus}
                scanDone={scanDone} scanData={scanData}
                geoData={geoData} dnsData={dnsData} whoisData={whoisData}
                otxData={otxData}
                scanError={scanError} noData={noData}
                onScan={runScan}
                guestMode={!user}
                onShowAuth={() => setShowAuth(true)}
              />
            )}



            {/* Monitor */}
            {scanSubTab === 'monitor' && (
              <MonitoringDashboard
                lang={lang} isAr={isAr} uid={user?.uid}
                onAutoIncident={handleAutoIncident}
                mdrEnabled={mdrEnabled}
                onMdrToggle={() => setMdrEnabled(e => !e)}
              />
            )}

            {/* Threat Hunt */}
            {scanSubTab === 'hunt' && (
              <ThreatHunting lang={lang} isAr={isAr} uid={user?.uid} onAutoIncident={handleAutoIncident} />
            )}

            {/* Reports */}
            {scanSubTab === 'reports' && (
              <ReportsSection
                lang={lang} isAr={isAr}
                scanData={scanData} geoData={geoData} whoisData={whoisData}
                scanTarget={scanTarget}
                scanThreats={scanThreats}
                otxData={otxData}
                complianceData={complianceData}
                scanSummary={scanData ? {
                  target:    scanTarget,
                  ip:        scanData.ip,
                  score:     scanData.score,
                  grade:     isAr ? scanData.grade?.label_ar : scanData.grade?.label_en,
                  portCount: scanData.openPorts?.length ?? 0,
                  vulnCount: Object.keys(scanData.vulns || {}).length,
                  org:       scanData.org,
                  country:   scanData.country || geoData?.country,
                } : null}
                onNavigate={navigate}
              />
            )}

            {/* History */}
            {scanSubTab === 'history' && (
              <HistorySection lang={lang} isAr={isAr} history={scanHistory} onClear={handleClearHistory} />
            )}
          </>
        )}







        {/* ── COMPLIANCE ────────────────────────────────────────────────────── */}
        {activeTab === 'compliance' && (
          <div className="px-6 py-10 max-w-5xl mx-auto" dir={isAr ? 'rtl' : 'ltr'}>
            <div className="mb-6">
              <h2 className="text-2xl font-bold text-slate-100 mb-1">
                {isAr ? 'الامتثال التنظيمي' : 'Regulatory Compliance'}
              </h2>
              <p className="text-sm text-slate-500 max-w-2xl">
                {isAr
                  ? 'حالة امتثالك لأطر CITRA وCBK وSOC 2 وHIPAA وISO 27001 — تتحدث مع كل فحص.'
                  : 'Your compliance status against CITRA, CBK, SOC 2, HIPAA and ISO 27001 — updated with every scan.'}
              </p>
            </div>

            {!complianceData ? (
              <div className="rounded-2xl border border-white/[0.06] bg-[#0d1628] p-12 text-center">
                <div className="text-4xl mb-4">🏛️</div>
                <p className="text-slate-400 text-sm mb-4">
                  {isAr
                    ? 'أجرِ فحصاً أولاً لعرض حالة الامتثال التلقائية.'
                    : 'Run a scan first to generate your automated compliance status.'}
                </p>
                <button onClick={() => navigate('scan')}
                  className="px-5 py-2 rounded-xl bg-cyan-500/10 border border-cyan-500/30 text-cyan-400 text-sm hover:bg-cyan-500/20 transition-all">
                  {isAr ? 'ابدأ الفحص' : 'Start Scan'}
                </button>
              </div>
            ) : (() => {
              const badges = t.services.complianceBadges;
              const badge  = (s) => ({
                pass:   { label: badges.pass,   cls: 'text-green-400 bg-green-500/10 border-green-500/20' },
                warn:   { label: badges.warn,   cls: 'text-yellow-400 bg-yellow-500/10 border-yellow-500/20' },
                fail:   { label: badges.fail,   cls: 'text-red-400 bg-red-500/10 border-red-500/20' },
                review: { label: badges.review, cls: 'text-slate-400 bg-slate-500/10 border-slate-500/20' },
              }[s] || { label: s, cls: 'text-slate-400 bg-slate-500/10 border-slate-500/20' });
              const allItems = [...(complianceData.citra || []), ...(complianceData.cbk || [])];
              const passCount = allItems.filter(i => i.s === 'pass').length;
              const failCount = allItems.filter(i => i.s === 'fail').length;
              const warnCount = allItems.filter(i => i.s === 'warn').length;
              return (
                <div className="space-y-6">
                  {/* Summary bar */}
                  <div className="grid grid-cols-3 gap-4">
                    {[
                      { label: isAr ? 'ممتثل' : 'Compliant', count: passCount, cls: 'text-green-400 bg-green-500/10 border-green-500/20' },
                      { label: isAr ? 'يحتاج مراجعة' : 'Needs Attention', count: warnCount, cls: 'text-yellow-400 bg-yellow-500/10 border-yellow-500/20' },
                      { label: isAr ? 'غير ممتثل' : 'Non-compliant', count: failCount, cls: 'text-red-400 bg-red-500/10 border-red-500/20' },
                    ].map((s, i) => (
                      <div key={i} className={`rounded-2xl border p-4 text-center ${s.cls}`}>
                        <div className="text-2xl font-bold">{s.count}</div>
                        <div className="text-xs mt-1 opacity-80">{s.label}</div>
                      </div>
                    ))}
                  </div>
                  {/* CITRA + CBK grids */}
                  <div className="grid sm:grid-cols-2 gap-6">
                    {[{ title: 'CITRA', rows: complianceData.citra }, { title: 'CBK', rows: complianceData.cbk }].map(({ title, rows }) => (
                      <div key={title} className="rounded-2xl border border-white/[0.06] bg-[#0d1628] p-5">
                        <div className="text-xs font-semibold text-cyan-400 mb-4 uppercase tracking-widest">{title}</div>
                        <div className="space-y-2">
                          {(rows || []).map((row, idx) => {
                            const b = badge(row.s);
                            return (
                              <div key={idx} className="flex items-center justify-between py-1.5 border-b border-white/5 last:border-0">
                                <span className="text-xs text-slate-300 flex-1 pr-3">{isAr ? row.ar : row.en}</span>
                                <span className={`shrink-0 text-[11px] px-2 py-0.5 rounded-full border ${b.cls}`}>{b.label}</span>
                              </div>
                            );
                          })}
                        </div>
                      </div>
                    ))}
                  </div>
                  {/* Additional frameworks — Coming Soon */}
                  <div className="grid sm:grid-cols-3 gap-4">
                    {[
                      { name: 'SOC 2',     icon: '🔐', desc: isAr ? 'أمن، توافر، سرية البيانات'       : 'Security, Availability, Confidentiality' },
                      { name: 'HIPAA',     icon: '🏥', desc: isAr ? 'حماية البيانات الصحية'            : 'Healthcare Data Protection' },
                      { name: 'ISO 27001', icon: '📋', desc: isAr ? 'نظام إدارة أمن المعلومات'         : 'Information Security Management' },
                    ].map((fw) => (
                      <div key={fw.name} className="rounded-2xl border border-white/[0.06] bg-[#0d1628] p-4 flex items-start gap-3">
                        <span className="text-xl shrink-0">{fw.icon}</span>
                        <div>
                          <div className="text-sm font-semibold text-slate-200 mb-0.5">{fw.name}</div>
                          <div className="text-xs text-slate-500 mb-2">{fw.desc}</div>
                          <span className="px-2 py-0.5 rounded-full text-[10px] font-semibold text-violet-400 bg-violet-500/10 border border-violet-500/20">
                            {isAr ? 'قريباً' : 'Coming Soon'}
                          </span>
                        </div>
                      </div>
                    ))}
                  </div>
                  <p className="text-[11px] text-slate-600">{t.services.complianceNote}</p>
                </div>
              );
            })()}
          </div>
        )}

        {/* ── COPILOT ───────────────────────────────────────────────────────── */}
        {activeTab === 'copilot' && (
          <CopilotChat
            lang={lang}
            isAr={isAr}
            context={scanData ? {
              scanData,
              scanTarget,
              iocResult: null,
              incident:  null,
            } : null}
          />
        )}


        {/* ── TEAM ──────────────────────────────────────────────────────────── */}
        {activeTab === 'team' && (
          <TeamManager lang={lang} isAr={isAr} uid={user?.uid} />
        )}

        {/* ── ATTACK LABS ───────────────────────────────────────────────────── */}
        {activeTab === 'labs' && (
          <div className="px-6 py-10 max-w-4xl mx-auto">
            <AttackLabs lang={lang} isAr={isAr} />
          </div>
        )}

        {/* ── CYBER COMMAND ─────────────────────────────────────────────────── */}
        {activeTab === 'services' && (
          <div className="px-6 py-12 max-w-5xl mx-auto">
            <h2 className="text-2xl font-bold mb-2">{t.services.title}</h2>
            <p className="text-slate-400 text-sm mb-6 max-w-2xl">{t.services.sub}</p>

            {/* Sub-tabs */}
            <div className="flex gap-1.5 mb-8">
              {[
                ['overview',      isAr ? 'نظرة عامة'   : 'Overview'],
                ['integrations',  isAr ? 'التكاملات'    : 'Integrations'],
              ].map(([k, label]) => (
                <button key={k} onClick={() => setServicesSubTab(k)}
                  className={`px-4 py-1.5 rounded-lg text-xs font-medium transition-all ${
                    servicesSubTab === k
                      ? 'bg-cyan-500/20 text-cyan-400 border border-cyan-500/30'
                      : 'bg-white/5 border border-white/10 text-slate-400 hover:text-white'
                  }`}>
                  {label}
                </button>
              ))}
            </div>

            {servicesSubTab === 'integrations' && (
              <div>
                <p className="text-sm text-slate-500 mb-6">
                  {isAr
                    ? 'ربط المنصة بأدوات الأمن الخارجية — قريباً'
                    : 'Connect the platform to external security tools — coming soon'}
                </p>
                <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-4">
                  {[
                    { icon: '🦠', name: 'VirusTotal',        cat: isAr ? 'تحليل التهديدات'      : 'Threat Analysis',      desc: isAr ? 'فحص الملفات والـ URLs وعناوين IP عبر أكثر من 70 محرك مكافحة فيروسات.' : 'Scan files, URLs, and IPs across 70+ antivirus engines.',                         status: 'not-connected' },
                    { icon: '🔓', name: 'HaveIBeenPwned',    cat: isAr ? 'كشف الاختراق'          : 'Breach Detection',     desc: isAr ? 'تحقق من تسريب عناوين البريد الإلكتروني في خروقات البيانات المعروفة.' : 'Check if emails were exposed in known data breaches.',                             status: 'not-connected' },
                    { icon: '🌫', name: 'GreyNoise',          cat: isAr ? 'استخبارات IP'         : 'IP Intelligence',      desc: isAr ? 'تصفية ضوضاء الإنترنت وتحديد سياق التهديد لعناوين IP.'                : 'Filter internet noise and classify IP threat context.',                           status: 'not-connected' },
                    { icon: '🔍', name: 'SecurityTrails',     cat: isAr ? 'استخبارات النطاقات'   : 'Domain Intelligence',  desc: isAr ? 'تاريخ DNS والنطاقات الفرعية والبيانات التاريخية للنطاقات.'             : 'DNS history, subdomains, and historical domain data.',                            status: 'not-connected' },
                    { icon: '📋', name: 'WhoisXML API',       cat: isAr ? 'بيانات النطاقات'      : 'Domain Data',          desc: isAr ? 'بيانات تسجيل النطاق والـ WHOIS والمعلومات التقنية للمواقع.'             : 'Domain registration, WHOIS, and technical website data.',                         status: 'not-connected' },
                    { icon: '📱', name: 'Twilio',             cat: isAr ? 'تنبيهات SMS'          : 'SMS Alerts',           desc: isAr ? 'إرسال تنبيهات SMS فورية عند اكتشاف تهديدات أمنية حرجة.'               : 'Send instant SMS alerts when critical security threats are detected.',             status: 'coming-soon'   },
                    { icon: '💬', name: 'Slack Webhook',      cat: isAr ? 'إشعارات الفريق'       : 'Team Notifications',   desc: isAr ? 'إرسال إشعارات الحوادث والتنبيهات مباشرة إلى قنوات Slack.'             : 'Send incident notifications and alerts directly to Slack channels.',              status: 'coming-soon'   },
                  ].map((intg) => (
                    <div key={intg.name}
                      className="rounded-2xl border border-white/[0.06] bg-[#0d1628] p-5 flex flex-col gap-3">
                      <div className="flex items-start justify-between gap-3">
                        <div className="flex items-center gap-3">
                          <div className="w-10 h-10 rounded-xl bg-white/[0.04] border border-white/[0.08] flex items-center justify-center text-xl shrink-0">
                            {intg.icon}
                          </div>
                          <div>
                            <div className="text-sm font-semibold text-slate-200">{intg.name}</div>
                            <div className="text-[11px] text-slate-500">{intg.cat}</div>
                          </div>
                        </div>
                        {intg.status === 'coming-soon' ? (
                          <span className="shrink-0 px-2 py-0.5 rounded-full text-[10px] font-semibold text-violet-400 bg-violet-500/10 border border-violet-500/20 whitespace-nowrap">
                            {isAr ? 'قريباً' : 'Coming Soon'}
                          </span>
                        ) : (
                          <span className="shrink-0 px-2 py-0.5 rounded-full text-[10px] font-semibold text-slate-500 bg-slate-500/10 border border-slate-500/20 whitespace-nowrap">
                            {isAr ? 'غير مربوط' : 'Not Connected'}
                          </span>
                        )}
                      </div>
                      <p className="text-xs text-slate-500 leading-relaxed">{intg.desc}</p>
                      <button disabled
                        className="mt-auto self-start text-[11px] font-medium px-3 py-1.5 rounded-lg border border-white/[0.08] text-slate-600 cursor-not-allowed">
                        {intg.status === 'coming-soon'
                          ? (isAr ? 'قريباً' : 'Coming Soon')
                          : (isAr ? 'ربط' : 'Connect')}
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            )}


            {servicesSubTab === 'overview' && (<>
            <div className="grid sm:grid-cols-2 gap-5 mb-5">
              {t.services.items.slice(0, 6).map((svc, i) => (
                <div key={i} className="rounded-2xl border border-white/5 bg-white/[0.02] p-6 hover:border-cyan-500/20 hover:bg-white/[0.04] transition-all group flex flex-col">
                  <div className="flex items-center gap-3 mb-3">
                    <span className="text-2xl">{svc.icon}</span>
                    <h3 className="font-semibold text-base group-hover:text-cyan-400 transition-colors">{svc.name}</h3>
                  </div>
                  <p className="text-slate-400 text-sm leading-relaxed mb-4">{svc.desc}</p>
                  <ul className="space-y-1.5 mb-5 flex-1">
                    {svc.features.map((f, j) => (
                      <li key={j} className="flex items-start gap-2 text-xs text-slate-400">
                        <span className="text-cyan-500 mt-0.5 shrink-0">•</span>{f}
                      </li>
                    ))}
                  </ul>
                  <button onClick={() => navigate('pricing')}
                    className="self-start text-xs text-cyan-400 border border-cyan-500/30 px-4 py-1.5 rounded-lg hover:bg-cyan-500/10 transition-all">
                    {t.services.cta}
                  </button>
                </div>
              ))}
            </div>

            {/* Compliance card */}
            {(() => {
              const svc    = t.services.items[5];
              const badges = t.services.complianceBadges;
              const badge  = (s) => ({
                pass:   { label: badges.pass,   cls: 'text-green-400 bg-green-500/10 border-green-500/20' },
                warn:   { label: badges.warn,   cls: 'text-yellow-400 bg-yellow-500/10 border-yellow-500/20' },
                fail:   { label: badges.fail,   cls: 'text-red-400 bg-red-500/10 border-red-500/20' },
                review: { label: badges.review, cls: 'text-slate-400 bg-slate-500/10 border-slate-500/20' },
              }[s]);

              return (
                <div className="rounded-2xl border border-cyan-500/20 bg-cyan-500/[0.03] p-6">
                  <div className="flex items-center gap-3 mb-3">
                    <span className="text-2xl">{svc.icon}</span>
                    <h3 className="font-semibold text-base text-cyan-400">{svc.name}</h3>
                  </div>
                  <p className="text-slate-400 text-sm leading-relaxed mb-3">{svc.desc}</p>
                  <ul className="flex flex-wrap gap-x-6 gap-y-1.5 mb-6">
                    {svc.features.map((f, j) => (
                      <li key={j} className="flex items-start gap-2 text-xs text-slate-400">
                        <span className="text-cyan-500 mt-0.5 shrink-0">•</span>{f}
                      </li>
                    ))}
                  </ul>

                  {!complianceData ? (
                    <div className="rounded-xl border border-white/5 bg-white/[0.02] p-6 text-center">
                      <p className="text-slate-500 text-sm mb-3">{t.services.compliancePrompt}</p>
                      <button onClick={() => navigate('scan')} className="px-4 py-1.5 rounded-lg bg-cyan-500/10 border border-cyan-500/30 text-cyan-400 text-xs hover:bg-cyan-500/20 transition-all">
                        {isAr ? 'ابدأ الفحص' : 'Start Scan'}
                      </button>
                    </div>
                  ) : (
                    <div className="grid sm:grid-cols-2 gap-6">
                      {[{ title: 'CITRA', rows: complianceData.citra }, { title: 'CBK', rows: complianceData.cbk }].map(({ title, rows }) => (
                        <div key={title}>
                          <div className="text-xs font-semibold text-cyan-400 mb-3 uppercase tracking-widest">{title}</div>
                          <div className="space-y-2">
                            {rows.map((row, idx) => {
                              const b = badge(row.s);
                              return (
                                <div key={idx} className="flex items-center justify-between py-1.5 border-b border-white/5 last:border-0">
                                  <span className="text-xs text-slate-300">{isAr ? row.ar : row.en}</span>
                                  <span className={`text-[11px] px-2 py-0.5 rounded-full border ${b.cls}`}>{b.label}</span>
                                </div>
                              );
                            })}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                  <p className="text-[11px] text-slate-600 mt-4">{t.services.complianceNote}</p>
                </div>
              );
            })()}
            </>)}
          </div>
        )}

        {/* ── PRICING / SUBSCRIPTION ────────────────────────────────────────── */}
        {activeTab === 'pricing' && (
          <SubscriptionDashboard
            lang={lang}
            isAr={isAr}
            uid={user?.uid || null}
            userEmail={user?.email || ''}
            userName={user?.displayName || ''}
            subscription={subscription}
            onCancel={async () => {
              if (!user) return;
              const { cancelSubscription } = await import('../lib/subscriptionStore');
              await cancelSubscription(user.uid).catch(() => {});
              const { getSubscription } = await import('../lib/subscriptionStore');
              setSubscription(await getSubscription(user.uid));
            }}
            onNavigate={navigate}
          />
        )}{/* CONTACT MODAL */}

                {/* ── FOOTER ────────────────────────────────────────────────────────── */}
        <footer className="border-t border-white/[0.06] mt-16">
          {/* Top section */}
          <div className="max-w-5xl mx-auto px-6 py-10 grid sm:grid-cols-4 gap-8">
            {/* Brand column */}
            <div className="sm:col-span-1">
              <div className="flex items-center gap-2 mb-3">
                <div className="w-7 h-7 rounded-lg bg-gradient-to-br from-cyan-400 to-cyan-600 flex items-center justify-center font-black text-black text-xs">S</div>
                <span className="font-black text-sm gradient-text-cyan">SEC</span>
              </div>
              <p className="text-[11px] text-slate-500 leading-relaxed mb-4">
                {isAr ? 'منصة أمن سيبراني مبنية للشركات الصغيرة في الكويت والخليج.' : 'Cybersecurity platform built for small businesses in Kuwait & the Gulf.'}
              </p>
              <div className="flex items-center gap-1.5">
                <span className="relative flex h-2 w-2">
                  <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-green-400 opacity-75" />
                  <span className="relative inline-flex rounded-full h-2 w-2 bg-green-500" />
                </span>
                <span className="text-[10px] text-green-400/80">{isAr ? 'جميع الأنظمة تعمل' : 'All systems operational'}</span>
              </div>
            </div>

            {/* Product */}
            <div>
              <div className="text-[10px] font-semibold text-slate-500 uppercase tracking-widest mb-3">{isAr ? 'المنتج' : 'Product'}</div>
              <ul className="space-y-2">
                {[
                  [isAr ? 'فحص الشبكة' : 'Network Scan', 'scan'],
                  [isAr ? 'التقارير' : 'Reports', 'reports'],
                  [isAr ? 'مراقبة ٢٤/٧' : '24/7 Monitoring', 'monitor'],
                  [isAr ? 'صيد التهديدات' : 'Threat Hunting', 'hunt'],
                ].map(([label, tab]) => (
                  <li key={tab}>
                    <button onClick={() => navigate(tab)}
                      className="text-xs text-slate-500 hover:text-slate-200 transition-colors">
                      {label}
                    </button>
                  </li>
                ))}
              </ul>
            </div>

            {/* Services */}
            <div>
              <div className="text-[10px] font-semibold text-slate-500 uppercase tracking-widest mb-3">{isAr ? 'الخدمات' : 'Services'}</div>
              <ul className="space-y-2">
                {[
                  [isAr ? 'خدمات إضافية' : 'Add-ons', 'services'],
                  [isAr ? 'استخبارات التهديدات' : 'Threat Intelligence', 'services'],
                  [isAr ? 'الامتثال CITRA/CBK' : 'CITRA / CBK Compliance', 'services'],
                  [isAr ? 'تقييم المخاطر' : 'Risk Assessment', 'services'],
                ].map(([label, tab], i) => (
                  <li key={i}>
                    <button onClick={() => navigate(tab)}
                      className="text-xs text-slate-500 hover:text-slate-200 transition-colors">
                      {label}
                    </button>
                  </li>
                ))}
              </ul>
            </div>

            {/* Company */}
            <div>
              <div className="text-[10px] font-semibold text-slate-500 uppercase tracking-widest mb-3">{isAr ? 'الشركة' : 'Company'}</div>
              <ul className="space-y-2">
                {[
                  [isAr ? 'الأسعار' : 'Pricing', 'pricing'],
                  [isAr ? 'تواصل معنا' : 'Contact', null],
                ].map(([label, tab], i) => (
                  <li key={i}>
                    <button
                      onClick={() => tab ? navigate(tab) : openContact()}
                      className="text-xs text-slate-500 hover:text-slate-200 transition-colors">
                      {label}
                    </button>
                  </li>
                ))}
              </ul>

              <div className="mt-5">
                <button onClick={openContact}
                  className="text-xs px-3 py-1.5 rounded-lg bg-cyan-500/10 border border-cyan-500/20 text-cyan-400 hover:bg-cyan-500/20 transition-all">
                  {isAr ? 'أdbي رغبة →' : 'Get Started →'}
                </button>
              </div>
            </div>
          </div>

          {/* Bottom bar */}
          <div className="border-t border-white/[0.05] px-6 py-4">
            <div className="max-w-5xl mx-auto flex flex-col sm:flex-row items-center justify-between gap-2">
              <p className="text-[10px] text-slate-600">{t.footer}</p>
              <div className="flex items-center gap-4">
                <span className="text-[10px] text-slate-600">🇰🇼 {isAr ? 'صُنع في الكويت' : 'Made in Kuwait'}</span>
                <div className="flex items-center gap-3">
                  {[
                    { icon: '🔒', label: isAr ? 'آمن' : 'Secure' },
                    { icon: '⚡', label: isAr ? 'سريع' : 'Fast' },
                    { icon: '🛡️', label: isAr ? 'موثوق' : 'Trusted' },
                  ].map((badge, i) => (
                    <span key={i} className="text-[10px] text-slate-600 flex items-center gap-1">
                      <span>{badge.icon}</span>{badge.label}
                    </span>
                  ))}
                </div>
              </div>
            </div>
          </div>
        </footer>

        {/* Contact modal */}
        {showContact && <ContactModal isAr={isAr} onClose={() => setShowContact(false)} />}

      </div>
    </>
  );
}
