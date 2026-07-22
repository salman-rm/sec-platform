/**
 * components/AgentTab.jsx — Internal Network Agent Tab
 *
 * Sub-tabs (7 total):
 *   1. Dashboard  — SOC metrics from agent_events + incidents
 *   2. Devices    — Discovered hosts from device_inventory + agent_scans
 *   3. Vuln Scan  — Internal findings grouped by severity
 *   4. Inventory  — Hardware/software from agent_inventory
 *   5. Processes  — Running processes + alerts from agent_processes
 *   6. Logins     — Login events from agent_logins
 *   7. Settings   — Agent credentials + subnet / interval configuration
 */

import { useState, useEffect, useCallback } from 'react';
import SOCDashboard    from './agent/SOCDashboard';
import DevicesNetwork  from './agent/DevicesNetwork';
import NetworkTopology from './agent/NetworkTopology';
import { lookupKB, portToKBKey } from '../lib/vulnKB';
import {
  registerAgent, getAgentConfig, getInternalScans, updateAgentSettings,
  agentOnlineStatus, lastSeenLabel,
  getAgentInventory, getAgentProcessSnapshot, getAgentProcessAlerts,
  getAgentLoginSnapshot, getAgentLoginEvents,
} from '../lib/agentStore';

// ── Translations ──────────────────────────────────────────────────────────────

const T = {
  en: {
    tabs: {
      topology:   'Network',
      dashboard:  'Dashboard',
      devices:    'Devices',
      vulnscan:   'Vuln Scan',
      inventory:  'Inventory',
      processes:  'Processes',
      logins:     'Logins',
      settings:   'Settings',
    },
    title:       'Network Agent',
    subtitle:    'Internal network scanner — runs inside your local network to discover hosts, open ports, and vulnerabilities invisible to external scanners.',
    setupTitle:  'Agent Credentials',
    setupDesc:   'Generate a unique API key, then download and run the installer on any machine inside your network.',
    generateKey: 'Generate Agent Key',
    generating:  'Generating...',
    downloadBtn: 'Download Installer (.ps1)',
    copyToken:   'Copy Token',
    copied:      'Copied!',
    revokeBtn:   'Revoke & Regenerate',
    agentId:     'Agent ID',
    token:       'Token',
    tokenNote:   'Keep this token secret — it authenticates your agent.',
    installTitle: 'Quick Start',
    statusTitle:  'Agent Status',
    online:      'Online',
    offline:     'Offline',
    pending:     'Waiting for first check-in',
    lastSeen:    'Last check-in',
    totalScans:  'Total scans run',
    findingsTitle: 'Internal Findings',
    noFindings:  'No findings yet — run the agent to start scanning your network.',
    newBadge:    'NEW',
    settingsTitle: 'Scan Settings',
    subnetLabel:   'Subnet to Scan',
    intervalLabel: 'Scan Interval',
    saveSettings:  'Save Settings',
    saved:         'Saved',
    intervals: {
      900:   'Every 15 minutes',
      1800:  'Every 30 minutes',
      3600:  'Every 1 hour',
      21600: 'Every 6 hours',
      86400: 'Every 24 hours',
    },
    remediationBtn: 'Remediation Guide',
    hideBtn:        'Hide',
    noAgent:        'No agent registered yet.',
  },
  ar: {
    tabs: {
      topology:   'الشبكة',
      dashboard:  'لوحة التحكم',
      devices:    'الأجهزة',
      vulnscan:   'فحص الثغرات',
      inventory:  'الجرد',
      processes:  'العمليات',
      logins:     'تسجيلات الدخول',
      settings:   'الإعدادات',
    },
    title:       'عميل الشبكة',
    subtitle:    'ماسح الشبكة الداخلية — يعمل داخل شبكتك لاكتشاف الأجهزة والمنافذ المفتوحة والثغرات التي لا تراها الماسحات الخارجية.',
    setupTitle:  'بيانات اعتماد العميل',
    setupDesc:   'ولّد مفتاح API فريد، ثم حمّل السكريبت وشغّله على أي جهاز داخل شبكتك.',
    generateKey: 'توليد مفتاح العميل',
    generating:  'جاري التوليد...',
    downloadBtn: 'تنزيل المثبّت (.ps1)',
    copyToken:   'نسخ التوكن',
    copied:      'تم النسخ!',
    revokeBtn:   'إلغاء وإعادة توليد',
    agentId:     'معرّف العميل',
    token:       'التوكن',
    tokenNote:   'احتفظ بهذا التوكن سراً — يستخدمه العميل للمصادقة.',
    installTitle: 'خطوات التشغيل',
    statusTitle:  'حالة العميل',
    online:      'متصل',
    offline:     'غير متصل',
    pending:     'في انتظار أول اتصال',
    lastSeen:    'آخر اتصال',
    totalScans:  'إجمالي الفحوصات',
    findingsTitle: 'النتائج الداخلية',
    noFindings:  'لا توجد نتائج بعد — شغّل العميل لبدء فحص شبكتك.',
    newBadge:    'جديد',
    settingsTitle: 'إعدادات الفحص',
    subnetLabel:   'نطاق الشبكة للفحص',
    intervalLabel: 'دورة الفحص',
    saveSettings:  'حفظ الإعدادات',
    saved:         'تم الحفظ',
    intervals: {
      900:   'كل 15 دقيقة',
      1800:  'كل 30 دقيقة',
      3600:  'كل ساعة',
      21600: 'كل 6 ساعات',
      86400: 'كل 24 ساعة',
    },
    remediationBtn: 'دليل الإصلاح',
    hideBtn:        'إخفاء',
    noAgent:        'لم يُسجَّل عميل بعد.',
  },
};

// ── Sub-tab order ─────────────────────────────────────────────────────────────

const SUB_TABS = ['topology', 'dashboard', 'devices', 'vulnscan', 'inventory', 'processes', 'logins', 'settings'];

// ── Severity styles ───────────────────────────────────────────────────────────

const SEV_STYLE = {
  critical: { border: 'border-red-500/30',    bg: 'bg-red-500/5',    dot: 'bg-red-500'    },
  high:     { border: 'border-orange-500/30', bg: 'bg-orange-500/5', dot: 'bg-orange-500' },
  medium:   { border: 'border-yellow-500/30', bg: 'bg-yellow-500/5', dot: 'bg-yellow-500' },
  low:      { border: 'border-cyan-500/30',   bg: 'bg-cyan-500/5',   dot: 'bg-cyan-500'   },
};

// ── KB Remediation Panel ──────────────────────────────────────────────────────

function KBPanel({ entry, isAr }) {
  if (!entry) return null;
  const sev   = SEV_STYLE[entry.severity] || SEV_STYLE.low;
  const steps = isAr ? (entry.remediationSteps_ar || entry.remediationSteps) : entry.remediationSteps;

  return (
    <div className={`mt-3 rounded-xl border ${sev.border} ${sev.bg} p-4 text-sm`} dir={isAr ? 'rtl' : 'ltr'}>
      <div className="flex flex-wrap items-center gap-2 mb-3">
        <span className="text-slate-300 font-semibold">
          🔧 {isAr ? 'دليل الإصلاح' : 'Remediation Guide'}
        </span>
        <span className="px-2 py-0.5 rounded-full text-[11px] font-bold uppercase border border-current/20 text-slate-300">
          {entry.severity}
        </span>
        {entry.citraControl && (
          <span className="px-2 py-0.5 rounded-full text-[10px] bg-blue-500/10 text-blue-300 border border-blue-500/20">
            CITRA {entry.citraControl}
          </span>
        )}
        {entry.cbkControl && (
          <span className="px-2 py-0.5 rounded-full text-[10px] bg-violet-500/10 text-violet-300 border border-violet-500/20">
            CBK {entry.cbkControl}
          </span>
        )}
      </div>

      <p className="text-slate-400 text-[13px] leading-relaxed mb-3">
        {isAr ? (entry.description_ar || entry.description_en) : entry.description_en}
      </p>

      {steps?.length > 0 && (
        <ol className="space-y-1.5 mb-3" style={{ paddingInlineStart: '1.25rem', listStyleType: 'decimal' }}>
          {steps.map((step, i) => (
            <li key={i} className="text-slate-300 text-[13px]">{step}</li>
          ))}
        </ol>
      )}

      {entry.referenceLinks?.length > 0 && (
        <div className="flex flex-wrap gap-2 pt-2 border-t border-white/[0.06]">
          {entry.referenceLinks.slice(0, 2).map((url, i) => (
            <a key={i} href={url} target="_blank" rel="noopener noreferrer"
               className="text-[11px] text-cyan-400/70 hover:text-cyan-400 transition-colors">
              ↗ {new URL(url).hostname}
            </a>
          ))}
        </div>
      )}
    </div>
  );
}

// ── Install Steps ─────────────────────────────────────────────────────────────

function InstallSteps({ isAr }) {
  const steps = isAr
    ? [
        { title: 'افتح PowerShell كـ Administrator', cmd: null, note: 'انقر يمين على Start ← Windows PowerShell (Admin)' },
        { title: 'شغّل سكريبت التثبيت', cmd: '.\\install.ps1', note: 'من نفس مجلد الملف المحمّل' },
        { title: 'الـ Agent يبدأ تلقائياً', cmd: null, note: 'يُسجَّل كـ Windows Service ويبدأ إرسال النبضات فوراً' },
      ]
    : [
        { title: 'Open PowerShell as Administrator', cmd: null, note: 'Right-click Start → Windows PowerShell (Admin)' },
        { title: 'Run the installer script', cmd: '.\\install.ps1', note: 'From the same folder as the downloaded file' },
        { title: 'Agent starts automatically', cmd: null, note: 'Registered as a Windows Service — heartbeats every 60 s' },
      ];

  return (
    <div className="mt-4 space-y-2">
      {steps.map((s, i) => (
        <div key={i} className="flex items-start gap-3 py-2.5 px-3 rounded-lg bg-[#0a1020] border border-white/[0.06]">
          <span className="w-6 h-6 rounded-full bg-cyan-500/15 text-cyan-400 text-[11px] font-bold flex items-center justify-center shrink-0 mt-0.5">
            {i + 1}
          </span>
          <div className="flex-1 min-w-0">
            <div className="text-sm text-slate-300 font-medium">{s.title}</div>
            {s.cmd && (
              <code className="inline-block mt-1 text-cyan-300 text-[12px] font-mono bg-black/30 px-2 py-0.5 rounded">
                {s.cmd}
              </code>
            )}
            <div className="text-[11px] text-slate-500 mt-0.5">{s.note}</div>
          </div>
        </div>
      ))}
      <div className="flex items-start gap-2 mt-3 p-3 rounded-lg bg-yellow-500/5 border border-yellow-500/20 text-[11px] text-yellow-400/80">
        <span className="shrink-0 mt-px">⚠</span>
        <span>
          {isAr
            ? 'إذا ظهرت رسالة خطأ بخصوص سياسة التنفيذ، شغّل أولاً: Set-ExecutionPolicy -Scope Process Bypass'
            : 'If blocked by execution policy, run first: Set-ExecutionPolicy -Scope Process Bypass'}
        </span>
      </div>
    </div>
  );
}

// ── Main Component ────────────────────────────────────────────────────────────

export default function AgentTab({ uid, isAr, lang, onNavigate }) {
  const t = T[isAr ? 'ar' : 'en'];

  const [subTab,         setSubTab]         = useState('topology');
  const [agent,          setAgent]          = useState(null);
  const [scans,          setScans]          = useState([]);
  const [loading,        setLoading]        = useState(true);
  const [genLoading,     setGenLoading]     = useState(false);
  const [tokenVisible,   setTokenVisible]   = useState(false);
  const [copied,         setCopied]         = useState(false);
  const [openKB,         setOpenKB]         = useState(null);
  const [subnet,         setSubnet]         = useState('192.168.1.0/24');
  const [interval_,      setInterval_]      = useState(3600);
  const [savingSettings, setSavingSettings] = useState(false);
  const [settingsSaved,  setSettingsSaved]  = useState(false);
  const [newlyCreated,   setNewlyCreated]   = useState(null);
  const [genError,       setGenError]       = useState(null);

  // ── New sub-tab data ───────────────────────────────────────────────────────
  const [inventory,      setInventory]      = useState(null);
  const [invLoading,     setInvLoading]     = useState(false);
  const [processes,      setProcesses]      = useState(null);
  const [procAlerts,     setProcAlerts]     = useState([]);
  const [procLoading,    setProcLoading]    = useState(false);
  const [loginSnap,      setLoginSnap]      = useState(null);
  const [loginEvents,    setLoginEvents]    = useState([]);
  const [loginLoading,   setLoginLoading]   = useState(false);

  // ── Load data ──────────────────────────────────────────────────────────────

  const loadData = useCallback(async () => {
    if (!uid) { setLoading(false); return; }
    try {
      const [cfg, scanList] = await Promise.all([
        getAgentConfig(uid),
        getInternalScans(uid, 20),
      ]);
      setAgent(cfg);
      setScans(scanList);
      if (cfg) {
        setSubnet(cfg.subnet || '192.168.1.0/24');
        setInterval_(cfg.interval || 3600);
      }
    } catch (err) {
      console.error('[AgentTab] loadData error:', err);
    } finally {
      setLoading(false);
    }
  }, [uid]);

  useEffect(() => {
    loadData();
    const poll = setInterval(loadData, 30_000);
    return () => clearInterval(poll);
  }, [loadData]);

  // ── Actions ────────────────────────────────────────────────────────────────

  const handleGenerate = async () => {
    if (!uid) {
      setGenError(isAr ? 'يجب تسجيل الدخول أولاً.' : 'You must be signed in first.');
      return;
    }
    setGenLoading(true);
    setGenError(null);
    try {
      const config = await registerAgent(uid);
      setNewlyCreated(config);
      await loadData();
    } catch (err) {
      console.error('[AgentTab] generate error:', err);
      const msg = err?.code === 'permission-denied'
        ? (isAr ? 'رُفض الوصول — تأكد من تسجيل الدخول.' : 'Permission denied — make sure you are signed in.')
        : (err?.message || (isAr ? 'فشل توليد المفتاح.' : 'Failed to generate key.'));
      setGenError(msg);
    } finally {
      setGenLoading(false);
    }
  };

  const handleDownload = () => {
    const cfg = newlyCreated || agent;
    if (!cfg) return;
    const params = new URLSearchParams({ uid, agentId: cfg.agentId, token: cfg.token });
    window.location.href = '/api/agent/download-installer?' + params;
  };

  const handleCopy = async () => {
    const cfg = newlyCreated || agent;
    if (!cfg) return;
    await navigator.clipboard.writeText(cfg.token).catch(() => {});
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  // ── Lazy-load inventory when tab is selected ──────────────────────────────

  useEffect(() => {
    if (subTab !== 'inventory' || !uid || !agent?.agentId) return;
    setInvLoading(true);
    getAgentInventory(uid, agent.agentId)
      .then(data => setInventory(data))
      .catch(err => console.warn('[AgentTab] inventory fetch:', err.message))
      .finally(() => setInvLoading(false));
  }, [subTab, uid, agent?.agentId]);

  useEffect(() => {
    if (subTab !== 'processes' || !uid || !agent?.agentId) return;
    setProcLoading(true);
    Promise.all([
      getAgentProcessSnapshot(uid, agent.agentId),
      getAgentProcessAlerts(uid, 50),
    ])
      .then(([snap, alerts]) => { setProcesses(snap); setProcAlerts(alerts); })
      .catch(err => console.warn('[AgentTab] processes fetch:', err.message))
      .finally(() => setProcLoading(false));
  }, [subTab, uid, agent?.agentId]);

  useEffect(() => {
    if (subTab !== 'logins' || !uid || !agent?.agentId) return;
    setLoginLoading(true);
    Promise.all([
      getAgentLoginSnapshot(uid, agent.agentId),
      getAgentLoginEvents(uid, 100),
    ])
      .then(([snap, events]) => { setLoginSnap(snap); setLoginEvents(events); })
      .catch(err => console.warn('[AgentTab] logins fetch:', err.message))
      .finally(() => setLoginLoading(false));
  }, [subTab, uid, agent?.agentId]);

  const handleSaveSettings = async () => {
    if (!agent || !uid) return;
    setSavingSettings(true);
    try {
      await updateAgentSettings(uid, agent.agentId, { subnet, interval: interval_ });
      setSettingsSaved(true);
      setTimeout(() => setSettingsSaved(false), 2000);
      await loadData();
    } catch (err) {
      console.error('[AgentTab] save settings error:', err);
    } finally {
      setSavingSettings(false);
    }
  };

  // ── Derived state ──────────────────────────────────────────────────────────

  const status         = agentOnlineStatus(agent);
  const lastSeen       = lastSeenLabel(agent, isAr);
  const latestScan     = scans[0] || null;
  const allFindings    = latestScan?.findings || [];
  const newFindingKeys = new Set(
    (latestScan?.newFindings || []).map(f => f.assetIp + ':' + f.port)
  );

  const sevOrder = ['critical', 'high', 'medium', 'low'];
  const grouped  = sevOrder.map(sev => ({
    sev,
    items: allFindings.filter(f => (f.severity || 'low') === sev),
  })).filter(g => g.items.length > 0);

  const currentToken   = newlyCreated?.token   || agent?.token;
  const currentAgentId = newlyCreated?.agentId || agent?.agentId;

  // ── Loading / auth guards ──────────────────────────────────────────────────

  if (loading) {
    return (
      <div className="max-w-4xl mx-auto px-4 py-8" dir={isAr ? 'rtl' : 'ltr'}>
        <div className="h-8 w-48 rounded-lg bg-white/[0.04] animate-pulse mb-4" />
        <div className="h-4 w-96 rounded bg-white/[0.04] animate-pulse mb-8" />
        <div className="h-64 rounded-2xl bg-white/[0.04] animate-pulse" />
      </div>
    );
  }

  if (!uid) {
    return (
      <div className="max-w-4xl mx-auto px-4 py-16 text-center" dir={isAr ? 'rtl' : 'ltr'}>
        <div className="text-4xl mb-4">🔒</div>
        <p className="text-slate-400">{isAr ? 'يجب تسجيل الدخول لاستخدام هذه الميزة.' : 'Sign in to use this feature.'}</p>
      </div>
    );
  }

  // ── Render ─────────────────────────────────────────────────────────────────

  return (
    <div className="flex flex-col min-h-0" dir={isAr ? 'rtl' : 'ltr'}>

      {/* Sub-tab navigation */}
      <div className="border-b border-white/[0.06] px-4 sticky top-0 z-10 bg-[#070d1a]">
        <div className="max-w-6xl mx-auto flex items-center gap-1 overflow-x-auto scrollbar-none">
          {SUB_TABS.map(tab => (
            <button
              key={tab}
              onClick={() => setSubTab(tab)}
              className={
                'px-4 py-3 text-sm font-medium whitespace-nowrap border-b-2 transition-colors ' +
                (subTab === tab
                  ? 'border-cyan-500 text-cyan-400'
                  : 'border-transparent text-slate-500 hover:text-slate-300')
              }
            >
              {t.tabs[tab]}
            </button>
          ))}
        </div>
      </div>

      {/* ── 0. Network Topology ─────────────────────────────────────────────── */}
      {subTab === 'topology' && (
        <div className="max-w-6xl mx-auto w-full px-4 py-6">
          <NetworkTopology uid={uid} isAr={isAr} />
        </div>
      )}

      {/* ── 1. Dashboard ────────────────────────────────────────────────────── */}
      {subTab === 'dashboard' && (
        <div className="max-w-6xl mx-auto w-full px-4 py-6">
          <SOCDashboard uid={uid} agent={agent} scans={scans} isAr={isAr} />
        </div>
      )}

      {/* ── 2. Devices ──────────────────────────────────────────────────────── */}
      {subTab === 'devices' && (
        <div className="max-w-6xl mx-auto w-full px-4 py-6">
          <DevicesNetwork uid={uid} agent={agent} isAr={isAr} />
        </div>
      )}

      {/* ── 3. Vulnerability Scan ───────────────────────────────────────────── */}
      {subTab === 'vulnscan' && (
        <div className="max-w-4xl mx-auto w-full px-4 py-6 space-y-4">
          <div className="rounded-2xl border border-white/[0.08] bg-[#0d1628] p-5">
            <div className="flex items-center justify-between mb-4">
              <h2 className="text-base font-semibold text-slate-200">{t.findingsTitle}</h2>
              {latestScan && (
                <span className="text-[11px] text-slate-500">
                  {isAr ? 'من فحص ' : 'from scan '}
                  {new Date(latestScan.timestamp || latestScan.savedAt).toLocaleString(
                    isAr ? 'ar-KW' : 'en-GB',
                    { dateStyle: 'short', timeStyle: 'short' }
                  )}
                </span>
              )}
            </div>

            {allFindings.length === 0 && (
              <div className="py-12 text-center">
                <div className="text-3xl mb-3">🖧</div>
                <p className="text-sm text-slate-500">{t.noFindings}</p>
              </div>
            )}

            {grouped.map(({ sev, items }) => (
              <div key={sev} className="mb-5 last:mb-0">
                <div className="flex items-center gap-2 mb-2">
                  <span className={`w-2 h-2 rounded-full ${SEV_STYLE[sev]?.dot || 'bg-slate-500'}`} />
                  <span className="text-[13px] font-semibold text-slate-300 uppercase">{sev}</span>
                  <span className="text-xs text-slate-500 ms-auto">
                    {items.length} {isAr ? 'نتيجة' : 'finding(s)'}
                  </span>
                </div>
                <div className="space-y-2">
                  {items.map((f, idx) => {
                    const kbKey   = portToKBKey(f.port, f.vulnerabilityType);
                    const kbEntry = lookupKB(kbKey);
                    const isNew   = newFindingKeys.has(f.assetIp + ':' + f.port);
                    const sStyle  = SEV_STYLE[sev] || SEV_STYLE.low;
                    return (
                      <div
                        key={idx}
                        className={`flex items-start gap-3 p-3 rounded-xl border ${sStyle.border} ${sStyle.bg} cursor-pointer hover:border-white/[0.12] transition-all`}
                        onClick={() => setOpenKB(openKB?.idx === idx && openKB?.sev === sev ? null : { idx, sev, entry: kbEntry })}
                      >
                        <span className={`mt-0.5 w-2 h-2 rounded-full shrink-0 ${sStyle.dot}`} />
                        <div className="flex-1 min-w-0">
                          <div className="flex items-center gap-2 flex-wrap">
                            <span className="text-sm font-mono text-slate-200">{f.assetIp}</span>
                            <span className="text-[11px] text-slate-500">:{f.port}/{f.protocol}</span>
                            <span className="text-[11px] text-slate-400">
                              {f.service}{f.product ? ` (${f.product})` : ''}
                            </span>
                            {isNew && (
                              <span className="px-1.5 py-0.5 rounded text-[10px] font-bold text-cyan-400 bg-cyan-500/10">
                                {t.newBadge}
                              </span>
                            )}
                            {f.cveIfKnown && (
                              <span className="px-1.5 py-0.5 rounded text-[10px] text-red-400 bg-red-500/10">
                                {f.cveIfKnown}
                              </span>
                            )}
                          </div>
                          {f.description && (
                            <p className="text-xs text-slate-500 mt-0.5 truncate">{f.description}</p>
                          )}
                        </div>
                        {kbEntry && <span className="text-xs text-cyan-500/70 shrink-0">🔧</span>}
                      </div>
                    );
                  })}
                </div>
                {openKB?.sev === sev && openKB?.entry && (
                  <KBPanel entry={openKB.entry} isAr={isAr} />
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* ── 4. Inventory ────────────────────────────────────────────────────── */}
      {subTab === 'inventory' && (
        <div className="max-w-4xl mx-auto w-full px-4 py-6 space-y-4" dir={isAr ? 'rtl' : 'ltr'}>
          {invLoading && (
            <div className="space-y-3">
              {[1,2,3].map(i => <div key={i} className="h-24 rounded-xl bg-white/[0.03] border border-white/[0.05] animate-pulse" />)}
            </div>
          )}
          {!invLoading && !inventory && (
            <div className="flex flex-col items-center justify-center h-64 text-center">
              <div className="text-4xl mb-3">🖥</div>
              <p className="text-slate-400 text-sm">{isAr ? 'لا توجد بيانات جرد بعد' : 'No inventory data yet'}</p>
            </div>
          )}
          {!invLoading && inventory && (
            <>
              {/* System Info */}
              <div className="rounded-2xl border border-white/[0.08] bg-[#0d1628] p-5">
                <h2 className="text-sm font-semibold text-slate-300 mb-3">{isAr ? 'معلومات النظام' : 'System Info'}</h2>
                <div className="grid grid-cols-2 sm:grid-cols-3 gap-3">
                  {[
                    { label: isAr ? 'المضيف' : 'Hostname',   value: inventory.hostname },
                    { label: isAr ? 'نظام التشغيل' : 'OS',   value: `${inventory.osName || ''} ${inventory.osVersion || ''}`.trim() },
                    { label: isAr ? 'بنية النظام' : 'Arch',   value: inventory.arch },
                    { label: isAr ? 'الرقم التسلسلي' : 'Serial', value: inventory.serialNumber || '—' },
                    { label: isAr ? 'المعالج' : 'CPU',        value: inventory.cpu?.modelName },
                    { label: isAr ? 'الأنوية' : 'Cores',      value: inventory.cpu?.cores },
                    { label: isAr ? 'الذاكرة الكلية' : 'RAM', value: inventory.ram?.totalGB ? `${inventory.ram.totalGB} GB` : '—' },
                    { label: isAr ? 'ذاكرة متاحة' : 'Free RAM',value: inventory.ram?.availableGB ? `${inventory.ram.availableGB} GB` : '—' },
                    { label: isAr ? 'وقت التشغيل' : 'Uptime', value: inventory.uptimeHours ? `${inventory.uptimeHours}h` : '—' },
                  ].map(({ label, value }) => value ? (
                    <div key={label} className="bg-white/[0.02] rounded-lg p-2.5 border border-white/[0.05]">
                      <div className="text-[10px] text-slate-500 uppercase tracking-wider mb-0.5">{label}</div>
                      <div className="text-xs text-slate-300 font-mono truncate">{String(value)}</div>
                    </div>
                  ) : null)}
                </div>
              </div>

              {/* Disks */}
              {inventory.disks?.length > 0 && (
                <div className="rounded-2xl border border-white/[0.08] bg-[#0d1628] p-5">
                  <h2 className="text-sm font-semibold text-slate-300 mb-3">{isAr ? 'الأقراص' : 'Disks'}</h2>
                  <div className="space-y-2">
                    {inventory.disks.map((d, i) => {
                      const pct = d.totalGB > 0 ? Math.round(((d.totalGB - d.freeGB) / d.totalGB) * 100) : 0;
                      return (
                        <div key={i} className="flex items-center gap-3">
                          <span className="text-xs font-mono text-slate-400 w-12 shrink-0">{d.mountPath || d.device}</span>
                          <div className="flex-1 h-1.5 rounded-full bg-white/[0.06] overflow-hidden">
                            <div className="h-full rounded-full" style={{ width: `${pct}%`, background: pct > 85 ? '#ef4444' : '#22d3ee' }} />
                          </div>
                          <span className="text-[11px] text-slate-500 w-20 text-right">
                            {pct}% · {d.totalGB?.toFixed(0)}GB
                          </span>
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}

              {/* Software */}
              {inventory.software?.length > 0 && (
                <div className="rounded-2xl border border-white/[0.08] bg-[#0d1628] p-5">
                  <h2 className="text-sm font-semibold text-slate-300 mb-3">
                    {isAr ? 'البرامج المثبّتة' : 'Installed Software'} ({inventory.software.length})
                  </h2>
                  <div className="max-h-60 overflow-y-auto space-y-1">
                    {inventory.software.map((sw, i) => (
                      <div key={i} className="flex items-center justify-between py-1 px-2 rounded hover:bg-white/[0.02] text-xs">
                        <span className="text-slate-300 truncate">{sw.name}</span>
                        <span className="text-slate-600 text-[11px] shrink-0 ms-2">{sw.version}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Security status */}
              <div className="rounded-2xl border border-white/[0.08] bg-[#0d1628] p-5">
                <h2 className="text-sm font-semibold text-slate-300 mb-3">{isAr ? 'الحماية' : 'Security'}</h2>
                <div className="grid grid-cols-2 gap-3">
                  {inventory.antivirus && (
                    <div className="flex items-center gap-2 p-2.5 rounded-lg bg-white/[0.02] border border-white/[0.05]">
                      <span className={inventory.antivirus.enabled ? 'text-emerald-400' : 'text-red-400'}>
                        {inventory.antivirus.enabled ? '✓' : '✕'}
                      </span>
                      <div>
                        <div className="text-xs text-slate-300">{isAr ? 'مضاد الفيروسات' : 'Antivirus'}</div>
                        <div className="text-[11px] text-slate-500">{inventory.antivirus.name || 'Windows Defender'}</div>
                      </div>
                    </div>
                  )}
                  {inventory.firewall && (
                    <div className="flex items-center gap-2 p-2.5 rounded-lg bg-white/[0.02] border border-white/[0.05]">
                      <span className={inventory.firewall.domainEnabled || inventory.firewall.publicEnabled ? 'text-emerald-400' : 'text-red-400'}>
                        {inventory.firewall.domainEnabled || inventory.firewall.publicEnabled ? '✓' : '✕'}
                      </span>
                      <div>
                        <div className="text-xs text-slate-300">{isAr ? 'جدار الحماية' : 'Firewall'}</div>
                        <div className="text-[11px] text-slate-500">
                          {[
                            inventory.firewall.domainEnabled  && 'Domain',
                            inventory.firewall.privateEnabled && 'Private',
                            inventory.firewall.publicEnabled  && 'Public',
                          ].filter(Boolean).join(' · ') || (isAr ? 'معطّل' : 'Disabled')}
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              </div>
            </>
          )}
        </div>
      )}

      {/* ── 5. Processes ────────────────────────────────────────────────────── */}
      {subTab === 'processes' && (
        <div className="max-w-4xl mx-auto w-full px-4 py-6 space-y-4" dir={isAr ? 'rtl' : 'ltr'}>
          {procLoading && (
            <div className="space-y-2">
              {[1,2,3,4].map(i => <div key={i} className="h-10 rounded-lg bg-white/[0.03] border border-white/[0.05] animate-pulse" />)}
            </div>
          )}
          {!procLoading && !processes && procAlerts.length === 0 && (
            <div className="flex flex-col items-center justify-center h-64 text-center">
              <div className="text-4xl mb-3">⚙️</div>
              <p className="text-slate-400 text-sm">{isAr ? 'لا توجد بيانات العمليات بعد' : 'No process data yet'}</p>
            </div>
          )}
          {!procLoading && procAlerts.length > 0 && (
            <div className="rounded-2xl border border-red-500/20 bg-red-500/5 p-5">
              <h2 className="text-sm font-semibold text-red-400 mb-3">
                ⚠ {isAr ? 'عمليات مشبوهة' : 'Suspicious Processes'} ({procAlerts.length})
              </h2>
              <div className="space-y-2">
                {procAlerts.map((a, i) => (
                  <div key={i} className="flex items-start gap-3 p-2.5 rounded-lg bg-red-500/10 border border-red-500/20">
                    <span className="text-red-400 mt-0.5 shrink-0">⚡</span>
                    <div className="min-w-0">
                      <div className="text-sm text-slate-200 font-mono">{a.name}</div>
                      <div className="text-xs text-red-400/70">{a.reason}</div>
                      {a.pid && <div className="text-[11px] text-slate-500">PID {a.pid}</div>}
                    </div>
                    <div className="text-[11px] text-slate-500 shrink-0">
                      {a.detectedAt ? new Date(a.detectedAt).toLocaleTimeString() : ''}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
          {!procLoading && processes && (
            <div className="rounded-2xl border border-white/[0.08] bg-[#0d1628] p-5">
              <div className="flex items-center justify-between mb-3">
                <h2 className="text-sm font-semibold text-slate-300">
                  {isAr ? 'العمليات الجارية' : 'Running Processes'} ({processes.total || 0})
                </h2>
                {processes.collectedAt && (
                  <span className="text-[11px] text-slate-500">
                    {new Date(processes.collectedAt).toLocaleTimeString()}
                  </span>
                )}
              </div>
              <div className="max-h-72 overflow-y-auto">
                <table className="w-full text-xs">
                  <thead>
                    <tr className="text-slate-500 uppercase tracking-wider border-b border-white/[0.06]">
                      <th className="text-start py-1.5 pe-3">PID</th>
                      <th className="text-start py-1.5 pe-3">{isAr ? 'الاسم' : 'Name'}</th>
                      <th className="text-start py-1.5 pe-3">CPU%</th>
                      <th className="text-start py-1.5">RAM MB</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(processes.processes || []).slice(0, 100).map((p, i) => (
                      <tr key={i} className="border-b border-white/[0.03] hover:bg-white/[0.02]">
                        <td className="py-1 pe-3 font-mono text-slate-500">{p.pid}</td>
                        <td className="py-1 pe-3 text-slate-300 truncate max-w-xs">{p.name}</td>
                        <td className="py-1 pe-3 font-mono text-slate-400">{(p.cpuPercent || 0).toFixed(1)}</td>
                        <td className="py-1 font-mono text-slate-400">{p.memMB ? p.memMB.toFixed(0) : '-'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}

      {/* ── 6. Logins ───────────────────────────────────────────────────────── */}
      {subTab === 'logins' && (
        <div className="max-w-4xl mx-auto w-full px-4 py-6 space-y-4" dir={isAr ? 'rtl' : 'ltr'}>
          {loginLoading && (
            <div className="space-y-2">
              {[1,2,3,4,5].map(i => <div key={i} className="h-12 rounded-lg bg-white/[0.03] border border-white/[0.05] animate-pulse" />)}
            </div>
          )}
          {!loginLoading && loginEvents.length === 0 && (
            <div className="flex flex-col items-center justify-center h-64 text-center">
              <div className="text-4xl mb-3">&#x1F510;</div>
              <p className="text-slate-400 text-sm">{isAr ? 'لا توجد بيانات تسجيل دخول بعد' : 'No login data yet'}</p>
            </div>
          )}
          {!loginLoading && loginSnap && (
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              {[
                { label: isAr ? 'إجمالي الدخول' : 'Total Logins', value: loginSnap.totalLogins ?? 0,  color: 'text-slate-300' },
                { label: isAr ? 'ناجحة' : 'Successful',            value: loginSnap.successCount ?? 0, color: 'text-emerald-400' },
                { label: isAr ? 'فاشلة' : 'Failed',                value: loginSnap.failCount ?? 0,    color: loginSnap.failCount > 5 ? 'text-red-400' : 'text-slate-300' },
                { label: isAr ? 'مستخدمون فريدون' : 'Unique Users', value: loginSnap.uniqueUsers ?? 0, color: 'text-cyan-400' },
              ].map(({ label, value, color }) => (
                <div key={label} className="bg-white/[0.02] rounded-xl border border-white/[0.06] p-3 text-center">
                  <div className={`text-2xl font-bold tabular-nums ${color}`}>{value}</div>
                  <div className="text-[11px] text-slate-500 mt-0.5">{label}</div>
                </div>
              ))}
            </div>
          )}
          {!loginLoading && loginEvents.length > 0 && (
            <div className="rounded-2xl border border-white/[0.08] bg-[#0d1628] p-5">
              <h2 className="text-sm font-semibold text-slate-300 mb-3">
                {isAr ? 'أحداث تسجيل الدخول' : 'Login Events'}
              </h2>
              <div className="space-y-1.5 max-h-80 overflow-y-auto">
                {loginEvents.map((ev, i) => {
                  const isSuccess = ev.eventType === 'success' || ev.eventId === 4624;
                  return (
                    <div key={i}
                      className={`flex items-center gap-3 p-2 rounded-lg border ${
                        isSuccess
                          ? 'bg-emerald-500/5 border-emerald-500/10'
                          : 'bg-red-500/5 border-red-500/10'
                      }`}>
                      <span className={`text-sm shrink-0 ${isSuccess ? 'text-emerald-400' : 'text-red-400'}`}>
                        {isSuccess ? '✓' : '✕'}
                      </span>
                      <div className="flex-1 min-w-0 text-xs">
                        <span className="text-slate-300 font-medium">{ev.username || ev.user || 'Unknown'}</span>
                        {ev.logonType && <span className="text-slate-500 ms-2">{ev.logonType}</span>}
                        {ev.sourceIP  && <span className="text-slate-600 ms-2 font-mono">{ev.sourceIP}</span>}
                      </div>
                      <span className="text-[10px] text-slate-500 shrink-0">
                        {ev.eventTime ? new Date(ev.eventTime).toLocaleString(
                          isAr ? 'ar-KW' : 'en-GB',
                          { dateStyle: 'short', timeStyle: 'short' }
                        ) : '-'}
                      </span>
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      )}

      {/* ── 7. Settings ─────────────────────────────────────────────────────── */}
      {subTab === 'settings' && (
        <div className="max-w-4xl mx-auto w-full px-4 py-6 space-y-6">

          {/* Agent credentials card */}
          <div className="rounded-2xl border border-white/[0.08] bg-[#0d1628] p-5">
            <h2 className="text-base font-semibold text-slate-200 mb-1">{t.setupTitle}</h2>
            <p className="text-sm text-slate-500 mb-4">{t.setupDesc}</p>

            {!agent && !newlyCreated && (
              <div className="space-y-3">
                <button
                  onClick={handleGenerate}
                  disabled={genLoading}
                  className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-black font-semibold text-sm transition-all disabled:opacity-50"
                >
                  {genLoading
                    ? <><span className="w-4 h-4 rounded-full border-2 border-black border-t-transparent animate-spin" />{t.generating}</>
                    : <>{'⚡'} {t.generateKey}</>}
                </button>
                {genError && (
                  <div className="flex items-start gap-2 px-3 py-2.5 rounded-lg bg-red-500/10 border border-red-500/20 text-red-400 text-sm">
                    <span className="shrink-0 mt-0.5">{'⚠'}</span><span>{genError}</span>
                  </div>
                )}
              </div>
            )}

            {(agent || newlyCreated) && (
              <div className="space-y-3">
                <div>
                  <label className="block text-[11px] text-slate-500 uppercase tracking-wider mb-1">{t.agentId}</label>
                  <div className="font-mono text-sm text-slate-300 bg-[#070d1a] border border-white/[0.06] rounded-lg px-3 py-2 select-all">
                    {currentAgentId}
                  </div>
                </div>

                <div>
                  <label className="block text-[11px] text-slate-500 uppercase tracking-wider mb-1">
                    {t.token} <span className="text-yellow-500/70 normal-case">{'⚠'} {t.tokenNote}</span>
                  </label>
                  <div className="flex items-center gap-2">
                    <div
                      className="flex-1 font-mono text-sm text-slate-300 bg-[#070d1a] border border-white/[0.06] rounded-lg px-3 py-2 cursor-pointer select-all overflow-hidden"
                      style={{ letterSpacing: tokenVisible ? 'normal' : '0.15em' }}
                    >
                      {tokenVisible
                        ? currentToken
                        : (currentToken
                            ? currentToken.slice(0, 8) + '••••••••••••••••••••••••••' + currentToken.slice(-4)
                            : '—')}
                    </div>
                    <button onClick={() => setTokenVisible(v => !v)}
                      className="p-2 rounded-lg border border-white/[0.08] text-slate-400 hover:text-slate-200 hover:bg-white/[0.04] transition-colors text-xs">
                      {tokenVisible ? '\U0001F648' : '\U0001F441'}
                    </button>
                    <button onClick={handleCopy}
                      className="px-3 py-2 rounded-lg border border-white/[0.08] text-slate-400 hover:text-slate-200 hover:bg-white/[0.04] transition-colors text-xs whitespace-nowrap">
                      {copied ? ('✓ ' + t.copied) : t.copyToken}
                    </button>
                  </div>
                </div>

                <div className="flex flex-wrap gap-2 pt-1">
                  <button onClick={handleDownload}
                    className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-black font-semibold text-sm transition-all">
                    {'⬇'} {t.downloadBtn}
                  </button>
                  <button onClick={handleGenerate} disabled={genLoading}
                    className="inline-flex items-center gap-2 px-4 py-2 rounded-xl border border-red-500/30 text-red-400 text-sm hover:bg-red-500/10 transition-all disabled:opacity-50">
                    {genLoading
                      ? <><span className="w-3.5 h-3.5 rounded-full border-2 border-red-400 border-t-transparent animate-spin" />{t.generating}</>
                      : <>{'\U0001F504'} {t.revokeBtn}</>}
                  </button>
                </div>
                {genError && (
                  <div className="flex items-start gap-2 px-3 py-2.5 rounded-lg bg-red-500/10 border border-red-500/20 text-red-400 text-sm">
                    <span className="shrink-0 mt-0.5">{'⚠'}</span><span>{genError}</span>
                  </div>
                )}

                <div className="pt-4 border-t border-white/[0.06]">
                  <h3 className="text-sm font-semibold text-slate-300 mb-2">{t.installTitle}</h3>
                  <InstallSteps isAr={isAr} />
                </div>
              </div>
            )}

            {/* Agent heartbeat status */}
            {agent && (
              <div className="mt-5 pt-5 border-t border-white/[0.06]">
                <h3 className="text-sm font-semibold text-slate-300 mb-3">
                  {isAr ? 'حالة العميل' : 'Agent Status'}
                </h3>
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
                  <div>
                    <div className="text-[11px] text-slate-500 uppercase tracking-wider mb-1.5">
                      {isAr ? 'الحالة' : 'Status'}
                    </div>
                    <div className="flex items-center gap-2">
                      <span className="relative flex h-2.5 w-2.5">
                        {status === 'online' && (
                          <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-green-400 opacity-75" />
                        )}
                        <span className={
                          'relative inline-flex rounded-full h-2.5 w-2.5 ' +
                          (status === 'online' ? 'bg-green-500' : status === 'offline' ? 'bg-red-500' : 'bg-yellow-500')
                        } />
                      </span>
                      <span className={
                        'text-sm font-semibold ' +
                        (status === 'online' ? 'text-green-400' : status === 'offline' ? 'text-red-400' : 'text-yellow-400')
                      }>
                        {status === 'online' ? t.online : status === 'offline' ? t.offline : t.pending}
                      </span>
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] text-slate-500 uppercase tracking-wider mb-1.5">{t.lastSeen}</div>
                    <div className="text-sm text-slate-300">{lastSeen}</div>
                  </div>
                  <div>
                    <div className="text-[11px] text-slate-500 uppercase tracking-wider mb-1.5">{t.totalScans}</div>
                    <div className="text-sm text-slate-300 font-mono">{agent.totalScans ?? 0}</div>
                  </div>
                  <div>
                    <div className="text-[11px] text-slate-500 uppercase tracking-wider mb-1.5">
                      {isAr ? 'الشبكة' : 'Subnet'}
                    </div>
                    <div className="text-sm font-mono text-slate-300">{agent.subnet || '—'}</div>
                  </div>
                </div>

                {agent.heartbeat && (
                  <div className="mt-4 pt-4 border-t border-white/[0.06] grid grid-cols-2 sm:grid-cols-4 gap-4">
                    <div>
                      <div className="text-[11px] text-slate-500 uppercase tracking-wider mb-1.5">
                        {isAr ? 'المعالج' : 'CPU'}
                      </div>
                      <div className="flex items-center gap-1.5">
                        <div className="flex-1 h-1.5 rounded-full bg-white/[0.06] overflow-hidden">
                          <div className="h-full rounded-full transition-all"
                            style={{
                              width: `${Math.min(agent.heartbeat.cpu || 0, 100)}%`,
                              background: agent.heartbeat.cpu > 80 ? '#f87171' : agent.heartbeat.cpu > 50 ? '#fb923c' : '#22d3ee',
                            }} />
                        </div>
                        <span className="text-sm font-mono text-slate-300 w-12 text-right">
                          {(agent.heartbeat.cpu || 0).toFixed(1)}%
                        </span>
                      </div>
                    </div>
                    <div>
                      <div className="text-[11px] text-slate-500 uppercase tracking-wider mb-1.5">
                        {isAr ? 'الذاكرة' : 'RAM'}
                      </div>
                      <div className="flex items-center gap-1.5">
                        <div className="flex-1 h-1.5 rounded-full bg-white/[0.06] overflow-hidden">
                          <div className="h-full rounded-full transition-all"
                            style={{
                              width: `${Math.min(agent.heartbeat.ram || 0, 100)}%`,
                              background: agent.heartbeat.ram > 85 ? '#f87171' : agent.heartbeat.ram > 60 ? '#fb923c' : '#a78bfa',
                            }} />
                        </div>
                        <span className="text-sm font-mono text-slate-300 w-12 text-right">
                          {(agent.heartbeat.ram || 0).toFixed(1)}%
                        </span>
                      </div>
                    </div>
                    {agent.heartbeat.hostname && (
                      <div>
                        <div className="text-[11px] text-slate-500 uppercase tracking-wider mb-1.5">
                          {isAr ? 'اسم الجهاز' : 'Hostname'}
                        </div>
                        <div className="text-sm font-mono text-slate-300 truncate">{agent.heartbeat.hostname}</div>
                      </div>
                    )}
                    {agent.heartbeat.agentVersion && (
                      <div>
                        <div className="text-[11px] text-slate-500 uppercase tracking-wider mb-1.5">
                          {isAr ? 'الإصدار' : 'Agent Ver.'}
                        </div>
                        <div className="text-sm font-mono text-slate-300">
                          v{agent.heartbeat.agentVersion}
                          {agent.heartbeat.os && (
                            <span className="text-slate-500 text-[11px] ms-1">({agent.heartbeat.os})</span>
                          )}
                        </div>
                      </div>
                    )}
                  </div>
                )}

                {status === 'pending' && (
                  <div className="mt-4 p-3 rounded-xl bg-yellow-500/5 border border-yellow-500/20 text-sm text-yellow-400/80">
                    {isAr
                      ? '⏳ العميل مُسجَّل — شغّل السكريبت على جهاز داخل شبكتك لتظهر النتائج هنا.'
                      : '⏳ Agent registered — run the script on a machine inside your network to see results here.'}
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Scan settings card */}
          {agent && (
            <div className="rounded-2xl border border-white/[0.08] bg-[#0d1628] p-5">
              <h2 className="text-base font-semibold text-slate-200 mb-4">{t.settingsTitle}</h2>
              <div className="space-y-4">
                <div>
                  <label className="block text-[11px] text-slate-500 uppercase tracking-wider mb-1.5">
                    {t.subnetLabel}
                  </label>
                  <input
                    type="text"
                    value={subnet}
                    onChange={e => setSubnet(e.target.value)}
                    placeholder="192.168.1.0/24"
                    className="w-full bg-[#070d1a] border border-white/[0.08] rounded-lg px-3 py-2 text-sm text-slate-200 font-mono focus:outline-none focus:border-cyan-500/50"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-500 uppercase tracking-wider mb-1.5">
                    {t.intervalLabel}
                  </label>
                  <select
                    value={interval_}
                    onChange={e => setInterval_(Number(e.target.value))}
                    className="w-full bg-[#070d1a] border border-white/[0.08] rounded-lg px-3 py-2 text-sm text-slate-200 focus:outline-none focus:border-cyan-500/50"
                  >
                    {Object.entries(t.intervals).map(([val, label]) => (
                      <option key={val} value={val}>{label}</option>
                    ))}
                  </select>
                </div>
                <button
                  onClick={handleSaveSettings}
                  disabled={savingSettings}
                  className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-black font-semibold text-sm transition-all disabled:opacity-50"
                >
                  {savingSettings ? '...' : settingsSaved ? ('✓ ' + t.saved) : t.saveSettings}
                </button>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
