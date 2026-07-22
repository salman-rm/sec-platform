/**
 * SEC Platform — Threat Hunting Module
 * Layer 1: IOC Lookup · Pivoting · Correlation · History
 *
 * Designed for SOC analyst daily workflow.
 */

import { useState, useEffect, useCallback } from 'react';
import {
  detectIOCType, isHashType,
  getIOCHistory, addIOCEntry, removeIOCEntry, clearIOCHistory,
} from '../lib/iocStore';
import { getMitreMappings, TACTIC_COLORS, TACTIC_DESC } from '../lib/mitreMap';

// ── Constants ─────────────────────────────────────────────────────────────────

const TYPE_META = {
  ip:     { label: 'IPv4',   color: 'text-blue-400',   bg: 'bg-blue-500/10 border-blue-500/20'     },
  domain: { label: 'Domain', color: 'text-green-400',  bg: 'bg-green-500/10 border-green-500/20'   },
  sha256: { label: 'SHA256', color: 'text-purple-400', bg: 'bg-purple-500/10 border-purple-500/20' },
  sha1:   { label: 'SHA1',   color: 'text-purple-400', bg: 'bg-purple-500/10 border-purple-500/20' },
  md5:    { label: 'MD5',    color: 'text-purple-400', bg: 'bg-purple-500/10 border-purple-500/20' },
};

const VERDICT_META = {
  malicious:  { en: 'MALICIOUS',  ar: 'خطير',      color: 'text-red-400',    bg: 'bg-red-500/10 border-red-500/30',       dot: 'bg-red-500',    bar: 'bg-red-500'    },
  suspicious: { en: 'SUSPICIOUS', ar: 'مشبوه',     color: 'text-orange-400', bg: 'bg-orange-500/10 border-orange-500/30', dot: 'bg-orange-500', bar: 'bg-orange-500' },
  clean:      { en: 'CLEAN',      ar: 'نظيف',      color: 'text-green-400',  bg: 'bg-green-500/10 border-green-500/30',   dot: 'bg-green-500',  bar: 'bg-green-500'  },
  unknown:    { en: 'UNKNOWN',    ar: 'غير معروف', color: 'text-slate-400',  bg: 'bg-slate-500/10 border-slate-500/30',   dot: 'bg-slate-500',  bar: 'bg-slate-500'  },
};

const TLP_STYLE = {
  white: 'text-white   bg-white/10',
  green: 'text-green-400 bg-green-500/10',
  amber: 'text-yellow-400 bg-yellow-500/10',
  red:   'text-red-400  bg-red-500/10',
};

const EXAMPLE_IOCS = [
  { value: '8.8.8.8',                                   hint: 'Google DNS' },
  { value: 'malware.wicar.org',                          hint: 'Test malware domain' },
  { value: '44d88612fea8a8f36de82e1278abb02f',           hint: 'EICAR MD5' },
];

// ── Correlation Graph ─────────────────────────────────────────────────────────

function CorrelationGraph({ center, centerType, nodes, isAr, onNodeClick }) {
  if (!nodes || nodes.length === 0) return null;

  const W = 560, H = 300;
  const CX = W / 2, CY = H / 2;
  const RING_R     = 110;
  const CENTER_R   = 30;
  const NODE_R     = 20;
  const MAX_NODES  = 10;

  const visible = nodes.slice(0, MAX_NODES);
  const angleStep = (2 * Math.PI) / visible.length;

  const nodeColor = (n) => {
    if (n.verdict === 'malicious')  return '#ef4444';
    if (n.verdict === 'suspicious') return '#f97316';
    return '#64748b';
  };

  const nodeFill = (n) => {
    if (n.verdict === 'malicious')  return 'rgba(239,68,68,0.12)';
    if (n.verdict === 'suspicious') return 'rgba(249,115,22,0.12)';
    return 'rgba(100,116,139,0.08)';
  };

  const typeIcon = (v) => {
    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(v)) return 'IP';
    if (/^[0-9a-fA-F]{32,64}$/.test(v))    return '#';
    return 'DOM';
  };

  return (
    <svg viewBox={`0 0 ${W} ${H}`} className="w-full max-h-64 select-none">
      {/* Orbit ring */}
      <circle cx={CX} cy={CY} r={RING_R + 18} fill="none" stroke="#ffffff06" strokeWidth="1" strokeDasharray="3 9" />
      <circle cx={CX} cy={CY} r={RING_R - 18} fill="none" stroke="#ffffff04" strokeWidth="1" strokeDasharray="2 12" />

      {/* Connection lines */}
      {visible.map((n, i) => {
        const angle = i * angleStep - Math.PI / 2;
        const x = CX + RING_R * Math.cos(angle);
        const y = CY + RING_R * Math.sin(angle);
        return (
          <line key={`l${i}`}
            x1={CX} y1={CY} x2={x} y2={y}
            stroke={nodeColor(n)} strokeWidth="1" strokeOpacity="0.25"
            strokeDasharray="4 4"
          />
        );
      })}

      {/* Satellite nodes */}
      {visible.map((n, i) => {
        const angle = i * angleStep - Math.PI / 2;
        const x = CX + RING_R * Math.cos(angle);
        const y = CY + RING_R * Math.sin(angle);
        const canPivot = !!detectIOCType(n.value);
        return (
          <g key={`n${i}`}
            style={{ cursor: canPivot ? 'pointer' : 'default' }}
            onClick={() => canPivot && onNodeClick(n.value)}>
            <circle cx={x} cy={y} r={NODE_R} fill={nodeFill(n)} stroke={nodeColor(n)} strokeWidth="1.5" />
            <text x={x} y={y - 4} textAnchor="middle" fontSize="7.5" fontWeight="700" fill={nodeColor(n)}>
              {typeIcon(n.value)}
            </text>
            <text x={x} y={y + 7} textAnchor="middle" fontSize="6" fill="#94a3b8">
              {n.label || (n.value.length > 14 ? n.value.slice(0, 12) + '…' : n.value)}
            </text>
            {canPivot && (
              <circle cx={x} cy={y} r={NODE_R} fill="transparent">
                <title>{n.value}</title>
              </circle>
            )}
          </g>
        );
      })}

      {/* Center node */}
      <circle cx={CX} cy={CY} r={CENTER_R} fill="rgba(34,211,238,0.08)" stroke="#22d3ee" strokeWidth="2" />
      <circle cx={CX} cy={CY} r={CENTER_R + 6} fill="none" stroke="#22d3ee" strokeWidth="0.5" strokeOpacity="0.3" />
      <text x={CX} y={CY - 6} textAnchor="middle" fontSize="9" fontWeight="800" fill="#22d3ee">
        {TYPE_META[centerType]?.label || 'IOC'}
      </text>
      <text x={CX} y={CY + 7} textAnchor="middle" fontSize="6.5" fill="#94a3b8">
        {center.length > 14 ? center.slice(0, 12) + '…' : center}
      </text>

      {/* Legend */}
      {[
        { color: '#ef4444', label: isAr ? 'خطير' : 'Malicious' },
        { color: '#f97316', label: isAr ? 'مشبوه' : 'Suspicious' },
        { color: '#64748b', label: isAr ? 'غير محدد' : 'Unknown' },
      ].map((l, i) => (
        <g key={`leg${i}`}>
          <circle cx={16} cy={14 + i * 14} r={4} fill={l.color} fillOpacity="0.7" />
          <text x={25} y={18 + i * 14} fontSize="8" fill="#64748b">{l.label}</text>
        </g>
      ))}

      {nodes.length > MAX_NODES && (
        <text x={W - 8} y={H - 8} fontSize="8" fill="#475569" textAnchor="end">
          +{nodes.length - MAX_NODES} {isAr ? 'أكثر' : 'more'}
        </text>
      )}
    </svg>
  );
}

// ── IOC History Panel ─────────────────────────────────────────────────────────

function HistoryPanel({ history, isAr, onSelect, onRemove, onClear, searchQuery, onSearchChange }) {
  const filtered = searchQuery
    ? history.filter(h => h.ioc.toLowerCase().includes(searchQuery.toLowerCase()) || (h.tags || []).some(t => t.toLowerCase().includes(searchQuery.toLowerCase())))
    : history;

  if (history.length === 0) return (
    <div className="text-center py-10 text-slate-600 text-sm">
      <div className="text-3xl mb-2">🔍</div>
      {isAr ? 'لا سجل بعد — ابدأ بفحص IOC' : 'No history yet — search an IOC to start'}
    </div>
  );

  return (
    <div>
      <div className="flex items-center justify-between mb-3">
        <input
          value={searchQuery}
          onChange={e => onSearchChange(e.target.value)}
          placeholder={isAr ? 'بحث في السجل…' : 'Filter history…'}
          className="flex-1 bg-white/[0.04] border border-white/10 rounded-lg px-3 py-1.5 text-xs text-white placeholder-slate-600 outline-none focus:border-cyan-500/50 transition-all"
        />
        <button onClick={onClear} className="text-xs text-slate-600 hover:text-red-400 transition-colors ml-3">
          {isAr ? 'مسح الكل' : 'Clear'}
        </button>
      </div>
      <div className="space-y-1 max-h-[500px] overflow-y-auto">
        {filtered.map(entry => {
          const tm = TYPE_META[entry.type] || TYPE_META.domain;
          const vm = VERDICT_META[entry.verdict || 'unknown'] || VERDICT_META.unknown;
          return (
            <div key={entry.ioc}
              className="flex items-center gap-2 px-3 py-2.5 rounded-xl border border-white/5 bg-white/[0.02] hover:bg-white/[0.04] group cursor-pointer transition-all"
              onClick={() => onSelect(entry.ioc)}>
              <span className={`text-[9px] px-1.5 py-0.5 rounded border font-mono font-bold shrink-0 ${tm.bg} ${tm.color}`}>
                {tm.label}
              </span>
              <span className="font-mono text-xs text-slate-300 truncate flex-1">{entry.ioc}</span>
              <span className={`text-[9px] font-bold shrink-0 ${vm.color}`}>
                {isAr ? vm.ar : vm.en}
              </span>
              <span className="text-[9px] text-slate-600 shrink-0 hidden sm:block">
                {new Date(entry.timestamp).toLocaleDateString()}
              </span>
              <button
                onClick={e => { e.stopPropagation(); onRemove(entry.ioc); }}
                className="text-slate-700 hover:text-red-400 text-sm shrink-0 opacity-0 group-hover:opacity-100 transition-all leading-none">
                ×
              </button>
            </div>
          );
        })}
      </div>
    </div>
  );
}

// ── Pulse Card ────────────────────────────────────────────────────────────────

function PulseCard({ pulse, isAr }) {
  const [open, setOpen] = useState(false);
  const tlpStyle = TLP_STYLE[pulse.tlp?.toLowerCase()] || 'text-slate-400 bg-white/5';

  return (
    <div className={`rounded-xl border ${open ? 'border-white/10 bg-white/[0.03]' : 'border-white/5 bg-white/[0.02]'} overflow-hidden transition-all`}>
      <button
        onClick={() => setOpen(o => !o)}
        className="w-full flex items-start gap-3 p-3 text-left hover:bg-white/[0.02] transition-all">
        <div className="flex-1 min-w-0">
          <div className="text-sm font-medium text-slate-200 leading-snug truncate">{pulse.name}</div>
          <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 mt-1 text-[10px] text-slate-500">
            {pulse.author && <span>{isAr ? 'الكاتب: ' : 'By '}<span className="text-slate-400">{pulse.author}</span></span>}
            {pulse.modified && <span>{pulse.modified}</span>}
            {pulse.adversary && <span className="text-orange-400/80">⚡ {pulse.adversary}</span>}
          </div>
        </div>
        <div className="flex items-center gap-1.5 shrink-0">
          {pulse.tlp && (
            <span className={`text-[9px] px-1.5 py-0.5 rounded font-bold ${tlpStyle}`}>
              TLP:{pulse.tlp.toUpperCase()}
            </span>
          )}
          <span className={`text-slate-500 text-xs transition-transform ${open ? 'rotate-180' : ''}`}>▾</span>
        </div>
      </button>

      {open && (
        <div className="px-3 pb-3 border-t border-white/5 pt-3 space-y-2">
          {pulse.description && (
            <p className="text-xs text-slate-400 leading-relaxed">{pulse.description}</p>
          )}
          {pulse.malwareFamilies?.length > 0 && (
            <div className="flex flex-wrap gap-1">
              {pulse.malwareFamilies.map((f, i) => (
                <span key={i} className="text-[10px] bg-red-500/10 border border-red-500/20 text-red-400 px-2 py-0.5 rounded-full">{f}</span>
              ))}
            </div>
          )}
          {pulse.tags?.length > 0 && (
            <div className="flex flex-wrap gap-1">
              {pulse.tags.map((t, i) => (
                <span key={i} className="text-[9px] bg-white/5 border border-white/10 text-slate-500 px-1.5 py-0.5 rounded">{t}</span>
              ))}
            </div>
          )}
          {pulse.targetedCountries?.length > 0 && (
            <div className="text-[10px] text-slate-500">
              {isAr ? 'دول مستهدفة: ' : 'Targeted: '}
              <span className="text-slate-400">{pulse.targetedCountries.slice(0, 5).join(', ')}</span>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

// ── Main Component ────────────────────────────────────────────────────────────

export default function ThreatHunting({ lang, isAr, uid, onAutoIncident }) {
  const [input,        setInput]        = useState('');
  const [inputType,    setInputType]    = useState(null);
  const [loading,      setLoading]      = useState(false);
  const [result,       setResult]       = useState(null);
  const [error,        setError]        = useState('');
  const [activeTab,    setActiveTab]    = useState('overview');
  const [history,      setHistory]      = useState([]);
  const [histSearch,   setHistSearch]   = useState('');
  const [showHistory,  setShowHistory]  = useState(true);

  // Live IOC Feed state
  const [showFeed,     setShowFeed]     = useState(false);
  const [feedData,     setFeedData]     = useState(null);
  const [feedLoading,  setFeedLoading]  = useState(false);
  const [feedFilter,   setFeedFilter]   = useState('all'); // all | ip | domain | hash | url

  const T = {
    en: {
      title: 'Threat Hunting',
      sub: 'IOC lookup · Pivoting · Correlation · SOC Layer 1',
      placeholder: 'Enter IOC: IP, domain, MD5, SHA1, SHA256…',
      analyze: 'Analyze', analyzing: 'Analyzing…',
      tabs: { overview: 'Overview', pivot: 'Pivot', intel: 'Intelligence', attack: 'ATT&CK', history: 'History' },
      threatScore: 'Threat Score',
      sources: 'Sources', otx: 'AlienVault OTX', shodan: 'Shodan', abuse: 'AbuseIPDB',
      pulses: 'Pulses', malware: 'Malware', ports: 'Open Ports', cves: 'CVEs',
      abuseConf: 'Abuse Confidence', reports: 'Reports',
      tags: 'Tags',
      relatedDomains: 'Related Domains / Hostnames',
      currentIPs: 'Current DNS Resolution',
      historicalIPs: 'Historical IPs (Passive DNS)',
      subdomains: 'Related Subdomains',
      malwareFamilies: 'Malware Families',
      avResults: 'Antivirus Detections',
      pivotNote: 'Click any row to pivot →',
      correlationTitle: 'Relationship Graph',
      pivotHint: 'Click a node to investigate',
      pulseDetails: 'OTX Intelligence Pulses',
      fileInfo: 'File Information',
      keyDetails: 'Key Details',
      noData: 'No data available for this IOC in the configured sources.',
      noAbuseKey: 'No AbuseIPDB key — add ABUSEIPDB_API_KEY to .env.local',
      liveFeed: 'Live Feed', feedSub: 'Real-time malicious IOCs from OTX & AbuseIPDB',
      feedRefresh: 'Refresh', feedLoading: 'Fetching live IOCs…',
      feedCols: { ioc: 'Indicator', type: 'Type', source: 'Source', sev: 'Severity', seen: 'Last Seen' },
      feedHunt: 'Hunt →', feedPulses: 'Recent Threat Pulses',
      noPivotData: 'No pivot relationships found for this IOC.',
      colDomain: 'Domain / Hostname', colFirst: 'First Seen', colLast: 'Last Seen', colSrc: 'Source',
      colIP: 'IP Address',
      engine: 'AV Engine', detection: 'Detection',
      hunt: '↗ Pivot',
      iocHistory: 'IOC History',
      historyEmpty: 'No history',
      examples: 'Quick examples:',
      detectedBy: 'detected by',
    },
    ar: {
      title: 'صيد التهديدات',
      sub: 'بحث IOC · تحقيق متشعب · ربط التهديدات · طبقة SOC الأولى',
      placeholder: 'أدخل IOC: IP، دومين، MD5، SHA1، SHA256…',
      analyze: 'تحليل', analyzing: 'يحلل…',
      tabs: { overview: 'نظرة عامة', pivot: 'تحقيق متشعب', intel: 'استخبارات', attack: 'ATT&CK', history: 'السجل' },
      threatScore: 'درجة التهديد',
      sources: 'المصادر', otx: 'AlienVault OTX', shodan: 'Shodan', abuse: 'AbuseIPDB',
      pulses: 'نبضات', malware: 'برمجيات خبيثة', ports: 'منافذ مفتوحة', cves: 'CVEs',
      abuseConf: 'مستوى الإساءة', reports: 'تقارير',
      tags: 'وسوم',
      relatedDomains: 'الدومينات والأسماء المرتبطة',
      currentIPs: 'DNS الحالي',
      historicalIPs: 'IPs التاريخية (Passive DNS)',
      subdomains: 'الدومينات الفرعية المرتبطة',
      malwareFamilies: 'عائلات البرمجيات الخبيثة',
      avResults: 'اكتشافات مضادات الفيروسات',
      pivotNote: 'اضغط أي صف للتحقيق ←',
      correlationTitle: 'مخطط العلاقات',
      pivotHint: 'اضغط نقطة للتحقيق',
      pulseDetails: 'نبضات استخبارات OTX',
      fileInfo: 'معلومات الملف',
      keyDetails: 'تفاصيل رئيسية',
      noData: 'لا بيانات متاحة لهذا الـ IOC.',
      noAbuseKey: 'لا مفتاح AbuseIPDB — أضف ABUSEIPDB_API_KEY في .env.local',
      liveFeed: 'التغذية الحية', feedSub: 'IOCs خبيثة في الوقت الحقيقي من OTX وAbuseIPDB',
      feedRefresh: 'تحديث', feedLoading: 'جلب IOCs…',
      feedCols: { ioc: 'المؤشر', type: 'النوع', source: 'المصدر', sev: 'الخطورة', seen: 'آخر رؤية' },
      feedHunt: 'بحث ←', feedPulses: 'نبضات التهديدات الأخيرة',
      noPivotData: 'لا علاقات متشعبة لهذا الـ IOC.',
      colDomain: 'دومين / اسم مضيف', colFirst: 'أول ظهور', colLast: 'آخر ظهور', colSrc: 'المصدر',
      colIP: 'عنوان IP',
      engine: 'محرك مكافح الفيروسات', detection: 'الاكتشاف',
      hunt: '← بحث',
      iocHistory: 'سجل IOC',
      historyEmpty: 'لا سجل',
      examples: 'أمثلة سريعة:',
      detectedBy: 'اكتُشف بواسطة',
    },
  }[lang];

  // Load history from Firestore
  useEffect(() => {
    if (uid) getIOCHistory(uid).then(setHistory).catch(() => {});
  }, [uid]);

  const handleInputChange = (val) => {
    setInput(val);
    setInputType(detectIOCType(val.trim()));
  };

  const doSearch = useCallback(async (overrideIOC) => {
    const target = (overrideIOC || input).trim();
    if (!target) return;

    if (overrideIOC && overrideIOC !== input) {
      setInput(overrideIOC);
      setInputType(detectIOCType(overrideIOC));
    }

    setLoading(true);
    setError('');
    setResult(null);
    setActiveTab('overview');
    setShowHistory(false);

    try {
      const r = await fetch(`/api/ioc?ioc=${encodeURIComponent(target)}`);
      const d = await r.json();
      if (!r.ok) throw new Error(d.error || 'Lookup failed');

      setResult(d);

      // Persist to Firestore history
      if (uid) {
        const entry = await addIOCEntry(uid, {
          ioc:        d.ioc,
          type:       d.type,
          verdict:    d.verdict,
          threatScore: d.threatScore,
          tags:       d.tags || [],
          timestamp:  d.timestamp,
        });
        setHistory(prev => [entry, ...prev.filter(h => h.ioc !== entry.ioc)]);
      }

      // Auto-create incident for malicious IOCs
      if (d.verdict === 'malicious' && onAutoIncident) {
        onAutoIncident({
          title:       `Malicious IOC: ${d.ioc}`,
          description: `IOC lookup returned MALICIOUS verdict for ${d.ioc}. Threat score: ${d.threatScore}/100.${d.malwareFamilies?.length ? ' Malware: ' + d.malwareFamilies.slice(0, 3).join(', ') : ''}`,
          severity:    d.threatScore >= 80 ? 'critical' : 'high',
          type:        d.type === 'ip' ? 'intrusion' : (d.type === 'domain' ? 'phishing' : 'malware'),
          source:      'auto_ioc',
          linkedIOCs:  [d.ioc],
          linkedAssets: [],
        });
      }
    } catch (e) {
      setError(e.message || 'Lookup failed');
    } finally {
      setLoading(false);
    }
  }, [input]);

  // ── Live IOC Feed ────────────────────────────────────────────────────────

  const loadFeed = useCallback(async (type = feedFilter) => {
    setFeedLoading(true);
    try {
      const r = await fetch(`/api/iocfeed?limit=60&type=${type}`);
      const d = await r.json();
      setFeedData(d);
    } catch (e) {
      setFeedData({ indicators: [], pulses: [], meta: { sources: [], fetchedAt: null, total: 0 } });
    } finally {
      setFeedLoading(false);
    }
  }, [feedFilter]);

  const handleShowFeed = () => {
    setShowFeed(true);
    if (!feedData) loadFeed();
  };

  const handleRemove = async (ioc) => {
    setHistory(prev => prev.filter(h => h.ioc !== ioc));
    if (uid) await removeIOCEntry(uid, ioc);
  };
  const handleClearHistory = async () => {
    setHistory([]);
    if (uid) await clearIOCHistory(uid);
  };

  // Build pivot nodes for correlation graph
  const buildPivotNodes = (r) => {
    if (!r) return [];
    if (r.type === 'ip') {
      return (r.relatedDomains || []).slice(0, 10).map(d => ({
        value:   d.hostname,
        label:   d.hostname.length > 18 ? d.hostname.slice(0, 16) + '…' : d.hostname,
        verdict: 'unknown',
      }));
    }
    if (r.type === 'domain') {
      const ips = [
        ...(r.currentIPs || []).map(ip => ({ value: ip, verdict: 'unknown' })),
        ...(r.historicalIPs || []).slice(0, 6).map(h => ({ value: h.ip, verdict: 'unknown' })),
      ];
      const seen = new Set();
      return ips.filter(n => { if (seen.has(n.value)) return false; seen.add(n.value); return true; }).slice(0, 10);
    }
    // Hash: no pivoting to valid IOCs (families are not IOCs)
    return [];
  };

  const verdict    = result ? (VERDICT_META[result.verdict] || VERDICT_META.unknown) : null;
  const pivotNodes = buildPivotNodes(result);
  const hasPivot   = pivotNodes.length > 0 || (result?.historicalIPs?.length > 0) || (result?.relatedDomains?.length > 0) || (result?.currentIPs?.length > 0) || (result?.malwareFamilies?.length > 0) || (result?.avResults?.length > 0);
  const mitre      = result ? getMitreMappings({ type: result.type, verdict: result.verdict, tags: result.tags, shodan: result.shodan, ports: result.shodan?.ports }) : null;

  // ── Render ──────────────────────────────────────────────────────────────────

  return (
    <div className="px-4 sm:px-6 py-10 max-w-4xl mx-auto">

      {/* ── Header ─────────────────────────────────────────────────────────── */}
      <div className="flex items-start justify-between gap-3 mb-6 flex-wrap">
        <div>
          <div className="flex items-center gap-2 mb-1">
            <span className="text-2xl">🎯</span>
            <h2 className="text-2xl font-bold">{T.title}</h2>
          </div>
          <p className="text-slate-400 text-xs">{T.sub}</p>
        </div>
        <button
          onClick={() => showFeed ? setShowFeed(false) : handleShowFeed()}
          className={`flex items-center gap-1.5 px-3.5 py-1.5 rounded-xl border text-xs font-medium transition-all shrink-0 ${
            showFeed
              ? 'bg-cyan-500/20 border-cyan-500/30 text-cyan-400'
              : 'border-white/10 bg-white/[0.03] text-slate-400 hover:text-white hover:border-white/20'
          }`}>
          <span className={`w-1.5 h-1.5 rounded-full ${showFeed ? 'bg-cyan-400 animate-pulse' : 'bg-slate-600'}`} />
          {T.liveFeed}
        </button>
      </div>

      {/* ── Live IOC Feed Panel ─────────────────────────────────────────────── */}
      {showFeed && (
        <div className="rounded-2xl border border-cyan-500/20 bg-cyan-500/[0.02] p-5 mb-6 animate-fade-in">
          <div className="flex items-center justify-between mb-4 flex-wrap gap-2">
            <div>
              <div className="text-sm font-semibold text-cyan-400 flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-cyan-400 animate-pulse" />
                {T.liveFeed}
              </div>
              <div className="text-[10px] text-slate-500 mt-0.5">{T.feedSub}</div>
            </div>
            <div className="flex items-center gap-2">
              {/* Type filter */}
              {['all', 'ip', 'domain', 'hash', 'url'].map(f => (
                <button key={f} onClick={() => { setFeedFilter(f); loadFeed(f); }}
                  className={`text-[9px] px-2 py-0.5 rounded-lg border transition-all ${
                    feedFilter === f
                      ? 'bg-cyan-500/20 border-cyan-500/30 text-cyan-400'
                      : 'border-white/10 text-slate-600 hover:text-slate-400'
                  }`}>
                  {f.toUpperCase()}
                </button>
              ))}
              <button onClick={() => loadFeed(feedFilter)} disabled={feedLoading}
                className="text-[9px] px-2 py-0.5 rounded-lg border border-white/10 text-slate-500 hover:text-cyan-400 hover:border-cyan-500/30 transition-all disabled:opacity-40">
                {feedLoading ? '…' : T.feedRefresh}
              </button>
            </div>
          </div>

          {feedLoading ? (
            <div className="flex items-center gap-2 py-6 text-slate-500 text-xs">
              <div className="w-4 h-4 border-2 border-cyan-500/30 border-t-cyan-500 rounded-full animate-spin" />
              {T.feedLoading}
            </div>
          ) : feedData ? (
            <div className="space-y-4">
              {/* Latest Pulses */}
              {feedData.pulses?.length > 0 && (
                <div>
                  <div className="text-[10px] text-slate-500 font-semibold uppercase tracking-widest mb-2">{T.feedPulses}</div>
                  <div className="space-y-1">
                    {feedData.pulses.slice(0, 4).map((p, i) => (
                      <div key={i} className="flex items-center gap-3 px-3 py-2 rounded-xl border border-white/5 bg-white/[0.02]">
                        <div className="flex-1 min-w-0">
                          <div className="text-xs text-slate-300 truncate">{p.name}</div>
                          <div className="flex gap-1 mt-0.5 flex-wrap">
                            {(p.tags || []).slice(0, 3).map((t, j) => (
                              <span key={j} className="text-[8px] text-slate-600 bg-white/[0.03] border border-white/5 px-1.5 py-0 rounded">{t}</span>
                            ))}
                          </div>
                        </div>
                        <div className="flex items-center gap-2 shrink-0 text-[9px] text-slate-600">
                          <span>{p.iocCount} IOCs</span>
                          <span>{p.modified}</span>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* IOC table */}
              {feedData.indicators?.length > 0 && (
                <div>
                  <div className="text-[10px] text-slate-500 font-semibold uppercase tracking-widest mb-2">
                    {isAr ? `${feedData.indicators.length} مؤشر تهديد` : `${feedData.indicators.length} Threat Indicators`}
                  </div>
                  <div className="space-y-1 max-h-64 overflow-y-auto">
                    {feedData.indicators.slice(0, 40).map((ind, i) => {
                      const sevColors = { critical: 'text-red-400', high: 'text-orange-400', medium: 'text-yellow-400' };
                      return (
                        <div key={i}
                          className="flex items-center gap-3 px-3 py-2 rounded-xl border border-white/5 bg-white/[0.02] hover:bg-white/[0.04] group transition-all">
                          <span className={`text-[9px] px-1.5 py-0.5 rounded border font-bold shrink-0 ${
                            ind.type === 'ip'     ? 'bg-blue-500/10 border-blue-500/20 text-blue-400' :
                            ind.type === 'domain' ? 'bg-green-500/10 border-green-500/20 text-green-400' :
                            ind.type === 'url'    ? 'bg-yellow-500/10 border-yellow-500/20 text-yellow-400' :
                            'bg-purple-500/10 border-purple-500/20 text-purple-400'
                          }`}>{ind.type?.toUpperCase()}</span>
                          <span className="font-mono text-xs text-slate-300 truncate flex-1">{ind.ioc}</span>
                          <span className={`text-[9px] font-bold shrink-0 ${sevColors[ind.severity] || 'text-slate-500'}`}>
                            {ind.severity?.toUpperCase()}
                          </span>
                          <span className="text-[9px] text-slate-600 hidden sm:block shrink-0">{ind.source}</span>
                          <button
                            onClick={() => { doSearch(ind.ioc); setShowFeed(false); }}
                            className="text-[9px] text-cyan-500 opacity-0 group-hover:opacity-100 transition-all border border-cyan-500/20 px-1.5 py-0.5 rounded shrink-0">
                            {T.feedHunt}
                          </button>
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}

              {/* Sources */}
              {feedData.meta?.sources?.length > 0 && (
                <div className="text-[9px] text-slate-600">
                  {isAr ? 'المصادر: ' : 'Sources: '}{feedData.meta.sources.join(' · ')}
                  {feedData.meta.fetchedAt && ` · ${new Date(feedData.meta.fetchedAt).toLocaleTimeString()}`}
                </div>
              )}
            </div>
          ) : null}
        </div>
      )}

      {/* ── Search ─────────────────────────────────────────────────────────── */}
      <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-4 mb-6">
        <div className="flex gap-2">
          <div className="relative flex-1">
            <input
              value={input}
              onChange={e => handleInputChange(e.target.value)}
              onKeyDown={e => e.key === 'Enter' && !loading && doSearch()}
              placeholder={T.placeholder}
              spellCheck={false}
              autoComplete="off"
              className="w-full bg-white/[0.04] border border-white/10 rounded-xl px-4 py-3 text-sm text-white font-mono placeholder-slate-600 outline-none focus:border-cyan-500/50 transition-all"
              style={{ paddingRight: inputType ? '5.5rem' : '1rem' }}
            />
            {inputType && (
              <span className={`absolute right-3 top-1/2 -translate-y-1/2 text-[10px] px-2 py-1 rounded border font-bold font-mono ${TYPE_META[inputType]?.bg} ${TYPE_META[inputType]?.color}`}>
                {TYPE_META[inputType]?.label}
              </span>
            )}
          </div>
          <button
            onClick={() => doSearch()}
            disabled={loading || !input.trim()}
            className="px-5 py-3 rounded-xl bg-cyan-500 text-black font-bold text-sm hover:bg-cyan-400 transition-all disabled:opacity-40 shrink-0">
            {loading ? T.analyzing : T.analyze}
          </button>
        </div>

        {/* Examples */}
        <div className="flex items-center gap-2 mt-2.5 flex-wrap">
          <span className="text-[10px] text-slate-600">{T.examples}</span>
          {EXAMPLE_IOCS.map(ex => (
            <button key={ex.value}
              onClick={() => doSearch(ex.value)}
              disabled={loading}
              className="text-[10px] font-mono text-slate-500 hover:text-cyan-400 border border-white/5 bg-white/[0.02] px-2 py-0.5 rounded transition-colors disabled:opacity-40"
              title={ex.hint}>
              {ex.value}
            </button>
          ))}
        </div>
      </div>

      {/* ── Error ──────────────────────────────────────────────────────────── */}
      {error && (
        <div className="rounded-xl border border-red-500/20 bg-red-500/5 p-4 mb-6 text-sm text-red-400 flex items-center gap-2">
          <span>⚠</span> {error}
        </div>
      )}

      {/* ── Loading ────────────────────────────────────────────────────────── */}
      {loading && (
        <div className="flex items-center gap-3 py-10 text-slate-400 text-sm">
          <div className="w-5 h-5 border-2 border-cyan-500/30 border-t-cyan-500 rounded-full animate-spin shrink-0" />
          <span>{T.analyzing} <span className="font-mono text-cyan-400">{input}</span></span>
        </div>
      )}

      {/* ── Results ────────────────────────────────────────────────────────── */}
      {result && !loading && (() => {
        const tm = TYPE_META[result.type] || TYPE_META.domain;
        return (
          <div className="space-y-4 mb-8">

            {/* Verdict banner */}
            <div className={`rounded-2xl border p-5 ${verdict.bg}`}>
              <div className="flex items-center justify-between gap-4 flex-wrap">
                <div className="flex items-center gap-4">
                  <div className={`w-3.5 h-3.5 rounded-full ${verdict.dot} ring-[3px] ring-current/10`} />
                  <div>
                    <div className={`text-2xl font-black tracking-widest ${verdict.color}`}>
                      {isAr ? verdict.ar : verdict.en}
                    </div>
                    <div className="flex items-center gap-2 mt-0.5 flex-wrap">
                      <span className="font-mono text-xs text-slate-400">{result.ioc}</span>
                      <span className={`text-[9px] px-1.5 py-0.5 rounded border font-bold font-mono ${tm.bg} ${tm.color}`}>
                        {tm.label}
                      </span>
                    </div>
                  </div>
                </div>

                {/* Score bar */}
                <div className="text-right min-w-[80px]">
                  <div className={`text-3xl font-black ${verdict.color}`}>{result.threatScore}</div>
                  <div className="text-[10px] text-slate-500 mb-1">{T.threatScore} / 100</div>
                  <div className="w-20 h-1.5 bg-white/5 rounded-full overflow-hidden">
                    <div className={`h-full rounded-full transition-all ${verdict.bar}`} style={{ width: `${result.threatScore}%` }} />
                  </div>
                </div>
              </div>

              {/* Tags row */}
              {result.tags?.length > 0 && (
                <div className="flex flex-wrap gap-1 mt-3 pt-3 border-t border-white/5">
                  {result.tags.slice(0, 12).map((tag, i) => (
                    <span key={i} className="text-[9px] bg-white/5 border border-white/10 text-slate-400 px-1.5 py-0.5 rounded">{tag}</span>
                  ))}
                </div>
              )}
            </div>

            {/* Tabs */}
            <div className="flex gap-1.5 flex-wrap">
              {Object.entries(T.tabs).map(([k, label]) => {
                const disabled = k === 'pivot' && !hasPivot;
                return (
                  <button key={k}
                    onClick={() => !disabled && setActiveTab(k)}
                    disabled={disabled}
                    className={`px-4 py-1.5 rounded-lg text-xs font-medium transition-all ${
                      activeTab === k
                        ? 'bg-cyan-500/20 text-cyan-400 border border-cyan-500/30'
                        : disabled
                        ? 'bg-white/[0.02] border border-white/5 text-slate-700 cursor-not-allowed'
                        : 'bg-white/5 border border-white/10 text-slate-400 hover:text-white'
                    }`}>
                    {label}
                  </button>
                );
              })}
            </div>

            {/* ── Overview ─────────────────────────────────────────────────── */}
            {activeTab === 'overview' && (
              <div className="grid sm:grid-cols-2 gap-4">

                {/* OTX */}
                <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-4">
                  <div className="text-[10px] text-slate-500 font-semibold uppercase tracking-widest mb-3">{T.otx}</div>
                  <div className="space-y-2">
                    <Row label={T.pulses} value={result.pulseCount} color={result.pulseCount > 0 ? 'text-orange-400' : 'text-green-400'} />
                    {result.malwareCount > 0 && <Row label={T.malware} value={result.malwareCount} color="text-red-400" />}
                    {result.avDetections !== undefined && (
                      <Row
                        label={T.avResults}
                        value={`${result.avDetections} / ${result.avTotal}`}
                        color={result.avDetections > 0 ? 'text-red-400' : 'text-green-400'}
                      />
                    )}
                  </div>
                </div>

                {/* Shodan (IP only) */}
                {result.type === 'ip' && (
                  <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-4">
                    <div className="text-[10px] text-slate-500 font-semibold uppercase tracking-widest mb-3">{T.shodan}</div>
                    {result.shodan ? (
                      <div className="space-y-2">
                        <Row label={T.ports} value={result.shodan.ports?.length || 0} color="text-cyan-400" />
                        <Row label="CVEs" value={result.shodan.vulns?.length || 0} color={result.shodan.vulns?.length > 0 ? 'text-red-400' : 'text-green-400'} />
                        {result.shodan.os && <Row label="OS" value={result.shodan.os} />}
                        {result.shodan.ports?.length > 0 && (
                          <div className="flex flex-wrap gap-1 mt-1">
                            {result.shodan.ports.slice(0, 12).map(p => (
                              <span key={p} className="text-[9px] font-mono bg-white/5 border border-white/10 px-1.5 py-0.5 rounded text-slate-400">{p}</span>
                            ))}
                            {result.shodan.ports.length > 12 && <span className="text-[9px] text-slate-600">+{result.shodan.ports.length - 12}</span>}
                          </div>
                        )}
                      </div>
                    ) : (
                      <p className="text-xs text-slate-600">{isAr ? 'لا بيانات Shodan' : 'No Shodan data'}</p>
                    )}
                  </div>
                )}

                {/* AbuseIPDB (IP only) */}
                {result.type === 'ip' && (
                  <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-4">
                    <div className="text-[10px] text-slate-500 font-semibold uppercase tracking-widest mb-3">{T.abuse}</div>
                    {result.abuseScore !== null ? (
                      <div className="space-y-2">
                        <div className="flex items-center justify-between">
                          <span className="text-xs text-slate-400">{T.abuseConf}</span>
                          <div className="flex items-center gap-2">
                            <div className="w-20 h-1.5 bg-white/5 rounded-full overflow-hidden">
                              <div className={`h-full rounded-full ${result.abuseScore >= 50 ? 'bg-red-500' : result.abuseScore >= 20 ? 'bg-yellow-500' : 'bg-green-500'}`}
                                style={{ width: `${result.abuseScore}%` }} />
                            </div>
                            <span className={`text-xs font-bold ${result.abuseScore >= 50 ? 'text-red-400' : result.abuseScore >= 20 ? 'text-yellow-400' : 'text-green-400'}`}>
                              {result.abuseScore}%
                            </span>
                          </div>
                        </div>
                        <Row label={T.reports} value={result.abuseReports || 0} />
                        {result.abuseLastReport && <Row label={isAr ? 'آخر بلاغ' : 'Last Report'} value={result.abuseLastReport} />}
                        {result.abuseIsTor && <div className="text-xs text-purple-400 font-semibold">🧅 Tor Exit Node</div>}
                        {result.abuseCategories?.length > 0 && (
                          <div className="flex flex-wrap gap-1 mt-1">
                            {result.abuseCategories.slice(0, 5).map((c, i) => (
                              <span key={i} className="text-[9px] bg-red-500/5 border border-red-500/15 text-red-400/80 px-1.5 py-0.5 rounded">{c}</span>
                            ))}
                          </div>
                        )}
                      </div>
                    ) : (
                      <p className="text-[10px] text-slate-600 leading-relaxed">{T.noAbuseKey}</p>
                    )}
                  </div>
                )}

                {/* Key details (IP / Domain) */}
                {(result.type === 'ip' || result.type === 'domain') && (
                  <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-4">
                    <div className="text-[10px] text-slate-500 font-semibold uppercase tracking-widest mb-3">{T.keyDetails}</div>
                    <div className="space-y-1.5">
                      {[
                        [isAr ? 'الدولة' : 'Country',  result.country],
                        [isAr ? 'المدينة' : 'City',    result.city],
                        [isAr ? 'المنظمة' : 'Org',     result.org],
                        ['ASN',                          result.asn],
                        ['ISP',                          result.isp],
                        ['WHOIS',                        result.whois ? result.whois.slice(0, 80) : null],
                        ['Alexa',                        result.alexa ? `#${result.alexa}` : null],
                      ].filter(([, v]) => v).map(([label, val], i) => (
                        <div key={i} className="flex gap-2 text-xs">
                          <span className="text-slate-500 w-16 shrink-0">{label}:</span>
                          <span className="text-slate-300 truncate">{val}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* File info (Hash) */}
                {isHashType(result.type) && (
                  <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-4 sm:col-span-2">
                    <div className="text-[10px] text-slate-500 font-semibold uppercase tracking-widest mb-3">{T.fileInfo}</div>
                    <div className="grid sm:grid-cols-2 gap-x-6 gap-y-1.5 text-xs">
                      {[
                        ['MD5',                                       result.md5],
                        ['SHA1',                                      result.sha1],
                        ['SHA256',                                    result.sha256],
                        [isAr ? 'نوع الملف' : 'File Type',           result.fileType],
                        [isAr ? 'الحجم' : 'Size',                    result.fileSize ? `${(result.fileSize / 1024).toFixed(1)} KB` : null],
                        [isAr ? 'اكتشافات AV' : 'AV Detections',    result.avDetections !== undefined ? `${result.avDetections} / ${result.avTotal}` : null],
                        [isAr ? 'متوسط الاكتشاف' : 'Avg Detection',  result.avgDetection !== undefined ? `${result.avgDetection}%` : null],
                      ].filter(([, v]) => v).map(([label, val], i) => (
                        <div key={i} className="flex gap-2">
                          <span className="text-slate-500 shrink-0">{label}:</span>
                          <span className="text-slate-300 font-mono truncate">{val}</span>
                        </div>
                      ))}
                    </div>
                    {result.malwareFamilies?.length > 0 && (
                      <div className="mt-3 flex flex-wrap gap-1.5">
                        {result.malwareFamilies.map((f, i) => (
                          <span key={i} className="text-xs bg-red-500/10 border border-red-500/20 text-red-400 px-2.5 py-1 rounded-lg font-medium">{f}</span>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </div>
            )}

            {/* ── Pivot ────────────────────────────────────────────────────── */}
            {activeTab === 'pivot' && (
              <div className="space-y-4">
                {/* Correlation graph */}
                {pivotNodes.length > 0 && (
                  <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-4">
                    <div className="flex items-center justify-between mb-2">
                      <div className="text-[10px] text-slate-500 font-semibold uppercase tracking-widest">{T.correlationTitle}</div>
                      <div className="text-[9px] text-slate-600">{T.pivotHint}</div>
                    </div>
                    <CorrelationGraph
                      center={result.ioc} centerType={result.type}
                      nodes={pivotNodes} isAr={isAr}
                      onNodeClick={ioc => doSearch(ioc)}
                    />
                  </div>
                )}

                {/* IP → Related Domains */}
                {result.type === 'ip' && result.relatedDomains?.length > 0 && (
                  <PivotTable
                    title={T.relatedDomains}
                    note={T.pivotNote}
                    columns={[T.colDomain, T.colFirst, T.colLast, T.colSrc, '']}
                    rows={result.relatedDomains.map(d => [d.hostname, d.first || '—', d.last || '—', d.source])}
                    huntLabel={T.hunt}
                    onRowClick={i => doSearch(result.relatedDomains[i].hostname)}
                  />
                )}

                {/* Domain → Current IPs */}
                {result.type === 'domain' && result.currentIPs?.length > 0 && (
                  <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-4">
                    <div className="text-[10px] text-slate-500 font-semibold uppercase tracking-widest mb-3">{T.currentIPs}</div>
                    <div className="space-y-1">
                      {result.currentIPs.map((ip, i) => (
                        <div key={i}
                          className="flex items-center justify-between py-1.5 px-2 rounded-lg border border-white/5 hover:bg-white/[0.03] group cursor-pointer transition-all"
                          onClick={() => doSearch(ip)}>
                          <span className="font-mono text-sm text-slate-300">{ip}</span>
                          <span className="text-cyan-500 text-xs opacity-0 group-hover:opacity-100 transition-all">{T.hunt}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Domain → Historical IPs */}
                {result.type === 'domain' && result.historicalIPs?.length > 0 && (
                  <PivotTable
                    title={T.historicalIPs}
                    note={T.pivotNote}
                    columns={[T.colIP, T.colFirst, T.colLast, '']}
                    rows={result.historicalIPs.map(h => [h.ip, h.first || '—', h.last || '—'])}
                    huntLabel={T.hunt}
                    onRowClick={i => doSearch(result.historicalIPs[i].ip)}
                  />
                )}

                {/* Domain → Subdomains */}
                {result.type === 'domain' && result.subdomains?.length > 0 && (
                  <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-4">
                    <div className="text-[10px] text-slate-500 font-semibold uppercase tracking-widest mb-3">{T.subdomains}</div>
                    <div className="flex flex-wrap gap-1.5">
                      {result.subdomains.map((sub, i) => (
                        <button key={i}
                          onClick={() => doSearch(sub)}
                          className="text-xs font-mono text-slate-300 bg-white/[0.03] border border-white/10 hover:border-cyan-500/30 hover:text-cyan-400 px-2.5 py-1 rounded-lg transition-all">
                          {sub}
                        </button>
                      ))}
                    </div>
                  </div>
                )}

                {/* Hash → Malware families */}
                {isHashType(result.type) && result.malwareFamilies?.length > 0 && (
                  <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-4">
                    <div className="text-[10px] text-slate-500 font-semibold uppercase tracking-widest mb-3">{T.malwareFamilies}</div>
                    <div className="flex flex-wrap gap-2">
                      {result.malwareFamilies.map((f, i) => (
                        <span key={i} className="text-sm bg-red-500/10 border border-red-500/20 text-red-400 px-3 py-1.5 rounded-lg font-medium">{f}</span>
                      ))}
                    </div>
                  </div>
                )}

                {/* Hash → AV detections table */}
                {isHashType(result.type) && result.avResults?.length > 0 && (
                  <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-4">
                    <div className="text-[10px] text-slate-500 font-semibold uppercase tracking-widest mb-3">
                      {T.avResults} — {result.avDetections} {T.detectedBy} {result.avTotal}
                    </div>
                    <div className="overflow-x-auto">
                      <table className="w-full text-xs">
                        <thead>
                          <tr className="text-slate-600 border-b border-white/5">
                            <th className="text-left pb-2 font-medium">{T.engine}</th>
                            <th className="text-left pb-2 font-medium">{T.detection}</th>
                          </tr>
                        </thead>
                        <tbody>
                          {result.avResults.map((r, i) => (
                            <tr key={i} className="border-b border-white/5 last:border-0">
                              <td className="py-1.5 text-slate-400 pr-4 whitespace-nowrap">{r.engine}</td>
                              <td className="py-1.5 text-red-400 font-mono">{r.detection}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}

                {/* Malware samples (IP/Domain) */}
                {(result.type === 'ip' || result.type === 'domain') && result.malwareSamples?.length > 0 && (
                  <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-4">
                    <div className="text-[10px] text-slate-500 font-semibold uppercase tracking-widest mb-3">
                      {T.malware} {isAr ? 'المرتبطة' : 'Samples'}
                    </div>
                    <div className="space-y-1.5">
                      {result.malwareSamples.slice(0, 10).map((m, i) => (
                        <div key={i}
                          className="flex items-center gap-3 py-1.5 px-2 rounded-lg border border-white/5 hover:bg-white/[0.03] group cursor-pointer transition-all"
                          onClick={() => doSearch(m.hash)}>
                          <span className="font-mono text-[10px] text-slate-400 truncate flex-1">{m.hash}</span>
                          {m.date && <span className="text-[9px] text-slate-600 shrink-0">{m.date}</span>}
                          <span className="text-cyan-500 text-[9px] opacity-0 group-hover:opacity-100 transition-all shrink-0">{T.hunt}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {!hasPivot && (
                  <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-10 text-center text-slate-500 text-sm">
                    {T.noPivotData}
                  </div>
                )}
              </div>
            )}

            {/* ── Intelligence ─────────────────────────────────────────────── */}
            {activeTab === 'intel' && (
              <div className="space-y-4">
                {result.otxPulses?.length > 0 ? (
                  <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-4">
                    <div className="text-[10px] text-slate-500 font-semibold uppercase tracking-widest mb-3">
                      {T.pulseDetails} ({result.pulseCount} {isAr ? 'إجمالي' : 'total'})
                    </div>
                    <div className="space-y-2">
                      {result.otxPulses.map((p, i) => (
                        <PulseCard key={i} pulse={p} isAr={isAr} />
                      ))}
                    </div>
                  </div>
                ) : (
                  <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-8 text-center text-slate-500 text-sm">
                    {isAr ? 'لا نبضات OTX لهذا الـ IOC' : 'No OTX intelligence pulses for this IOC'}
                  </div>
                )}

                {result.relatedUrls?.length > 0 && (
                  <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-4">
                    <div className="text-[10px] text-slate-500 font-semibold uppercase tracking-widest mb-3">
                      {isAr ? 'URLs مرتبطة' : 'Related URLs'}
                    </div>
                    <div className="space-y-1">
                      {result.relatedUrls.map((url, i) => (
                        <div key={i} className="text-xs font-mono text-slate-400 py-1 border-b border-white/5 last:border-0 truncate" title={url}>
                          {url}
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Shodan service fingerprints */}
                {result.type === 'ip' && result.shodan?.services?.length > 0 && (
                  <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-4">
                    <div className="text-[10px] text-slate-500 font-semibold uppercase tracking-widest mb-3">
                      {isAr ? 'Service Fingerprinting (Shodan)' : 'Service Fingerprinting (Shodan)'}
                    </div>
                    <div className="space-y-2">
                      {result.shodan.services.map((svc, i) => (
                        <div key={i} className="rounded-lg border border-white/5 bg-white/[0.02] p-2.5">
                          <div className="flex items-center gap-2 mb-1">
                            <span className="font-mono text-xs text-cyan-400">{svc.port}/{svc.transport}</span>
                            {svc.product && <span className="text-xs text-slate-300">{svc.product} {svc.version || ''}</span>}
                          </div>
                          {svc.banner && (
                            <pre className="text-[9px] text-slate-500 font-mono whitespace-pre-wrap leading-relaxed max-h-16 overflow-hidden">
                              {svc.banner}
                            </pre>
                          )}
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Shodan CVEs */}
                {result.type === 'ip' && result.shodan?.vulns?.length > 0 && (
                  <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-4">
                    <div className="text-[10px] text-slate-500 font-semibold uppercase tracking-widest mb-3">Shodan CVEs</div>
                    <div className="flex flex-wrap gap-1.5">
                      {result.shodan.vulns.map((cve, i) => (
                        <span key={i} className="text-xs font-mono bg-red-500/10 border border-red-500/20 text-red-400 px-2 py-0.5 rounded">{cve}</span>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}

            {/* ── ATT&CK tab ────────────────────────────────────────────────── */}
            {activeTab === 'attack' && (
              <div className="space-y-4">
                {mitre && mitre.techniques.length > 0 ? (
                  <>
                    {/* Summary chips */}
                    <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-4">
                      <div className="text-[10px] text-slate-500 font-semibold uppercase tracking-widest mb-3">
                        {isAr ? `${mitre.techniques.length} تقنية عبر ${mitre.tactics.length} تكتيك` : `${mitre.techniques.length} Techniques across ${mitre.tactics.length} Tactics`}
                      </div>
                      <div className="flex flex-wrap gap-1.5">
                        {mitre.tactics.map(tactic => {
                          const tc = TACTIC_COLORS[tactic] || { color: 'text-slate-400', bg: 'bg-white/5 border-white/10' };
                          return (
                            <span key={tactic} className={`text-[10px] px-2.5 py-1 rounded-lg border font-medium ${tc.bg} ${tc.color}`}>
                              {tactic}
                            </span>
                          );
                        })}
                      </div>
                    </div>

                    {/* Techniques by tactic */}
                    {mitre.tactics.map(tactic => {
                      const tc  = TACTIC_COLORS[tactic] || { color: 'text-slate-400', bg: 'bg-white/5 border-white/10' };
                      const desc = TACTIC_DESC[tactic];
                      return (
                        <div key={tactic} className="rounded-2xl border border-white/5 bg-white/[0.02] p-4">
                          <div className="flex items-start gap-3 mb-3">
                            <div>
                              <div className={`text-sm font-bold ${tc.color}`}>{tactic}</div>
                              {desc && (
                                <div className="text-[10px] text-slate-500 mt-0.5">
                                  {isAr ? desc.ar : desc.en}
                                </div>
                              )}
                            </div>
                          </div>
                          <div className="space-y-2">
                            {(mitre.byTactic[tactic] || []).map(tech => (
                              <div key={tech.id} className="flex items-center justify-between gap-3 px-3 py-2.5 rounded-xl border border-white/5 bg-white/[0.02] hover:bg-white/[0.04] transition-all group">
                                <div className="flex items-center gap-3 min-w-0">
                                  <span className={`font-mono text-[10px] px-1.5 py-0.5 rounded border shrink-0 ${tc.bg} ${tc.color}`}>
                                    {tech.id}
                                  </span>
                                  <span className="text-xs text-slate-300 truncate">{tech.name}</span>
                                </div>
                                <a
                                  href={tech.url}
                                  target="_blank"
                                  rel="noopener noreferrer"
                                  onClick={e => e.stopPropagation()}
                                  className="text-[9px] text-cyan-500/60 hover:text-cyan-400 opacity-0 group-hover:opacity-100 transition-all shrink-0 border border-cyan-500/20 px-1.5 py-0.5 rounded">
                                  {isAr ? 'عرض' : 'MITRE ↗'}
                                </a>
                              </div>
                            ))}
                          </div>
                        </div>
                      );
                    })}

                    {/* Disclaimer */}
                    <div className="text-[10px] text-slate-600 text-center">
                      {isAr
                        ? 'هذا الربط تلقائي استناداً لمعرّفات المنافذ والعلامات — قد لا يكون شاملاً. راجع attack.mitre.org للتحقق.'
                        : 'This mapping is automatically inferred from ports, tags, and IOC type — may not be exhaustive. Verify at attack.mitre.org.'}
                    </div>
                  </>
                ) : (
                  <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-10 text-center text-slate-500 text-sm">
                    {isAr ? 'لا بيانات ATT&CK كافية لهذا الـ IOC' : 'Insufficient data to map ATT&CK techniques for this IOC'}
                  </div>
                )}
              </div>
            )}

            {/* ── History tab ───────────────────────────────────────────────── */}
            {activeTab === 'history' && (
              <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-4">
                <HistoryPanel
                  history={history} isAr={isAr}
                  onSelect={ioc => { doSearch(ioc); setActiveTab('overview'); }}
                  onRemove={handleRemove} onClear={handleClearHistory}
                  searchQuery={histSearch} onSearchChange={setHistSearch}
                />
              </div>
            )}
          </div>
        );
      })()}

      {/* ── History (no results state) ──────────────────────────────────────── */}
      {!result && !loading && !error && history.length > 0 && (
        <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-4">
          <div className="flex items-center justify-between mb-3">
            <div className="text-[10px] text-slate-500 font-semibold uppercase tracking-widest">{T.iocHistory}</div>
            <span className="text-[10px] text-slate-600">{history.length} {isAr ? 'إدخال' : 'entries'}</span>
          </div>
          <HistoryPanel
            history={history} isAr={isAr}
            onSelect={ioc => doSearch(ioc)}
            onRemove={handleRemove} onClear={handleClearHistory}
            searchQuery={histSearch} onSearchChange={setHistSearch}
          />
        </div>
      )}
    </div>
  );
}

// ── Helper components ─────────────────────────────────────────────────────────

function Row({ label, value, color = 'text-slate-300' }) {
  return (
    <div className="flex items-center justify-between text-xs">
      <span className="text-slate-400">{label}</span>
      <span className={`font-semibold ${color}`}>{value}</span>
    </div>
  );
}

function PivotTable({ title, note, columns, rows, huntLabel, onRowClick }) {
  return (
    <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-4">
      <div className="flex items-center justify-between mb-3">
        <div className="text-[10px] text-slate-500 font-semibold uppercase tracking-widest">{title}</div>
        {note && <div className="text-[9px] text-slate-600">{note}</div>}
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-xs">
          <thead>
            <tr className="text-slate-600 border-b border-white/5">
              {columns.map((col, i) => (
                <th key={i} className="text-left pb-2 font-medium pr-4 last:pr-0">{col}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.map((row, i) => (
              <tr key={i}
                className="border-b border-white/5 last:border-0 hover:bg-white/[0.02] group cursor-pointer transition-all"
                onClick={() => onRowClick(i)}>
                {row.map((cell, j) => (
                  <td key={j} className="py-2 pr-4 last:pr-0">
                    <span className={j === 0 ? 'font-mono text-slate-300' : 'text-slate-500'}>{cell}</span>
                  </td>
                ))}
                <td className="py-2 text-right">
                  <span className="text-cyan-500 text-[9px] opacity-0 group-hover:opacity-100 transition-all">{huntLabel}</span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
