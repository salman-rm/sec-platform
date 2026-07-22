/**
 * SEC Platform — Security Playbooks
 * Interactive incident response playbooks with step-by-step checklists,
 * command blocks, and MITRE ATT&CK references.
 */

import { useState, useCallback } from 'react';
import { PLAYBOOKS, PLAYBOOK_TYPES, SEVERITY_META } from '../lib/playbookDefs';

// ── Copy to clipboard ─────────────────────────────────────────────────────────

function CopyButton({ text }) {
  const [copied, setCopied] = useState(false);
  const handleCopy = () => {
    navigator.clipboard?.writeText(text).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    });
  };
  return (
    <button
      onClick={handleCopy}
      className={`text-[9px] px-2 py-0.5 rounded border transition-all ${
        copied ? 'border-green-500/40 text-green-400' : 'border-white/10 text-slate-500 hover:text-cyan-400 hover:border-cyan-500/30'
      }`}>
      {copied ? '✓ Copied' : 'Copy'}
    </button>
  );
}

// ── Command block ─────────────────────────────────────────────────────────────

function CommandBlock({ cmd }) {
  const [os, setOs] = useState('linux');
  if (!cmd) return null;

  const code = cmd[os] || '';
  if (!code && !cmd.note) return null;

  return (
    <div className="mt-3 rounded-xl border border-white/5 bg-[#050b17] overflow-hidden">
      {/* OS tabs */}
      <div className="flex items-center justify-between px-3 py-1.5 border-b border-white/5 bg-white/[0.02]">
        <div className="flex gap-1">
          {['linux', 'windows'].map(o => (
            cmd[o] ? (
              <button key={o} onClick={() => setOs(o)}
                className={`text-[9px] px-2 py-0.5 rounded font-mono transition-all ${
                  os === o ? 'bg-cyan-500/20 text-cyan-400' : 'text-slate-600 hover:text-slate-400'
                }`}>
                {o === 'linux' ? '🐧 Linux' : '🪟 Windows'}
              </button>
            ) : null
          ))}
        </div>
        {code && <CopyButton text={code} />}
      </div>

      {code && (
        <pre className="px-3 py-2.5 text-[10px] text-green-400 font-mono whitespace-pre-wrap leading-relaxed overflow-x-auto max-h-40">
          {code}
        </pre>
      )}

      {cmd.note && (
        <div className="px-3 py-1.5 border-t border-white/5 text-[9px] text-yellow-400/70 bg-yellow-500/[0.03]">
          ⚠ {cmd.note}
        </div>
      )}
    </div>
  );
}

// ── Playbook Card (list item) ─────────────────────────────────────────────────

function PlaybookCard({ pb, isAr, onClick, progress }) {
  const sm    = SEVERITY_META[pb.severity] || SEVERITY_META.high;
  const done  = Object.values(progress || {}).filter(Boolean).length;
  const total = pb.steps.length;
  const pct   = total > 0 ? Math.round((done / total) * 100) : 0;

  return (
    <div
      onClick={onClick}
      className="flex items-center gap-4 px-5 py-4 rounded-2xl border border-white/5 bg-white/[0.02] hover:bg-white/[0.04] hover:border-white/10 cursor-pointer transition-all group animate-fade-in">

      <span className="text-2xl shrink-0">{pb.icon}</span>

      <div className="flex-1 min-w-0">
        <div className="text-sm font-semibold text-white group-hover:text-cyan-100 transition-colors mb-0.5">
          {isAr ? pb.title.ar : pb.title.en}
        </div>
        <div className="text-[11px] text-slate-500 leading-relaxed line-clamp-1">
          {isAr ? pb.desc.ar : pb.desc.en}
        </div>

        {/* Progress bar */}
        {done > 0 && (
          <div className="flex items-center gap-2 mt-1.5">
            <div className="flex-1 h-1 bg-white/5 rounded-full overflow-hidden max-w-[120px]">
              <div className="h-full bg-cyan-500 rounded-full transition-all" style={{ width: `${pct}%` }} />
            </div>
            <span className="text-[9px] text-slate-600">{done}/{total}</span>
          </div>
        )}
      </div>

      <div className="flex flex-col items-end gap-1.5 shrink-0">
        <span className={`text-[9px] px-2 py-0.5 rounded border font-bold ${sm.bg} ${sm.color}`}>
          {pb.severity.toUpperCase()}
        </span>
        <span className="text-[9px] text-slate-600">{pb.steps.length} steps</span>
      </div>
    </div>
  );
}

// ── Playbook Detail ───────────────────────────────────────────────────────────

function PlaybookDetail({ pb, isAr, onBack }) {
  const [checked, setChecked] = useState({});
  const [showCmd, setShowCmd] = useState({});

  const toggle = (id) => setChecked(p => ({ ...p, [id]: !p[id] }));
  const toggleCmd = (id) => setShowCmd(p => ({ ...p, [id]: !p[id] }));

  const done  = Object.values(checked).filter(Boolean).length;
  const total = pb.steps.length;
  const pct   = Math.round((done / total) * 100);
  const sm    = SEVERITY_META[pb.severity] || SEVERITY_META.high;

  const L = {
    back:     isAr ? '→ رجوع' : '← Back to Playbooks',
    steps:    isAr ? 'الخطوات' : 'Steps',
    mitre:    isAr ? 'تقنيات ATT&CK المرتبطة' : 'Related ATT&CK Techniques',
    complete: isAr ? 'مكتمل' : 'Complete',
    cmd:      isAr ? 'عرض الأوامر' : 'Show Commands',
    progress: isAr ? `${done} من ${total} خطوة مكتملة` : `${done} of ${total} steps complete`,
  };

  return (
    <div className="animate-fade-in-up">
      {/* Back */}
      <button onClick={onBack} className="flex items-center gap-1.5 text-xs text-slate-400 hover:text-cyan-400 transition-colors mb-5">
        {L.back}
      </button>

      {/* Header */}
      <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-5 mb-5">
        <div className="flex items-start gap-4 mb-4">
          <span className="text-3xl shrink-0">{pb.icon}</span>
          <div className="flex-1">
            <h2 className="text-xl font-bold mb-1">{isAr ? pb.title.ar : pb.title.en}</h2>
            <p className="text-sm text-slate-400 leading-relaxed">{isAr ? pb.desc.ar : pb.desc.en}</p>
          </div>
          <span className={`text-xs px-2.5 py-1 rounded-lg border font-bold shrink-0 ${sm.bg} ${sm.color}`}>
            {pb.severity.toUpperCase()}
          </span>
        </div>

        {/* Progress */}
        <div className="space-y-1.5">
          <div className="flex items-center justify-between text-[11px]">
            <span className="text-slate-500">{L.progress}</span>
            <span className={`font-bold ${pct === 100 ? 'text-green-400' : 'text-cyan-400'}`}>{pct}%</span>
          </div>
          <div className="h-2 bg-white/5 rounded-full overflow-hidden">
            <div
              className={`h-full rounded-full transition-all duration-500 ${pct === 100 ? 'bg-green-500' : 'bg-cyan-500'}`}
              style={{ width: `${pct}%` }}
            />
          </div>
        </div>

        {/* MITRE tags */}
        {pb.mitre?.length > 0 && (
          <div className="mt-4 pt-4 border-t border-white/5">
            <div className="text-[10px] text-slate-500 mb-2">{L.mitre}</div>
            <div className="flex flex-wrap gap-1.5">
              {pb.mitre.map(id => (
                <a key={id} href={`https://attack.mitre.org/techniques/${id.replace('.', '/')}/`}
                  target="_blank" rel="noopener noreferrer"
                  className="font-mono text-[10px] px-2 py-0.5 rounded border border-red-500/20 bg-red-500/10 text-red-400 hover:text-red-300 transition-colors">
                  {id}
                </a>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* Steps */}
      <div className="space-y-3">
        {pb.steps.map((step, i) => {
          const isDone     = !!checked[step.id];
          const hasCmd     = !!step.cmd;
          const cmdVisible = !!showCmd[step.id];

          return (
            <div key={step.id}
              className={`rounded-2xl border transition-all ${
                isDone
                  ? 'border-green-500/20 bg-green-500/[0.03]'
                  : 'border-white/5 bg-white/[0.02]'
              }`}>
              <div className="p-4">
                <div className="flex items-start gap-3">
                  {/* Checkbox */}
                  <button
                    onClick={() => toggle(step.id)}
                    className={`w-5 h-5 rounded-md border flex items-center justify-center shrink-0 mt-0.5 transition-all ${
                      isDone
                        ? 'bg-green-500 border-green-500 text-black'
                        : 'border-white/20 bg-white/[0.02] hover:border-cyan-500/50'
                    }`}>
                    {isDone && <span className="text-[10px] font-black">✓</span>}
                  </button>

                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2 mb-1 flex-wrap">
                      <span className="text-[10px] text-slate-600 font-mono">#{i + 1}</span>
                      <span className={`text-sm font-semibold ${isDone ? 'text-green-400 line-through opacity-60' : 'text-white'}`}>
                        {isAr ? step.label.ar : step.label.en}
                      </span>
                    </div>
                    <p className="text-xs text-slate-400 leading-relaxed">
                      {isAr ? step.desc.ar : step.desc.en}
                    </p>

                    {/* Command toggle */}
                    {hasCmd && (
                      <button
                        onClick={() => toggleCmd(step.id)}
                        className="mt-2 text-[10px] text-cyan-500/70 hover:text-cyan-400 border border-cyan-500/20 bg-cyan-500/[0.04] px-2.5 py-1 rounded-lg transition-all">
                        {cmdVisible
                          ? (isAr ? 'إخفاء الأوامر' : 'Hide Commands')
                          : (isAr ? '💻 عرض الأوامر' : '💻 Show Commands')}
                      </button>
                    )}
                  </div>
                </div>

                {/* Command block */}
                {hasCmd && cmdVisible && (
                  <div className="mt-3 ml-8">
                    <CommandBlock cmd={step.cmd} />
                  </div>
                )}
              </div>
            </div>
          );
        })}
      </div>

      {/* Completion message */}
      {pct === 100 && (
        <div className="mt-5 rounded-2xl border border-green-500/20 bg-green-500/[0.05] p-4 text-center animate-fade-in">
          <div className="text-2xl mb-1">✅</div>
          <div className="text-sm font-semibold text-green-400">
            {isAr ? 'اكتملت جميع خطوات الدليل!' : 'All playbook steps completed!'}
          </div>
        </div>
      )}
    </div>
  );
}

// ── Main Component ────────────────────────────────────────────────────────────

export default function Playbooks({ lang, isAr }) {
  const [selected,   setSelected]   = useState(null);
  const [typeFilter, setTypeFilter] = useState('all');
  const [sevFilter,  setSevFilter]  = useState('all');
  const [progress,   setProgress]   = useState({}); // { playbookId: { stepId: bool } }
  const [search,     setSearch]     = useState('');

  const L = {
    title:   isAr ? 'دلائل الاستجابة'        : 'Security Playbooks',
    sub:     isAr ? 'إجراءات استجابة جاهزة لأكثر سيناريوهات الحوادث الأمنية شيوعاً' : 'Pre-built response procedures for the most common security incident scenarios',
    filter:  isAr ? 'تصفية'                   : 'Filter',
    search:  isAr ? 'ابحث في الدلائل…'       : 'Search playbooks…',
    all:     isAr ? 'الكل'                    : 'All',
    empty:   isAr ? 'لا دلائل بهذه الفلاتر'  : 'No playbooks match your filters',
    sev:     isAr ? 'الخطورة'                  : 'Severity',
    type:    isAr ? 'النوع'                    : 'Type',
  };

  const SEV_OPTS = [
    { value: 'all',      label: isAr ? 'الكل' : 'All'      },
    { value: 'critical', label: isAr ? 'حرج'  : 'Critical' },
    { value: 'high',     label: isAr ? 'عالٍ' : 'High'     },
  ];

  const TYPE_LABELS = {
    all:      { en: 'All',      ar: 'الكل'    },
    network:  { en: 'Network',  ar: 'شبكة'    },
    endpoint: { en: 'Endpoint', ar: 'جهاز'    },
    email:    { en: 'Email',    ar: 'بريد'    },
    data:     { en: 'Data',     ar: 'بيانات'  },
    identity: { en: 'Identity', ar: 'هوية'   },
  };

  const filtered = PLAYBOOKS.filter(pb => {
    const typeOk = typeFilter === 'all' || pb.type === typeFilter;
    const sevOk  = sevFilter  === 'all' || pb.severity === sevFilter;
    const q      = search.trim().toLowerCase();
    const searchOk = !q ||
      (pb.title.en + pb.title.ar + pb.desc.en + pb.desc.ar).toLowerCase().includes(q);
    return typeOk && sevOk && searchOk;
  });

  // ── Detail view ───────────────────────────────────────────────────────────
  if (selected) {
    return (
      <div className="px-4 sm:px-6 py-10 max-w-4xl mx-auto">
        <PlaybookDetail
          pb={selected}
          isAr={isAr}
          onBack={() => setSelected(null)}
        />
      </div>
    );
  }

  // ── List view ─────────────────────────────────────────────────────────────
  return (
    <div className="px-4 sm:px-6 py-10 max-w-4xl mx-auto">

      {/* Header */}
      <div className="mb-7">
        <div className="flex items-center gap-2 mb-1">
          <span className="text-2xl">📋</span>
          <h2 className="text-2xl font-bold">{L.title}</h2>
        </div>
        <p className="text-slate-400 text-xs">{L.sub}</p>
      </div>

      {/* Search + Filters */}
      <div className="space-y-3 mb-5">
        <input
          value={search} onChange={e => setSearch(e.target.value)}
          placeholder={L.search}
          className="w-full bg-white/[0.04] border border-white/10 rounded-xl px-4 py-2.5 text-sm text-white placeholder-slate-600 outline-none focus:border-cyan-500/50 transition-all"
        />

        <div className="flex flex-wrap gap-2">
          {/* Type filter */}
          <div className="flex items-center gap-1 flex-wrap">
            {Object.entries(TYPE_LABELS).map(([val, labels]) => (
              <button key={val} onClick={() => setTypeFilter(val)}
                className={`text-[10px] px-2.5 py-1 rounded-lg border font-medium transition-all ${
                  typeFilter === val
                    ? 'bg-cyan-500/20 border-cyan-500/30 text-cyan-400'
                    : 'border-white/5 bg-white/[0.02] text-slate-500 hover:text-slate-300'
                }`}>
                {isAr ? labels.ar : labels.en}
              </button>
            ))}
          </div>

          {/* Severity filter */}
          <div className="flex items-center gap-1">
            {SEV_OPTS.map(s => {
              const sm = s.value !== 'all' ? SEVERITY_META[s.value] : null;
              return (
                <button key={s.value} onClick={() => setSevFilter(s.value)}
                  className={`text-[10px] px-2.5 py-1 rounded-lg border font-medium transition-all ${
                    sevFilter === s.value
                      ? (sm ? `${sm.bg} ${sm.color}` : 'bg-white/10 border-white/20 text-white')
                      : 'border-white/5 bg-white/[0.02] text-slate-500 hover:text-slate-300'
                  }`}>
                  {s.label}
                </button>
              );
            })}
          </div>
        </div>
      </div>

      {/* Grid */}
      {filtered.length === 0 ? (
        <div className="rounded-2xl border border-white/5 bg-white/[0.02] py-16 text-center">
          <div className="text-3xl mb-2">📋</div>
          <p className="text-slate-500 text-sm">{L.empty}</p>
        </div>
      ) : (
        <div className="space-y-2">
          {filtered.map(pb => (
            <PlaybookCard
              key={pb.id}
              pb={pb}
              isAr={isAr}
              progress={progress[pb.id] || {}}
              onClick={() => setSelected(pb)}
            />
          ))}
        </div>
      )}
    </div>
  );
}
