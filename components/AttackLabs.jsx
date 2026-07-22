/**
 * SEC Platform — Cyber Attack Simulation + Labs
 *
 * Props: { lang, isAr }
 *
 * Features:
 *  - 5 pre-built attack scenarios
 *  - Step-by-step walkthrough per scenario
 *  - Simulation Mode: generates fake threat IOCs in the UI (safe sandbox)
 *  - Progress tracker with localStorage persistence
 *  - MITRE ATT&CK badge per scenario
 */

import { useState, useEffect, useCallback } from 'react';
import { LAB_SCENARIOS, DIFFICULTIES, CATEGORIES } from '../lib/labScenarios';

const PROGRESS_KEY = 'sec_lab_progress';

function loadProgress() {
  try { return JSON.parse(localStorage.getItem(PROGRESS_KEY) || '{}'); } catch { return {}; }
}
function saveProgress(p) {
  try { localStorage.setItem(PROGRESS_KEY, JSON.stringify(p)); } catch {}
}

// ── Stars component ──────────────────────────────────────────────────────────
function Stars({ count }) {
  return (
    <span className="flex gap-0.5">
      {[1, 2, 3, 4].map(i => (
        <span key={i} className={i <= count ? 'text-yellow-400' : 'text-slate-700'}>★</span>
      ))}
    </span>
  );
}

// ── Progress ring ─────────────────────────────────────────────────────────────
function ProgressRing({ pct, size = 40, stroke = 4 }) {
  const r   = (size - stroke) / 2;
  const circ = 2 * Math.PI * r;
  const off  = circ * (1 - pct / 100);
  return (
    <svg width={size} height={size} className="rotate-[-90deg]">
      <circle cx={size / 2} cy={size / 2} r={r} fill="none"
        stroke="rgba(255,255,255,0.06)" strokeWidth={stroke} />
      <circle cx={size / 2} cy={size / 2} r={r} fill="none"
        stroke={pct === 100 ? '#22c55e' : '#06b6d4'} strokeWidth={stroke}
        strokeDasharray={circ} strokeDashoffset={off}
        strokeLinecap="round" style={{ transition: 'stroke-dashoffset 0.4s ease' }} />
    </svg>
  );
}

// ── Simulated IOC card (in simulation mode) ───────────────────────────────────
function SimIOCCard({ ioc, isAr }) {
  const SEV = {
    critical: 'text-red-400 bg-red-500/10 border-red-500/20',
    high:     'text-orange-400 bg-orange-500/10 border-orange-500/20',
    medium:   'text-yellow-400 bg-yellow-500/10 border-yellow-500/20',
  };
  const TYPE_ICON = { ip: '🌐', domain: '🔗', signature: '🔍', hash: '#️⃣' };
  return (
    <div className={`flex items-center gap-3 rounded-xl border p-3 ${SEV[ioc.severity] || SEV.medium}`}>
      <span className="text-base">{TYPE_ICON[ioc.type] || '⚠'}</span>
      <span className="font-mono text-sm flex-1 break-all">{ioc.ioc}</span>
      <span className="text-[10px] px-1.5 py-0.5 rounded-full border font-semibold capitalize shrink-0
        border-current opacity-70">
        {ioc.severity}
      </span>
    </div>
  );
}

// ── Step card ─────────────────────────────────────────────────────────────────
function StepCard({ step, index, total, completed, onComplete, lang, isAr, simMode }) {
  const [open, setOpen] = useState(index === 0);

  const PHASE_COLORS = {
    Reconnaissance: 'text-blue-400   bg-blue-500/10   border-blue-500/20',
    Discovery:      'text-blue-400   bg-blue-500/10   border-blue-500/20',
    Exploitation:   'text-red-400    bg-red-500/10    border-red-500/20',
    'Data Exfiltration': 'text-orange-400 bg-orange-500/10 border-orange-500/20',
    'Password Attack':   'text-red-400    bg-red-500/10    border-red-500/20',
    'Credential Stuffing': 'text-orange-400 bg-orange-500/10 border-orange-500/20',
    Enumeration:    'text-yellow-400 bg-yellow-500/10 border-yellow-500/20',
    'Infrastructure Setup': 'text-purple-400 bg-purple-500/10 border-purple-500/20',
    'Email Delivery': 'text-pink-400  bg-pink-500/10   border-pink-500/20',
    'Credential Harvest': 'text-orange-400 bg-orange-500/10 border-orange-500/20',
    Mitigation:     'text-green-400  bg-green-500/10  border-green-500/20',
  };
  const phaseClass = PHASE_COLORS[step.phase] || 'text-slate-400 bg-slate-500/10 border-slate-500/20';

  const T = {
    en: { attack:'⚔ Attack', detect:'👁 Detection', defend:'🛡 Defense', iocs:'🔴 Indicators of Compromise',
          markDone:'Mark Complete', done:'✅ Completed', cmd:'Commands', note:'Note',
          step: `Step ${index + 1} of ${total}` },
    ar: { attack:'⚔ الهجوم', detect:'👁 الكشف', defend:'🛡 الدفاع', iocs:'🔴 مؤشرات الاختراق',
          markDone:'وضع كمكتمل', done:'✅ مكتمل', cmd:'الأوامر', note:'ملاحظة',
          step: `خطوة ${index + 1} من ${total}` },
  }[lang];

  return (
    <div className={`rounded-2xl border overflow-hidden transition-all ${
      completed ? 'border-green-500/25 bg-green-500/5' : 'border-white/5 bg-white/[0.02]'
    }`}>
      {/* Header */}
      <button onClick={() => setOpen(o => !o)}
        className="w-full flex items-center gap-3 p-4 hover:bg-white/[0.02] transition-colors text-left rtl:text-right">
        <div className={`w-8 h-8 rounded-full border flex items-center justify-center text-sm font-bold shrink-0 ${
          completed ? 'border-green-500/40 text-green-400 bg-green-500/10'
                    : 'border-white/10 text-slate-400'
        }`}>
          {completed ? '✓' : index + 1}
        </div>
        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-2 flex-wrap">
            <span className={`text-[10px] px-2 py-0.5 rounded-full border font-semibold ${phaseClass}`}>
              {step.phase}
            </span>
            <span className="text-xs text-slate-500">{T.step}</span>
          </div>
          <div className="text-sm text-white font-medium mt-0.5">
            {isAr ? step.title.ar : step.title.en}
          </div>
        </div>
        <span className="text-slate-600 text-xs shrink-0">{open ? '▲' : '▼'}</span>
      </button>

      {open && (
        <div className="border-t border-white/5 px-4 pb-4 pt-3 space-y-3">
          {/* Attack description */}
          <div className="rounded-xl bg-red-500/5 border border-red-500/15 p-3">
            <div className="text-[10px] text-red-400 font-semibold uppercase tracking-widest mb-1.5">{T.attack}</div>
            <p className="text-sm text-slate-300 leading-relaxed">{isAr ? step.attack.ar : step.attack.en}</p>
          </div>

          {/* Detection */}
          <div className="rounded-xl bg-yellow-500/5 border border-yellow-500/15 p-3">
            <div className="text-[10px] text-yellow-400 font-semibold uppercase tracking-widest mb-1.5">{T.detect}</div>
            <p className="text-sm text-slate-300 leading-relaxed">{isAr ? step.detect.ar : step.detect.en}</p>
          </div>

          {/* IOCs */}
          {step.iocs?.length > 0 && (
            <div>
              <div className="text-[10px] text-red-400 font-semibold uppercase tracking-widest mb-2">{T.iocs}</div>
              <div className="flex flex-wrap gap-1.5">
                {step.iocs.map((ioc, i) => (
                  <span key={i}
                    className="text-xs font-mono px-2 py-0.5 rounded-lg bg-red-500/5 border border-red-500/15 text-red-300">
                    {ioc}
                  </span>
                ))}
              </div>
            </div>
          )}

          {/* Defense */}
          {step.defend && (
            <div className="rounded-xl bg-green-500/5 border border-green-500/15 p-3 space-y-2">
              <div className="text-[10px] text-green-400 font-semibold uppercase tracking-widest">{T.defend}</div>

              {/* Linux cmd */}
              {step.defend.linux && (
                <div>
                  <div className="text-[9px] text-slate-600 mb-1 font-semibold">Linux / macOS</div>
                  <pre className="text-xs text-green-300 bg-black/30 rounded-lg p-2.5 overflow-x-auto whitespace-pre-wrap font-mono">
                    {step.defend.linux}
                  </pre>
                </div>
              )}
              {/* Windows cmd */}
              {step.defend.windows && (
                <div>
                  <div className="text-[9px] text-slate-600 mb-1 font-semibold">Windows</div>
                  <pre className="text-xs text-blue-300 bg-black/30 rounded-lg p-2.5 overflow-x-auto whitespace-pre-wrap font-mono">
                    {step.defend.windows}
                  </pre>
                </div>
              )}
              {step.defend.note && (
                <p className="text-xs text-green-300/70 italic">💡 {step.defend.note}</p>
              )}
            </div>
          )}

          {/* Simulation: show generated IOCs in sim mode */}
          {simMode && step.iocs?.length > 0 && (
            <div className="rounded-xl bg-cyan-500/5 border border-cyan-500/15 p-3">
              <div className="text-[10px] text-cyan-400 font-semibold uppercase tracking-widest mb-2">
                🔬 {isAr ? 'بيانات المحاكاة المُولّدة' : 'Simulated Threat Data'}
              </div>
              <p className="text-[10px] text-cyan-400/60 mb-2">
                {isAr ? 'هذه بيانات وهمية لأغراض التدريب فقط — لا تمثل تهديدات حقيقية.'
                       : 'These are synthetic IOCs generated for training purposes only — not real threats.'}
              </p>
              <div className="flex flex-wrap gap-1.5">
                {step.iocs.map((ioc, i) => (
                  <span key={i}
                    className="text-[10px] font-mono px-2 py-0.5 rounded-lg bg-cyan-500/10 border border-cyan-500/20 text-cyan-300">
                    [SIM] {ioc}
                  </span>
                ))}
              </div>
            </div>
          )}

          {/* Complete button */}
          {!completed && (
            <button onClick={onComplete}
              className="w-full mt-2 py-2.5 rounded-xl border border-cyan-500/30 bg-cyan-500/5 text-cyan-400
                text-sm font-semibold hover:bg-cyan-500/10 transition-all">
              {T.markDone}
            </button>
          )}
          {completed && (
            <div className="text-center text-sm text-green-400 font-semibold">{T.done}</div>
          )}
        </div>
      )}
    </div>
  );
}

// ── Scenario Detail View ──────────────────────────────────────────────────────
function ScenarioView({ scenario, progress, onProgressChange, lang, isAr, onBack }) {
  const [simMode, setSimMode] = useState(false);
  const [simRunning, setSimRunning] = useState(false);

  const diff     = DIFFICULTIES[scenario.difficulty];
  const cat      = CATEGORIES[scenario.category];
  const steps    = scenario.steps;
  const completed= progress[scenario.id]?.completedSteps || {};
  const allDone  = steps.every(s => completed[s.id]);
  const doneCount= Object.keys(completed).length;
  const pct      = Math.round((doneCount / steps.length) * 100);

  const markStep = useCallback((stepId) => {
    const next = { ...completed, [stepId]: true };
    onProgressChange(scenario.id, next);
  }, [completed, scenario.id, onProgressChange]);

  const resetProgress = () => onProgressChange(scenario.id, {});

  const runSimulation = () => {
    setSimRunning(true);
    setSimMode(true);
    setTimeout(() => setSimRunning(false), 1800);
  };

  const T = {
    en: {
      back:'← Back to Labs', mitre:'MITRE ATT&CK', objective:'Objective',
      walkthrough:'Attack Walkthrough', simulatedIOCs:'Simulated IOCs',
      simMode:'Simulation Mode', simOff:'Exit Simulation',
      simBtn:'▶ Run Simulation', simRunning:'Simulating…',
      simNote:'Simulation generates synthetic threat data in a sandboxed environment.',
      reset:'Reset Progress', complete:'🎉 Scenario Complete!',
      progress:'Progress',
    },
    ar: {
      back:'← العودة للمختبرات', mitre:'MITRE ATT&CK', objective:'الهدف',
      walkthrough:'شرح خطوات الهجوم', simulatedIOCs:'IOCs المحاكاة',
      simMode:'وضع المحاكاة', simOff:'الخروج من المحاكاة',
      simBtn:'▶ تشغيل المحاكاة', simRunning:'جاري المحاكاة…',
      simNote:'المحاكاة تُولّد بيانات تهديد وهمية في بيئة آمنة.',
      reset:'إعادة التقدم', complete:'🎉 اكتمل السيناريو!',
      progress:'التقدم',
    },
  }[lang];

  return (
    <div className="space-y-6 animate-fade-in-up">
      {/* Top bar */}
      <div className="flex items-center gap-3 flex-wrap">
        <button onClick={onBack}
          className="text-sm text-slate-400 hover:text-white transition-colors">{T.back}</button>
        <div className="flex-1" />
        {allDone && (
          <span className="text-sm text-green-400 font-bold">{T.complete}</span>
        )}
        <button onClick={resetProgress}
          className="text-[10px] text-slate-600 hover:text-slate-400 transition-colors border border-white/5 rounded-lg px-2 py-1">
          {T.reset}
        </button>
      </div>

      {/* Header card */}
      <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-5">
        <div className="flex items-start gap-4 flex-wrap">
          <div className="text-4xl shrink-0">{scenario.icon}</div>
          <div className="flex-1 min-w-0">
            <div className="flex items-center gap-2 flex-wrap mb-1">
              <span className={`text-[10px] px-2 py-0.5 rounded-full border font-semibold ${diff.cls}`}>
                {isAr ? diff.label_ar : diff.label_en}
              </span>
              <span className="text-[10px] text-slate-500">{cat.icon} {isAr ? '' : cat.label_en}</span>
              <Stars count={diff.stars} />
            </div>
            <h3 className="text-lg font-bold text-white mb-1">
              {isAr ? scenario.title.ar : scenario.title.en}
            </h3>
            <p className="text-sm text-slate-400 leading-relaxed">
              {isAr ? scenario.desc.ar : scenario.desc.en}
            </p>
          </div>
          {/* Progress ring */}
          <div className="flex flex-col items-center gap-1 shrink-0">
            <div className="relative">
              <ProgressRing pct={pct} size={52} stroke={5} />
              <div className="absolute inset-0 flex items-center justify-center">
                <span className="text-[11px] font-bold text-cyan-400">{pct}%</span>
              </div>
            </div>
            <div className="text-[9px] text-slate-600">{T.progress}</div>
          </div>
        </div>

        {/* MITRE badges */}
        {scenario.mitre?.length > 0 && (
          <div className="flex items-center gap-2 flex-wrap mt-3 pt-3 border-t border-white/5">
            <span className="text-[9px] text-slate-600 font-semibold uppercase tracking-widest">{T.mitre}</span>
            {scenario.mitre.map(t => (
              <a key={t}
                href={`https://attack.mitre.org/techniques/${t.replace('.', '/')}`}
                target="_blank" rel="noopener noreferrer"
                className="text-[10px] font-mono px-2 py-0.5 rounded-lg bg-red-500/5 border border-red-500/20
                  text-red-400 hover:bg-red-500/10 transition-colors">
                {t}
              </a>
            ))}
          </div>
        )}

        {/* Objective */}
        <div className="rounded-xl bg-cyan-500/5 border border-cyan-500/15 p-3 mt-3">
          <div className="text-[10px] text-cyan-400 font-semibold uppercase tracking-widest mb-1">{T.objective}</div>
          <p className="text-sm text-slate-300">{isAr ? scenario.objective.ar : scenario.objective.en}</p>
        </div>
      </div>

      {/* Simulation controls */}
      <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-4 flex items-center gap-3 flex-wrap">
        <div className="flex-1 min-w-0">
          <div className="text-sm font-semibold text-white mb-0.5">{T.simMode}</div>
          <p className="text-[11px] text-slate-500">{T.simNote}</p>
        </div>
        {simMode ? (
          <button onClick={() => { setSimMode(false); setSimRunning(false); }}
            className="px-4 py-2 rounded-xl border border-white/10 text-slate-300 text-sm font-semibold
              hover:bg-white/[0.03] transition-all shrink-0">
            {T.simOff}
          </button>
        ) : (
          <button onClick={runSimulation} disabled={simRunning}
            className="px-4 py-2 rounded-xl bg-cyan-500 text-black text-sm font-bold
              hover:bg-cyan-400 transition-all shrink-0 disabled:opacity-50">
            {simRunning ? T.simRunning : T.simBtn}
          </button>
        )}
        {simMode && (
          <div className="w-2 h-2 rounded-full bg-cyan-400 animate-pulse shrink-0" />
        )}
      </div>

      {/* Simulated IOC grid (in sim mode) */}
      {simMode && scenario.simulatedIOCs?.length > 0 && (
        <div className="rounded-2xl border border-cyan-500/20 bg-cyan-500/5 p-4 space-y-2 animate-fade-in-up">
          <div className="text-[10px] text-cyan-400 font-semibold uppercase tracking-widest mb-2">
            🔬 {T.simulatedIOCs}
          </div>
          {scenario.simulatedIOCs.map((ioc, i) => (
            <SimIOCCard key={i} ioc={ioc} isAr={isAr} />
          ))}
        </div>
      )}

      {/* Walkthrough steps */}
      <div>
        <div className="text-xs text-slate-500 font-semibold uppercase tracking-widest mb-3">
          {T.walkthrough} — {doneCount}/{steps.length}
        </div>
        <div className="space-y-3">
          {steps.map((step, i) => (
            <StepCard key={step.id}
              step={step} index={i} total={steps.length}
              completed={!!completed[step.id]}
              onComplete={() => markStep(step.id)}
              lang={lang} isAr={isAr} simMode={simMode}
            />
          ))}
        </div>
      </div>
    </div>
  );
}

// ── Scenario Card (grid) ──────────────────────────────────────────────────────
function ScenarioCard({ scenario, progress, lang, isAr, onClick }) {
  const diff     = DIFFICULTIES[scenario.difficulty];
  const cat      = CATEGORIES[scenario.category];
  const steps    = scenario.steps;
  const completed= progress[scenario.id]?.completedSteps || {};
  const doneCount= Object.keys(completed).length;
  const pct      = Math.round((doneCount / steps.length) * 100);
  const allDone  = pct === 100;

  return (
    <button onClick={onClick}
      className="w-full text-left rtl:text-right rounded-2xl border border-white/5 bg-white/[0.02]
        hover:border-cyan-500/20 hover:bg-white/[0.04] transition-all p-4 group">
      <div className="flex items-start gap-3 mb-3">
        <div className="text-3xl shrink-0 group-hover:scale-110 transition-transform">
          {scenario.icon}
        </div>
        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-2 flex-wrap mb-1">
            <span className={`text-[10px] px-2 py-0.5 rounded-full border font-semibold ${diff.cls}`}>
              {isAr ? diff.label_ar : diff.label_en}
            </span>
            <span className="text-[10px] text-slate-500">{cat.icon}</span>
          </div>
          <div className="text-sm font-bold text-white group-hover:text-cyan-400 transition-colors leading-snug">
            {isAr ? scenario.title.ar : scenario.title.en}
          </div>
        </div>
        <div className="shrink-0">
          <div className="relative">
            <ProgressRing pct={pct} size={36} stroke={3} />
            <div className="absolute inset-0 flex items-center justify-center">
              <span className="text-[9px] font-bold text-cyan-400">{pct}%</span>
            </div>
          </div>
        </div>
      </div>

      <p className="text-xs text-slate-500 leading-relaxed line-clamp-2 mb-3">
        {isAr ? scenario.desc.ar : scenario.desc.en}
      </p>

      <div className="flex items-center gap-3">
        <div className="flex-1 h-1 rounded-full bg-white/5">
          <div className="h-full rounded-full transition-all duration-500"
            style={{ width: `${pct}%`, background: allDone ? '#22c55e' : '#06b6d4' }} />
        </div>
        <Stars count={diff.stars} />
        {allDone && <span className="text-green-400 text-xs font-bold">✓</span>}
      </div>

      <div className="flex flex-wrap gap-1 mt-2">
        {scenario.mitre?.slice(0, 3).map(t => (
          <span key={t}
            className="text-[9px] font-mono px-1.5 py-0.5 rounded-md bg-red-500/5 border border-red-500/15 text-red-400">
            {t}
          </span>
        ))}
      </div>
    </button>
  );
}

// ── Overall Stats bar ─────────────────────────────────────────────────────────
function StatsBar({ progress, lang, isAr }) {
  const total    = LAB_SCENARIOS.length;
  const completed= LAB_SCENARIOS.filter(s => {
    const cp = progress[s.id]?.completedSteps || {};
    return s.steps.every(st => cp[st.id]);
  }).length;
  const totalSteps    = LAB_SCENARIOS.reduce((a, s) => a + s.steps.length, 0);
  const completedSteps= LAB_SCENARIOS.reduce((a, s) => {
    return a + Object.keys(progress[s.id]?.completedSteps || {}).length;
  }, 0);
  const overallPct = Math.round((completedSteps / totalSteps) * 100);

  const T = {
    en: { scenarios:'Scenarios', steps:'Steps', progress:'Overall Progress', labs:'Attack Labs' },
    ar: { scenarios:'السيناريوهات', steps:'الخطوات', progress:'التقدم الكلي', labs:'مختبرات الهجوم' },
  }[lang];

  return (
    <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-4">
      <div className="flex items-center justify-between mb-3 flex-wrap gap-3">
        <div>
          <h3 className="text-lg font-bold">{T.labs}</h3>
          <p className="text-xs text-slate-500">
            {isAr
              ? 'بيئات تدريبية تفاعلية لتعلم كيفية الكشف عن الهجمات والتصدي لها'
              : 'Interactive training environments — learn to detect and respond to real attacks'}
          </p>
        </div>
        <div className="flex gap-4">
          <div className="text-center">
            <div className="text-xl font-bold text-cyan-400">{completed}/{total}</div>
            <div className="text-[9px] text-slate-600">{T.scenarios}</div>
          </div>
          <div className="text-center">
            <div className="text-xl font-bold text-cyan-400">{completedSteps}/{totalSteps}</div>
            <div className="text-[9px] text-slate-600">{T.steps}</div>
          </div>
          <div className="text-center">
            <div className="text-xl font-bold text-green-400">{overallPct}%</div>
            <div className="text-[9px] text-slate-600">{T.progress}</div>
          </div>
        </div>
      </div>
      <div className="h-1.5 rounded-full bg-white/5">
        <div className="h-full rounded-full bg-gradient-to-r from-cyan-500 to-blue-500 transition-all duration-700"
          style={{ width: `${overallPct}%` }} />
      </div>
    </div>
  );
}

// ── Main Component ─────────────────────────────────────────────────────────────
export default function AttackLabs({ lang = 'en', isAr = false }) {
  const [selected, setSelected] = useState(null);
  const [progress, setProgress] = useState({});
  const [filterDiff, setFilterDiff] = useState('all');

  // Load progress from localStorage on mount
  useEffect(() => {
    setProgress(loadProgress());
  }, []);

  const updateProgress = useCallback((scenarioId, completedSteps) => {
    setProgress(prev => {
      const next = { ...prev, [scenarioId]: { completedSteps } };
      saveProgress(next);
      return next;
    });
  }, []);

  const T = {
    en: { filter: 'Filter:', all: 'All', noFilter: 'No scenarios match this filter.' },
    ar: { filter: 'تصفية:', all: 'الكل', noFilter: 'لا سيناريوهات تطابق هذا الفلتر.' },
  }[lang];

  const filtered = filterDiff === 'all'
    ? LAB_SCENARIOS
    : LAB_SCENARIOS.filter(s => s.difficulty === filterDiff);

  if (selected) {
    return (
      <ScenarioView
        scenario={selected}
        progress={progress}
        onProgressChange={updateProgress}
        lang={lang} isAr={isAr}
        onBack={() => setSelected(null)}
      />
    );
  }

  return (
    <div className="space-y-6 animate-fade-in-up">
      {/* Stats bar */}
      <StatsBar progress={progress} lang={lang} isAr={isAr} />

      {/* Difficulty filter */}
      <div className={`flex items-center gap-2 flex-wrap ${isAr ? 'flex-row-reverse' : ''}`}>
        <span className="text-xs text-slate-600">{T.filter}</span>
        <button onClick={() => setFilterDiff('all')}
          className={`text-xs px-3 py-1.5 rounded-lg border transition-all ${
            filterDiff === 'all'
              ? 'border-cyan-500/40 bg-cyan-500/10 text-cyan-400'
              : 'border-white/10 text-slate-500 hover:text-white'
          }`}>
          {T.all}
        </button>
        {Object.entries(DIFFICULTIES).map(([key, d]) => (
          <button key={key} onClick={() => setFilterDiff(filterDiff === key ? 'all' : key)}
            className={`text-xs px-3 py-1.5 rounded-lg border transition-all ${
              filterDiff === key ? d.cls : 'border-white/10 text-slate-500 hover:text-white'
            }`}>
            {isAr ? d.label_ar : d.label_en}
          </button>
        ))}
      </div>

      {/* Scenario grid */}
      {filtered.length === 0 ? (
        <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-10 text-center">
          <p className="text-slate-400 text-sm">{T.noFilter}</p>
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {filtered.map(s => (
            <ScenarioCard key={s.id} scenario={s} progress={progress}
              lang={lang} isAr={isAr}
              onClick={() => setSelected(s)}
            />
          ))}
        </div>
      )}
    </div>
  );
}
