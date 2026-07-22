/**
 * SEC Platform — Incident Management
 * List view + Detail view + Timeline + Status Workflow
 *
 * Props: { lang, isAr, uid, refreshKey }
 * refreshKey: increment from parent to trigger re-fetch (used after auto-create)
 */

import { useState, useEffect, useCallback } from 'react';
import {
  getIncidents, addIncident, updateIncident, removeIncident,
  addTimelineEvent, nextStatus,
  statusMeta, severityMeta,
} from '../lib/incidentStore';

// ── Constants ─────────────────────────────────────────────────────────────────

const TYPE_OPTS = [
  { value: 'malware',        en: 'Malware',           ar: 'برمجية خبيثة'      },
  { value: 'intrusion',      en: 'Intrusion',          ar: 'اختراق'             },
  { value: 'vulnerability',  en: 'Vulnerability',      ar: 'ثغرة أمنية'         },
  { value: 'phishing',       en: 'Phishing',           ar: 'تصيد احتيالي'       },
  { value: 'dos',            en: 'DoS / DDoS',         ar: 'هجوم حجب خدمة'     },
  { value: 'data_leak',      en: 'Data Leak',          ar: 'تسريب بيانات'       },
  { value: 'ransomware',     en: 'Ransomware',         ar: 'فدية'               },
  { value: 'other',          en: 'Other',              ar: 'أخرى'               },
];

const SEV_OPTS = [
  { value: 'critical', en: 'Critical', ar: 'حرج'   },
  { value: 'high',     en: 'High',     ar: 'عالٍ'  },
  { value: 'medium',   en: 'Medium',   ar: 'متوسط' },
  { value: 'low',      en: 'Low',      ar: 'منخفض' },
];

const STATUS_FLOW = ['open', 'investigating', 'resolved', 'closed'];

const EV_TYPE_META = {
  created:     { icon: '🆕', color: 'text-cyan-400'    },
  note:        { icon: '📝', color: 'text-slate-300'   },
  status_change:{ icon: '🔄', color: 'text-orange-400' },
  linked:      { icon: '🔗', color: 'text-blue-400'    },
  auto:        { icon: '⚡', color: 'text-yellow-400'  },
};

// ── Helpers ───────────────────────────────────────────────────────────────────

function fmtDate(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  return d.toLocaleDateString() + ' ' + d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}

function fmtRelative(iso) {
  if (!iso) return '';
  const diff = Date.now() - new Date(iso).getTime();
  const mins  = Math.floor(diff / 60000);
  if (mins < 1)  return 'just now';
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24)  return `${hrs}h ago`;
  return `${Math.floor(hrs / 24)}d ago`;
}

// ── Create Form ───────────────────────────────────────────────────────────────

function CreateForm({ isAr, onSubmit, onCancel }) {
  const [form, setForm] = useState({
    title: '', description: '', severity: 'high', type: 'other',
    assignee: '', affectedSystems: '', impact: '',
    linkedAssets: '', linkedIOCs: '',
  });
  const [busy, setBusy] = useState(false);

  const set = (k, v) => setForm(f => ({ ...f, [k]: v }));

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!form.title.trim()) return;
    setBusy(true);
    await onSubmit({
      ...form,
      linkedAssets: form.linkedAssets ? form.linkedAssets.split(',').map(s => s.trim()).filter(Boolean) : [],
      linkedIOCs:   form.linkedIOCs   ? form.linkedIOCs.split(',').map(s => s.trim()).filter(Boolean) : [],
    });
    setBusy(false);
  };

  const L = {
    title:       isAr ? 'عنوان الحادث *'      : 'Incident Title *',
    desc:        isAr ? 'الوصف'                : 'Description',
    sev:         isAr ? 'الخطورة'              : 'Severity',
    type:        isAr ? 'النوع'                : 'Type',
    assignee:    isAr ? 'المسؤول'              : 'Assignee',
    affected:    isAr ? 'الأنظمة المتأثرة'     : 'Affected Systems',
    impact:      isAr ? 'التأثير المتوقع'       : 'Business Impact',
    assets:      isAr ? 'الأصول المرتبطة (فصل بفاصلة)' : 'Linked Assets (comma-separated)',
    iocs:        isAr ? 'IOCs المرتبطة (فصل بفاصلة)'   : 'Linked IOCs (comma-separated)',
    create:      isAr ? 'إنشاء الحادث'         : 'Create Incident',
    cancel:      isAr ? 'إلغاء'                : 'Cancel',
  };

  return (
    <form onSubmit={handleSubmit} className="space-y-4">
      {/* Title */}
      <div>
        <label className="block text-[11px] text-slate-500 mb-1">{L.title}</label>
        <input
          value={form.title} onChange={e => set('title', e.target.value)}
          required
          className="w-full bg-white/[0.04] border border-white/10 rounded-xl px-3 py-2.5 text-sm text-white placeholder-slate-600 outline-none focus:border-cyan-500/50 transition-all"
          placeholder={isAr ? 'مثال: كشف برمجية خبيثة على server-01' : 'e.g. Malware detected on server-01'}
        />
      </div>

      {/* Severity + Type row */}
      <div className="grid grid-cols-2 gap-3">
        <div>
          <label className="block text-[11px] text-slate-500 mb-1.5">{L.sev}</label>
          <div className="flex flex-wrap gap-1.5">
            {SEV_OPTS.map(s => {
              const sm = severityMeta(s.value);
              return (
                <button key={s.value} type="button"
                  onClick={() => set('severity', s.value)}
                  className={`text-[10px] px-2.5 py-1 rounded-lg border font-semibold transition-all ${
                    form.severity === s.value ? `${sm.bg} ${sm.color}` : 'border-white/10 bg-white/[0.02] text-slate-500 hover:text-white'
                  }`}>
                  {isAr ? s.ar : s.en}
                </button>
              );
            })}
          </div>
        </div>
        <div>
          <label className="block text-[11px] text-slate-500 mb-1.5">{L.type}</label>
          <select
            value={form.type} onChange={e => set('type', e.target.value)}
            className="w-full bg-[#0a1628] border border-white/10 rounded-xl px-3 py-2 text-xs text-white outline-none focus:border-cyan-500/50 transition-all">
            {TYPE_OPTS.map(o => (
              <option key={o.value} value={o.value}>{isAr ? o.ar : o.en}</option>
            ))}
          </select>
        </div>
      </div>

      {/* Description */}
      <div>
        <label className="block text-[11px] text-slate-500 mb-1">{L.desc}</label>
        <textarea
          value={form.description} onChange={e => set('description', e.target.value)}
          rows={3}
          className="w-full bg-white/[0.04] border border-white/10 rounded-xl px-3 py-2 text-sm text-white placeholder-slate-600 outline-none focus:border-cyan-500/50 transition-all resize-none"
          placeholder={isAr ? 'ما الذي حدث بالضبط؟' : 'What happened exactly?'}
        />
      </div>

      {/* Assignee + Affected systems */}
      <div className="grid grid-cols-2 gap-3">
        <div>
          <label className="block text-[11px] text-slate-500 mb-1">{L.assignee}</label>
          <input
            value={form.assignee} onChange={e => set('assignee', e.target.value)}
            className="w-full bg-white/[0.04] border border-white/10 rounded-xl px-3 py-2 text-xs text-white placeholder-slate-600 outline-none focus:border-cyan-500/50 transition-all"
            placeholder="analyst@example.com"
          />
        </div>
        <div>
          <label className="block text-[11px] text-slate-500 mb-1">{L.affected}</label>
          <input
            value={form.affectedSystems} onChange={e => set('affectedSystems', e.target.value)}
            className="w-full bg-white/[0.04] border border-white/10 rounded-xl px-3 py-2 text-xs text-white placeholder-slate-600 outline-none focus:border-cyan-500/50 transition-all"
            placeholder="server-01, db-02"
          />
        </div>
      </div>

      {/* Linked assets + IOCs */}
      <div className="grid grid-cols-2 gap-3">
        <div>
          <label className="block text-[11px] text-slate-500 mb-1">{L.assets}</label>
          <input
            value={form.linkedAssets} onChange={e => set('linkedAssets', e.target.value)}
            className="w-full bg-white/[0.04] border border-white/10 rounded-xl px-3 py-2 text-xs text-white placeholder-slate-600 outline-none focus:border-cyan-500/50 transition-all"
            placeholder="192.168.1.1, example.com"
          />
        </div>
        <div>
          <label className="block text-[11px] text-slate-500 mb-1">{L.iocs}</label>
          <input
            value={form.linkedIOCs} onChange={e => set('linkedIOCs', e.target.value)}
            className="w-full bg-white/[0.04] border border-white/10 rounded-xl px-3 py-2 text-xs text-white placeholder-slate-600 outline-none focus:border-cyan-500/50 transition-all"
            placeholder="8.8.8.8, malware.com"
          />
        </div>
      </div>

      {/* Actions */}
      <div className="flex gap-2 pt-2">
        <button
          type="submit" disabled={busy || !form.title.trim()}
          className="flex-1 py-2.5 rounded-xl bg-cyan-500 text-black font-bold text-sm hover:bg-cyan-400 transition-all disabled:opacity-40">
          {busy ? (isAr ? 'جاري الإنشاء…' : 'Creating…') : L.create}
        </button>
        <button type="button" onClick={onCancel}
          className="px-5 py-2.5 rounded-xl border border-white/10 text-slate-400 hover:text-white text-sm transition-all">
          {L.cancel}
        </button>
      </div>
    </form>
  );
}

// ── Status Stepper ────────────────────────────────────────────────────────────

function StatusStepper({ current, isAr, onAdvance, busy }) {
  return (
    <div className="flex items-center gap-0">
      {STATUS_FLOW.map((s, i) => {
        const m       = statusMeta(s, isAr);
        const isDone  = STATUS_FLOW.indexOf(current) > i;
        const isCurr  = current === s;
        const canNext = isCurr && nextStatus(current);
        return (
          <div key={s} className="flex items-center">
            <div className={`relative flex flex-col items-center ${canNext ? 'cursor-pointer group' : ''}`}
              onClick={() => canNext && !busy && onAdvance()}>
              <div className={`w-6 h-6 rounded-full flex items-center justify-center text-[9px] font-bold border transition-all
                ${isDone  ? 'bg-green-500/20 border-green-500/40 text-green-400' :
                  isCurr  ? `${m.bg} ${m.color} ring-1 ring-current/30` :
                  'bg-white/[0.02] border-white/10 text-slate-600'}`}>
                {isDone ? '✓' : i + 1}
              </div>
              <span className={`absolute -bottom-5 text-[9px] whitespace-nowrap ${isCurr ? m.color : isDone ? 'text-green-600' : 'text-slate-700'}`}>
                {m.label}
              </span>
              {canNext && (
                <span className="absolute -bottom-[1.7rem] text-[8px] text-cyan-500 opacity-0 group-hover:opacity-100 transition-all whitespace-nowrap">
                  {isAr ? '← تقدم' : 'advance →'}
                </span>
              )}
            </div>
            {i < STATUS_FLOW.length - 1 && (
              <div className={`w-8 h-[1px] mx-1 ${isDone ? 'bg-green-500/30' : 'bg-white/5'}`} />
            )}
          </div>
        );
      })}
    </div>
  );
}

// ── Incident Detail ───────────────────────────────────────────────────────────

function IncidentDetail({ incident, isAr, uid, onUpdate, onDelete, onBack }) {
  const [noteText, setNoteText]   = useState('');
  const [busy, setBusy]           = useState(false);
  const [localInc, setLocalInc]   = useState(incident);
  const [confirmDel, setConfirmDel] = useState(false);

  const sm = statusMeta(localInc.status, isAr);
  const sv = severityMeta(localInc.severity, isAr);
  const typeLabel = TYPE_OPTS.find(t => t.value === localInc.type);

  const handleAdvance = async () => {
    const ns = nextStatus(localInc.status);
    if (!ns || !uid) return;
    setBusy(true);
    const now = new Date().toISOString();
    const patch = {
      status: ns,
      ...(ns === 'resolved' ? { resolvedAt: now } : {}),
      ...(ns === 'closed'   ? { closedAt:   now } : {}),
    };
    await updateIncident(uid, localInc.id, patch);
    const updated = await addTimelineEvent(uid, { ...localInc, ...patch }, {
      type:    'status_change',
      content: isAr
        ? `تم تغيير الحالة إلى: ${statusMeta(ns, isAr).label}`
        : `Status changed to: ${statusMeta(ns, false).label}`,
    });
    setLocalInc(updated);
    onUpdate(updated);
    setBusy(false);
  };

  const handleAddNote = async () => {
    const txt = noteText.trim();
    if (!txt || !uid) return;
    setBusy(true);
    const updated = await addTimelineEvent(uid, localInc, { type: 'note', content: txt });
    setLocalInc(updated);
    onUpdate(updated);
    setNoteText('');
    setBusy(false);
  };

  const handleDelete = async () => {
    if (!uid) return;
    await removeIncident(uid, localInc.id);
    onDelete(localInc.id);
    onBack();
  };

  const L = {
    back:     isAr ? '→ رجوع' : '← Back',
    status:   isAr ? 'الحالة' : 'Status',
    advance:  isAr ? 'تقدم في الحالة' : 'Advance Status',
    timeline: isAr ? 'السجل الزمني' : 'Timeline',
    addNote:  isAr ? 'أضف ملاحظة' : 'Add Note',
    notePH:   isAr ? 'أضف ملاحظة أو تحديث للتحقيق…' : 'Add investigation note or update…',
    submit:   isAr ? 'إضافة' : 'Add',
    assets:   isAr ? 'الأصول المرتبطة' : 'Linked Assets',
    iocs:     isAr ? 'IOCs المرتبطة' : 'Linked IOCs',
    affected: isAr ? 'الأنظمة المتأثرة' : 'Affected Systems',
    assignee: isAr ? 'المسؤول' : 'Assignee',
    source:   isAr ? 'المصدر' : 'Source',
    created:  isAr ? 'وقت الإنشاء' : 'Created',
    resolved: isAr ? 'وقت الحل' : 'Resolved',
    del:      isAr ? 'حذف' : 'Delete',
    delConf:  isAr ? 'تأكيد الحذف؟' : 'Confirm delete?',
    yes:      isAr ? 'نعم' : 'Yes',
    no:       isAr ? 'لا' : 'No',
    autoSrc:  isAr ? 'كشف تلقائي' : 'Auto-detected',
    manSrc:   isAr ? 'يدوي' : 'Manual',
    noUid:    isAr ? 'سجّل الدخول لحفظ التغييرات' : 'Sign in to save changes',
  };

  return (
    <div className="animate-fade-in-up">
      {/* Back bar */}
      <div className="flex items-center justify-between mb-5">
        <button onClick={onBack} className="flex items-center gap-1.5 text-xs text-slate-400 hover:text-cyan-400 transition-colors">
          {L.back}
        </button>
        {!uid && (
          <span className="text-[10px] text-yellow-400/70 bg-yellow-500/10 border border-yellow-500/20 px-2 py-1 rounded-lg">{L.noUid}</span>
        )}
      </div>

      {/* Header card */}
      <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-5 mb-4">
        <div className="flex items-start justify-between gap-3 mb-4">
          <div className="flex-1 min-w-0">
            <h3 className="text-lg font-bold text-white leading-snug mb-1">{localInc.title}</h3>
            <div className="flex flex-wrap items-center gap-2">
              <span className={`text-[10px] px-2 py-0.5 rounded-lg border font-bold ${sv.bg} ${sv.color}`}>
                {sv.label}
              </span>
              <span className={`text-[10px] px-2 py-0.5 rounded-lg border font-semibold ${sm.bg} ${sm.color}`}>
                {sm.label}
              </span>
              {typeLabel && (
                <span className="text-[10px] text-slate-500 bg-white/[0.03] border border-white/5 px-2 py-0.5 rounded-lg">
                  {isAr ? typeLabel.ar : typeLabel.en}
                </span>
              )}
              <span className="text-[10px] text-slate-600">
                {localInc.source === 'auto_monitor' || localInc.source === 'auto_ioc'
                  ? L.autoSrc : L.manSrc} · {fmtRelative(localInc.createdAt)}
              </span>
            </div>
          </div>

          {/* Delete */}
          <div className="shrink-0">
            {!confirmDel ? (
              <button onClick={() => setConfirmDel(true)}
                className="text-[10px] text-slate-600 hover:text-red-400 border border-white/5 hover:border-red-500/20 px-2.5 py-1 rounded-lg transition-all">
                {L.del}
              </button>
            ) : (
              <div className="flex items-center gap-1.5">
                <span className="text-[10px] text-red-400">{L.delConf}</span>
                <button onClick={handleDelete} className="text-[10px] text-red-400 border border-red-500/30 px-2 py-1 rounded-lg hover:bg-red-500/10 transition-all">{L.yes}</button>
                <button onClick={() => setConfirmDel(false)} className="text-[10px] text-slate-500 border border-white/10 px-2 py-1 rounded-lg transition-all">{L.no}</button>
              </div>
            )}
          </div>
        </div>

        {localInc.description && (
          <p className="text-sm text-slate-300 leading-relaxed mb-4">{localInc.description}</p>
        )}

        {/* Status stepper */}
        <div className="mb-8 mt-4">
          <div className="text-[10px] text-slate-500 uppercase tracking-widest font-semibold mb-4">{L.status}</div>
          <StatusStepper current={localInc.status} isAr={isAr} onAdvance={handleAdvance} busy={busy} />
        </div>

        {/* Metadata grid */}
        <div className="grid sm:grid-cols-2 gap-x-8 gap-y-2 text-xs mt-2 pt-4 border-t border-white/5">
          {localInc.assignee && (
            <div className="flex gap-2"><span className="text-slate-500 w-28 shrink-0">{L.assignee}:</span><span className="text-slate-300">{localInc.assignee}</span></div>
          )}
          {localInc.affectedSystems && (
            <div className="flex gap-2"><span className="text-slate-500 w-28 shrink-0">{L.affected}:</span><span className="text-slate-300">{localInc.affectedSystems}</span></div>
          )}
          <div className="flex gap-2"><span className="text-slate-500 w-28 shrink-0">{L.created}:</span><span className="text-slate-300">{fmtDate(localInc.createdAt)}</span></div>
          {localInc.resolvedAt && (
            <div className="flex gap-2"><span className="text-slate-500 w-28 shrink-0">{L.resolved}:</span><span className="text-slate-300">{fmtDate(localInc.resolvedAt)}</span></div>
          )}
          {localInc.linkedAssets?.length > 0 && (
            <div className="flex gap-2 sm:col-span-2"><span className="text-slate-500 w-28 shrink-0">{L.assets}:</span>
              <div className="flex flex-wrap gap-1">
                {localInc.linkedAssets.map((a, i) => (
                  <span key={i} className="font-mono text-[10px] bg-blue-500/10 border border-blue-500/20 text-blue-400 px-1.5 py-0.5 rounded">{a}</span>
                ))}
              </div>
            </div>
          )}
          {localInc.linkedIOCs?.length > 0 && (
            <div className="flex gap-2 sm:col-span-2"><span className="text-slate-500 w-28 shrink-0">{L.iocs}:</span>
              <div className="flex flex-wrap gap-1">
                {localInc.linkedIOCs.map((ioc, i) => (
                  <span key={i} className="font-mono text-[10px] bg-red-500/10 border border-red-500/20 text-red-400 px-1.5 py-0.5 rounded">{ioc}</span>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Timeline */}
      <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-5">
        <div className="text-[10px] text-slate-500 uppercase tracking-widest font-semibold mb-4">{L.timeline}</div>

        {/* Note input */}
        {uid && (
          <div className="flex gap-2 mb-5">
            <textarea
              value={noteText} onChange={e => setNoteText(e.target.value)}
              rows={2}
              placeholder={L.notePH}
              className="flex-1 bg-white/[0.04] border border-white/10 rounded-xl px-3 py-2 text-xs text-white placeholder-slate-600 outline-none focus:border-cyan-500/50 transition-all resize-none"
              onKeyDown={e => { if (e.key === 'Enter' && e.ctrlKey) handleAddNote(); }}
            />
            <button
              onClick={handleAddNote} disabled={busy || !noteText.trim()}
              className="px-4 py-2 rounded-xl bg-cyan-500/20 border border-cyan-500/30 text-cyan-400 text-xs font-semibold hover:bg-cyan-500/30 transition-all disabled:opacity-40 self-end">
              {busy ? '…' : L.submit}
            </button>
          </div>
        )}

        {/* Events */}
        <div className="space-y-3">
          {[...(localInc.timeline || [])].reverse().map((ev, i) => {
            const evm = EV_TYPE_META[ev.type] || EV_TYPE_META.note;
            return (
              <div key={ev.id || i} className="flex gap-3 animate-fade-in">
                <div className="flex flex-col items-center">
                  <div className="w-7 h-7 rounded-full bg-white/[0.03] border border-white/10 flex items-center justify-center text-xs shrink-0">
                    {evm.icon}
                  </div>
                  {i < (localInc.timeline || []).length - 1 && (
                    <div className="w-[1px] flex-1 bg-white/5 mt-1 min-h-[12px]" />
                  )}
                </div>
                <div className="flex-1 pb-3">
                  <div className={`text-xs leading-relaxed ${evm.color}`}>{ev.content}</div>
                  <div className="text-[10px] text-slate-600 mt-0.5">{fmtDate(ev.timestamp)}</div>
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}

// ── Incident Card (list row) ──────────────────────────────────────────────────

function IncidentCard({ incident, isAr, onClick }) {
  const sm = statusMeta(incident.status, isAr);
  const sv = severityMeta(incident.severity, isAr);
  const typeLabel = TYPE_OPTS.find(t => t.value === incident.type);

  return (
    <div
      onClick={onClick}
      className="flex items-center gap-3 px-4 py-3.5 rounded-xl border border-white/5 bg-white/[0.02] hover:bg-white/[0.04] hover:border-white/10 cursor-pointer transition-all group animate-fade-in">
      {/* Severity dot */}
      <div className={`w-2 h-2 rounded-full shrink-0 ${sv.color.replace('text-', 'bg-').replace('-400', '-500')}`} />

      {/* Main */}
      <div className="flex-1 min-w-0">
        <div className="text-sm font-semibold text-white truncate group-hover:text-cyan-100 transition-colors">
          {incident.title}
        </div>
        <div className="flex items-center gap-2 mt-0.5 flex-wrap">
          {typeLabel && (
            <span className="text-[9px] text-slate-500">{isAr ? typeLabel.ar : typeLabel.en}</span>
          )}
          {incident.linkedAssets?.length > 0 && (
            <span className="text-[9px] text-blue-500/70 font-mono">🔗 {incident.linkedAssets.slice(0, 2).join(', ')}{incident.linkedAssets.length > 2 ? ` +${incident.linkedAssets.length - 2}` : ''}</span>
          )}
        </div>
      </div>

      {/* Meta */}
      <div className="flex items-center gap-2 shrink-0">
        <span className={`text-[9px] px-2 py-0.5 rounded border font-bold ${sv.bg} ${sv.color}`}>{sv.label}</span>
        <span className={`text-[9px] px-2 py-0.5 rounded border font-semibold ${sm.bg} ${sm.color}`}>{sm.label}</span>
        <span className="text-[10px] text-slate-600 hidden sm:block">{fmtRelative(incident.createdAt)}</span>
      </div>
    </div>
  );
}

// ── Main Component ────────────────────────────────────────────────────────────

export default function IncidentManager({ lang, isAr, uid, refreshKey = 0 }) {
  const [incidents,   setIncidents]   = useState([]);
  const [loading,     setLoading]     = useState(false);
  const [selected,    setSelected]    = useState(null); // incident in detail view
  const [showCreate,  setShowCreate]  = useState(false);
  const [statusFilter, setStatusFilter] = useState('all'); // 'all' | 'open' | 'investigating' | 'resolved' | 'closed'
  const [sevFilter,    setSevFilter]    = useState('all'); // 'all' | 'critical' | 'high' | 'medium' | 'low'

  // Translations
  const L = {
    title:    isAr ? 'إدارة الحوادث' : 'Incident Management',
    sub:      isAr ? 'تتبع الحوادث الأمنية · سجل زمني · سير العمل' : 'Track security incidents · Timeline · Workflow',
    new:      isAr ? '+ حادث جديد' : '+ New Incident',
    all:      isAr ? 'الكل' : 'All',
    empty:    isAr ? 'لا حوادث — ابدأ بإنشاء حادث جديد' : 'No incidents — create one to start',
    emptyFilter: isAr ? 'لا حوادث بهذه الفلاتر' : 'No incidents match the current filters',
    filter:   isAr ? 'تصفية' : 'Filter',
    stats: {
      total:         isAr ? 'إجمالي' : 'Total',
      open:          isAr ? 'مفتوح' : 'Open',
      investigating: isAr ? 'تحت التحقيق' : 'Investigating',
      resolved:      isAr ? 'محلول' : 'Resolved',
    },
    guestNote: isAr ? 'سجّل الدخول لحفظ الحوادث' : 'Sign in to save incidents',
    createTitle: isAr ? 'إنشاء حادث جديد' : 'Create New Incident',
  };

  // Load incidents
  useEffect(() => {
    if (!uid) { setIncidents([]); return; }
    setLoading(true);
    getIncidents(uid)
      .then(setIncidents)
      .catch(() => {})
      .finally(() => setLoading(false));
  }, [uid, refreshKey]);

  const handleCreate = async (data) => {
    if (!uid) return;
    const inc = await addIncident(uid, { ...data, source: 'manual' });
    setIncidents(prev => [inc, ...prev]);
    setShowCreate(false);
  };

  const handleUpdate = (updated) => {
    setIncidents(prev => prev.map(i => i.id === updated.id ? updated : i));
  };

  const handleDelete = (id) => {
    setIncidents(prev => prev.filter(i => i.id !== id));
  };

  // Stats
  const stats = {
    total:         incidents.length,
    open:          incidents.filter(i => i.status === 'open').length,
    investigating: incidents.filter(i => i.status === 'investigating').length,
    resolved:      incidents.filter(i => i.status === 'resolved').length,
  };

  // Filtered list
  const filtered = incidents.filter(inc => {
    const okStatus = statusFilter === 'all' || inc.status === statusFilter;
    const okSev    = sevFilter    === 'all' || inc.severity === sevFilter;
    return okStatus && okSev;
  });

  // ── Detail view ───────────────────────────────────────────────────────────

  if (selected) {
    return (
      <div className="px-4 sm:px-6 py-10 max-w-4xl mx-auto">
        <IncidentDetail
          incident={selected}
          isAr={isAr} uid={uid}
          onUpdate={(upd) => { handleUpdate(upd); setSelected(upd); }}
          onDelete={handleDelete}
          onBack={() => setSelected(null)}
        />
      </div>
    );
  }

  // ── Create view ───────────────────────────────────────────────────────────

  if (showCreate) {
    return (
      <div className="px-4 sm:px-6 py-10 max-w-4xl mx-auto">
        <div className="mb-6">
          <button onClick={() => setShowCreate(false)} className="text-xs text-slate-400 hover:text-cyan-400 transition-colors">
            {isAr ? '→ رجوع' : '← Back'}
          </button>
        </div>
        <h3 className="text-lg font-bold mb-5">{L.createTitle}</h3>
        <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-6">
          <CreateForm isAr={isAr} onSubmit={handleCreate} onCancel={() => setShowCreate(false)} />
        </div>
      </div>
    );
  }

  // ── List view ─────────────────────────────────────────────────────────────

  return (
    <div className="px-4 sm:px-6 py-10 max-w-4xl mx-auto">

      {/* Header */}
      <div className="flex items-start justify-between mb-6 gap-3 flex-wrap">
        <div>
          <div className="flex items-center gap-2 mb-1">
            <span className="text-2xl">🚨</span>
            <h2 className="text-2xl font-bold">{L.title}</h2>
          </div>
          <p className="text-slate-400 text-xs">{L.sub}</p>
        </div>
        <button
          onClick={() => uid ? setShowCreate(true) : null}
          title={!uid ? L.guestNote : ''}
          className={`px-4 py-2 rounded-xl text-sm font-semibold transition-all ${
            uid
              ? 'bg-cyan-500 text-black hover:bg-cyan-400 shadow-lg shadow-cyan-500/20'
              : 'bg-white/5 border border-white/10 text-slate-500 cursor-not-allowed'
          }`}>
          {L.new}
        </button>
      </div>

      {/* Guest note */}
      {!uid && (
        <div className="rounded-xl border border-yellow-500/20 bg-yellow-500/[0.04] px-4 py-3 mb-5 text-xs text-yellow-400/80 flex items-center gap-2">
          🔒 {L.guestNote}
        </div>
      )}

      {/* Stats row */}
      {incidents.length > 0 && (
        <div className="grid grid-cols-4 gap-3 mb-5">
          {[
            { label: L.stats.total,         value: stats.total,         color: 'text-white'       },
            { label: L.stats.open,          value: stats.open,          color: 'text-red-400'     },
            { label: L.stats.investigating, value: stats.investigating, color: 'text-orange-400'  },
            { label: L.stats.resolved,      value: stats.resolved,      color: 'text-green-400'   },
          ].map((s, i) => (
            <div key={i} className="rounded-xl border border-white/5 bg-white/[0.02] px-4 py-3 text-center">
              <div className={`text-2xl font-black ${s.color}`}>{s.value}</div>
              <div className="text-[10px] text-slate-500 mt-0.5">{s.label}</div>
            </div>
          ))}
        </div>
      )}

      {/* Filters */}
      {incidents.length > 0 && (
        <div className="flex flex-wrap gap-2 mb-4">
          {/* Status filter */}
          <div className="flex items-center gap-1 flex-wrap">
            {['all', 'open', 'investigating', 'resolved', 'closed'].map(s => {
              const m = s === 'all' ? null : statusMeta(s, isAr);
              const active = statusFilter === s;
              return (
                <button key={s} onClick={() => setStatusFilter(s)}
                  className={`text-[10px] px-2.5 py-1 rounded-lg border font-medium transition-all ${
                    active
                      ? (s === 'all' ? 'bg-white/10 border-white/20 text-white' : `${m.bg} ${m.color}`)
                      : 'border-white/5 bg-white/[0.02] text-slate-500 hover:text-slate-300'
                  }`}>
                  {s === 'all' ? L.all : m.label}
                </button>
              );
            })}
          </div>

          {/* Severity filter */}
          <div className="flex items-center gap-1 flex-wrap">
            {['all', 'critical', 'high', 'medium', 'low'].map(s => {
              const m = s === 'all' ? null : severityMeta(s, isAr);
              const active = sevFilter === s;
              return (
                <button key={s} onClick={() => setSevFilter(s)}
                  className={`text-[10px] px-2.5 py-1 rounded-lg border font-medium transition-all ${
                    active
                      ? (s === 'all' ? 'bg-white/10 border-white/20 text-white' : `${m.bg} ${m.color}`)
                      : 'border-white/5 bg-white/[0.02] text-slate-500 hover:text-slate-300'
                  }`}>
                  {s === 'all' ? L.all : m.label}
                </button>
              );
            })}
          </div>
        </div>
      )}

      {/* List */}
      {loading ? (
        <div className="flex items-center gap-3 py-16 text-slate-500 text-sm">
          <div className="w-4 h-4 border-2 border-cyan-500/30 border-t-cyan-500 rounded-full animate-spin" />
          {isAr ? 'جاري التحميل…' : 'Loading…'}
        </div>
      ) : incidents.length === 0 ? (
        <div className="rounded-2xl border border-white/5 bg-white/[0.02] py-16 text-center">
          <div className="text-4xl mb-3">🚨</div>
          <p className="text-slate-500 text-sm">{L.empty}</p>
        </div>
      ) : filtered.length === 0 ? (
        <div className="rounded-2xl border border-white/5 bg-white/[0.02] py-12 text-center">
          <p className="text-slate-500 text-sm">{L.emptyFilter}</p>
        </div>
      ) : (
        <div className="space-y-2">
          {filtered.map(inc => (
            <IncidentCard
              key={inc.id}
              incident={inc}
              isAr={isAr}
              onClick={() => setSelected(inc)}
            />
          ))}
        </div>
      )}
    </div>
  );
}
