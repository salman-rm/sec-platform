/**
 * SEC Platform — Team Manager
 *
 * Props: { lang, isAr, uid }
 *
 * Features:
 *  - Member list with roles + status badges
 *  - Invite form (email + role selector)
 *  - Role change inline
 *  - Remove member
 *  - Role permissions display
 */

import { useState, useEffect, useCallback } from 'react';
import { getTeamMembers, inviteMember, updateMemberRole, removeTeamMember, ROLES, ROLE_KEYS } from '../lib/teamStore';

// ── Role badge ────────────────────────────────────────────────────────────────

function RoleBadge({ role, isAr }) {
  const meta = ROLES[role] || ROLES.viewer;
  return (
    <span className={`text-[11px] font-semibold px-2.5 py-0.5 rounded-full border ${meta.bg} ${meta.color}`}>
      {isAr ? meta.label_ar : meta.label_en}
    </span>
  );
}

// ── Status badge ──────────────────────────────────────────────────────────────

function StatusBadge({ status, isAr }) {
  const m = {
    active:  { cls: 'text-green-400 bg-green-500/10 border-green-500/20', en: 'Active',  ar: 'نشط'     },
    invited: { cls: 'text-yellow-400 bg-yellow-500/10 border-yellow-500/20', en: 'Invited', ar: 'مدعو'   },
    removed: { cls: 'text-slate-500 bg-slate-500/10 border-slate-500/20',  en: 'Removed', ar: 'محذوف'   },
  }[status] || { cls: 'text-slate-400', en: status, ar: status };
  return (
    <span className={`text-[10px] px-2 py-0.5 rounded-full border ${m.cls}`}>
      {isAr ? m.ar : m.en}
    </span>
  );
}

// ── Role permissions info ─────────────────────────────────────────────────────

const PERMISSION_ICONS = {
  all:        { en: 'Full Access',       ar: 'وصول كامل',         icon: '⭐' },
  scan:       { en: 'Run Scans',         ar: 'تشغيل الفحوصات',    icon: '🔍' },
  incidents:  { en: 'Manage Incidents',  ar: 'إدارة الحوادث',     icon: '🚨' },
  assets:     { en: 'Manage Assets',     ar: 'إدارة الأصول',      icon: '🖥' },
  playbooks:  { en: 'Use Playbooks',     ar: 'استخدام الكتيبات',  icon: '📚' },
  reports:    { en: 'View Reports',      ar: 'مشاهدة التقارير',   icon: '📊' },
  invite:     { en: 'Invite Members',    ar: 'دعوة أعضاء',        icon: '➕' },
};

function PermissionChip({ perm, isAr }) {
  const m = PERMISSION_ICONS[perm];
  if (!m) return null;
  return (
    <span className="flex items-center gap-1 text-[10px] text-slate-400 bg-white/[0.04] border border-white/5 px-2 py-0.5 rounded-full">
      <span>{m.icon}</span>
      <span>{isAr ? m.ar : m.en}</span>
    </span>
  );
}

// ── Member Card ───────────────────────────────────────────────────────────────

function MemberCard({ member, isAr, onRoleChange, onRemove, isSelf }) {
  const [editing,  setEditing]  = useState(false);
  const [newRole,  setNewRole]  = useState(member.role);
  const [confirm,  setConfirm]  = useState(false);
  const [saving,   setSaving]   = useState(false);

  const handleRoleSave = async () => {
    setSaving(true);
    await onRoleChange(member.id, newRole);
    setSaving(false);
    setEditing(false);
  };

  const initials = (member.displayName || member.email || '?')
    .split(/[ @]/).map(s => s[0]).join('').slice(0, 2).toUpperCase();

  return (
    <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-4 hover:border-white/10 transition-all">
      <div className="flex items-start gap-3">
        {/* Avatar */}
        <div className="w-9 h-9 rounded-full bg-gradient-to-br from-slate-600 to-slate-800 flex items-center justify-center text-xs font-bold text-slate-300 shrink-0">
          {initials}
        </div>

        {/* Info */}
        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-2 flex-wrap">
            {member.displayName && (
              <span className="text-sm font-semibold text-white">{member.displayName}</span>
            )}
            <span className="text-xs text-slate-400 font-mono truncate">{member.email}</span>
            {isSelf && <span className="text-[9px] text-cyan-400 border border-cyan-500/20 bg-cyan-500/5 px-1.5 py-0.5 rounded-full">{isAr ? 'أنت' : 'You'}</span>}
          </div>

          <div className="flex items-center gap-2 mt-1.5 flex-wrap">
            <RoleBadge role={member.role} isAr={isAr} />
            <StatusBadge status={member.status} isAr={isAr} />
            {member.invitedAt && (
              <span className="text-[10px] text-slate-600">{new Date(member.invitedAt).toLocaleDateString()}</span>
            )}
          </div>

          {/* Role permissions */}
          <div className="flex flex-wrap gap-1 mt-2">
            {(ROLES[member.role]?.permissions || []).map(p => (
              <PermissionChip key={p} perm={p} isAr={isAr} />
            ))}
          </div>
        </div>

        {/* Actions */}
        {!isSelf && (
          <div className="flex items-center gap-1 shrink-0">
            {!editing ? (
              <>
                <button onClick={() => setEditing(true)}
                  className="text-[10px] px-2 py-1 rounded-lg border border-white/10 text-slate-500 hover:text-cyan-400 hover:border-cyan-500/30 transition-all">
                  {isAr ? 'تعديل' : 'Edit'}
                </button>
                {!confirm ? (
                  <button onClick={() => setConfirm(true)}
                    className="text-[10px] px-2 py-1 rounded-lg border border-white/10 text-slate-500 hover:text-red-400 hover:border-red-500/20 transition-all">
                    {isAr ? 'حذف' : 'Remove'}
                  </button>
                ) : (
                  <div className="flex items-center gap-1">
                    <button onClick={() => onRemove(member.id)}
                      className="text-[10px] px-2 py-1 rounded-lg bg-red-500/10 border border-red-500/30 text-red-400 hover:bg-red-500/20 transition-all">
                      {isAr ? 'تأكيد' : 'Confirm'}
                    </button>
                    <button onClick={() => setConfirm(false)}
                      className="text-[10px] text-slate-500 px-1 hover:text-white transition-colors">
                      ✕
                    </button>
                  </div>
                )}
              </>
            ) : (
              <div className="flex items-center gap-1">
                <select value={newRole} onChange={e => setNewRole(e.target.value)}
                  className="text-xs bg-white/5 border border-white/10 rounded-lg px-2 py-1 text-white outline-none focus:border-cyan-500/50">
                  {ROLE_KEYS.filter(r => r !== 'owner').map(r => (
                    <option key={r} value={r}>{ROLES[r][isAr ? 'label_ar' : 'label_en']}</option>
                  ))}
                </select>
                <button onClick={handleRoleSave} disabled={saving}
                  className="text-[10px] px-2 py-1 rounded-lg bg-cyan-500/10 border border-cyan-500/30 text-cyan-400 hover:bg-cyan-500/20 transition-all disabled:opacity-40">
                  {saving ? '…' : (isAr ? 'حفظ' : 'Save')}
                </button>
                <button onClick={() => { setEditing(false); setNewRole(member.role); }}
                  className="text-[10px] text-slate-500 hover:text-white transition-colors px-1">
                  ✕
                </button>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

// ── Invite Form ───────────────────────────────────────────────────────────────

function InviteForm({ isAr, onInvite }) {
  const [email,    setEmail]    = useState('');
  const [role,     setRole]     = useState('analyst');
  const [notes,    setNotes]    = useState('');
  const [loading,  setLoading]  = useState(false);
  const [error,    setError]    = useState('');
  const [success,  setSuccess]  = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!email.trim()) { setError(isAr ? 'البريد مطلوب' : 'Email is required'); return; }
    setLoading(true); setError(''); setSuccess(false);
    try {
      await onInvite({ email: email.trim(), role, notes });
      setEmail(''); setNotes(''); setSuccess(true);
      setTimeout(() => setSuccess(false), 3000);
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  };

  const T = {
    en: { title: 'Invite Member', email: 'Email address', role: 'Role', notes: 'Notes (optional)', submit: 'Send Invite', sending: 'Inviting…', done: '✓ Member added!' },
    ar: { title: 'دعوة عضو', email: 'البريد الإلكتروني', role: 'الدور', notes: 'ملاحظات (اختياري)', submit: 'إضافة العضو', sending: 'يُضاف…', done: '✓ تمت الإضافة!' },
  }[isAr ? 'ar' : 'en'];

  return (
    <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-5">
      <div className="text-xs text-slate-500 font-semibold uppercase tracking-widest mb-4">{T.title}</div>
      <form onSubmit={handleSubmit} className="space-y-3">
        <div className="grid sm:grid-cols-2 gap-3">
          <div>
            <label className="text-xs text-slate-400 mb-1 block">{T.email}</label>
            <input type="email" value={email} onChange={e => setEmail(e.target.value)}
              placeholder="analyst@company.com"
              className="w-full bg-white/[0.04] border border-white/10 rounded-xl px-3 py-2.5 text-sm text-white placeholder-slate-600 outline-none focus:border-cyan-500/50 transition-all" />
          </div>
          <div>
            <label className="text-xs text-slate-400 mb-1 block">{T.role}</label>
            <select value={role} onChange={e => setRole(e.target.value)}
              className="w-full bg-white/[0.04] border border-white/10 rounded-xl px-3 py-2.5 text-sm text-white outline-none focus:border-cyan-500/50 transition-all">
              {ROLE_KEYS.filter(r => r !== 'owner').map(r => (
                <option key={r} value={r}>{ROLES[r][isAr ? 'label_ar' : 'label_en']} — {ROLES[r].permissions.join(', ')}</option>
              ))}
            </select>
          </div>
        </div>
        <div>
          <label className="text-xs text-slate-400 mb-1 block">{T.notes}</label>
          <input type="text" value={notes} onChange={e => setNotes(e.target.value)}
            placeholder={isAr ? 'مثال: محلل الفريق الأول' : 'e.g. Front-line SOC analyst'}
            className="w-full bg-white/[0.04] border border-white/10 rounded-xl px-3 py-2.5 text-sm text-white placeholder-slate-600 outline-none focus:border-cyan-500/50 transition-all" />
        </div>

        {error && <p className="text-xs text-red-400">{error}</p>}
        {success && <p className="text-xs text-green-400">{T.done}</p>}

        <button type="submit" disabled={loading}
          className={`px-5 py-2.5 rounded-xl text-sm font-semibold transition-all ${
            success
              ? 'bg-green-500/10 border border-green-500/30 text-green-400'
              : 'bg-cyan-500 text-black hover:bg-cyan-400 disabled:opacity-50'
          }`}>
          {loading ? T.sending : success ? T.done : T.submit}
        </button>
      </form>
    </div>
  );
}

// ── Role Guide ────────────────────────────────────────────────────────────────

function RoleGuide({ isAr }) {
  return (
    <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-5">
      <div className="text-xs text-slate-500 font-semibold uppercase tracking-widest mb-4">
        {isAr ? 'دليل الأدوار والصلاحيات' : 'Role Permissions Reference'}
      </div>
      <div className="grid sm:grid-cols-2 gap-3">
        {ROLE_KEYS.map(rk => {
          const r = ROLES[rk];
          return (
            <div key={rk} className={`rounded-xl border p-3 ${r.bg}`}>
              <div className={`text-sm font-semibold mb-2 ${r.color}`}>
                {isAr ? r.label_ar : r.label_en}
              </div>
              <div className="flex flex-wrap gap-1">
                {r.permissions.map(p => (
                  <PermissionChip key={p} perm={p} isAr={isAr} />
                ))}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

// ── Main Component ────────────────────────────────────────────────────────────

export default function TeamManager({ lang, isAr, uid }) {
  const [members,  setMembers]  = useState([]);
  const [loading,  setLoading]  = useState(false);
  const [error,    setError]    = useState('');

  const T = {
    en: {
      title:    'Team Management',
      sub:      'Manage access roles for your security team.',
      loginReq: 'Sign in to manage your team.',
      noMember: 'No team members yet.',
      noMemberSub: 'Invite your first team member using the form above.',
      members:  'Team Members',
      reload:   'Reload',
    },
    ar: {
      title:    'إدارة الفريق',
      sub:      'أدر أدوار الوصول لفريقك الأمني.',
      loginReq: 'سجّل الدخول لإدارة الفريق.',
      noMember: 'لا أعضاء في الفريق بعد.',
      noMemberSub: 'أضف عضوك الأول من النموذج أعلاه.',
      members:  'أعضاء الفريق',
      reload:   'تحديث',
    },
  }[lang];

  const load = useCallback(async () => {
    if (!uid) return;
    setLoading(true);
    try {
      const m = await getTeamMembers(uid);
      setMembers(m);
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  }, [uid]);

  useEffect(() => { load(); }, [load]);

  const handleInvite = async (data) => {
    const m = await inviteMember(uid, data);
    setMembers(prev => [m, ...prev]);
  };

  const handleRoleChange = async (id, role) => {
    await updateMemberRole(uid, id, role);
    setMembers(prev => prev.map(m => m.id === id ? { ...m, role } : m));
  };

  const handleRemove = async (id) => {
    await removeTeamMember(uid, id);
    setMembers(prev => prev.filter(m => m.id !== id));
  };

  if (!uid) {
    return (
      <div className="px-6 py-20 text-center">
        <div className="text-4xl mb-3">🔐</div>
        <p className="text-slate-400">{T.loginReq}</p>
      </div>
    );
  }

  return (
    <div className="px-4 sm:px-6 py-10 max-w-3xl mx-auto">
      {/* Header */}
      <div className="flex items-start justify-between mb-6">
        <div>
          <h2 className="text-2xl font-bold">{T.title}</h2>
          <p className="text-slate-400 text-sm mt-1">{T.sub}</p>
        </div>
        <button onClick={load} disabled={loading}
          className="text-xs px-3 py-1.5 rounded-lg border border-white/10 text-slate-500 hover:text-white transition-all mt-1 shrink-0">
          {loading ? '…' : T.reload}
        </button>
      </div>

      <div className="space-y-5">
        {/* Invite form */}
        <InviteForm isAr={isAr} onInvite={handleInvite} />

        {/* Member list */}
        <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-5">
          <div className="text-xs text-slate-500 font-semibold uppercase tracking-widest mb-4">
            {T.members} ({members.length})
          </div>

          {error && <p className="text-xs text-red-400 mb-3">{error}</p>}

          {members.length === 0 ? (
            <div className="text-center py-10">
              <div className="text-3xl mb-2 opacity-40">👥</div>
              <p className="text-slate-400 text-sm">{T.noMember}</p>
              <p className="text-slate-600 text-xs mt-1">{T.noMemberSub}</p>
            </div>
          ) : (
            <div className="space-y-3">
              {members.map(m => (
                <MemberCard
                  key={m.id}
                  member={m}
                  isAr={isAr}
                  isSelf={false}
                  onRoleChange={handleRoleChange}
                  onRemove={handleRemove}
                />
              ))}
            </div>
          )}
        </div>

        {/* Role guide */}
        <RoleGuide isAr={isAr} />
      </div>
    </div>
  );
}
