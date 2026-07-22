/**
 * SEC Platform — Asset Manager
 * Inventory of IPs, Domains, Servers, Websites
 * with classification and monitoring integration.
 */

import { useState, useEffect } from 'react';
import { getAssets, addAsset, updateAsset, removeAsset } from '../lib/assetStore';

// ── Config maps ───────────────────────────────────────────────────────────────

const TYPE_CFG = {
  ip:      { icon: '🖥️', en: 'IP Address', ar: 'عنوان IP',        color: 'bg-blue-500/10 text-blue-400 border-blue-500/20'      },
  domain:  { icon: '🌐', en: 'Domain',     ar: 'نطاق',            color: 'bg-cyan-500/10 text-cyan-400 border-cyan-500/20'       },
  server:  { icon: '🗄️', en: 'Server',     ar: 'خادم',            color: 'bg-purple-500/10 text-purple-400 border-purple-500/20' },
  website: { icon: '🌍', en: 'Website',    ar: 'موقع إلكتروني',   color: 'bg-green-500/10 text-green-400 border-green-500/20'    },
};

const CRIT_CFG = {
  critical: { en: 'Critical', ar: 'حرج',    color: 'bg-red-500/10 text-red-400 border-red-500/20',         dot: 'bg-red-400'    },
  high:     { en: 'High',     ar: 'عالٍ',   color: 'bg-orange-500/10 text-orange-400 border-orange-500/20', dot: 'bg-orange-400' },
  medium:   { en: 'Medium',   ar: 'متوسط',  color: 'bg-yellow-500/10 text-yellow-400 border-yellow-500/20', dot: 'bg-yellow-400' },
  low:      { en: 'Low',      ar: 'منخفض',  color: 'bg-green-500/10 text-green-400 border-green-500/20',   dot: 'bg-green-400'  },
};

const ENV_CFG = {
  production:  { en: 'Production',  ar: 'إنتاج',   color: 'bg-cyan-500/10 text-cyan-400 border-cyan-500/20'     },
  staging:     { en: 'Staging',     ar: 'تجريبي',  color: 'bg-purple-500/10 text-purple-400 border-purple-500/20' },
  development: { en: 'Development', ar: 'تطوير',   color: 'bg-blue-500/10 text-blue-400 border-blue-500/20'     },
  testing:     { en: 'Testing',     ar: 'اختبار',  color: 'bg-slate-500/10 text-slate-400 border-slate-500/20'  },
};

const EMPTY_FORM = {
  name: '', type: 'domain', value: '', criticality: 'medium',
  environment: 'production', owner: '', tags: '', notes: '',
};

// ── Asset Card ────────────────────────────────────────────────────────────────

function AssetCard({ asset, isAr, monitorTarget, onEdit, onRemove, onStartMonitor }) {
  const typeConf = TYPE_CFG[asset.type]         || TYPE_CFG.domain;
  const critConf = CRIT_CFG[asset.criticality]  || CRIT_CFG.medium;
  const envConf  = ENV_CFG[asset.environment]   || ENV_CFG.production;

  const score      = monitorTarget?.lastScore ?? null;
  const scoreColor = score >= 75 ? 'text-green-400' : score >= 55 ? 'text-yellow-400' : 'text-orange-400';
  const scoreDot   = score >= 75 ? 'bg-green-400'   : score >= 55 ? 'bg-yellow-400'   : 'bg-orange-400';

  return (
    <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-4 hover:bg-white/[0.03] transition-all group">
      <div className="flex items-start gap-3">

        {/* Type icon */}
        <div className="w-11 h-11 rounded-xl bg-white/[0.04] border border-white/5 flex items-center justify-center text-xl shrink-0">
          {typeConf.icon}
        </div>

        {/* Body */}
        <div className="flex-1 min-w-0">

          {/* Name + badges row */}
          <div className="flex items-start justify-between gap-2 mb-1 flex-wrap">
            <span className="font-semibold text-sm text-white truncate">{asset.name}</span>
            <div className="flex items-center gap-1.5 flex-wrap shrink-0">
              <span className={`text-[9px] px-1.5 py-0.5 rounded border font-bold ${typeConf.color}`}>
                {typeConf[isAr ? 'ar' : 'en'].toUpperCase()}
              </span>
              <span className={`text-[9px] px-1.5 py-0.5 rounded border font-bold flex items-center gap-1 ${critConf.color}`}>
                <span className={`w-1 h-1 rounded-full ${critConf.dot}`} />
                {critConf[isAr ? 'ar' : 'en'].toUpperCase()}
              </span>
              <span className={`text-[9px] px-1.5 py-0.5 rounded border font-bold ${envConf.color}`}>
                {envConf[isAr ? 'ar' : 'en'].toUpperCase()}
              </span>
            </div>
          </div>

          {/* Value (IP/domain) */}
          <div className="font-mono text-xs text-slate-400 mb-2">{asset.value}</div>

          {/* Meta row: tags + owner */}
          <div className="flex flex-wrap gap-x-3 gap-y-0.5 text-xs text-slate-600 mb-2">
            {asset.tags?.length > 0 && (
              <div className="flex gap-1 flex-wrap">
                {asset.tags.map((tag, i) => (
                  <span key={i} className="px-1.5 py-0.5 rounded bg-white/[0.04] border border-white/5 text-[10px] text-slate-500">
                    #{tag}
                  </span>
                ))}
              </div>
            )}
            {asset.owner && (
              <span className="text-slate-500">👤 {asset.owner}</span>
            )}
          </div>

          {/* Monitor status */}
          {monitorTarget ? (
            <div className="flex items-center gap-2 mb-2.5">
              <span className={`w-2 h-2 rounded-full shrink-0 ${score !== null ? scoreDot : 'bg-slate-500'} ${monitorTarget.status === 'scanning' ? 'animate-pulse' : ''}`} />
              <span className={`text-xs font-medium ${score !== null ? scoreColor : 'text-slate-500'}`}>
                {monitorTarget.status === 'scanning'
                  ? (isAr ? 'جاري الفحص...' : 'Scanning…')
                  : score !== null
                    ? `${isAr ? 'مراقَب — الدرجة' : 'Monitored — Score'}: ${score}/100`
                    : (isAr ? 'مراقَب — في انتظار الفحص' : 'Monitored — Pending scan')
                }
              </span>
            </div>
          ) : (
            <div className="mb-2.5">
              <span className="text-[11px] text-slate-600 italic">
                {isAr ? 'غير مراقَب' : 'Not monitored'}
              </span>
            </div>
          )}

          {/* Notes */}
          {asset.notes && (
            <p className="text-[11px] text-slate-600 mb-2.5 leading-relaxed line-clamp-2">{asset.notes}</p>
          )}

          {/* Actions */}
          <div className="flex gap-2 flex-wrap">
            {!monitorTarget && onStartMonitor && (
              <button onClick={() => onStartMonitor(asset)}
                className="px-3 py-1 rounded-lg bg-cyan-500/10 border border-cyan-500/20 text-cyan-400 text-xs font-medium hover:bg-cyan-500/20 transition-all">
                👁️ {isAr ? 'بدء المراقبة' : 'Start Monitoring'}
              </button>
            )}
            <button onClick={() => onEdit(asset)}
              className="px-3 py-1 rounded-lg bg-white/[0.04] border border-white/10 text-slate-400 text-xs hover:text-white hover:bg-white/10 transition-all">
              {isAr ? 'تعديل' : 'Edit'}
            </button>
            <button onClick={() => onRemove(asset.id)}
              className="px-3 py-1 rounded-lg text-slate-700 text-xs hover:text-red-400 transition-all">
              {isAr ? 'حذف' : 'Remove'}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

// ── Asset Form ────────────────────────────────────────────────────────────────

function AssetForm({ isAr, form, setForm, onSave, onCancel, saving, isEdit }) {
  const T = isAr ? {
    name: 'اسم الأصل', value: 'IP أو نطاق *', type: 'النوع',
    criticality: 'مستوى الأهمية', environment: 'البيئة',
    owner: 'المسؤول / الفريق', tags: 'وسوم (مفصولة بفاصلة)',
    notes: 'ملاحظات', save: isEdit ? 'حفظ التعديل' : 'إضافة الأصل', cancel: 'إلغاء',
  } : {
    name: 'Asset name', value: 'IP / Domain *', type: 'Type',
    criticality: 'Criticality', environment: 'Environment',
    owner: 'Owner / Team', tags: 'Tags (comma separated)',
    notes: 'Notes', save: isEdit ? 'Save Changes' : 'Add Asset', cancel: 'Cancel',
  };

  const field = 'w-full bg-white/[0.04] border border-white/10 rounded-xl px-3 py-2 text-sm text-white placeholder-slate-600 outline-none focus:border-cyan-500/50 transition-all';
  const f = isAr ? 'ar' : 'en';

  return (
    <div className="rounded-2xl border border-cyan-500/20 bg-[#070d1a] p-5 animate-fade-in-up">
      <div className="text-xs font-semibold text-cyan-400 mb-4 flex items-center gap-2">
        <span>{isEdit ? '✏️' : '+'}</span>
        {isEdit ? (isAr ? 'تعديل الأصل' : 'Edit Asset') : (isAr ? 'إضافة أصل جديد' : 'New Asset')}
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 mb-4">
        {/* Name */}
        <div>
          <label className="text-[10px] text-slate-500 block mb-1">{T.name}</label>
          <input value={form.name} onChange={e => setForm(f => ({ ...f, name: e.target.value }))}
            placeholder={isAr ? 'مثال: خادم API الإنتاج' : 'e.g. Production API Server'}
            className={field} />
        </div>
        {/* Value */}
        <div>
          <label className="text-[10px] text-slate-500 block mb-1">{T.value}</label>
          <input value={form.value} onChange={e => setForm(f => ({ ...f, value: e.target.value }))}
            placeholder="203.0.113.10 or api.company.com"
            dir="ltr" className={field} />
        </div>

        {/* Type pills */}
        <div className="sm:col-span-2">
          <label className="text-[10px] text-slate-500 block mb-1.5">{T.type}</label>
          <div className="flex gap-2 flex-wrap">
            {Object.entries(TYPE_CFG).map(([k, v]) => (
              <button key={k} type="button" onClick={() => setForm(prev => ({ ...prev, type: k }))}
                className={`flex items-center gap-1.5 px-3 py-1.5 rounded-xl border text-xs font-medium transition-all ${
                  form.type === k ? v.color : 'bg-white/[0.02] border-white/8 text-slate-500 hover:text-slate-300'
                }`}>
                {v.icon} {v[f]}
              </button>
            ))}
          </div>
        </div>

        {/* Criticality */}
        <div>
          <label className="text-[10px] text-slate-500 block mb-1.5">{T.criticality}</label>
          <div className="flex gap-1.5 flex-wrap">
            {Object.entries(CRIT_CFG).map(([k, v]) => (
              <button key={k} type="button" onClick={() => setForm(prev => ({ ...prev, criticality: k }))}
                className={`px-3 py-1.5 rounded-xl border text-xs font-medium transition-all ${
                  form.criticality === k ? v.color : 'bg-white/[0.02] border-white/8 text-slate-500 hover:text-slate-300'
                }`}>
                {v[f]}
              </button>
            ))}
          </div>
        </div>

        {/* Environment */}
        <div>
          <label className="text-[10px] text-slate-500 block mb-1.5">{T.environment}</label>
          <div className="flex gap-1.5 flex-wrap">
            {Object.entries(ENV_CFG).map(([k, v]) => (
              <button key={k} type="button" onClick={() => setForm(prev => ({ ...prev, environment: k }))}
                className={`px-3 py-1.5 rounded-xl border text-xs font-medium transition-all ${
                  form.environment === k ? v.color : 'bg-white/[0.02] border-white/8 text-slate-500 hover:text-slate-300'
                }`}>
                {v[f]}
              </button>
            ))}
          </div>
        </div>

        {/* Owner */}
        <div>
          <label className="text-[10px] text-slate-500 block mb-1">{T.owner}</label>
          <input value={form.owner} onChange={e => setForm(f => ({ ...f, owner: e.target.value }))}
            placeholder={isAr ? 'مثال: فريق DevOps' : 'e.g. DevOps Team'}
            className={field} />
        </div>
        {/* Tags */}
        <div>
          <label className="text-[10px] text-slate-500 block mb-1">{T.tags}</label>
          <input value={form.tags} onChange={e => setForm(f => ({ ...f, tags: e.target.value }))}
            placeholder="production, dmz, public-facing"
            className={field} />
        </div>
        {/* Notes */}
        <div className="sm:col-span-2">
          <label className="text-[10px] text-slate-500 block mb-1">{T.notes}</label>
          <textarea value={form.notes} onChange={e => setForm(f => ({ ...f, notes: e.target.value }))}
            rows={2} placeholder="..."
            className={`${field} resize-none`} />
        </div>
      </div>

      <div className="flex gap-2">
        <button onClick={onSave} disabled={!form.value.trim() || saving}
          className="px-5 py-2 rounded-xl bg-cyan-500 text-black text-sm font-bold hover:bg-cyan-400 transition-all disabled:opacity-40 flex items-center gap-2">
          {saving && <span className="w-3.5 h-3.5 border-2 border-black/30 border-t-black rounded-full animate-spin" />}
          {T.save}
        </button>
        <button onClick={onCancel}
          className="px-5 py-2 rounded-xl bg-white/5 border border-white/10 text-sm text-slate-300 hover:text-white transition-all">
          {T.cancel}
        </button>
      </div>
    </div>
  );
}

// ── Main component ────────────────────────────────────────────────────────────

export default function AssetManager({ lang, isAr, uid, monitorTargets = [], onStartMonitoring }) {
  const [assets,     setAssets]     = useState([]);
  const [loading,    setLoading]    = useState(true);
  const [showForm,   setShowForm]   = useState(false);
  const [form,       setForm]       = useState(EMPTY_FORM);
  const [editId,     setEditId]     = useState(null);
  const [typeFilter, setTypeFilter] = useState('all');
  const [critFilter, setCritFilter] = useState('all');
  const [saving,     setSaving]     = useState(false);

  const f = isAr ? 'ar' : 'en';

  const T = {
    en: {
      title: 'Asset Inventory', sub: 'Manage and classify your digital assets.',
      addBtn: 'Add Asset', noAssets: 'No assets yet',
      noAssetsSub: 'Add your IPs, domains, servers, and websites to track them.',
      total: 'Total', critical: 'Critical', production: 'Production', monitored: 'Monitored',
      filterAll: 'All',
    },
    ar: {
      title: 'سجل الأصول', sub: 'إدارة وتصنيف أصولك الرقمية.',
      addBtn: 'إضافة أصل', noAssets: 'لا أصول بعد',
      noAssetsSub: 'أضف عناوين IP والنطاقات والخوادم والمواقع لتتبّعها.',
      total: 'الإجمالي', critical: 'حرجة', production: 'إنتاج', monitored: 'مراقَبة',
      filterAll: 'الكل',
    },
  }[lang];

  // Load assets
  useEffect(() => {
    if (!uid) { setLoading(false); return; }
    getAssets(uid)
      .then(a => { setAssets(a); setLoading(false); })
      .catch(() => setLoading(false));
  }, [uid]);

  // Find linked monitor target for an asset
  const linkedMonitor = (asset) =>
    monitorTargets.find(t => t.id === asset.linkedMonitorId || t.target === asset.value);

  // Filtered list
  const filtered = assets.filter(a => {
    if (typeFilter !== 'all' && a.type !== typeFilter) return false;
    if (critFilter !== 'all' && a.criticality !== critFilter) return false;
    return true;
  });

  // Save (add or edit)
  const handleSave = async () => {
    if (!form.value.trim()) return;
    setSaving(true);
    try {
      const tags = form.tags.split(',').map(t => t.trim()).filter(Boolean);
      const data = { ...form, tags, name: (form.name.trim() || form.value.trim()) };
      if (editId) {
        if (uid) await updateAsset(uid, editId, data);
        setAssets(prev => prev.map(a => a.id === editId ? { ...a, ...data } : a));
      } else {
        const newAsset = uid
          ? await addAsset(uid, data)
          : { id: Date.now().toString(), ...data, linkedMonitorId: null, addedAt: new Date().toISOString(), updatedAt: new Date().toISOString() };
        setAssets(prev => [newAsset, ...prev]);
      }
      setShowForm(false);
      setEditId(null);
      setForm(EMPTY_FORM);
    } finally {
      setSaving(false);
    }
  };

  const handleEdit = (asset) => {
    setForm({
      name:        asset.name        || '',
      type:        asset.type        || 'domain',
      value:       asset.value       || '',
      criticality: asset.criticality || 'medium',
      environment: asset.environment || 'production',
      owner:       asset.owner       || '',
      tags:        (asset.tags || []).join(', '),
      notes:       asset.notes       || '',
    });
    setEditId(asset.id);
    setShowForm(true);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const handleRemove = async (id) => {
    setAssets(prev => prev.filter(a => a.id !== id));
    if (uid) await removeAsset(uid, id).catch(() => {});
  };

  const handleStartMonitor = async (asset) => {
    if (!onStartMonitoring) return;
    const tgt = await onStartMonitoring(asset.value);
    if (tgt) {
      const patch = { linkedMonitorId: tgt.id };
      if (uid) await updateAsset(uid, asset.id, patch).catch(() => {});
      setAssets(prev => prev.map(a => a.id === asset.id ? { ...a, ...patch } : a));
    }
  };

  // Summary stats
  const critCount = assets.filter(a => a.criticality === 'critical').length;
  const prodCount = assets.filter(a => a.environment === 'production').length;
  const monCount  = assets.filter(a => !!linkedMonitor(a)).length;

  if (loading) return (
    <div className="flex items-center justify-center py-16">
      <div className="w-6 h-6 border-2 border-cyan-500/30 border-t-cyan-500 rounded-full animate-spin" />
    </div>
  );

  return (
    <div className="space-y-5 animate-fade-in-up">

      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h3 className="font-semibold text-base">{T.title}</h3>
          <p className="text-xs text-slate-500 mt-0.5">{T.sub}</p>
        </div>
        <button
          onClick={() => { setShowForm(s => !s); setEditId(null); setForm(EMPTY_FORM); }}
          className={`px-4 py-2 rounded-xl text-xs font-bold transition-all ${
            showForm && !editId
              ? 'bg-white/10 text-slate-300 border border-white/10'
              : 'bg-cyan-500 text-black hover:bg-cyan-400'
          }`}>
          {showForm && !editId ? (isAr ? 'إلغاء' : 'Cancel') : `+ ${T.addBtn}`}
        </button>
      </div>

      {/* Add/Edit form */}
      {showForm && (
        <AssetForm
          isAr={isAr} form={form} setForm={setForm}
          onSave={handleSave}
          onCancel={() => { setShowForm(false); setEditId(null); setForm(EMPTY_FORM); }}
          saving={saving} isEdit={!!editId}
        />
      )}

      {/* Stats row */}
      {assets.length > 0 && (
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
          {[
            { label: T.total,      value: assets.length, color: 'text-slate-200'                                           },
            { label: T.critical,   value: critCount,     color: critCount > 0 ? 'text-red-400' : 'text-green-400'          },
            { label: T.production, value: prodCount,     color: 'text-purple-400'                                          },
            { label: T.monitored,  value: monCount,      color: monCount === assets.length && assets.length > 0 ? 'text-green-400' : 'text-cyan-400' },
          ].map((s, i) => (
            <div key={i} className="rounded-xl border border-white/5 bg-white/[0.02] p-3 text-center">
              <div className="text-xs text-slate-500 mb-1">{s.label}</div>
              <div className={`text-xl font-bold ${s.color}`}>{s.value}</div>
            </div>
          ))}
        </div>
      )}

      {/* Filters */}
      {assets.length > 0 && (
        <div className="flex items-center gap-3 flex-wrap">
          {/* Type filter */}
          <div className="flex gap-1 flex-wrap">
            <button onClick={() => setTypeFilter('all')}
              className={`px-3 py-1 rounded-lg text-xs transition-all ${typeFilter === 'all' ? 'bg-white/10 text-white border border-white/15' : 'text-slate-500 hover:text-slate-300'}`}>
              {T.filterAll}
            </button>
            {Object.entries(TYPE_CFG).map(([k, v]) => (
              <button key={k} onClick={() => setTypeFilter(k)}
                className={`px-3 py-1 rounded-lg text-xs transition-all ${typeFilter === k ? `${v.color} border` : 'text-slate-500 hover:text-slate-300'}`}>
                {v.icon} {v[f]}
              </button>
            ))}
          </div>

          <div className="w-px h-4 bg-white/10 hidden sm:block" />

          {/* Criticality filter */}
          <div className="flex gap-1 flex-wrap">
            <button onClick={() => setCritFilter('all')}
              className={`px-3 py-1 rounded-lg text-xs transition-all ${critFilter === 'all' ? 'bg-white/10 text-white border border-white/15' : 'text-slate-500 hover:text-slate-300'}`}>
              {T.filterAll}
            </button>
            {Object.entries(CRIT_CFG).map(([k, v]) => (
              <button key={k} onClick={() => setCritFilter(k)}
                className={`px-3 py-1 rounded-lg text-xs transition-all ${critFilter === k ? `${v.color} border` : 'text-slate-500 hover:text-slate-300'}`}>
                {v[f]}
              </button>
            ))}
          </div>
        </div>
      )}

      {/* Asset cards */}
      {filtered.length === 0 ? (
        <div className="rounded-2xl border border-white/5 bg-white/[0.02] p-12 text-center">
          <div className="text-4xl mb-3 opacity-25">📦</div>
          <p className="text-slate-300 font-medium mb-1">{T.noAssets}</p>
          <p className="text-slate-500 text-sm max-w-xs mx-auto">{T.noAssetsSub}</p>
        </div>
      ) : (
        <div className="space-y-3">
          {filtered.map(asset => (
            <AssetCard
              key={asset.id}
              asset={asset}
              isAr={isAr}
              monitorTarget={linkedMonitor(asset)}
              onEdit={handleEdit}
              onRemove={handleRemove}
              onStartMonitor={handleStartMonitor}
            />
          ))}
        </div>
      )}
    </div>
  );
}
