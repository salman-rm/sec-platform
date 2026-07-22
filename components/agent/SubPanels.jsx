/**
 * components/agent/SubPanels.jsx
 * 12 Agent sub-tab panel components — each self-contained with Firestore fetching.
 *
 * Exports:
 *   AssetInventoryPanel, PatchPanel, WinAuditPanel, LinuxAuditPanel,
 *   FIMPanel, LoginPanel, ProcessPanel, USBPanel,
 *   NetworkPanel, IOCPanel, ScheduledTasksPanel, RemotePanel
 */

import { useState, useEffect } from 'react';
import { db } from '../../lib/firebase';
import { collection, getDocs, query, orderBy, limit, addDoc, serverTimestamp } from 'firebase/firestore';

// ── Shared helpers ────────────────────────────────────────────────────────────

async function fetchCol(uid, col, constraints = []) {
  try {
    const ref = collection(db, 'users', uid, col);
    const q = constraints.length ? query(ref, ...constraints) : ref;
    const snap = await getDocs(q);
    return snap.docs.map(d => ({ _id: d.id, ...d.data() }));
  } catch { return []; }
}

function useAgentCol(uid, col, constraints) {
  const [data, setData] = useState([]);
  const [loading, setLoading] = useState(true);
  useEffect(() => {
    if (!uid) { setLoading(false); return; }
    setLoading(true);
    fetchCol(uid, col, constraints)
      .then(setData)
      .finally(() => setLoading(false));
  }, [uid]);
  return { data, loading, refresh: () => fetchCol(uid, col, constraints).then(setData) };
}

function Skeleton() {
  return (
    <div className="space-y-2 py-4">
      {[...Array(4)].map((_, i) => (
        <div key={i} className="h-9 rounded-lg bg-white/[0.04] animate-pulse" />
      ))}
    </div>
  );
}

function EmptyState({ icon, text }) {
  return (
    <div className="py-14 flex flex-col items-center gap-3 text-center">
      <span className="text-4xl">{icon}</span>
      <p className="text-sm text-slate-500 max-w-xs">{text}</p>
    </div>
  );
}

function PanelWrap({ title, sub, badge, children }) {
  return (
    <div className="max-w-6xl mx-auto w-full px-4 py-6">
      <div className="rounded-2xl border border-white/[0.08] bg-[#0d1628] p-5">
        <div className="flex items-center justify-between mb-4">
          <div>
            <h2 className="text-base font-semibold text-slate-200">{title}</h2>
            {sub && <p className="text-xs text-slate-500 mt-0.5">{sub}</p>}
          </div>
          {badge}
        </div>
        {children}
      </div>
    </div>
  );
}

function Tbl({ cols, rows, empty }) {
  if (!rows.length) return empty;
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-sm">
        <thead>
          <tr className="border-b border-white/[0.06]">
            {cols.map(c => (
              <th key={c} className="text-left py-2 px-3 text-[11px] text-slate-500 uppercase tracking-wider font-medium whitespace-nowrap">
                {c}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-white/[0.04]">{rows}</tbody>
      </table>
    </div>
  );
}

function Td({ children, mono }) {
  return (
    <td className={'py-2.5 px-3 text-slate-300 ' + (mono ? 'font-mono text-xs' : 'text-sm')}>
      {children}
    </td>
  );
}

function SevBadge({ sev }) {
  const m = {
    critical: 'text-red-400 bg-red-500/10',
    high:     'text-orange-400 bg-orange-500/10',
    medium:   'text-yellow-400 bg-yellow-500/10',
    low:      'text-green-400 bg-green-500/10',
    info:     'text-cyan-400 bg-cyan-500/10',
  };
  return (
    <span className={'px-1.5 py-0.5 rounded text-[10px] font-bold ' + (m[sev] || m.info)}>
      {sev}
    </span>
  );
}

function StatusDot({ ok }) {
  return (
    <span className={'inline-flex items-center gap-1.5 text-xs font-medium ' + (ok ? 'text-green-400' : 'text-red-400')}>
      <span className={'w-1.5 h-1.5 rounded-full ' + (ok ? 'bg-green-500' : 'bg-red-500')} />
      {ok ? 'OK' : 'Issue'}
    </span>
  );
}

function fmtTs(ts) {
  if (!ts) return '—';
  const d = ts?.toDate ? ts.toDate() : new Date(ts);
  return d.toLocaleString('en-GB', { dateStyle: 'short', timeStyle: 'short' });
}

// ── 1. Asset Inventory ────────────────────────────────────────────────────────

export function AssetInventoryPanel({ uid, isAr }) {
  const { data, loading } = useAgentCol(uid, 'agent_asset_inventory', [orderBy('lastSeen', 'desc'), limit(200)]);
  const t = isAr
    ? { title: 'قائمة الأصول', sub: 'الأجهزة المكتشفة في شبكتك الداخلية', cols: ['IP', 'اسم الجهاز', 'نظام التشغيل', 'MAC', 'المنافذ', 'آخر ظهور', 'الحالة'], empty: 'لا توجد أصول مكتشفة بعد — شغّل العميل.' }
    : { title: 'Asset Inventory', sub: 'Devices discovered on your internal network', cols: ['IP', 'Hostname', 'OS', 'MAC', 'Ports', 'Last Seen', 'Status'], empty: 'No assets discovered yet — run the agent.' };
  return (
    <PanelWrap title={t.title} sub={t.sub}
      badge={<span className="text-xs text-slate-500">{data.length} {isAr ? 'جهاز' : 'devices'}</span>}>
      {loading ? <Skeleton /> : (
        <Tbl cols={t.cols} empty={<EmptyState icon="🖥" text={t.empty} />}
          rows={data.map((d, i) => (
            <tr key={i} className="hover:bg-white/[0.02]">
              <Td mono>{d.ip || '—'}</Td>
              <Td>{d.hostname || '—'}</Td>
              <Td>{d.os || '—'}</Td>
              <Td mono>{d.mac || '—'}</Td>
              <Td mono>{Array.isArray(d.openPorts) ? d.openPorts.slice(0,5).join(', ') + (d.openPorts.length > 5 ? '…' : '') : d.openPorts || '—'}</Td>
              <Td>{fmtTs(d.lastSeen)}</Td>
              <td className="py-2.5 px-3"><StatusDot ok={d.status !== 'offline'} /></td>
            </tr>
          ))}
        />
      )}
    </PanelWrap>
  );
}

// ── 2. Patch Management ───────────────────────────────────────────────────────

export function PatchPanel({ uid, isAr }) {
  const { data, loading } = useAgentCol(uid, 'agent_patches', [orderBy('lastChecked', 'desc'), limit(200)]);
  const pending = data.filter(d => d.status === 'pending' || d.status === 'available');
  const t = isAr
    ? { title: 'إدارة التحديثات', sub: 'حالة التحديثات والثغرات على الأجهزة', cols: ['الجهاز', 'الحزمة', 'الإصدار الحالي', 'إصدار متاح', 'الخطورة', 'الحالة'], empty: 'لا توجد بيانات تحديثات — سيجمعها العميل تلقائياً.' }
    : { title: 'Patch Management', sub: 'Patch status and vulnerabilities across assets', cols: ['Asset', 'Package', 'Current', 'Available', 'Severity', 'Status'], empty: 'No patch data yet — agent will collect this automatically.' };
  return (
    <PanelWrap title={t.title} sub={t.sub}
      badge={pending.length > 0 ? <span className="px-2 py-0.5 rounded-full text-[10px] font-bold text-orange-400 bg-orange-500/10">{pending.length} {isAr ? 'تحديث معلّق' : 'pending'}</span> : null}>
      {loading ? <Skeleton /> : (
        <Tbl cols={t.cols} empty={<EmptyState icon="🔧" text={t.empty} />}
          rows={data.map((d, i) => (
            <tr key={i} className="hover:bg-white/[0.02]">
              <Td mono>{d.assetIp || '—'}</Td>
              <Td>{d.name || '—'}</Td>
              <Td mono>{d.currentVersion || '—'}</Td>
              <Td mono>{d.availableVersion || '—'}</Td>
              <td className="py-2.5 px-3"><SevBadge sev={d.severity || 'info'} /></td>
              <td className="py-2.5 px-3">
                <span className={'text-xs font-medium ' + (d.status === 'up-to-date' ? 'text-green-400' : 'text-orange-400')}>
                  {d.status || '—'}
                </span>
              </td>
            </tr>
          ))}
        />
      )}
    </PanelWrap>
  );
}

// ── 3. Windows Security Audit ─────────────────────────────────────────────────

export function WinAuditPanel({ uid, isAr }) {
  const { data, loading } = useAgentCol(uid, 'agent_win_audit', [orderBy('timestamp', 'desc'), limit(100)]);
  const t = isAr
    ? { title: 'تدقيق أمان Windows', sub: 'أحداث الأمان من سجلات Windows Event Log', cols: ['الوقت', 'النوع', 'المستخدم', 'المصدر IP', 'الجهاز', 'النتيجة'], empty: 'لا توجد أحداث Windows — تأكد من تشغيل العميل بصلاحيات كافية.' }
    : { title: 'Windows Security Audit', sub: 'Security events from Windows Event Log', cols: ['Time', 'Event Type', 'User', 'Source IP', 'Asset', 'Result'], empty: 'No Windows audit events — ensure agent runs with sufficient privileges.' };
  return (
    <PanelWrap title={t.title} sub={t.sub}
      badge={<span className="text-xs text-slate-500">{data.length} {isAr ? 'حدث' : 'events'}</span>}>
      {loading ? <Skeleton /> : (
        <Tbl cols={t.cols} empty={<EmptyState icon="🪟" text={t.empty} />}
          rows={data.map((d, i) => (
            <tr key={i} className="hover:bg-white/[0.02]">
              <Td mono>{fmtTs(d.timestamp)}</Td>
              <Td>{d.eventType || '—'}</Td>
              <Td mono>{d.user || '—'}</Td>
              <Td mono>{d.sourceIp || '—'}</Td>
              <Td mono>{d.assetIp || '—'}</Td>
              <td className="py-2.5 px-3">
                <span className={'text-xs font-medium ' + (d.result === 'success' ? 'text-green-400' : 'text-red-400')}>
                  {d.result || '—'}
                </span>
              </td>
            </tr>
          ))}
        />
      )}
    </PanelWrap>
  );
}

// ── 4. Linux Security Audit ───────────────────────────────────────────────────

export function LinuxAuditPanel({ uid, isAr }) {
  const { data, loading } = useAgentCol(uid, 'agent_linux_audit', [orderBy('timestamp', 'desc'), limit(100)]);
  const t = isAr
    ? { title: 'تدقيق أمان Linux', sub: 'أحداث الأمان من سجلات auditd و syslog', cols: ['الوقت', 'النوع', 'المستخدم', 'الأمر', 'الجهاز', 'النتيجة'], empty: 'لا توجد أحداث Linux — تأكد من تشغيل auditd على الأجهزة.' }
    : { title: 'Linux Security Audit', sub: 'Security events from auditd and syslog', cols: ['Time', 'Event Type', 'User', 'Command', 'Asset', 'Result'], empty: 'No Linux audit events — ensure auditd is running on target machines.' };
  return (
    <PanelWrap title={t.title} sub={t.sub}
      badge={<span className="text-xs text-slate-500">{data.length} {isAr ? 'حدث' : 'events'}</span>}>
      {loading ? <Skeleton /> : (
        <Tbl cols={t.cols} empty={<EmptyState icon="🐧" text={t.empty} />}
          rows={data.map((d, i) => (
            <tr key={i} className="hover:bg-white/[0.02]">
              <Td mono>{fmtTs(d.timestamp)}</Td>
              <Td>{d.eventType || '—'}</Td>
              <Td mono>{d.user || '—'}</Td>
              <Td mono>{d.command ? d.command.slice(0, 40) : '—'}</Td>
              <Td mono>{d.assetIp || '—'}</Td>
              <td className="py-2.5 px-3">
                <span className={'text-xs font-medium ' + (d.result === 'success' ? 'text-green-400' : 'text-red-400')}>
                  {d.result || '—'}
                </span>
              </td>
            </tr>
          ))}
        />
      )}
    </PanelWrap>
  );
}

// ── 5. File Integrity Monitoring ──────────────────────────────────────────────

export function FIMPanel({ uid, isAr }) {
  const { data, loading } = useAgentCol(uid, 'agent_fim', [orderBy('timestamp', 'desc'), limit(100)]);
  const changes = data.filter(d => d.changeType !== 'unchanged');
  const t = isAr
    ? { title: 'مراقبة سلامة الملفات (FIM)', sub: 'كشف التغييرات على الملفات الحساسة', cols: ['الوقت', 'المسار', 'نوع التغيير', 'الجهاز', 'الحالة السابقة', 'الحالة الحالية'], empty: 'لا توجد أحداث FIM — أضف مسارات الملفات في إعدادات العميل.' }
    : { title: 'File Integrity Monitoring', sub: 'Detect changes to critical files and directories', cols: ['Time', 'File Path', 'Change Type', 'Asset', 'Hash Before', 'Hash After'], empty: 'No FIM events yet — add file paths to monitor in agent settings.' };
  const typeColor = { modified: 'text-orange-400', deleted: 'text-red-400', created: 'text-cyan-400' };
  return (
    <PanelWrap title={t.title} sub={t.sub}
      badge={changes.length > 0 ? <span className="px-2 py-0.5 rounded-full text-[10px] font-bold text-orange-400 bg-orange-500/10">{changes.length} {isAr ? 'تغيير' : 'changes'}</span> : null}>
      {loading ? <Skeleton /> : (
        <Tbl cols={t.cols} empty={<EmptyState icon="📁" text={t.empty} />}
          rows={data.map((d, i) => (
            <tr key={i} className="hover:bg-white/[0.02]">
              <Td mono>{fmtTs(d.timestamp)}</Td>
              <Td mono>{d.filePath ? d.filePath.slice(-40) : '—'}</Td>
              <td className="py-2.5 px-3">
                <span className={'text-xs font-semibold ' + (typeColor[d.changeType] || 'text-slate-400')}>
                  {d.changeType || '—'}
                </span>
              </td>
              <Td mono>{d.assetIp || '—'}</Td>
              <Td mono>{d.hashBefore ? d.hashBefore.slice(0, 8) + '…' : '—'}</Td>
              <Td mono>{d.hashAfter ? d.hashAfter.slice(0, 8) + '…' : '—'}</Td>
            </tr>
          ))}
        />
      )}
    </PanelWrap>
  );
}

// ── 6. Login Monitoring ───────────────────────────────────────────────────────

export function LoginPanel({ uid, isAr }) {
  const { data, loading } = useAgentCol(uid, 'agent_logins', [orderBy('timestamp', 'desc'), limit(100)]);
  const failed = data.filter(d => d.status === 'failed' || d.status === 'failure').length;
  const t = isAr
    ? { title: 'مراقبة تسجيل الدخول', sub: 'جلسات تسجيل الدخول والمحاولات الفاشلة', cols: ['الوقت', 'المستخدم', 'IP المصدر', 'النوع', 'الجهاز', 'النتيجة'], empty: 'لا توجد أحداث تسجيل دخول — يجمعها العميل من SSH وRDP وأحداث Windows.' }
    : { title: 'Login Monitoring', sub: 'Login sessions and failed authentication attempts', cols: ['Time', 'User', 'Source IP', 'Type', 'Asset', 'Result'], empty: 'No login events yet — agent collects from SSH, RDP and Windows events.' };
  return (
    <PanelWrap title={t.title} sub={t.sub}
      badge={failed > 0 ? <span className="px-2 py-0.5 rounded-full text-[10px] font-bold text-red-400 bg-red-500/10">{failed} {isAr ? 'فشل' : 'failed'}</span> : null}>
      {loading ? <Skeleton /> : (
        <Tbl cols={t.cols} empty={<EmptyState icon="🔐" text={t.empty} />}
          rows={data.map((d, i) => (
            <tr key={i} className="hover:bg-white/[0.02]">
              <Td mono>{fmtTs(d.timestamp)}</Td>
              <Td mono>{d.user || '—'}</Td>
              <Td mono>{d.sourceIp || '—'}</Td>
              <Td>{d.type || '—'}</Td>
              <Td mono>{d.assetIp || '—'}</Td>
              <td className="py-2.5 px-3">
                <span className={'text-xs font-semibold ' + (d.status === 'success' ? 'text-green-400' : 'text-red-400')}>
                  {d.status || '—'}
                </span>
              </td>
            </tr>
          ))}
        />
      )}
    </PanelWrap>
  );
}

// ── 7. Process Monitoring ─────────────────────────────────────────────────────

export function ProcessPanel({ uid, isAr }) {
  const { data, loading } = useAgentCol(uid, 'agent_processes', [orderBy('timestamp', 'desc'), limit(200)]);
  const suspicious = data.filter(d => d.suspicious);
  const t = isAr
    ? { title: 'مراقبة العمليات', sub: 'العمليات النشطة على الأجهزة المُدارة', cols: ['الجهاز', 'PID', 'الاسم', 'المستخدم', 'CPU%', 'الذاكرة', 'الحالة'], empty: 'لا توجد بيانات عمليات — سيجمعها العميل عند الفحص.' }
    : { title: 'Process Monitoring', sub: 'Active processes across managed endpoints', cols: ['Asset', 'PID', 'Process', 'User', 'CPU%', 'Memory', 'Status'], empty: 'No process data yet — agent collects this during each scan.' };
  return (
    <PanelWrap title={t.title} sub={t.sub}
      badge={suspicious.length > 0 ? <span className="px-2 py-0.5 rounded-full text-[10px] font-bold text-red-400 bg-red-500/10">{suspicious.length} {isAr ? 'مشبوه' : 'suspicious'}</span> : null}>
      {loading ? <Skeleton /> : (
        <Tbl cols={t.cols} empty={<EmptyState icon="⚙️" text={t.empty} />}
          rows={data.map((d, i) => (
            <tr key={i} className={'hover:bg-white/[0.02]' + (d.suspicious ? ' bg-red-500/5' : '')}>
              <Td mono>{d.assetIp || '—'}</Td>
              <Td mono>{d.pid || '—'}</Td>
              <td className="py-2.5 px-3">
                <span className={'text-sm font-mono ' + (d.suspicious ? 'text-red-400' : 'text-slate-300')}>
                  {d.name || '—'}{d.suspicious ? ' ⚠' : ''}
                </span>
              </td>
              <Td mono>{d.user || '—'}</Td>
              <Td mono>{d.cpu != null ? d.cpu + '%' : '—'}</Td>
              <Td mono>{d.memory != null ? d.memory + ' MB' : '—'}</Td>
              <Td>{d.status || 'running'}</Td>
            </tr>
          ))}
        />
      )}
    </PanelWrap>
  );
}

// ── 8. USB Monitoring ─────────────────────────────────────────────────────────

export function USBPanel({ uid, isAr }) {
  const { data, loading } = useAgentCol(uid, 'agent_usb', [orderBy('timestamp', 'desc'), limit(100)]);
  const t = isAr
    ? { title: 'مراقبة USB', sub: 'أجهزة USB المتصلة والمفصولة', cols: ['الوقت', 'الجهاز', 'اسم الجهاز USB', 'Vendor ID', 'Product ID', 'الحدث'], empty: 'لا توجد أحداث USB — يكشف العميل الوصلات والفصل تلقائياً.' }
    : { title: 'USB Monitoring', sub: 'USB device connection and removal events', cols: ['Time', 'Asset', 'Device Name', 'Vendor ID', 'Product ID', 'Event'], empty: 'No USB events yet — agent detects connections and removals automatically.' };
  const evColor = { connected: 'text-cyan-400', disconnected: 'text-slate-400', blocked: 'text-red-400' };
  return (
    <PanelWrap title={t.title} sub={t.sub}
      badge={<span className="text-xs text-slate-500">{data.length} {isAr ? 'حدث' : 'events'}</span>}>
      {loading ? <Skeleton /> : (
        <Tbl cols={t.cols} empty={<EmptyState icon="🔌" text={t.empty} />}
          rows={data.map((d, i) => (
            <tr key={i} className="hover:bg-white/[0.02]">
              <Td mono>{fmtTs(d.timestamp)}</Td>
              <Td mono>{d.assetIp || '—'}</Td>
              <Td>{d.deviceName || '—'}</Td>
              <Td mono>{d.vendorId || '—'}</Td>
              <Td mono>{d.productId || '—'}</Td>
              <td className="py-2.5 px-3">
                <span className={'text-xs font-semibold ' + (evColor[d.action] || 'text-slate-400')}>
                  {d.action || '—'}
                </span>
              </td>
            </tr>
          ))}
        />
      )}
    </PanelWrap>
  );
}

// ── 9. Network Monitoring ─────────────────────────────────────────────────────

export function NetworkPanel({ uid, isAr }) {
  const { data, loading } = useAgentCol(uid, 'agent_network', [orderBy('timestamp', 'desc'), limit(100)]);
  const outbound = data.filter(d => d.direction === 'outbound').length;
  const t = isAr
    ? { title: 'مراقبة الشبكة', sub: 'الاتصالات الشبكية النشطة والمسجّلة', cols: ['الوقت', 'IP المصدر', 'IP الوجهة', 'المنفذ', 'البروتوكول', 'الاتجاه', 'الجهاز'], empty: 'لا توجد بيانات شبكة — يجمعها العميل من netstat وجدار الحماية.' }
    : { title: 'Network Monitoring', sub: 'Active and logged network connections', cols: ['Time', 'Source IP', 'Dest IP', 'Port', 'Protocol', 'Direction', 'Asset'], empty: 'No network data yet — agent collects from netstat and firewall logs.' };
  const dirColor = { outbound: 'text-orange-400', inbound: 'text-cyan-400' };
  return (
    <PanelWrap title={t.title} sub={t.sub}
      badge={<span className="text-xs text-slate-500">{outbound} {isAr ? 'خارجي' : 'outbound'}</span>}>
      {loading ? <Skeleton /> : (
        <Tbl cols={t.cols} empty={<EmptyState icon="🌐" text={t.empty} />}
          rows={data.map((d, i) => (
            <tr key={i} className="hover:bg-white/[0.02]">
              <Td mono>{fmtTs(d.timestamp)}</Td>
              <Td mono>{d.srcIp || '—'}</Td>
              <Td mono>{d.dstIp || '—'}</Td>
              <Td mono>{d.port || '—'}</Td>
              <Td>{d.protocol || '—'}</Td>
              <td className="py-2.5 px-3">
                <span className={'text-xs font-semibold ' + (dirColor[d.direction] || 'text-slate-400')}>
                  {d.direction || '—'}
                </span>
              </td>
              <Td mono>{d.assetIp || '—'}</Td>
            </tr>
          ))}
        />
      )}
    </PanelWrap>
  );
}

// ── 10. IOC Detection ─────────────────────────────────────────────────────────

export function IOCPanel({ uid, isAr }) {
  const { data, loading } = useAgentCol(uid, 'agent_ioc_hits', [orderBy('timestamp', 'desc'), limit(100)]);
  const crits = data.filter(d => d.severity === 'critical' || d.severity === 'high').length;
  const t = isAr
    ? { title: 'كشف مؤشرات الاختراق (IOC)', sub: 'تطابقات IOC من Threat Intelligence Feeds', cols: ['الوقت', 'النوع', 'القيمة', 'المصدر', 'الخطورة', 'الجهاز'], empty: 'لا توجد تطابقات IOC — يفحص العميل الشبكة مقابل قواعد IOC تلقائياً.' }
    : { title: 'IOC Detection', sub: 'Matches from Threat Intelligence feeds on your network', cols: ['Time', 'Type', 'Value', 'Source', 'Severity', 'Asset'], empty: 'No IOC hits yet — agent scans traffic against IOC feeds automatically.' };
  return (
    <PanelWrap title={t.title} sub={t.sub}
      badge={crits > 0 ? <span className="px-2 py-0.5 rounded-full text-[10px] font-bold text-red-400 bg-red-500/10">{crits} {isAr ? 'تهديد' : 'threats'}</span> : null}>
      {loading ? <Skeleton /> : (
        <Tbl cols={t.cols} empty={<EmptyState icon="🎯" text={t.empty} />}
          rows={data.map((d, i) => (
            <tr key={i} className="hover:bg-white/[0.02]">
              <Td mono>{fmtTs(d.timestamp)}</Td>
              <Td>{d.iocType || '—'}</Td>
              <Td mono>{d.value ? d.value.slice(0, 32) + (d.value.length > 32 ? '…' : '') : '—'}</Td>
              <Td>{d.source || '—'}</Td>
              <td className="py-2.5 px-3"><SevBadge sev={d.severity || 'info'} /></td>
              <Td mono>{d.assetIp || '—'}</Td>
            </tr>
          ))}
        />
      )}
    </PanelWrap>
  );
}

// ── 11. Scheduled Tasks ───────────────────────────────────────────────────────

export function ScheduledTasksPanel({ uid, isAr }) {
  const { data, loading } = useAgentCol(uid, 'agent_sched_tasks', [orderBy('assetIp'), limit(200)]);
  const suspicious = data.filter(d => d.suspicious);
  const t = isAr
    ? { title: 'المهام المجدولة', sub: 'مهام cron وWindows Task Scheduler على الأجهزة', cols: ['الجهاز', 'اسم المهمة', 'الجدول', 'آخر تشغيل', 'التشغيل القادم', 'الحالة', 'الأمر'], empty: 'لا توجد مهام مجدولة — يجمعها العميل من crontab وTask Scheduler.' }
    : { title: 'Scheduled Tasks', sub: 'Cron jobs and Windows Task Scheduler entries', cols: ['Asset', 'Task Name', 'Schedule', 'Last Run', 'Next Run', 'Status', 'Command'], empty: 'No scheduled tasks yet — agent collects from crontab and Task Scheduler.' };
  return (
    <PanelWrap title={t.title} sub={t.sub}
      badge={suspicious.length > 0 ? <span className="px-2 py-0.5 rounded-full text-[10px] font-bold text-red-400 bg-red-500/10">{suspicious.length} {isAr ? 'مشبوه' : 'suspicious'}</span> : null}>
      {loading ? <Skeleton /> : (
        <Tbl cols={t.cols} empty={<EmptyState icon="⏱" text={t.empty} />}
          rows={data.map((d, i) => (
            <tr key={i} className={'hover:bg-white/[0.02]' + (d.suspicious ? ' bg-red-500/5' : '')}>
              <Td mono>{d.assetIp || '—'}</Td>
              <td className="py-2.5 px-3">
                <span className={'text-sm font-mono ' + (d.suspicious ? 'text-red-400' : 'text-slate-300')}>
                  {d.taskName || '—'}{d.suspicious ? ' ⚠' : ''}
                </span>
              </td>
              <Td mono>{d.schedule || '—'}</Td>
              <Td mono>{fmtTs(d.lastRun)}</Td>
              <Td mono>{fmtTs(d.nextRun)}</Td>
              <Td>{d.status || '—'}</Td>
              <td className="py-2.5 px-3 max-w-[180px]">
                <span className="text-xs font-mono text-slate-500 truncate block">{d.command ? d.command.slice(0,40) : '—'}</span>
              </td>
            </tr>
          ))}
        />
      )}
    </PanelWrap>
  );
}

// ── 12. Remote Actions ────────────────────────────────────────────────────────

const REMOTE_CMDS = [
  { id: 'scan_now',         icon: '🔍', en: 'Run Scan Now',         ar: 'تشغيل فحص الآن' },
  { id: 'get_processes',    icon: '⚙️',  en: 'Collect Processes',    ar: 'جمع العمليات' },
  { id: 'get_logins',       icon: '🔐', en: 'Collect Login Events',  ar: 'جمع أحداث الدخول' },
  { id: 'get_usb',          icon: '🔌', en: 'Collect USB Events',    ar: 'جمع أحداث USB' },
  { id: 'get_network',      icon: '🌐', en: 'Collect Connections',   ar: 'جمع الاتصالات' },
  { id: 'get_patches',      icon: '🔧', en: 'Collect Patch Status',  ar: 'جمع حالة التحديثات' },
  { id: 'get_sched_tasks',  icon: '⏱',  en: 'Collect Tasks',        ar: 'جمع المهام المجدولة' },
  { id: 'get_fim',          icon: '📁', en: 'Collect FIM Events',    ar: 'جمع أحداث FIM' },
];

export function RemotePanel({ uid, isAr }) {
  const { data, loading } = useAgentCol(uid, 'agent_commands', [orderBy('timestamp', 'desc'), limit(20)]);
  const [sending, setSending] = useState(null);
  const [sent, setSent] = useState(null);

  const sendCmd = async (cmdId) => {
    if (!uid) return;
    setSending(cmdId);
    try {
      await addDoc(collection(db, 'users', uid, 'agent_commands'), {
        command: cmdId,
        status: 'pending',
        timestamp: serverTimestamp(),
      });
      setSent(cmdId);
      setTimeout(() => setSent(null), 2000);
    } catch(e) {
      console.error('[RemotePanel]', e);
    } finally {
      setSending(null);
    }
  };

  const t = isAr
    ? { title: 'الإجراءات عن بُعد', sub: 'أوامر تُرسل للعميل ويُنفّذها عند الاتصال', history: 'سجل الأوامر', cols: ['الوقت', 'الأمر', 'الجهاز', 'الحالة', 'النتيجة'], empty: 'لم تُرسل أوامر بعد.' }
    : { title: 'Remote Actions', sub: 'Commands sent to agent — executed on next check-in', history: 'Command History', cols: ['Time', 'Command', 'Asset', 'Status', 'Result'], empty: 'No commands sent yet.' };

  const statusColor = { pending: 'text-yellow-400', running: 'text-cyan-400', done: 'text-green-400', failed: 'text-red-400' };

  return (
    <div className="max-w-6xl mx-auto w-full px-4 py-6 space-y-4">
      {/* Action buttons */}
      <div className="rounded-2xl border border-white/[0.08] bg-[#0d1628] p-5">
        <h2 className="text-base font-semibold text-slate-200 mb-1">{t.title}</h2>
        <p className="text-xs text-slate-500 mb-4">{t.sub}</p>
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
          {REMOTE_CMDS.map(cmd => {
            const isSending = sending === cmd.id;
            const isSent    = sent === cmd.id;
            return (
              <button key={cmd.id} onClick={() => sendCmd(cmd.id)} disabled={!!sending}
                className="flex items-center gap-2 px-3 py-2.5 rounded-xl border border-white/[0.08] bg-[#070d1a] text-sm text-slate-300 hover:border-cyan-500/30 hover:text-cyan-400 transition-all disabled:opacity-50">
                <span>{cmd.icon}</span>
                <span className="text-xs font-medium">
                  {isSending ? '…' : isSent ? '✓' : (isAr ? cmd.ar : cmd.en)}
                </span>
              </button>
            );
          })}
        </div>
      </div>

      {/* History */}
      <div className="rounded-2xl border border-white/[0.08] bg-[#0d1628] p-5">
        <h3 className="text-sm font-semibold text-slate-300 mb-3">{t.history}</h3>
        {loading ? <Skeleton /> : (
          <Tbl cols={t.cols} empty={<EmptyState icon="📡" text={t.empty} />}
            rows={data.map((d, i) => (
              <tr key={i} className="hover:bg-white/[0.02]">
                <Td mono>{fmtTs(d.timestamp)}</Td>
                <Td mono>{d.command || '—'}</Td>
                <Td mono>{d.assetIp || '—'}</Td>
                <td className="py-2.5 px-3">
                  <span className={'text-xs font-semibold ' + (statusColor[d.status] || 'text-slate-400')}>
                    {d.status || '—'}
                  </span>
                </td>
                <Td>{d.result ? d.result.slice(0, 40) : '—'}</Td>
              </tr>
            ))}
          />
        )}
      </div>
    </div>
  );
}
