/**
 * NetworkTopology.jsx — Visual network map
 * Shows all agents as nodes connected through a virtual switch.
 * Real data from Firestore agent_config collection.
 */

import { useState, useEffect } from 'react';
import { db } from '../../lib/firebase';
import { collection, getDocs } from 'firebase/firestore';

const DEVICE_ICONS = {
  server:      '🖥',
  workstation: '💻',
  switch:      '🔀',
  router:      '📡',
  unknown:     '📦',
};

function guessRole(agent) {
  const h = (agent.hostname || agent.deviceId || agent.agentId || '').toLowerCase();
  if (h.includes('server') || h.includes('srv')) return 'server';
  if (h.includes('work') || h.includes('ws') || h.includes('pc')) return 'workstation';
  if (h.includes('router') || h.includes('gw')) return 'router';
  return 'server'; // default for VMs
}

function StatusDot({ online }) {
  return (
    <span className={`inline-block w-2.5 h-2.5 rounded-full flex-shrink-0 ${online ? 'bg-emerald-400 shadow-[0_0_6px_#34d399]' : 'bg-slate-600'}`} />
  );
}

function NodeCard({ agent, selected, onClick, isAr }) {
  const role    = guessRole(agent);
  const icon    = DEVICE_ICONS[role];
  const online  = agent.status === 'online' || (agent.heartbeat?.lastSeen > Date.now() - 120_000);
  const ip      = agent.heartbeat?.ip || agent.ip || agent.deviceId || '—';
  const host    = agent.heartbeat?.hostname || agent.hostname || agent.agentId;
  const os      = agent.heartbeat?.os || agent.os || '';
  const cpu     = agent.heartbeat?.cpu;
  const ram     = agent.heartbeat?.ram;

  return (
    <div
      onClick={() => onClick(agent)}
      className={`cursor-pointer rounded-2xl border p-4 transition-all min-w-[160px] text-center
        ${selected
          ? 'border-cyan-400/60 bg-cyan-500/10 shadow-[0_0_20px_rgba(34,211,238,0.15)]'
          : 'border-white/[0.08] bg-[#0d1628] hover:border-white/[0.2] hover:bg-[#111f3a]'
        }`}
    >
      <div className="text-3xl mb-2">{icon}</div>
      <div className="flex items-center justify-center gap-1.5 mb-1">
        <StatusDot online={online} />
        <span className="text-xs font-semibold text-slate-200 uppercase tracking-wide">{role}</span>
      </div>
      <div className="text-[11px] font-mono text-cyan-300 mb-0.5">{ip}</div>
      <div className="text-[10px] text-slate-500 truncate max-w-[140px] mx-auto">{host}</div>
      {os && <div className="text-[10px] text-slate-600 mt-0.5 truncate">{os}</div>}
      {(cpu !== undefined || ram !== undefined) && (
        <div className="mt-2 flex gap-2 justify-center text-[10px] text-slate-500">
          {cpu !== undefined && <span>CPU {Math.round(cpu)}%</span>}
          {ram !== undefined && <span>RAM {Math.round(ram)}%</span>}
        </div>
      )}
    </div>
  );
}

function Switch({ label }) {
  return (
    <div className="flex flex-col items-center">
      <div className="rounded-2xl border border-white/[0.12] bg-[#0a1020] px-6 py-3 text-center">
        <div className="text-2xl mb-1">{DEVICE_ICONS.switch}</div>
        <div className="text-xs text-slate-400 font-semibold">Virtual Switch</div>
        <div className="text-[10px] text-slate-600 font-mono mt-0.5">192.168.56.0/24</div>
      </div>
    </div>
  );
}

function DetailPanel({ agent, onClose, isAr }) {
  if (!agent) return null;
  const online = agent.status === 'online' || (agent.heartbeat?.lastSeen > Date.now() - 120_000);
  const fields = [
    ['Agent ID',  agent.agentId],
    ['IP',        agent.heartbeat?.ip || agent.ip || '—'],
    ['Hostname',  agent.heartbeat?.hostname || agent.hostname || '—'],
    ['OS',        agent.heartbeat?.os || agent.os || '—'],
    ['Status',    online ? (isAr ? 'متصل' : 'Online') : (isAr ? 'غير متصل' : 'Offline')],
    ['Last Seen', agent.heartbeat?.lastSeen ? new Date(agent.heartbeat.lastSeen).toLocaleString() : '—'],
    ['CPU',       agent.heartbeat?.cpu !== undefined ? `${Math.round(agent.heartbeat.cpu)}%` : '—'],
    ['RAM',       agent.heartbeat?.ram !== undefined ? `${Math.round(agent.heartbeat.ram)}%` : '—'],
    ['Device ID', agent.deviceId || '—'],
    ['Subnet',    agent.subnet || '—'],
  ];

  return (
    <div className="rounded-2xl border border-white/[0.08] bg-[#0a1020] p-5 min-w-[260px]">
      <div className="flex items-center justify-between mb-4">
        <span className="text-sm font-semibold text-slate-200">
          {DEVICE_ICONS[guessRole(agent)]} {guessRole(agent).charAt(0).toUpperCase() + guessRole(agent).slice(1)}
        </span>
        <button onClick={onClose} className="text-slate-600 hover:text-slate-300 text-xs">✕</button>
      </div>
      <div className="space-y-2">
        {fields.map(([k, v]) => (
          <div key={k} className="flex justify-between gap-3 text-[11px]">
            <span className="text-slate-500">{k}</span>
            <span className="text-slate-300 font-mono text-right break-all max-w-[160px]">{v}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

export default function NetworkTopology({ uid, isAr = false }) {
  const [agents,   setAgents]   = useState([]);
  const [selected, setSelected] = useState(null);
  const [loading,  setLoading]  = useState(true);

  useEffect(() => {
    if (!uid) { setLoading(false); return; }
    const load = async () => {
      try {
        const snap = await getDocs(collection(db, 'users', uid, 'agent_config'));
        const list = snap.docs.map(d => ({ id: d.id, ...d.data() }));
        setAgents(list);
      } catch (e) {
        console.warn('[NetworkTopology]', e.message);
      } finally {
        setLoading(false);
      }
    };
    load();
    const t = setInterval(load, 30_000);
    return () => clearInterval(t);
  }, [uid]);

  const handleClick = (agent) => {
    setSelected(prev => prev?.agentId === agent.agentId ? null : agent);
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="w-6 h-6 border-2 border-cyan-500 border-t-transparent rounded-full animate-spin" />
      </div>
    );
  }

  if (agents.length === 0) {
    return (
      <div className="flex flex-col items-center justify-center h-64 text-center">
        <div className="text-4xl mb-3">🖧</div>
        <p className="text-slate-300">{isAr ? 'لا توجد أجهزة مسجّلة' : 'No agents registered'}</p>
        <p className="text-slate-500 text-sm mt-1">{isAr ? 'سجّل agent للبدء' : 'Register an agent to start'}</p>
      </div>
    );
  }

  const onlineCount = agents.filter(a => a.status === 'online' || (a.heartbeat?.lastSeen > Date.now() - 120_000)).length;

  return (
    <div className="space-y-6" dir={isAr ? 'rtl' : 'ltr'}>
      {/* Header stats */}
      <div className="flex items-center gap-4 text-xs text-slate-500">
        <span className="flex items-center gap-1.5">
          <StatusDot online={true} />
          <span className="text-emerald-400 font-medium">{onlineCount}</span>
          {isAr ? ' متصل' : ' online'}
        </span>
        <span>{agents.length} {isAr ? 'جهاز إجمالاً' : 'total agents'}</span>
        <span className="font-mono text-slate-600">192.168.56.0/24</span>
      </div>

      {/* Topology canvas */}
      <div className="rounded-2xl border border-white/[0.06] bg-[#070e1a] p-8 overflow-x-auto">
        <div className="flex flex-col items-center gap-6 min-w-[400px]">

          {/* Internet / Host label */}
          <div className="text-[11px] text-slate-600 font-mono">Host Machine (192.168.56.1)</div>

          {/* Vertical line down to switch */}
          <div className="w-px h-8 bg-white/[0.08]" />

          {/* Switch */}
          <Switch />

          {/* Lines down to agents */}
          <div className="flex items-start gap-8 relative">
            {/* Horizontal line connecting all agents */}
            {agents.length > 1 && (
              <div className="absolute top-0 left-[80px] right-[80px] h-px bg-white/[0.08]" />
            )}
            {agents.map((agent, i) => (
              <div key={agent.id} className="flex flex-col items-center gap-0">
                {/* Vertical line from horizontal bar down */}
                <div className="w-px h-8 bg-white/[0.08]" />
                <NodeCard
                  agent={agent}
                  selected={selected?.agentId === agent.agentId}
                  onClick={handleClick}
                  isAr={isAr}
                />
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Detail panel */}
      {selected && (
        <DetailPanel agent={selected} onClose={() => setSelected(null)} isAr={isAr} />
      )}
    </div>
  );
}
