/**
 * SEC Platform — AI Security Copilot Chat
 * Advanced SOC analyst AI with context awareness, quick actions,
 * markdown rendering, and code block copy.
 *
 * Props: { lang, isAr, context?: { iocResult, scanData, scanTarget, incident } }
 */

import { useState, useRef, useEffect, useCallback } from 'react';

// ── Simple Markdown renderer (no external deps) ───────────────────────────────

function renderMarkdown(text) {
  if (!text) return [];
  const lines   = text.split('\n');
  const elements = [];
  let i = 0;
  let codeBuffer = [];
  let codeLang   = '';
  let inCode     = false;
  let listBuffer = [];
  let inList     = false;

  const flushList = (key) => {
    if (listBuffer.length === 0) return;
    elements.push(
      <ul key={`list-${key}`} className="list-none space-y-1 my-2">
        {listBuffer.map((item, j) => (
          <li key={j} className="flex items-start gap-2 text-sm text-slate-300">
            <span className="text-cyan-500 shrink-0 mt-0.5">•</span>
            <span dangerouslySetInnerHTML={{ __html: inlineMarkdown(item) }} />
          </li>
        ))}
      </ul>
    );
    listBuffer = [];
  };

  while (i < lines.length) {
    const line = lines[i];

    // Code block start/end
    if (line.startsWith('```')) {
      if (inCode) {
        const code = codeBuffer.join('\n');
        elements.push(<CodeBlock key={`code-${i}`} code={code} lang={codeLang} />);
        codeBuffer = []; codeLang = ''; inCode = false;
      } else {
        flushList(i);
        inList  = false;
        codeLang = line.slice(3).trim();
        inCode   = true;
      }
      i++;
      continue;
    }

    if (inCode) { codeBuffer.push(line); i++; continue; }

    // Headings
    if (line.startsWith('### ')) {
      flushList(i); inList = false;
      elements.push(<h3 key={`h3-${i}`} className="text-sm font-bold text-cyan-400 mt-4 mb-1">{line.slice(4)}</h3>);
    } else if (line.startsWith('## ')) {
      flushList(i); inList = false;
      elements.push(<h2 key={`h2-${i}`} className="text-base font-bold text-white mt-5 mb-2">{line.slice(3)}</h2>);
    } else if (line.startsWith('# ')) {
      flushList(i); inList = false;
      elements.push(<h1 key={`h1-${i}`} className="text-lg font-bold text-white mt-5 mb-2">{line.slice(2)}</h1>);
    }
    // List items
    else if (line.match(/^[-*]\s/)) {
      inList = true;
      listBuffer.push(line.slice(2));
    } else if (line.match(/^\d+\.\s/)) {
      inList = true;
      listBuffer.push(line.replace(/^\d+\.\s/, ''));
    }
    // Horizontal rule
    else if (line.match(/^---+$/)) {
      flushList(i); inList = false;
      elements.push(<hr key={`hr-${i}`} className="border-white/10 my-4" />);
    }
    // Empty line
    else if (line.trim() === '') {
      flushList(i); inList = false;
      if (elements.length > 0) {
        elements.push(<div key={`br-${i}`} className="h-2" />);
      }
    }
    // Normal paragraph
    else {
      flushList(i); inList = false;
      elements.push(
        <p key={`p-${i}`} className="text-sm text-slate-300 leading-relaxed"
          dangerouslySetInnerHTML={{ __html: inlineMarkdown(line) }} />
      );
    }
    i++;
  }
  flushList('end');
  return elements;
}

function inlineMarkdown(text) {
  return text
    .replace(/\*\*(.+?)\*\*/g, '<strong class="text-white font-semibold">$1</strong>')
    .replace(/\*(.+?)\*/g, '<em class="text-slate-200">$1</em>')
    .replace(/`(.+?)`/g, '<code class="font-mono text-[11px] bg-white/10 text-cyan-300 px-1 py-0.5 rounded">$1</code>')
    .replace(/\[([^\]]+)\]\(([^)]+)\)/g, '<a href="$2" target="_blank" rel="noopener noreferrer" class="text-cyan-400 underline">$1</a>');
}

function CodeBlock({ code, lang }) {
  const [copied, setCopied] = useState(false);
  const copy = () => {
    navigator.clipboard?.writeText(code).then(() => { setCopied(true); setTimeout(() => setCopied(false), 1800); });
  };
  return (
    <div className="my-3 rounded-xl border border-white/10 bg-[#030810] overflow-hidden">
      <div className="flex items-center justify-between px-3 py-1.5 bg-white/[0.03] border-b border-white/5">
        <span className="text-[9px] text-slate-500 font-mono">{lang || 'code'}</span>
        <button onClick={copy} className={`text-[9px] px-2 py-0.5 rounded border transition-all ${copied ? 'border-green-500/40 text-green-400' : 'border-white/10 text-slate-500 hover:text-cyan-400'}`}>
          {copied ? '✓ Copied' : 'Copy'}
        </button>
      </div>
      <pre className="px-3 py-3 text-[11px] text-green-400 font-mono whitespace-pre-wrap leading-relaxed overflow-x-auto max-h-80">
        {code}
      </pre>
    </div>
  );
}

// ── Quick Actions ─────────────────────────────────────────────────────────────

function getQuickActions(isAr, hasIOC, hasScan, hasIncident) {
  const actions = [
    { id: 'explain',   icon: '🔍', label: isAr ? 'اشرح هذا الـ IOC' : 'Explain this IOC',         prompt: isAr ? 'اشرح هذا الـ IOC بالتفصيل: لماذا هو خطير، وكيف يُستخدم في الهجمات؟' : 'Explain this IOC in detail: why is it dangerous and how is it used in attacks?',        condition: hasIOC   },
    { id: 'mitre',     icon: '🗺',  label: isAr ? 'ربط ATT&CK'      : 'Map to ATT&CK',              prompt: isAr ? 'ربط هذا التهديد بتكتيكات وتقنيات MITRE ATT&CK المحددة.' : 'Map this threat to specific MITRE ATT&CK tactics and techniques with IDs.',               condition: hasIOC || hasScan },
    { id: 'remediate', icon: '🔧', label: isAr ? 'خطوات المعالجة'   : 'Remediation Steps',          prompt: isAr ? 'أعطني خطوات المعالجة التفصيلية مع أوامر Linux وWindows.' : 'Give me detailed remediation steps with Linux and Windows commands.',                     condition: hasIOC || hasScan },
    { id: 'incident',  icon: '📝', label: isAr ? 'اكتب تقرير حادث'  : 'Write Incident Report',      prompt: isAr ? 'اكتب تقرير حادث أمني رسمي بناءً على البيانات المتاحة (وفق منهجية NIST SP 800-61).' : 'Write a formal security incident report based on available data (following NIST SP 800-61 methodology).', condition: hasIOC || hasIncident },
    { id: 'exec',      icon: '📊', label: isAr ? 'ملخص تنفيذي'      : 'Executive Summary',           prompt: isAr ? 'اكتب ملخصاً تنفيذياً مختصراً لغير التقنيين يشرح الوضع الأمني ومستوى الخطر والإجراءات المقترحة.' : 'Write a concise executive summary for non-technical leadership explaining the security posture, risk level, and recommended actions.', condition: true },
    { id: 'cve',       icon: '⚡', label: isAr ? 'تحليل CVE'         : 'Analyze CVEs',               prompt: isAr ? 'حلّل ثغرات CVE المكتشفة: CVSS، سطح الهجوم، والأولوية في المعالجة.' : 'Analyze the discovered CVEs: CVSS scores, attack surface, and remediation priority.',  condition: hasScan },
    { id: 'compliance',icon: '📜', label: isAr ? 'حالة الامتثال'     : 'Compliance Status',          prompt: isAr ? 'قيّم حالة الامتثال وفق متطلبات CITRA الكويتية وإطار CBK وISO 27001.' : 'Assess compliance status against Kuwait CITRA requirements, CBK framework, and ISO 27001.', condition: hasScan },
    { id: 'hunt',      icon: '🎯', label: isAr ? 'تكتيكات الصيد'    : 'Threat Hunting Tips',         prompt: isAr ? 'أعطني استعلامات صيد التهديدات وتقنيات KQL/SIEM للكشف عن هذا النوع من التهديدات.' : 'Give me threat hunting queries and KQL/SIEM techniques to detect this type of threat.', condition: hasIOC },
  ];
  return actions.filter(a => a.condition);
}

// ── Main Component ────────────────────────────────────────────────────────────

export default function CopilotChat({ lang, isAr, context = null }) {
  const [messages,  setMessages]  = useState([]);
  const [input,     setInput]     = useState('');
  const [loading,   setLoading]   = useState(false);
  const [error,     setError]     = useState('');
  const bottomRef   = useRef(null);
  const inputRef    = useRef(null);

  const hasIOC      = !!(context?.iocResult);
  const hasScan     = !!(context?.scanData);
  const hasIncident = !!(context?.incident);

  const T = {
    en: {
      title:       'Security Copilot',
      sub:         'AI-powered SOC analyst — IOC analysis · CVE deep-dives · Incident reports · Commands',
      placeholder: 'Ask anything about threats, CVEs, incidents, compliance…',
      send:        'Send',
      thinking:    'Analyzing…',
      clear:       'Clear',
      quickActions:'Quick Actions',
      ctxBadge:    'Context loaded',
      noCtx:       'No context — describe your security situation or use Quick Actions',
      welcome:     'Hello! I\'m CopilotSEC — your AI SOC analyst. I can help with IOC analysis, CVE assessment, incident reports, remediation commands, and executive summaries. What would you like to know?',
    },
    ar: {
      title:       'المساعد الأمني الذكي',
      sub:         'محلل SOC ذكي — تحليل IOC · تحقيق CVE · تقارير الحوادث · الأوامر',
      placeholder: 'اسأل عن التهديدات، CVE، الحوادث، الامتثال…',
      send:        'إرسال',
      thinking:    'يحلل…',
      clear:       'مسح',
      quickActions:'إجراءات سريعة',
      ctxBadge:    'السياق محمّل',
      noCtx:       'لا سياق — اشرح وضعك الأمني أو استخدم الإجراءات السريعة',
      welcome:     'مرحباً! أنا CopilotSEC — محلل SOC الذكي. يمكنني مساعدتك في تحليل IOC، تقييم CVE، كتابة تقارير الحوادث، أوامر المعالجة، والملخصات التنفيذية. ماذا تريد أن تعرف؟',
    },
  }[lang];

  // Auto-scroll
  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages, loading]);

  // Welcome message
  useEffect(() => {
    setMessages([{ role: 'assistant', content: T.welcome }]);
  }, [lang]);

  const send = useCallback(async (overridePrompt) => {
    const text = (overridePrompt || input).trim();
    if (!text || loading) return;

    const newUserMsg  = { role: 'user',      content: text };
    const newMessages = [...messages, newUserMsg];
    setMessages(newMessages);
    setInput('');
    setLoading(true);
    setError('');

    try {
      const r = await fetch('/api/copilot', {
        method:  'POST',
        headers: { 'content-type': 'application/json' },
        body:    JSON.stringify({
          messages: newMessages.map(m => ({ role: m.role, content: m.content })),
          context,
          lang,
        }),
      });
      const d = await r.json();
      if (!r.ok || d.error) throw new Error(d.error || 'Request failed');
      setMessages(prev => [...prev, { role: 'assistant', content: d.reply }]);
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  }, [input, messages, context, lang, loading]);

  const quickActions = getQuickActions(isAr, hasIOC, hasScan, hasIncident);

  return (
    <div className="px-4 sm:px-6 py-10 max-w-4xl mx-auto">

      {/* Header */}
      <div className="flex items-start justify-between mb-5 gap-3 flex-wrap">
        <div>
          <div className="flex items-center gap-2 mb-1">
            <span className="text-2xl">🤖</span>
            <h2 className="text-2xl font-bold">{T.title}</h2>
          </div>
          <p className="text-slate-400 text-xs">{T.sub}</p>
        </div>
        <div className="flex items-center gap-2">
          {(hasIOC || hasScan || hasIncident) && (
            <span className="text-[10px] bg-cyan-500/10 border border-cyan-500/20 text-cyan-400 px-2.5 py-1 rounded-lg">
              ⚡ {T.ctxBadge}
            </span>
          )}
          {messages.length > 1 && (
            <button
              onClick={() => setMessages([{ role: 'assistant', content: T.welcome }])}
              className="text-xs text-slate-500 hover:text-red-400 border border-white/10 px-2.5 py-1 rounded-lg transition-all">
              {T.clear}
            </button>
          )}
        </div>
      </div>

      {/* Quick Actions */}
      {quickActions.length > 0 && (
        <div className="mb-5">
          <div className="text-[10px] text-slate-500 font-semibold uppercase tracking-widest mb-2">{T.quickActions}</div>
          <div className="flex flex-wrap gap-1.5">
            {quickActions.map(a => (
              <button key={a.id} onClick={() => send(a.prompt)} disabled={loading}
                className="flex items-center gap-1.5 text-[11px] px-3 py-1.5 rounded-xl border border-white/10 bg-white/[0.03] text-slate-400 hover:text-white hover:border-white/20 hover:bg-white/[0.05] transition-all disabled:opacity-40">
                <span>{a.icon}</span>
                <span>{a.label}</span>
              </button>
            ))}
          </div>
        </div>
      )}

      {/* Chat area */}
      <div className="rounded-2xl border border-white/5 bg-white/[0.02] overflow-hidden">
        {/* Messages */}
        <div className="max-h-[520px] overflow-y-auto p-4 space-y-4">
          {messages.map((msg, i) => (
            <div key={i} className={`flex gap-3 ${msg.role === 'user' ? 'justify-end' : 'justify-start'} animate-fade-in`}>
              {msg.role === 'assistant' && (
                <div className="w-7 h-7 rounded-full bg-gradient-to-br from-cyan-500 to-cyan-700 flex items-center justify-center text-[11px] font-bold text-black shrink-0 mt-0.5">
                  🤖
                </div>
              )}

              <div className={`max-w-[85%] rounded-2xl px-4 py-3 ${
                msg.role === 'user'
                  ? 'bg-cyan-500/15 border border-cyan-500/20 text-sm text-white'
                  : 'bg-white/[0.03] border border-white/5'
              }`}>
                {msg.role === 'user' ? (
                  <p className="text-sm text-white whitespace-pre-wrap">{msg.content}</p>
                ) : (
                  <div className="space-y-1">{renderMarkdown(msg.content)}</div>
                )}
              </div>

              {msg.role === 'user' && (
                <div className="w-7 h-7 rounded-full bg-gradient-to-br from-slate-600 to-slate-800 flex items-center justify-center text-[11px] font-bold text-slate-300 shrink-0 mt-0.5">
                  👤
                </div>
              )}
            </div>
          ))}

          {loading && (
            <div className="flex gap-3 animate-fade-in">
              <div className="w-7 h-7 rounded-full bg-gradient-to-br from-cyan-500 to-cyan-700 flex items-center justify-center text-[11px] text-black shrink-0">
                🤖
              </div>
              <div className="bg-white/[0.03] border border-white/5 rounded-2xl px-4 py-3 flex items-center gap-2">
                <div className="flex gap-1">
                  {[0, 1, 2].map(d => (
                    <div key={d} className="w-1.5 h-1.5 rounded-full bg-cyan-500/60 animate-bounce"
                      style={{ animationDelay: `${d * 0.15}s` }} />
                  ))}
                </div>
                <span className="text-xs text-slate-500">{T.thinking}</span>
              </div>
            </div>
          )}

          {error && (
            <div className="flex gap-2 text-xs text-red-400 bg-red-500/5 border border-red-500/20 rounded-xl px-3 py-2">
              <span>⚠</span> {error}
            </div>
          )}

          <div ref={bottomRef} />
        </div>

        {/* Input */}
        <div className="p-3 border-t border-white/5 bg-white/[0.01]">
          <div className="flex gap-2">
            <textarea
              ref={inputRef}
              value={input}
              onChange={e => setInput(e.target.value)}
              onKeyDown={e => {
                if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); send(); }
              }}
              placeholder={T.placeholder}
              rows={2}
              className="flex-1 bg-white/[0.04] border border-white/10 rounded-xl px-3 py-2 text-sm text-white placeholder-slate-600 outline-none focus:border-cyan-500/50 transition-all resize-none"
            />
            <button
              onClick={() => send()}
              disabled={loading || !input.trim()}
              className="px-4 py-2 rounded-xl bg-cyan-500 text-black font-bold text-sm hover:bg-cyan-400 transition-all disabled:opacity-40 self-end shrink-0">
              {loading ? '…' : T.send}
            </button>
          </div>
          <div className="mt-1 text-[9px] text-slate-700">
            {isAr ? 'Enter للإرسال · Shift+Enter لسطر جديد' : 'Enter to send · Shift+Enter for new line'}
          </div>
        </div>
      </div>
    </div>
  );
}
