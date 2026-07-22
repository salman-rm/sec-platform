// components/IntegrationsTab.jsx
// Pure UI — no logic, no API calls. Coming Soon badges only.

const INTEGRATIONS = [
  {
    icon: '🦠',
    name: 'VirusTotal',
    cat: { en: 'Threat Analysis', ar: 'تحليل التهديدات' },
    desc: {
      en: 'Scan files, URLs, domains, and IPs across 70+ antivirus engines.',
      ar: 'فحص الملفات والـ URLs والنطاقات وعناوين IP عبر أكثر من 70 محرك.',
    },
  },
  {
    icon: '🔓',
    name: 'HaveIBeenPwned',
    cat: { en: 'Breach Detection', ar: 'كشف الاختراق' },
    desc: {
      en: 'Check if your emails or passwords were exposed in known data breaches.',
      ar: 'تحقق من تسريب عناوين البريد أو كلمات المرور في خروقات البيانات.',
    },
  },
  {
    icon: '🌫️',
    name: 'GreyNoise',
    cat: { en: 'IP Intelligence', ar: 'استخبارات IP' },
    desc: {
      en: 'Filter internet noise and classify IP threat context in real time.',
      ar: 'تصفية ضوضاء الإنترنت وتصنيف سياق التهديد لعناوين IP.',
    },
  },
  {
    icon: '🔍',
    name: 'SecurityTrails',
    cat: { en: 'Domain Intelligence', ar: 'استخبارات النطاقات' },
    desc: {
      en: 'Access DNS history, subdomains, and historical domain data.',
      ar: 'سجل DNS والنطاقات الفرعية والبيانات التاريخية للنطاقات.',
    },
  },
  {
    icon: '📋',
    name: 'WhoisXML API',
    cat: { en: 'Domain Data', ar: 'بيانات النطاقات' },
    desc: {
      en: 'Domain registration, WHOIS records, and technical website data.',
      ar: 'بيانات تسجيل النطاق وسجلات WHOIS والمعلومات التقنية.',
    },
  },
  {
    icon: '📱',
    name: 'Twilio',
    cat: { en: 'SMS Alerts', ar: 'تنبيهات SMS' },
    desc: {
      en: 'Send instant SMS alerts when critical security threats are detected.',
      ar: 'إرسال تنبيهات SMS فورية عند اكتشاف تهديدات أمنية حرجة.',
    },
  },
  {
    icon: '💬',
    name: 'Slack Webhook',
    cat: { en: 'Team Notifications', ar: 'إشعارات الفريق' },
    desc: {
      en: 'Push incident alerts and threat notifications directly to Slack channels.',
      ar: 'إرسال تنبيهات الحوادث والتهديدات مباشرة إلى قنوات Slack.',
    },
  },
];

export default function IntegrationsTab({ isAr }) {
  return (
    <div className="max-w-5xl mx-auto px-4 py-10">
      {/* Header */}
      <div className="mb-8">
        <h2 className="text-xl font-bold text-white mb-1">
          {isAr ? 'التكاملات' : 'Integrations'}
        </h2>
        <p className="text-sm text-slate-500">
          {isAr
            ? 'ربط المنصة بأدوات الأمن الخارجية — قريباً'
            : 'Connect the platform to external security tools — coming soon'}
        </p>
      </div>

      {/* Cards grid */}
      <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-4">
        {INTEGRATIONS.map((intg) => (
          <div
            key={intg.name}
            className="rounded-2xl border border-white/[0.06] bg-[#0d1628] p-5 flex flex-col gap-3 hover:border-white/[0.12] transition-colors"
          >
            {/* Top row */}
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-3">
                <div className="w-10 h-10 rounded-xl bg-white/[0.04] border border-white/[0.08] flex items-center justify-center text-xl shrink-0">
                  {intg.icon}
                </div>
                <div>
                  <div className="text-sm font-semibold text-slate-200">{intg.name}</div>
                  <div className="text-[11px] text-slate-500">
                    {isAr ? intg.cat.ar : intg.cat.en}
                  </div>
                </div>
              </div>
              <span className="shrink-0 px-2 py-0.5 rounded-full text-[10px] font-semibold text-violet-400 bg-violet-500/10 border border-violet-500/20 whitespace-nowrap">
                {isAr ? 'قريباً' : 'Coming Soon'}
              </span>
            </div>

            {/* Description */}
            <p className="text-xs text-slate-500 leading-relaxed">
              {isAr ? intg.desc.ar : intg.desc.en}
            </p>

            {/* Disabled button */}
            <button
              disabled
              className="mt-auto self-start text-[11px] font-medium px-3 py-1.5 rounded-lg border border-white/[0.08] text-slate-600 cursor-not-allowed"
            >
              {isAr ? 'قريباً' : 'Coming Soon'}
            </button>
          </div>
        ))}
      </div>
    </div>
  );
}
