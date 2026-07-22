// ── Main Dashboard ────────────────────────────────────────────────────────────

export default function Dashboard({ lang, isAr, pulse, onNavigate }) {
  const t = {
    en: {
      liveTag:    'Live Threat Intelligence',
      hero:       'A Different Experience in Cybersecurity',
      heroSub:    'Real-time threat hunting, attack surface scanning, and SOC-grade intelligence tools — built to run in your browser, with no setup required.',
      startScan:  'Start Free Scan',
      learnMore:  'View Pricing',
      whyTitle:   'Built for the Gulf. Trusted by Security Teams.',
      whySub:     'Not another generic tool — SEC is purpose-built for Kuwait\'s regulatory environment and Gulf threat landscape.',
      cta:        'See Pricing →',
      audienceTitle: 'Who Is SEC Built For?',
      audienceSub:   'Whether you\'re a student building skills or a seasoned analyst protecting infrastructure — this platform is built for you.',
      audience: [
        { icon: '🔭', name: 'SOC Analysts & Security Professionals', desc: 'IOC lookup, threat pivoting, CVE analysis, and 24/7 monitoring — tools designed for real SOC workflows, not tutorials.' },
        { icon: '🎓', name: 'Cybersecurity Students & Graduates', desc: 'Hands-on access to real threat intelligence APIs. Build practical skills using the same data sources as enterprise platforms.' },
        { icon: '🏢', name: 'Security Teams in Organizations', desc: 'Monitor your attack surface, track compliance, and generate executive-grade PDF reports — all from one browser tab.' },
        { icon: '⚙️', name: 'Learners Building Practical Skills', desc: 'Explore real-world threat data, understand CVEs, and learn how attackers think — with real results, not mock data.' },
      ],
      features: [
        { icon: '🔬', name: 'Real-Time Intelligence', desc: 'Shodan + AlienVault OTX + AbuseIPDB in every scan. Live data, not cached estimates.' },
        { icon: '🎯', name: 'Threat Hunting', desc: 'IOC lookup, pivoting from IP to domain to hash, and correlation graphs — tools a SOC analyst actually needs.' },
        { icon: '📋', name: 'PDF Security Reports', desc: 'Executive-grade branded PDF reports with score rings, CVE tables, and CITRA/CBK compliance sections.' },
        { icon: '🏛️', name: 'CITRA & CBK Compliance', desc: 'Automatically tracks compliance status against Kuwait\'s two main cyber regulatory frameworks.' },
        { icon: '👁️', name: '24/7 Monitoring', desc: 'Continuous monitoring with email alerts when a new port opens, a CVE appears, or SSL expires.' },
        { icon: '⚡', name: 'Instant, Zero Setup', desc: 'No agents, no hardware, no installations. Scan any IP or domain in seconds from your browser.' },
      ],
    },
    ar: {
      liveTag:    'استخبارات التهديدات المباشرة',
      hero:       'تجربة مختلفة في الأمن السيبراني',
      heroSub:    'صيد التهديدات الفوري، فحص سطح الهجوم، وأدوات استخبارات بمستوى SOC — تعمل من متصفحك مباشرة، بلا إعداد.',
      startScan:  'ابدأ الفحص مجاناً',
      learnMore:  'عرض الأسعار',
      whyTitle:   'مبنية للخليج. يثق بها فريق الأمن.',
      whySub:     'ليست أداة عامة — SEC مبنية للبيئة التنظيمية الكويتية ومشهد التهديدات الخليجي.',
      cta:        'اطّلع على الأسعار →',
      audienceTitle: 'لمن بُنيت SEC؟',
      audienceSub:   'سواء كنت طالباً تبني مهاراتك أو محللاً محترفاً يحمي البنية التحتية — هذه المنصة بُنيت لك.',
      audience: [
        { icon: '🔭', name: 'محللو SOC والمتخصصون في الأمن السيبراني', desc: 'بحث IOC، تحقيق متشعب، تحليل CVE، ومراقبة ٢٤/٧ — أدوات مصممة لسير عمل SOC الحقيقي، لا للدروس التعليمية.' },
        { icon: '🎓', name: 'طلاب وخريجو الأمن السيبراني', desc: 'وصول عملي لـ APIs استخبارات التهديدات الحقيقية. ابنِ مهاراتك باستخدام نفس مصادر البيانات التي تستخدمها المنصات المؤسسية.' },
        { icon: '🏢', name: 'فرق الأمن في الشركات والمؤسسات', desc: 'راقب سطح الهجوم، وتابع الامتثال، وأنشئ تقارير PDF احترافية للإدارة — كل هذا من تبويب واحد في المتصفح.' },
        { icon: '⚙️', name: 'المهتمون بتعلم الأمن السيبراني بشكل عملي', desc: 'استكشف بيانات التهديدات الحقيقية، وافهم ثغرات CVE، وتعلم كيف يفكر المهاجمون — بنتائج حقيقية، لا بيانات مُصطنعة.' },
      ],
      features: [
        { icon: '🔬', name: 'استخبارات فورية', desc: 'Shodan + AlienVault OTX + AbuseIPDB في كل فحص. بيانات مباشرة، لا تقديرات.' },
        { icon: '🎯', name: 'صيد التهديدات', desc: 'بحث IOC، تحقيق متشعب من IP لدومين لهاش، ومخططات الارتباط — أدوات يحتاجها محلل SOC فعلاً.' },
        { icon: '📋', name: 'تقارير PDF احترافية', desc: 'تقارير PDF بمستوى تنفيذي مع حلقات الدرجة وجداول CVE وأقسام امتثال CITRA/CBK.' },
        { icon: '🏛️', name: 'امتثال CITRA وCBK', desc: 'تتبع آلي لحالة الامتثال لأهم إطارين سيبرانيين في الكويت.' },
        { icon: '👁️', name: 'مراقبة ٢٤/٧', desc: 'مراقبة مستمرة مع تنبيهات بريدية عند فتح منفذ جديد أو اكتشاف ثغرة أو انتهاء SSL.' },
        { icon: '⚡', name: 'فوري، بلا إعداد', desc: 'لا وكلاء، لا أجهزة، لا تثبيت. افحص أي IP أو نطاق في ثوانٍ من المتصفح.' },
      ],
    },
  }[lang];

  return (
    <div className="min-h-screen">

      {/* ── Hero ───────────────────────────────────────────────────────────── */}
      <section className="relative overflow-hidden hero-mesh">
        {/* Grid overlay */}
        <div className="absolute inset-0 grid-pattern opacity-40" />

        {/* Glow orbs */}
        <div className="absolute top-1/4 left-1/4 w-64 h-64 rounded-full bg-cyan-500/[0.04] blur-3xl pointer-events-none" />
        <div className="absolute top-1/3 right-1/4 w-48 h-48 rounded-full bg-blue-500/[0.03] blur-3xl pointer-events-none" />

        <div className="relative max-w-4xl mx-auto px-6 py-20 text-center">
          {/* Live badge */}
          <div className="inline-flex items-center gap-2 px-3.5 py-1.5 rounded-full border border-cyan-500/25 bg-cyan-500/[0.06] text-cyan-400 text-[11px] font-medium mb-6 animate-fade-in">
            <span className="relative flex h-2 w-2">
              <span className={`absolute inset-0 rounded-full bg-cyan-400 transition-opacity duration-700 ${pulse ? 'opacity-80' : 'opacity-20'}`} />
              <span className="relative inline-flex rounded-full h-2 w-2 bg-cyan-400 opacity-80" />
            </span>
            {t.liveTag}
          </div>

          {/* Headline */}
          <h1 className="text-4xl sm:text-5xl font-black mb-4 leading-tight animate-fade-in-up delay-100"
            style={{ letterSpacing: '-0.02em' }}>
            {isAr
              ? <>{t.hero}</>
              : <>{t.hero.split(' ').slice(0, 3).join(' ')}{' '}
                  <span className="gradient-text">{t.hero.split(' ').slice(3).join(' ')}</span>
                </>
            }
          </h1>
          <p className="text-slate-400 text-base max-w-2xl mx-auto mb-8 leading-relaxed animate-fade-in-up delay-200">
            {t.heroSub}
          </p>

          {/* CTAs */}
          <div className="flex items-center justify-center gap-3 flex-wrap animate-fade-in-up delay-300">
            <button onClick={() => onNavigate('scan')}
              className="btn-primary px-6 py-2.5 text-sm">
              {t.startScan}
            </button>
            <button onClick={() => onNavigate('pricing')}
              className="btn-ghost px-6 py-2.5 text-sm text-slate-300">
              {t.learnMore}
            </button>
          </div>

        </div>

        {/* Bottom fade */}
        <div className="absolute bottom-0 left-0 right-0 h-16 bg-gradient-to-t from-[#070d1a] to-transparent" />
      </section>

      {/* ── Feature Grid ────────────────────────────────────────────────────── */}
      <section className="max-w-5xl mx-auto px-6 pb-16">
        <div className="divider-gradient mb-12" />

        <div className="text-center mb-10">
          <h2 className="text-2xl font-black mb-2 animate-fade-in-up" style={{ letterSpacing: '-0.01em' }}>
            {t.whyTitle}
          </h2>
          <p className="text-slate-400 text-sm max-w-lg mx-auto animate-fade-in-up delay-100">{t.whySub}</p>
        </div>

        <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-4 mb-10">
          {t.features.map((f, i) => (
            <div key={i}
              className="glass-card p-5 hover:scale-[1.01] animate-fade-in-up group"
              style={{ animationDelay: `${i * 50}ms` }}>
              <div className="w-9 h-9 rounded-xl bg-white/[0.04] border border-white/8 flex items-center justify-center text-lg mb-3 group-hover:border-cyan-500/20 transition-colors">
                {f.icon}
              </div>
              <div className="text-sm font-semibold mb-1.5 group-hover:text-cyan-400 transition-colors">{f.name}</div>
              <p className="text-xs text-slate-500 leading-relaxed">{f.desc}</p>
            </div>
          ))}
        </div>

        <div className="text-center animate-fade-in-up">
          <button onClick={() => onNavigate('pricing')}
            className="btn-primary px-8 py-3 text-sm">
            {t.cta}
          </button>
        </div>
      </section>

      {/* ── Target Audience ─────────────────────────────────────────────────── */}
      <section className="max-w-5xl mx-auto px-6 pb-20">
        <div className="divider-gradient mb-12" />

        <div className="text-center mb-10">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-white/[0.03] border border-white/8 text-slate-400 text-[10px] font-medium mb-4">
            {isAr ? '👤 الفئة المستهدفة' : '👤 Who Is This For'}
          </div>
          <h2 className="text-2xl font-black mb-2 animate-fade-in-up" style={{ letterSpacing: '-0.01em' }}>
            {t.audienceTitle}
          </h2>
          <p className="text-slate-400 text-sm max-w-lg mx-auto animate-fade-in-up delay-100">{t.audienceSub}</p>
        </div>

        <div className="grid sm:grid-cols-2 gap-4">
          {t.audience.map((a, i) => (
            <div key={i}
              className="glass-card p-6 hover:scale-[1.01] animate-fade-in-up group"
              style={{ animationDelay: `${i * 60}ms` }}>
              <div className="flex items-start gap-4">
                <div className="w-10 h-10 rounded-2xl bg-cyan-500/[0.06] border border-cyan-500/15 flex items-center justify-center text-xl shrink-0 group-hover:bg-cyan-500/10 transition-colors">
                  {a.icon}
                </div>
                <div>
                  <div className="text-sm font-semibold mb-1.5 group-hover:text-cyan-400 transition-colors">{a.name}</div>
                  <p className="text-xs text-slate-500 leading-relaxed">{a.desc}</p>
                </div>
              </div>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
