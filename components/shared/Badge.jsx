const VARIANTS = {
  critical: 'text-red-400 bg-red-500/10 border-red-500/20',
  high:     'text-orange-400 bg-orange-500/10 border-orange-500/20',
  medium:   'text-yellow-400 bg-yellow-500/10 border-yellow-500/20',
  low:      'text-green-400 bg-green-500/10 border-green-500/20',
  info:     'text-cyan-400 bg-cyan-500/10 border-cyan-500/20',
  neutral:  'text-slate-400 bg-slate-500/10 border-slate-500/20',
};

export default function Badge({ variant = 'neutral', children, className = '' }) {
  return (
    <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs border ${VARIANTS[variant] || VARIANTS.neutral} ${className}`}>
      {children}
    </span>
  );
}
