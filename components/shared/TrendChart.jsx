/**
 * Simple SVG line chart for security score trends.
 * No external dependencies.
 */
export default function TrendChart({ data = [], width = 300, height = 80 }) {
  if (data.length < 2) {
    return (
      <div className="flex items-center justify-center h-20 text-slate-600 text-xs">
        {data.length < 2 ? 'Run more scans to see trend' : ''}
      </div>
    );
  }

  const pad  = 8;
  const w    = width  - pad * 2;
  const h    = height - pad * 2;
  const min  = Math.max(0,   Math.min(...data) - 10);
  const max  = Math.min(100, Math.max(...data) + 10);
  const range = max - min || 1;

  const pts = data.map((v, i) => {
    const x = pad + (i / (data.length - 1)) * w;
    const y = pad + h - ((v - min) / range) * h;
    return [x, y];
  });

  const d = pts.map((p, i) => `${i === 0 ? 'M' : 'L'} ${p[0].toFixed(1)} ${p[1].toFixed(1)}`).join(' ');

  // Fill area under line
  const fill = `${d} L ${pts[pts.length - 1][0].toFixed(1)} ${(pad + h).toFixed(1)} L ${pts[0][0].toFixed(1)} ${(pad + h).toFixed(1)} Z`;

  const lastScore = data[data.length - 1];
  const lineColor = lastScore >= 75 ? '#22c55e' : lastScore >= 55 ? '#f59e0b' : '#ef4444';

  return (
    <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`} className="overflow-visible">
      <defs>
        <linearGradient id="trendFill" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%"   stopColor={lineColor} stopOpacity="0.2" />
          <stop offset="100%" stopColor={lineColor} stopOpacity="0"   />
        </linearGradient>
      </defs>
      <path d={fill} fill="url(#trendFill)" />
      <path d={d} fill="none" stroke={lineColor} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
      {pts.map(([x, y], i) => (
        <circle key={i} cx={x} cy={y} r="3" fill={lineColor} />
      ))}
    </svg>
  );
}
