export default function ScoreRing({ score, size = 140 }) {
  const r   = size * 0.386;
  const c   = 2 * Math.PI * r;
  const pct = score / 100;
  const cx  = size / 2;
  const color = pct > 0.75 ? '#22c55e' : pct > 0.55 ? '#f59e0b' : pct > 0.35 ? '#f97316' : '#ef4444';

  return (
    <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`}>
      <circle cx={cx} cy={cx} r={r} fill="none" stroke="#1e293b" strokeWidth="12" />
      <circle cx={cx} cy={cx} r={r} fill="none" stroke={color} strokeWidth="12"
        strokeDasharray={c} strokeDashoffset={c * (1 - pct)}
        strokeLinecap="round" transform={`rotate(-90 ${cx} ${cx})`}
        style={{ transition: 'stroke-dashoffset 1s ease' }} />
      <text x={cx} y={cx - 8}  textAnchor="middle" fill={color}    fontSize={size * 0.157} fontWeight="bold">{score}</text>
      <text x={cx} y={cx + 12} textAnchor="middle" fill="#64748b"  fontSize={size * 0.079}>/ 100</text>
    </svg>
  );
}
