import React, { useEffect, useState } from 'react';

interface ScoreGaugeProps {
  score: number | null;
  grade?: string | null;
  coverage?: number | null;
  size?: number;
  label?: string;
}

export const ScoreGauge: React.FC<ScoreGaugeProps> = ({
  score,
  grade,
  coverage,
  size = 148,
  label = 'Security Score',
}) => {
  const [animatedScore, setAnimatedScore] = useState(0);
  const target = score ?? 0;

  useEffect(() => {
    const timer = setTimeout(() => setAnimatedScore(target), 80);
    return () => clearTimeout(timer);
  }, [target]);

  const strokeWidth = 11;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (Math.max(0, Math.min(100, animatedScore)) / 100) * circumference;

  const getColor = (val: number | null) => {
    if (val === null) return '#64748B';
    if (val >= 90) return '#10B981';
    if (val >= 75) return '#06B6D4';
    if (val >= 50) return '#F59E0B';
    return '#EF4444';
  };

  const color = getColor(score);

  return (
    <div className="flex flex-col items-center gap-2">
      <div className="relative flex items-center justify-center" style={{ width: size, height: size }}>
        <svg
          width={size}
          height={size}
          viewBox={`0 0 ${size} ${size}`}
          role="img"
          aria-label={`${label}: ${score !== null ? `${score} out of 100` : 'Not scanned'}`}
          className="-rotate-90"
        >
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="transparent"
            stroke="rgba(148, 163, 184, 0.16)"
            strokeWidth={strokeWidth}
          />
          {score !== null && (
            <circle
              cx={size / 2}
              cy={size / 2}
              r={radius}
              fill="transparent"
              stroke={color}
              strokeWidth={strokeWidth}
              strokeLinecap="round"
              strokeDasharray={circumference}
              strokeDashoffset={offset}
              style={{ transition: 'stroke-dashoffset 850ms cubic-bezier(0.22, 1, 0.36, 1)' }}
            />
          )}
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
          <span className="text-3xl font-bold tracking-tight" style={{ color }}>
            {score !== null ? Math.round(score) : '—'}
          </span>
          <span className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
            {grade || (score !== null ? 'Score' : 'No Scan')}
          </span>
        </div>
      </div>
      {coverage !== undefined && coverage !== null && (
        <span className="rounded-full border border-slate-700 bg-slate-800/70 px-3 py-0.5 text-xs text-slate-300">
          Coverage: <strong className="text-cyan-400">{coverage}%</strong>
        </span>
      )}
    </div>
  );
};
