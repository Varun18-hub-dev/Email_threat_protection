import React from 'react';

interface ThreatBadgeProps {
  level: string;
  score?: number;
}

export const ThreatBadge: React.FC<ThreatBadgeProps> = ({ level, score }) => {
  const normLevel = (level || 'safe').toLowerCase();

  const badgeStyles: Record<string, string> = {
    critical: 'bg-red-950/80 text-red-400 border-red-800/80 animate-pulse',
    high: 'bg-rose-950/70 text-rose-300 border-rose-800/60',
    medium: 'bg-amber-950/70 text-amber-300 border-amber-800/60',
    low: 'bg-blue-950/60 text-blue-300 border-blue-800/50',
    safe: 'bg-emerald-950/60 text-emerald-300 border-emerald-800/50',
  };

  const style = badgeStyles[normLevel] || badgeStyles.safe;

  return (
    <span className={`inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-semibold border ${style}`}>
      <span className="w-1.5 h-1.5 rounded-full bg-current" />
      <span className="uppercase tracking-wider">{normLevel}</span>
      {typeof score === 'number' && (
        <span className="opacity-80 font-mono text-[11px]">({(score * 100).toFixed(0)}%)</span>
      )}
    </span>
  );
};
