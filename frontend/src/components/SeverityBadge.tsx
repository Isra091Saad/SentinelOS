import React from 'react';

const STYLE_MAP: Record<string, string> = {
  Critical: 'bg-red-500/15 text-red-300 border-red-500/40',
  'Critical Risk': 'bg-red-500/15 text-red-300 border-red-500/40',
  High: 'bg-orange-500/15 text-orange-300 border-orange-500/40',
  'High Risk': 'bg-orange-500/15 text-orange-300 border-orange-500/40',
  Medium: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  'Medium Risk': 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  Low: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40',
  'Low Risk': 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40',
  Informational: 'bg-slate-500/20 text-slate-300 border-slate-500/40',
  Open: 'bg-red-500/15 text-red-300 border-red-500/35',
  Acknowledged: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
  Resolved: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35',
  Secure: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
  Guarded: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40',
  Elevated: 'bg-orange-500/15 text-orange-300 border-orange-500/40',
};

export const SeverityBadge: React.FC<{ value: string; className?: string }> = ({
  value,
  className = '',
}) => {
  const style = STYLE_MAP[value] || 'bg-slate-500/20 text-slate-300 border-slate-500/30';
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-semibold tracking-wide ${style} ${className}`}
    >
      <span className="h-1.5 w-1.5 rounded-full bg-current" />
      {value}
    </span>
  );
};
