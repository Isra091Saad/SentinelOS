import React from 'react';
import { LucideIcon, ShieldCheck } from 'lucide-react';

export const LoadingState: React.FC<{ label?: string }> = ({
  label = 'Collecting live telemetry...',
}) => (
  <div className="glass-card rounded-2xl p-10 flex flex-col items-center justify-center gap-3 text-center">
    <div className="h-10 w-10 rounded-full border-2 border-cyan-400/25 border-t-cyan-400 animate-spin" />
    <p className="text-sm font-medium text-slate-300">{label}</p>
  </div>
);

export const EmptyState: React.FC<{
  icon?: LucideIcon;
  title: string;
  description: string;
  action?: React.ReactNode;
}> = ({ icon: Icon = ShieldCheck, title, description, action }) => (
  <div className="glass-card rounded-2xl p-10 flex flex-col items-center justify-center text-center gap-3">
    <div className="rounded-2xl border border-cyan-400/20 bg-cyan-500/10 p-3.5 text-cyan-400">
      <Icon className="h-7 w-7" />
    </div>
    <h3 className="text-base font-semibold text-white">{title}</h3>
    <p className="max-w-md text-sm text-slate-400">{description}</p>
    {action && <div className="mt-2">{action}</div>}
  </div>
);
