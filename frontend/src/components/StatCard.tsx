import React from 'react';
import { motion } from 'framer-motion';
import { LucideIcon } from 'lucide-react';

interface StatCardProps {
  title: string;
  value: string | number;
  subtitle?: string;
  icon: LucideIcon;
  accent?: 'cyan' | 'blue' | 'purple' | 'emerald' | 'amber' | 'red';
  progress?: number;
}

const ACCENT_MAP = {
  cyan: 'text-cyan-400 bg-cyan-500/10 border-cyan-400/25',
  blue: 'text-blue-400 bg-blue-500/10 border-blue-400/25',
  purple: 'text-purple-400 bg-purple-500/10 border-purple-400/25',
  emerald: 'text-emerald-400 bg-emerald-500/10 border-emerald-400/25',
  amber: 'text-amber-400 bg-amber-500/10 border-amber-400/25',
  red: 'text-red-400 bg-red-500/10 border-red-400/25',
};

const BAR_MAP = {
  cyan: 'from-cyan-400 to-blue-500',
  blue: 'from-blue-400 to-indigo-500',
  purple: 'from-purple-400 to-fuchsia-500',
  emerald: 'from-emerald-400 to-teal-500',
  amber: 'from-amber-400 to-orange-500',
  red: 'from-red-500 to-rose-500',
};

export const StatCard: React.FC<StatCardProps> = ({
  title,
  value,
  subtitle,
  icon: Icon,
  accent = 'cyan',
  progress,
}) => {
  return (
    <motion.div
      initial={{ opacity: 0, y: 12 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.25 }}
      className="glass-card glass-card-hover rounded-2xl p-5 flex flex-col justify-between gap-3"
    >
      <div className="flex items-start justify-between gap-3">
        <div>
          <p className="text-xs font-medium uppercase tracking-wider text-slate-400">{title}</p>
          <p className="mt-1.5 text-2xl font-bold tracking-tight text-white font-mono">{value}</p>
        </div>
        <div className={`rounded-xl border p-2.5 ${ACCENT_MAP[accent]}`}>
          <Icon className="h-5 w-5" />
        </div>
      </div>

      {typeof progress === 'number' && (
        <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800/90">
          <div
            className={`h-full rounded-full bg-gradient-to-r ${BAR_MAP[accent]} transition-all duration-500`}
            style={{ width: `${Math.min(100, Math.max(0, progress))}%` }}
          />
        </div>
      )}

      {subtitle && <p className="text-xs text-slate-400 truncate">{subtitle}</p>}
    </motion.div>
  );
};
