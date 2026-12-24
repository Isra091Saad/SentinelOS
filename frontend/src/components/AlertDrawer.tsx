import React from 'react';
import { CheckCircle2, Clock, ShieldAlert, X } from 'lucide-react';
import { SecurityAlert } from '../types';
import { formatTime } from '../services/api';
import { SeverityBadge } from './SeverityBadge';

interface AlertDrawerProps {
  alert: SecurityAlert | null;
  onClose: () => void;
  onAcknowledge: (id: number) => void;
  onResolve: (id: number) => void;
}

export const AlertDrawer: React.FC<AlertDrawerProps> = ({
  alert,
  onClose,
  onAcknowledge,
  onResolve,
}) => {
  if (!alert) return null;

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-sm">
      <div className="h-full w-full max-w-lg bg-[#080e1d] border-l border-cyan-500/20 p-6 overflow-y-auto flex flex-col justify-between gap-6">
        <div className="space-y-5">
          <div className="flex items-start justify-between gap-3">
            <div className="space-y-1">
              <span className="text-xs font-mono text-cyan-400">{alert.alert_uid}</span>
              <h2 className="text-lg font-bold text-white leading-snug">{alert.title}</h2>
            </div>
            <button
              onClick={onClose}
              className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
            >
              <X className="h-5 w-5" />
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <SeverityBadge value={alert.severity} />
            <SeverityBadge value={alert.status} />
            <span className="rounded-full border border-slate-700 bg-slate-800/80 px-2.5 py-0.5 text-xs text-slate-300">
              Source: {alert.source}
            </span>
          </div>

          <div className="glass-card rounded-xl p-4 space-y-2 text-sm">
            <p className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Detection Summary
            </p>
            <p className="text-slate-200 leading-relaxed">{alert.description}</p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
            <div className="glass-card rounded-xl p-3.5">
              <p className="text-slate-400 uppercase tracking-wider">Timestamp</p>
              <p className="mt-1 font-mono text-slate-200">{formatTime(alert.timestamp)}</p>
            </div>
            <div className="glass-card rounded-xl p-3.5">
              <p className="text-slate-400 uppercase tracking-wider">Related Entity</p>
              <p className="mt-1 font-mono text-cyan-300 break-all">
                {alert.related_entity || 'N/A'}
              </p>
            </div>
          </div>

          {alert.recommended_steps && (
            <div className="glass-card rounded-xl p-4 space-y-2">
              <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-cyan-400">
                <ShieldAlert className="h-4 w-4" />
                Recommended Investigation Steps
              </div>
              <pre className="whitespace-pre-wrap font-sans text-sm text-slate-300 leading-relaxed">
                {alert.recommended_steps}
              </pre>
            </div>
          )}

          {(alert.acknowledged_by || alert.resolved_by) && (
            <div className="glass-card rounded-xl p-4 space-y-1.5 text-xs text-slate-400">
              {alert.acknowledged_by && (
                <p>
                  Acknowledged by <span className="text-slate-200">{alert.acknowledged_by}</span> at{' '}
                  {formatTime(alert.acknowledged_at)}
                </p>
              )}
              {alert.resolved_by && (
                <p>
                  Resolved by <span className="text-emerald-300">{alert.resolved_by}</span> at{' '}
                  {formatTime(alert.resolved_at)}
                </p>
              )}
            </div>
          )}
        </div>

        <div className="flex items-center gap-3 pt-4 border-t border-slate-800">
          {alert.status === 'Open' && (
            <button
              onClick={() => onAcknowledge(alert.id)}
              className="flex-1 inline-flex items-center justify-center gap-2 rounded-xl border border-amber-500/40 bg-amber-500/15 px-4 py-2.5 text-sm font-semibold text-amber-300 hover:bg-amber-500/25 transition"
            >
              <Clock className="h-4 w-4" />
              Acknowledge
            </button>
          )}
          {alert.status !== 'Resolved' && (
            <button
              onClick={() => onResolve(alert.id)}
              className="flex-1 inline-flex items-center justify-center gap-2 rounded-xl border border-emerald-500/40 bg-emerald-500/15 px-4 py-2.5 text-sm font-semibold text-emerald-300 hover:bg-emerald-500/25 transition"
            >
              <CheckCircle2 className="h-4 w-4" />
              Mark Resolved
            </button>
          )}
        </div>
      </div>
    </div>
  );
};
