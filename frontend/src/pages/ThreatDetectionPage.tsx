import React, { useCallback, useEffect, useState } from 'react';
import { Play, Radar, ShieldAlert, ShieldCheck } from 'lucide-react';
import { api, formatTime } from '../services/api';
import { ProcessItem } from '../types';
import { SeverityBadge } from '../components/SeverityBadge';
import { StatCard } from '../components/StatCard';
import { EmptyState, LoadingState } from '../components/EmptyState';

interface ThreatResponse {
  live_flagged: ProcessItem[];
  history: Array<{
    id: number;
    timestamp: string;
    pid: number;
    name: string;
    exe_path: string;
    username: string;
    risk_score: number;
    risk_level: string;
    reasons: Array<{ rule: string; title: string; points: number; explanation: string }>;
  }>;
  distribution: Record<string, number>;
  rules: Record<string, boolean>;
  risk_thresholds: { medium: number; high: number; critical: number };
  allowlisted_processes: string[];
}

export const ThreatDetectionPage: React.FC = () => {
  const [data, setData] = useState<ThreatResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [simStatus, setSimStatus] = useState('');
  const [runningSim, setRunningSim] = useState(false);

  const loadData = useCallback(async () => {
    try {
      const res = await api.get<ThreatResponse>('/threats/detections');
      setData(res);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadData();
    const timer = setInterval(loadData, 5000);
    return () => clearInterval(timer);
  }, [loadData]);

  const runSafeSim = async (scenario: 'temp_process' | 'fim_activity' | 'cpu_burst') => {
    setRunningSim(true);
    setSimStatus('');
    try {
      const res = await api.post<{ message: string }>('/simulation/run', { scenario });
      setSimStatus(res.message);
      setTimeout(() => {
        api.post('/system/refresh').then(loadData).catch(() => {});
      }, 1500);
    } catch (err) {
      setSimStatus(err instanceof Error ? err.message : 'Simulation failed.');
    } finally {
      setRunningSim(false);
    }
  };

  if (loading || !data) return <LoadingState label="Loading Threat Detection Engine..." />;

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard
          title="Critical Risk"
          value={data.distribution['Critical Risk'] || 0}
          subtitle={`Score ≥ ${data.risk_thresholds.critical}`}
          icon={ShieldAlert}
          accent="red"
        />
        <StatCard
          title="High Risk"
          value={data.distribution['High Risk'] || 0}
          subtitle={`Score ${data.risk_thresholds.high}–${data.risk_thresholds.critical - 1}`}
          icon={Radar}
          accent="amber"
        />
        <StatCard
          title="Medium Risk"
          value={data.distribution['Medium Risk'] || 0}
          subtitle={`Score ${data.risk_thresholds.medium}–${data.risk_thresholds.high - 1}`}
          icon={Radar}
          accent="purple"
        />
        <StatCard
          title="Low Risk (Baseline)"
          value={data.distribution['Low Risk'] || 0}
          subtitle={`${data.allowlisted_processes.length} allowlisted profiles`}
          icon={ShieldCheck}
          accent="emerald"
        />
      </div>

      {/* Safe Controlled Threat Simulation Bar */}
      <div className="glass-card rounded-2xl p-5 border border-purple-500/25">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div>
            <h3 className="text-sm font-semibold text-white">
              Safe Threat Simulation Lab (Non-Destructive)
            </h3>
            <p className="text-xs text-slate-400 mt-1">
              Test SentinelOS detection rules safely using benign temp-directory workers, sandboxed FIM writes, or bounded CPU bursts.
            </p>
          </div>
          <div className="flex flex-wrap gap-2.5">
            <button
              disabled={runningSim}
              onClick={() => runSafeSim('temp_process')}
              className="inline-flex items-center gap-1.5 rounded-xl border border-cyan-500/35 bg-cyan-500/15 px-3.5 py-2 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25 disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5" />
              Simulate Temp Process
            </button>
            <button
              disabled={runningSim}
              onClick={() => runSafeSim('fim_activity')}
              className="inline-flex items-center gap-1.5 rounded-xl border border-purple-500/35 bg-purple-500/15 px-3.5 py-2 text-xs font-semibold text-purple-200 hover:bg-purple-500/25 disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5" />
              Simulate FIM Event
            </button>
            <button
              disabled={runningSim}
              onClick={() => runSafeSim('cpu_burst')}
              className="inline-flex items-center gap-1.5 rounded-xl border border-amber-500/35 bg-amber-500/15 px-3.5 py-2 text-xs font-semibold text-amber-200 hover:bg-amber-500/25 disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5" />
              Simulate CPU Spike
            </button>
          </div>
        </div>
        {simStatus && (
          <p className="mt-3 rounded-xl border border-cyan-500/25 bg-cyan-500/10 px-3.5 py-2 text-xs text-cyan-200 font-mono">
            {simStatus}
          </p>
        )}
      </div>

      {/* Live Flagged Processes with Explainable Rules */}
      <div className="space-y-3">
        <h3 className="text-sm font-semibold text-white">
          Live Flagged Processes &amp; Explainable Rule Breakdown ({data.live_flagged.length})
        </h3>
        {data.live_flagged.length === 0 ? (
          <EmptyState
            icon={ShieldCheck}
            title="No Elevated Process Detections Active"
            description="All running processes scored 0 on threat rules. Run a safe simulation above to verify end-to-end rule scoring."
          />
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {data.live_flagged.map((proc) => (
              <div key={proc.pid} className="glass-card rounded-2xl p-5 space-y-3">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="font-bold text-white text-sm">{proc.name}</span>
                      <span className="text-xs font-mono text-cyan-300">PID {proc.pid}</span>
                      <SeverityBadge value={proc.risk_level} />
                    </div>
                    <p className="mt-1 text-xs font-mono text-slate-400 truncate">
                      {proc.exe_path || proc.cmdline || 'No resolved path'}
                    </p>
                  </div>
                  <span className="rounded-xl border border-slate-700 bg-slate-900 px-3 py-1.5 text-sm font-mono font-bold text-white">
                    {proc.risk_score}/100
                  </span>
                </div>

                <div className="space-y-2">
                  {proc.reasons.map((r, idx) => (
                    <div
                      key={idx}
                      className="rounded-xl border border-slate-800 bg-slate-900/60 p-3 text-xs"
                    >
                      <div className="flex items-center justify-between font-semibold text-slate-200">
                        <span>{r.title}</span>
                        <span className="font-mono text-cyan-300">
                          {r.points >= 0 ? `+${r.points}` : r.points}
                        </span>
                      </div>
                      <p className="mt-1 text-slate-400 leading-relaxed">{r.explanation}</p>
                    </div>
                  ))}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Historical Process Detections Table */}
      <div className="glass-card rounded-2xl p-5">
        <h3 className="text-sm font-semibold text-white mb-4">
          Persisted Threat Detection Log (SQLite)
        </h3>
        {data.history.length === 0 ? (
          <p className="py-6 text-center text-xs text-slate-500">
            No Medium/High/Critical process events logged yet.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="pb-2.5 font-medium">Timestamp</th>
                  <th className="pb-2.5 font-medium">PID</th>
                  <th className="pb-2.5 font-medium">Process</th>
                  <th className="pb-2.5 font-medium">Score</th>
                  <th className="pb-2.5 font-medium">Risk</th>
                  <th className="pb-2.5 font-medium">Primary Reason</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {data.history.slice(0, 25).map((item) => (
                  <tr key={item.id}>
                    <td className="py-2.5 text-slate-400 whitespace-nowrap">
                      {formatTime(item.timestamp)}
                    </td>
                    <td className="py-2.5 font-mono text-cyan-300">{item.pid}</td>
                    <td className="py-2.5 font-medium text-white">{item.name}</td>
                    <td className="py-2.5 font-mono text-white">{item.risk_score}</td>
                    <td className="py-2.5">
                      <SeverityBadge value={item.risk_level} />
                    </td>
                    <td className="py-2.5 text-slate-300 max-w-md truncate">
                      {item.reasons[0]?.explanation || 'Rule match recorded'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
