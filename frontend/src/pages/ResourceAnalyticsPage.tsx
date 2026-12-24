import React, { useEffect, useState } from 'react';
import { Activity, Cpu, Flame, MemoryStick } from 'lucide-react';
import {
  CartesianGrid,
  Line,
  LineChart,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api, formatTime } from '../services/api';
import { ProcessItem, ResourceAnomaly } from '../types';
import { StatCard } from '../components/StatCard';
import { SeverityBadge } from '../components/SeverityBadge';
import { LoadingState } from '../components/EmptyState';

interface AnalyticsResponse {
  baseline: {
    sample_count: number;
    cpu: { mean: number; stddev: number; p95: number; latest: number };
    ram: { mean: number; stddev: number; p95: number; latest: number };
  };
  thresholds: {
    cpu_alert_threshold: number;
    ram_alert_threshold: number;
    anomaly_z_threshold: number;
  };
  history: Array<{ time: string; cpu: number; ram: number; disk: number; load_1m: number }>;
  anomalies: ResourceAnomaly[];
  top_consumers: ProcessItem[];
}

export const ResourceAnalyticsPage: React.FC = () => {
  const [data, setData] = useState<AnalyticsResponse | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const load = () =>
      api
        .get<AnalyticsResponse>('/analytics/overview?limit=120')
        .then(setData)
        .finally(() => setLoading(false));
    load();
    const timer = setInterval(load, 5000);
    return () => clearInterval(timer);
  }, []);

  if (loading || !data) return <LoadingState label="Computing resource baselines & anomaly z-scores..." />;

  const { baseline, thresholds, history, anomalies, top_consumers } = data;

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <StatCard
          title="CPU Baseline Mean"
          value={`${baseline.cpu.mean}%`}
          subtitle={`StdDev: ${baseline.cpu.stddev}% • p95: ${baseline.cpu.p95}%`}
          icon={Cpu}
          accent="cyan"
        />
        <StatCard
          title="RAM Baseline Mean"
          value={`${baseline.ram.mean}%`}
          subtitle={`StdDev: ${baseline.ram.stddev}% • p95: ${baseline.ram.p95}%`}
          icon={MemoryStick}
          accent="blue"
        />
        <StatCard
          title="Alert Thresholds"
          value={`${thresholds.cpu_alert_threshold}% / ${thresholds.ram_alert_threshold}%`}
          subtitle={`Z-score trigger: ≥ ${thresholds.anomaly_z_threshold}σ`}
          icon={Activity}
          accent="purple"
        />
        <StatCard
          title="Detected Anomalies"
          value={anomalies.length}
          subtitle={`${baseline.sample_count} baseline samples active`}
          icon={Flame}
          accent={anomalies.length > 0 ? 'amber' : 'emerald'}
        />
      </div>

      {/* Baseline vs Threshold Chart */}
      <div className="glass-card rounded-2xl p-5">
        <div className="mb-4">
          <h3 className="text-sm font-semibold text-white">
            Resource Behavior vs Configured Anomaly Thresholds
          </h3>
          <p className="text-xs text-slate-400">
            Dashed lines show administrator CPU ({thresholds.cpu_alert_threshold}%) &amp; RAM ({thresholds.ram_alert_threshold}%) alert thresholds
          </p>
        </div>
        <div className="h-72">
          <ResponsiveContainer width="100%" height="100%">
            <LineChart data={history}>
              <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.1)" />
              <XAxis dataKey="time" stroke="#64748b" fontSize={11} />
              <YAxis domain={[0, 100]} stroke="#64748b" fontSize={11} unit="%" />
              <Tooltip
                contentStyle={{
                  backgroundColor: '#0a1122',
                  borderColor: 'rgba(0,240,255,0.25)',
                  borderRadius: 12,
                  fontSize: 12,
                }}
              />
              <ReferenceLine
                y={thresholds.cpu_alert_threshold}
                stroke="#ef4444"
                strokeDasharray="4 4"
                label={{ value: 'CPU Limit', fill: '#ef4444', fontSize: 11 }}
              />
              <Line type="monotone" dataKey="cpu" name="CPU %" stroke="#00f0ff" strokeWidth={2} dot={false} />
              <Line type="monotone" dataKey="ram" name="RAM %" stroke="#8b5cf6" strokeWidth={2} dot={false} />
            </LineChart>
          </ResponsiveContainer>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
        {/* Anomaly Events */}
        <div className="glass-card rounded-2xl p-5">
          <h3 className="text-sm font-semibold text-white mb-4">Resource Anomaly Log</h3>
          {anomalies.length === 0 ? (
            <p className="py-8 text-center text-xs text-slate-500">
              No CPU/RAM threshold or statistical spikes detected yet.
            </p>
          ) : (
            <div className="space-y-2.5 max-h-96 overflow-y-auto pr-1">
              {anomalies.map((a, idx) => (
                <div
                  key={a.id ?? idx}
                  className="rounded-xl border border-slate-800 bg-slate-900/60 p-3.5 text-xs space-y-1.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-semibold text-cyan-300 uppercase">
                      {a.metric_type} • z={a.z_score}
                    </span>
                    <SeverityBadge value={a.severity} />
                  </div>
                  <p className="text-slate-200">{a.description}</p>
                  <p className="text-[11px] text-slate-500">
                    {formatTime(a.timestamp)} • Current: {a.current_value}% vs Baseline Mean: {a.baseline_mean}%
                  </p>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Top Consumers */}
        <div className="glass-card rounded-2xl p-5">
          <h3 className="text-sm font-semibold text-white mb-4">Top Resource Consumers</h3>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="pb-2.5 font-medium">PID</th>
                  <th className="pb-2.5 font-medium">Process</th>
                  <th className="pb-2.5 font-medium">CPU %</th>
                  <th className="pb-2.5 font-medium">RAM %</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {top_consumers.map((p) => (
                  <tr key={p.pid}>
                    <td className="py-2.5 font-mono text-cyan-300">{p.pid}</td>
                    <td className="py-2.5 font-medium text-white truncate max-w-[180px]">{p.name}</td>
                    <td className="py-2.5 font-mono text-slate-200">{p.cpu_percent.toFixed(1)}%</td>
                    <td className="py-2.5 font-mono text-slate-200">{p.memory_percent.toFixed(1)}%</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
};
