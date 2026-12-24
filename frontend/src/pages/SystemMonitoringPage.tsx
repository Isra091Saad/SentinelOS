import React, { useEffect, useState } from 'react';
import { Cpu, HardDrive, MemoryStick, Server, Users } from 'lucide-react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api, formatTime, formatUptime } from '../services/api';
import { useSocket } from '../context/SocketContext';
import { SystemSnapshot } from '../types';
import { StatCard } from '../components/StatCard';
import { LoadingState } from '../components/EmptyState';

export const SystemMonitoringPage: React.FC = () => {
  const { latestTelemetry } = useSocket();
  const [snapshot, setSnapshot] = useState<SystemSnapshot | null>(null);
  const [history, setHistory] = useState<Array<{ time: string; cpu: number; ram: number }>>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    Promise.all([
      api.get<{ system: SystemSnapshot }>('/system/live'),
      api.get<{ history: Array<{ timestamp: string; cpu_percent: number; ram_percent: number }> }>(
        '/system/history?limit=90'
      ),
    ])
      .then(([liveRes, histRes]) => {
        setSnapshot(liveRes.system);
        setHistory(
          histRes.history.map((h) => ({
            time: h.timestamp.slice(11, 19),
            cpu: h.cpu_percent,
            ram: h.ram_percent,
          }))
        );
      })
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    if (!latestTelemetry?.system) return;
    const sys = latestTelemetry.system;
    setSnapshot(sys);
    setHistory((prev) => [
      ...prev.slice(-89),
      { time: sys.timestamp.slice(11, 19), cpu: sys.cpu_percent, ram: sys.ram_percent },
    ]);
  }, [latestTelemetry]);

  if (loading || !snapshot) return <LoadingState label="Reading live host & /proc metrics..." />;

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <StatCard
          title="CPU Load"
          value={`${snapshot.cpu_percent.toFixed(1)}%`}
          subtitle={`${snapshot.cpu_count_physical} physical / ${snapshot.cpu_count_logical} logical cores`}
          icon={Cpu}
          accent="cyan"
          progress={snapshot.cpu_percent}
        />
        <StatCard
          title="Memory Usage"
          value={`${snapshot.ram_percent.toFixed(1)}%`}
          subtitle={`Available: ${(snapshot.ram_available_mb / 1024).toFixed(2)} GB`}
          icon={MemoryStick}
          accent="blue"
          progress={snapshot.ram_percent}
        />
        <StatCard
          title="Swap Usage"
          value={`${snapshot.swap_percent.toFixed(1)}%`}
          subtitle={`${snapshot.swap_used_mb.toFixed(0)} / ${snapshot.swap_total_mb.toFixed(0)} MB`}
          icon={Server}
          accent="purple"
          progress={snapshot.swap_percent}
        />
        <StatCard
          title="Disk I/O Throughput"
          value={`${snapshot.disk_read_kbps.toFixed(1)} KB/s`}
          subtitle={`Write: ${snapshot.disk_write_kbps.toFixed(1)} KB/s • Uptime: ${formatUptime(snapshot.uptime_seconds)}`}
          icon={HardDrive}
          accent="emerald"
        />
      </div>

      {/* Historical Chart */}
      <div className="glass-card rounded-2xl p-5">
        <div className="flex items-center justify-between mb-4">
          <div>
            <h3 className="text-sm font-semibold text-white">Real-Time CPU &amp; Memory History</h3>
            <p className="text-xs text-slate-400">Streamed via Flask-SocketIO and persisted in SQLite</p>
          </div>
          <span className="text-xs font-mono text-cyan-300">
            Load Avg: {snapshot.load_1m} / {snapshot.load_5m} / {snapshot.load_15m}
          </span>
        </div>
        <div className="h-72">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={history}>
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
              <Area type="monotone" dataKey="cpu" name="CPU %" stroke="#00f0ff" fill="rgba(0,240,255,0.15)" strokeWidth={2} />
              <Area type="monotone" dataKey="ram" name="RAM %" stroke="#3b82f6" fill="rgba(59,130,246,0.15)" strokeWidth={2} />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Per-Core CPU Utilization */}
      <div className="glass-card rounded-2xl p-5">
        <h3 className="text-sm font-semibold text-white mb-4">
          Per-Core CPU Utilization ({snapshot.cpu_per_core.length} Logical Cores)
        </h3>
        <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-6 gap-3">
          {snapshot.cpu_per_core.map((val, idx) => (
            <div key={idx} className="rounded-xl border border-slate-800 bg-slate-900/60 p-3">
              <div className="flex items-center justify-between text-xs mb-1.5">
                <span className="text-slate-400 font-mono">Core {idx}</span>
                <span className="font-mono font-semibold text-cyan-300">{val.toFixed(1)}%</span>
              </div>
              <div className="h-1.5 rounded-full bg-slate-800 overflow-hidden">
                <div
                  className="h-full bg-gradient-to-r from-cyan-400 to-blue-500 transition-all duration-300"
                  style={{ width: `${Math.min(100, val)}%` }}
                />
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Disk Partitions + Linux /proc + Active Users */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
        <div className="glass-card rounded-2xl p-5">
          <h3 className="text-sm font-semibold text-white mb-4">Storage Partitions</h3>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="pb-2 font-medium">Mount</th>
                  <th className="pb-2 font-medium">FS</th>
                  <th className="pb-2 font-medium">Used / Total</th>
                  <th className="pb-2 font-medium">Usage</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {snapshot.partitions.map((part) => (
                  <tr key={part.mountpoint}>
                    <td className="py-2.5 font-mono text-cyan-300">{part.mountpoint}</td>
                    <td className="py-2.5 text-slate-400">{part.fstype}</td>
                    <td className="py-2.5 font-mono text-slate-300">
                      {part.used_gb} / {part.total_gb} GB
                    </td>
                    <td className="py-2.5 font-mono text-white">{part.percent}%</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="glass-card rounded-2xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-white">OS &amp; Linux /proc Telemetry</h3>
            <span className="rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-0.5 text-[11px] font-mono text-cyan-300">
              {snapshot.linux_proc.supported ? '/proc Active' : `Host: ${snapshot.os}`}
            </span>
          </div>

          <div className="grid grid-cols-2 gap-3 text-xs">
            <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3">
              <p className="text-slate-400">Hostname</p>
              <p className="mt-1 font-mono text-white">{snapshot.hostname}</p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3">
              <p className="text-slate-400">Kernel / Release</p>
              <p className="mt-1 font-mono text-white">{snapshot.os} {snapshot.os_release}</p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3">
              <p className="text-slate-400">Architecture</p>
              <p className="mt-1 font-mono text-white">{snapshot.architecture}</p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3">
              <p className="text-slate-400">CPU Clock</p>
              <p className="mt-1 font-mono text-white">
                {snapshot.cpu_freq_mhz ? `${snapshot.cpu_freq_mhz} MHz` : 'N/A'}
              </p>
            </div>
          </div>

          {snapshot.linux_proc.supported && (
            <div className="rounded-xl border border-cyan-500/20 bg-cyan-500/5 p-3 text-xs space-y-1 font-mono text-slate-300">
              <p>Context Switches: {snapshot.linux_proc.context_switches ?? 'N/A'}</p>
              <p>Interrupts: {snapshot.linux_proc.interrupts ?? 'N/A'}</p>
              <p>
                Running / Blocked Procs: {snapshot.linux_proc.procs_running ?? 0} /{' '}
                {snapshot.linux_proc.procs_blocked ?? 0}
              </p>
            </div>
          )}

          <div>
            <p className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2 flex items-center gap-1.5">
              <Users className="h-3.5 w-3.5 text-cyan-400" /> Active User Sessions ({snapshot.logged_in_users.length})
            </p>
            {snapshot.logged_in_users.length === 0 ? (
              <p className="text-xs text-slate-500">No interactive login sessions reported.</p>
            ) : (
              <div className="space-y-1.5">
                {snapshot.logged_in_users.map((u, idx) => (
                  <div
                    key={idx}
                    className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-900/40 px-3 py-2 text-xs"
                  >
                    <span className="font-mono text-white">
                      {u.name} ({u.terminal})
                    </span>
                    <span className="text-slate-400">{formatTime(u.started)}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
