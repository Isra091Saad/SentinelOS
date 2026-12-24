import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertOctagon,
  ArrowDownUp,
  BellRing,
  Clock,
  Cpu,
  FileWarning,
  HardDrive,
  MemoryStick,
  Radar,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { useNavigate } from 'react-router-dom';
import { api, formatTime, formatUptime } from '../services/api';
import { useSocket } from '../context/SocketContext';
import { StatCard } from '../components/StatCard';
import { SeverityBadge } from '../components/SeverityBadge';
import { EmptyState, LoadingState } from '../components/EmptyState';
import { ProcessItem, SecurityAlert, SystemSnapshot } from '../types';

interface DashboardOverview {
  system: SystemSnapshot;
  network_snapshot: {
    send_rate_kbps?: number;
    recv_rate_kbps?: number;
    active_connections?: number;
  };
  security: {
    total_alerts: number;
    open_alerts: number;
    critical_threats: number;
    high_risk_processes: number;
    suspicious_activities: number;
    file_integrity_violations: number;
    resource_anomalies: number;
    security_score: number;
    posture_status: string;
  };
  charts: {
    resource_history: Array<{ time: string; cpu: number; ram: number; disk: number }>;
    network_history: Array<{ time: string; sent_kbps: number; recv_kbps: number }>;
    events_timeline: Array<{ time: string; alerts: number; fim: number; anomalies: number }>;
    severity_distribution: Array<{ name: string; value: number; color: string }>;
  };
  recent_alerts: SecurityAlert[];
  top_risky_processes: ProcessItem[];
}

export const DashboardPage: React.FC = () => {
  const navigate = useNavigate();
  const { latestTelemetry } = useSocket();
  const [data, setData] = useState<DashboardOverview | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const fetchOverview = useCallback(async () => {
    try {
      const res = await api.get<DashboardOverview>('/dashboard/overview');
      setData(res);
      setError('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load dashboard overview');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchOverview();
  }, [fetchOverview]);

  // Blend live WebSocket telemetry into charts & KPIs smoothly
  useEffect(() => {
    if (!latestTelemetry) return;
    setData((prev) => {
      if (!prev) return prev;
      const sys = latestTelemetry.system;
      const t = sys.timestamp.slice(11, 19);
      const nextRes = [
        ...prev.charts.resource_history.slice(-59),
        { time: t, cpu: sys.cpu_percent, ram: sys.ram_percent, disk: sys.disk_percent },
      ];
      const nextNet = [
        ...prev.charts.network_history.slice(-59),
        {
          time: t,
          sent_kbps: latestTelemetry.network_snapshot.send_rate_kbps ?? sys.net_sent_kbps,
          recv_kbps: latestTelemetry.network_snapshot.recv_rate_kbps ?? sys.net_recv_kbps,
        },
      ];
      return {
        ...prev,
        system: sys,
        network_snapshot: latestTelemetry.network_snapshot,
        charts: {
          ...prev.charts,
          resource_history: nextRes,
          network_history: nextNet,
        },
      };
    });
  }, [latestTelemetry]);

  if (loading) return <LoadingState label="Initializing SentinelOS SOC Command Center..." />;
  if (error || !data) {
    return (
      <EmptyState
        icon={AlertOctagon}
        title="Unable to Load Dashboard"
        description={error || 'Backend telemetry service is unavailable.'}
      />
    );
  }

  const { system, security, charts, recent_alerts, top_risky_processes } = data;
  const nonZeroSev = charts.severity_distribution.filter((s) => s.value > 0);

  return (
    <div className="space-y-6">
      {/* Security Posture Banner */}
      <div className="glass-card rounded-2xl p-5 flex flex-col lg:flex-row items-start lg:items-center justify-between gap-4 border border-cyan-500/20">
        <div className="flex items-center gap-4">
          <div className="flex h-14 w-14 items-center justify-center rounded-2xl bg-gradient-to-br from-cyan-500/20 to-purple-600/25 border border-cyan-400/35">
            <ShieldCheck className="h-7 w-7 text-cyan-300" />
          </div>
          <div>
            <div className="flex items-center gap-2.5 flex-wrap">
              <h2 className="text-lg font-bold text-white">Overall System Security Status</h2>
              <SeverityBadge value={security.posture_status} />
            </div>
            <p className="mt-1 text-xs sm:text-sm text-slate-400">
              Host <span className="text-slate-200 font-mono">{system.hostname}</span> •{' '}
              {system.os} {system.os_release} ({system.architecture}) • Live security posture score:{' '}
              <span className="text-cyan-300 font-bold font-mono">{security.security_score}/100</span>
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            onClick={() => navigate('/threats')}
            className="rounded-xl border border-purple-500/35 bg-purple-500/15 px-3.5 py-2 text-xs font-semibold text-purple-200 hover:bg-purple-500/25 transition"
          >
            Inspect Threat Engine
          </button>
          <button
            onClick={() => navigate('/reports')}
            className="rounded-xl border border-cyan-500/35 bg-cyan-500/15 px-3.5 py-2 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25 transition"
          >
            Generate Audit Report
          </button>
        </div>
      </div>

      {/* System Overview KPIs */}
      <div>
        <h3 className="text-xs font-semibold uppercase tracking-[0.16em] text-slate-400 mb-3">
          System Telemetry Overview
        </h3>
        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 2xl:grid-cols-6 gap-4">
          <StatCard
            title="CPU Usage"
            value={`${system.cpu_percent.toFixed(1)}%`}
            subtitle={`${system.cpu_count_logical} logical cores • Load ${system.load_1m}`}
            icon={Cpu}
            accent={system.cpu_percent >= 85 ? 'red' : 'cyan'}
            progress={system.cpu_percent}
          />
          <StatCard
            title="RAM Usage"
            value={`${system.ram_percent.toFixed(1)}%`}
            subtitle={`${(system.ram_used_mb / 1024).toFixed(1)} / ${(system.ram_total_mb / 1024).toFixed(1)} GB`}
            icon={MemoryStick}
            accent={system.ram_percent >= 85 ? 'red' : 'blue'}
            progress={system.ram_percent}
          />
          <StatCard
            title="Disk Utilization"
            value={`${system.disk_percent.toFixed(1)}%`}
            subtitle={`${system.disk_used_gb} / ${system.disk_total_gb} GB`}
            icon={HardDrive}
            accent={system.disk_percent >= 90 ? 'amber' : 'purple'}
            progress={system.disk_percent}
          />
          <StatCard
            title="System Uptime"
            value={formatUptime(system.uptime_seconds)}
            subtitle={`Boot: ${formatTime(system.boot_time)}`}
            icon={Clock}
            accent="emerald"
          />
          <StatCard
            title="Active Processes"
            value={system.active_processes}
            subtitle={`${security.high_risk_processes} high-risk flagged`}
            icon={Terminal}
            accent="blue"
          />
          <StatCard
            title="Network Activity"
            value={`${system.net_recv_kbps.toFixed(1)} KB/s`}
            subtitle={`Up: ${system.net_sent_kbps.toFixed(1)} KB/s • Down: ${system.net_recv_kbps.toFixed(1)} KB/s`}
            icon={ArrowDownUp}
            accent="cyan"
          />
        </div>
      </div>

      {/* Security Overview KPIs */}
      <div>
        <h3 className="text-xs font-semibold uppercase tracking-[0.16em] text-slate-400 mb-3">
          Security Operations Summary
        </h3>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
          <StatCard
            title="Total Security Alerts"
            value={security.total_alerts}
            subtitle={`${security.open_alerts} open requiring triage`}
            icon={BellRing}
            accent="blue"
          />
          <StatCard
            title="Critical Threats"
            value={security.critical_threats}
            subtitle="Severity: Critical"
            icon={AlertOctagon}
            accent={security.critical_threats > 0 ? 'red' : 'emerald'}
          />
          <StatCard
            title="High-Risk Processes"
            value={security.high_risk_processes}
            subtitle="Score ≥ 55/100"
            icon={Radar}
            accent={security.high_risk_processes > 0 ? 'red' : 'cyan'}
          />
          <StatCard
            title="Suspicious Activities"
            value={security.suspicious_activities}
            subtitle={`${security.resource_anomalies} resource anomalies`}
            icon={ShieldAlert}
            accent="amber"
          />
          <StatCard
            title="File Integrity Events"
            value={security.file_integrity_violations}
            subtitle="SHA-256 baseline violations"
            icon={FileWarning}
            accent="purple"
          />
        </div>
      </div>

      {/* Live Charts Grid */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
        {/* CPU & RAM Over Time */}
        <div className="glass-card rounded-2xl p-5">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-sm font-semibold text-white">CPU &amp; RAM Utilization Over Time</h3>
              <p className="text-xs text-slate-400">Live host percentage stream</p>
            </div>
            <Activity className="h-4 w-4 text-cyan-400" />
          </div>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={charts.resource_history}>
                <defs>
                  <linearGradient id="cpuGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#00f0ff" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#00f0ff" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="ramGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#8b5cf6" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#8b5cf6" stopOpacity={0} />
                  </linearGradient>
                </defs>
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
                <Area type="monotone" dataKey="cpu" name="CPU %" stroke="#00f0ff" fill="url(#cpuGrad)" strokeWidth={2} />
                <Area type="monotone" dataKey="ram" name="RAM %" stroke="#8b5cf6" fill="url(#ramGrad)" strokeWidth={2} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Network Traffic Over Time */}
        <div className="glass-card rounded-2xl p-5">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-sm font-semibold text-white">Network Traffic (Upload / Download)</h3>
              <p className="text-xs text-slate-400">Real-time KB/s throughput</p>
            </div>
            <ArrowDownUp className="h-4 w-4 text-blue-400" />
          </div>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={charts.network_history}>
                <defs>
                  <linearGradient id="rxGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#3b82f6" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="txGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#10b981" stopOpacity={0.3} />
                    <stop offset="95%" stopColor="#10b981" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.1)" />
                <XAxis dataKey="time" stroke="#64748b" fontSize={11} />
                <YAxis stroke="#64748b" fontSize={11} unit=" KB/s" />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0a1122',
                    borderColor: 'rgba(59,130,246,0.3)',
                    borderRadius: 12,
                    fontSize: 12,
                  }}
                />
                <Area type="monotone" dataKey="recv_kbps" name="Download KB/s" stroke="#3b82f6" fill="url(#rxGrad)" strokeWidth={2} />
                <Area type="monotone" dataKey="sent_kbps" name="Upload KB/s" stroke="#10b981" fill="url(#txGrad)" strokeWidth={2} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Security Events Over Time */}
        <div className="glass-card rounded-2xl p-5">
          <div className="mb-4">
            <h3 className="text-sm font-semibold text-white">Security Events Over Time</h3>
            <p className="text-xs text-slate-400">Alerts, FIM violations, and resource anomalies</p>
          </div>
          <div className="h-60">
            {charts.events_timeline.length === 0 ? (
              <div className="h-full flex items-center justify-center text-xs text-slate-500">
                No security events recorded yet. Run a safe simulation on the Threat Detection page to test live telemetry.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={charts.events_timeline}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.1)" />
                  <XAxis dataKey="time" stroke="#64748b" fontSize={11} />
                  <YAxis stroke="#64748b" fontSize={11} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0a1122',
                      borderColor: 'rgba(139,92,246,0.3)',
                      borderRadius: 12,
                      fontSize: 12,
                    }}
                  />
                  <Bar dataKey="alerts" name="Alerts" fill="#3b82f6" radius={[4, 4, 0, 0]} />
                  <Bar dataKey="fim" name="FIM Events" fill="#8b5cf6" radius={[4, 4, 0, 0]} />
                  <Bar dataKey="anomalies" name="Anomalies" fill="#f97316" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        {/* Threat Severity Distribution */}
        <div className="glass-card rounded-2xl p-5">
          <div className="mb-4">
            <h3 className="text-sm font-semibold text-white">Threat Severity Distribution</h3>
            <p className="text-xs text-slate-400">SQLite alert breakdown by severity level</p>
          </div>
          <div className="h-60 flex items-center justify-center">
            {nonZeroSev.length === 0 ? (
              <div className="text-center text-xs text-slate-500">
                All clear — 0 alerts currently stored in database.
              </div>
            ) : (
              <div className="w-full h-full flex flex-col sm:flex-row items-center gap-4">
                <div className="w-full sm:w-1/2 h-48">
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie
                        data={nonZeroSev}
                        dataKey="value"
                        nameKey="name"
                        innerRadius={45}
                        outerRadius={75}
                        paddingAngle={3}
                      >
                        {nonZeroSev.map((entry) => (
                          <Cell key={entry.name} fill={entry.color} />
                        ))}
                      </Pie>
                      <Tooltip
                        contentStyle={{
                          backgroundColor: '#0a1122',
                          borderColor: 'rgba(0,240,255,0.25)',
                          borderRadius: 12,
                          fontSize: 12,
                        }}
                      />
                    </PieChart>
                  </ResponsiveContainer>
                </div>
                <div className="w-full sm:w-1/2 space-y-2">
                  {charts.severity_distribution.map((item) => (
                    <div key={item.name} className="flex items-center justify-between text-xs">
                      <span className="flex items-center gap-2 text-slate-300">
                        <span
                          className="h-2.5 w-2.5 rounded-full"
                          style={{ backgroundColor: item.color }}
                        />
                        {item.name}
                      </span>
                      <span className="font-mono font-semibold text-white">{item.value}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Bottom Tables: Recent Alerts & Top Risky Processes */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
        <div className="glass-card rounded-2xl p-5">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold text-white">Recent Security Alerts</h3>
            <button
              onClick={() => navigate('/alerts')}
              className="text-xs font-medium text-cyan-400 hover:text-cyan-300"
            >
              View All →
            </button>
          </div>
          {recent_alerts.length === 0 ? (
            <p className="py-8 text-center text-xs text-slate-500">No security alerts triggered yet.</p>
          ) : (
            <div className="space-y-2.5">
              {recent_alerts.slice(0, 6).map((a) => (
                <div
                  key={a.id}
                  onClick={() => navigate('/alerts')}
                  className="cursor-pointer rounded-xl border border-slate-800/90 bg-slate-900/50 p-3 hover:border-cyan-500/35 transition flex items-start justify-between gap-3"
                >
                  <div className="min-w-0">
                    <p className="text-xs font-semibold text-white truncate">{a.title}</p>
                    <p className="mt-0.5 text-[11px] text-slate-400 truncate">
                      {a.source} • {formatTime(a.timestamp)}
                    </p>
                  </div>
                  <SeverityBadge value={a.severity} className="shrink-0" />
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="glass-card rounded-2xl p-5">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold text-white">Top Evaluated Processes</h3>
            <button
              onClick={() => navigate('/processes')}
              className="text-xs font-medium text-cyan-400 hover:text-cyan-300"
            >
              Open Process Monitor →
            </button>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="pb-2.5 font-medium">PID</th>
                  <th className="pb-2.5 font-medium">Process</th>
                  <th className="pb-2.5 font-medium">CPU</th>
                  <th className="pb-2.5 font-medium">RAM</th>
                  <th className="pb-2.5 font-medium">Risk</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {top_risky_processes.slice(0, 6).map((p) => (
                  <tr key={p.pid} className="hover:bg-slate-800/30">
                    <td className="py-2.5 font-mono text-cyan-300">{p.pid}</td>
                    <td className="py-2.5 font-medium text-white truncate max-w-[160px]">{p.name}</td>
                    <td className="py-2.5 font-mono text-slate-300">{p.cpu_percent.toFixed(1)}%</td>
                    <td className="py-2.5 font-mono text-slate-300">{p.memory_percent.toFixed(1)}%</td>
                    <td className="py-2.5">
                      <SeverityBadge value={p.risk_level} />
                    </td>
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
