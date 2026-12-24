import React, { useCallback, useEffect, useState } from 'react';
import { ArrowDown, ArrowUp, Network, Radio, Search, ShieldAlert } from 'lucide-react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../services/api';
import { NetworkConnection, NetworkInterface } from '../types';
import { StatCard } from '../components/StatCard';
import { SeverityBadge } from '../components/SeverityBadge';
import { LoadingState } from '../components/EmptyState';

interface NetworkOverview {
  snapshot: {
    send_rate_kbps: number;
    recv_rate_kbps: number;
    active_connections: number;
    listening_ports: number;
    suspicious_connections: number;
  };
  interfaces: NetworkInterface[];
  connections: NetworkConnection[];
  permission_limited: boolean;
  inspection_scope: string;
  traffic_history: Array<{ time: string; sent_kbps: number; recv_kbps: number }>;
}

export const NetworkMonitorPage: React.FC = () => {
  const [data, setData] = useState<NetworkOverview | null>(null);
  const [loading, setLoading] = useState(true);
  const [statusFilter, setStatusFilter] = useState('All');
  const [search, setSearch] = useState('');

  const loadNetwork = useCallback(async () => {
    try {
      const params = new URLSearchParams({ status: statusFilter, search });
      const res = await api.get<NetworkOverview>(`/network/overview?${params.toString()}`);
      setData(res);
    } finally {
      setLoading(false);
    }
  }, [statusFilter, search]);

  useEffect(() => {
    loadNetwork();
    const timer = setInterval(loadNetwork, 4000);
    return () => clearInterval(timer);
  }, [loadNetwork]);

  if (loading || !data) return <LoadingState label="Inspecting host sockets and network interfaces..." />;

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <StatCard
          title="Download Throughput"
          value={`${(data.snapshot.recv_rate_kbps || 0).toFixed(1)} KB/s`}
          subtitle="Live incoming interface rate"
          icon={ArrowDown}
          accent="cyan"
        />
        <StatCard
          title="Upload Throughput"
          value={`${(data.snapshot.send_rate_kbps || 0).toFixed(1)} KB/s`}
          subtitle="Live outgoing interface rate"
          icon={ArrowUp}
          accent="blue"
        />
        <StatCard
          title="Active Sockets"
          value={data.snapshot.active_connections || 0}
          subtitle={`${data.snapshot.listening_ports || 0} listening ports`}
          icon={Radio}
          accent="purple"
        />
        <StatCard
          title="Suspicious Connections"
          value={data.snapshot.suspicious_connections || 0}
          subtitle="Unusual port or listener indicators"
          icon={ShieldAlert}
          accent={data.snapshot.suspicious_connections > 0 ? 'red' : 'emerald'}
        />
      </div>

      {/* Inspection Scope Notice */}
      <div className="rounded-xl border border-cyan-500/20 bg-cyan-500/5 px-4 py-2.5 text-xs text-slate-300 flex flex-wrap items-center justify-between gap-2">
        <span>{data.inspection_scope}</span>
        {data.permission_limited && (
          <span className="text-amber-300 font-medium">
            Some PID mappings require elevated Linux privileges.
          </span>
        )}
      </div>

      {/* Traffic History Chart */}
      <div className="glass-card rounded-2xl p-5">
        <h3 className="text-sm font-semibold text-white mb-4">Network Bandwidth History (KB/s)</h3>
        <div className="h-64">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={data.traffic_history}>
              <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.1)" />
              <XAxis dataKey="time" stroke="#64748b" fontSize={11} />
              <YAxis stroke="#64748b" fontSize={11} unit=" KB/s" />
              <Tooltip
                contentStyle={{
                  backgroundColor: '#0a1122',
                  borderColor: 'rgba(0,240,255,0.25)',
                  borderRadius: 12,
                  fontSize: 12,
                }}
              />
              <Area type="monotone" dataKey="recv_kbps" name="Rx KB/s" stroke="#00f0ff" fill="rgba(0,240,255,0.15)" strokeWidth={2} />
              <Area type="monotone" dataKey="sent_kbps" name="Tx KB/s" stroke="#3b82f6" fill="rgba(59,130,246,0.15)" strokeWidth={2} />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Interfaces Grid */}
      <div className="glass-card rounded-2xl p-5">
        <h3 className="text-sm font-semibold text-white mb-4">Network Interfaces</h3>
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
          {data.interfaces.map((nic) => (
            <div key={nic.name} className="rounded-xl border border-slate-800 bg-slate-900/60 p-3.5 text-xs space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="font-mono font-semibold text-white flex items-center gap-1.5">
                  <Network className="h-3.5 w-3.5 text-cyan-400" />
                  {nic.name}
                </span>
                <span
                  className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                    nic.is_up ? 'bg-emerald-500/15 text-emerald-300' : 'bg-slate-700 text-slate-400'
                  }`}
                >
                  {nic.is_up ? 'UP' : 'DOWN'}
                </span>
              </div>
              <p className="font-mono text-cyan-300 truncate">{nic.addresses.join(', ') || 'No IP'}</p>
              <p className="text-slate-400">
                Tx: {nic.bytes_sent_mb} MB • Rx: {nic.bytes_recv_mb} MB • Errors: {nic.errin + nic.errout}
              </p>
            </div>
          ))}
        </div>
      </div>

      {/* Active Connections Table */}
      <div className="glass-card rounded-2xl p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <h3 className="text-sm font-semibold text-white">Active Socket Connections</h3>
          <div className="flex flex-wrap gap-2.5">
            <div className="relative">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-slate-500" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Filter IP, port, process..."
                className="rounded-xl border border-slate-700/80 bg-[#050915] pl-8 pr-3 py-1.5 text-xs text-white focus:border-cyan-400 focus:outline-none"
              />
            </div>
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="rounded-xl border border-slate-700/80 bg-[#050915] px-3 py-1.5 text-xs text-slate-200"
            >
              <option value="All">All States</option>
              <option value="ESTABLISHED">ESTABLISHED</option>
              <option value="LISTEN">LISTEN</option>
              <option value="SUSPICIOUS">Suspicious Only</option>
            </select>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400">
                <th className="pb-2.5 font-medium">Proto</th>
                <th className="pb-2.5 font-medium">Local Address</th>
                <th className="pb-2.5 font-medium">Remote Address</th>
                <th className="pb-2.5 font-medium">State</th>
                <th className="pb-2.5 font-medium">PID / Process</th>
                <th className="pb-2.5 font-medium">Indicator</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {data.connections.slice(0, 100).map((c, idx) => (
                <tr key={idx} className={c.is_suspicious ? 'bg-red-500/5' : ''}>
                  <td className="py-2.5 font-mono text-cyan-300">{c.protocol}</td>
                  <td className="py-2.5 font-mono text-slate-200">
                    {c.local_addr}:{c.local_port}
                  </td>
                  <td className="py-2.5 font-mono text-slate-300">
                    {c.remote_addr ? `${c.remote_addr}:${c.remote_port}` : '—'}
                  </td>
                  <td className="py-2.5 font-mono text-slate-300">{c.status}</td>
                  <td className="py-2.5 font-mono text-white">
                    {c.pid ? `${c.process_name} (${c.pid})` : 'restricted'}
                  </td>
                  <td className="py-2.5">
                    {c.is_suspicious ? (
                      <SeverityBadge value="High" />
                    ) : (
                      <span className="text-slate-500">Normal</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
