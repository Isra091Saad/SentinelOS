import React, { useCallback, useEffect, useState } from 'react';
import { Bell, CheckCircle2, Clock, Search } from 'lucide-react';
import { api, formatTime } from '../services/api';
import { useSocket } from '../context/SocketContext';
import { SecurityAlert } from '../types';
import { SeverityBadge } from '../components/SeverityBadge';
import { AlertDrawer } from '../components/AlertDrawer';
import { EmptyState, LoadingState } from '../components/EmptyState';

interface AlertsResponse {
  alerts: SecurityAlert[];
  counts: {
    total: number;
    open: number;
    acknowledged: number;
    resolved: number;
    Critical: number;
    High: number;
    Medium: number;
    Low: number;
    Informational: number;
  };
}

export const SecurityAlertsPage: React.FC = () => {
  const { liveAlerts } = useSocket();
  const [data, setData] = useState<AlertsResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [severity, setSeverity] = useState('All');
  const [status, setStatus] = useState('All');
  const [search, setSearch] = useState('');
  const [selected, setSelected] = useState<SecurityAlert | null>(null);

  const loadAlerts = useCallback(async () => {
    try {
      const params = new URLSearchParams({ severity, status, search });
      const res = await api.get<AlertsResponse>(`/alerts?${params.toString()}`);
      setData(res);
    } finally {
      setLoading(false);
    }
  }, [severity, status, search]);

  useEffect(() => {
    loadAlerts();
  }, [loadAlerts, liveAlerts.length]);

  const handleAcknowledge = async (id: number) => {
    const res = await api.post<{ alert: SecurityAlert }>(`/alerts/${id}/acknowledge`);
    setSelected(res.alert);
    loadAlerts();
  };

  const handleResolve = async (id: number) => {
    const res = await api.post<{ alert: SecurityAlert }>(`/alerts/${id}/resolve`);
    setSelected(res.alert);
    loadAlerts();
  };

  return (
    <div className="space-y-5">
      {data && (
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
          <div className="glass-card rounded-2xl p-4">
            <p className="text-xs text-slate-400">Open Alerts</p>
            <p className="mt-1 text-2xl font-bold font-mono text-red-400">{data.counts.open}</p>
          </div>
          <div className="glass-card rounded-2xl p-4">
            <p className="text-xs text-slate-400">Acknowledged</p>
            <p className="mt-1 text-2xl font-bold font-mono text-amber-400">
              {data.counts.acknowledged}
            </p>
          </div>
          <div className="glass-card rounded-2xl p-4">
            <p className="text-xs text-slate-400">Resolved</p>
            <p className="mt-1 text-2xl font-bold font-mono text-emerald-400">
              {data.counts.resolved}
            </p>
          </div>
          <div className="glass-card rounded-2xl p-4">
            <p className="text-xs text-slate-400">Critical / High</p>
            <p className="mt-1 text-2xl font-bold font-mono text-cyan-300">
              {data.counts.Critical} / {data.counts.High}
            </p>
          </div>
        </div>
      )}

      {/* Search & Filter Toolbar */}
      <div className="glass-card rounded-2xl p-4 flex flex-col md:flex-row gap-3">
        <div className="relative flex-1">
          <Search className="absolute left-3.5 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-500" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search Alert ID, title, process, or file path..."
            className="w-full rounded-xl border border-slate-700/80 bg-[#050915] pl-10 pr-4 py-2 text-sm text-white placeholder-slate-500 focus:border-cyan-400 focus:outline-none"
          />
        </div>
        <select
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          className="rounded-xl border border-slate-700/80 bg-[#050915] px-3 py-2 text-sm text-slate-200"
        >
          <option value="All">All Severities</option>
          <option value="Critical">Critical</option>
          <option value="High">High</option>
          <option value="Medium">Medium</option>
          <option value="Low">Low</option>
          <option value="Informational">Informational</option>
        </select>
        <select
          value={status}
          onChange={(e) => setStatus(e.target.value)}
          className="rounded-xl border border-slate-700/80 bg-[#050915] px-3 py-2 text-sm text-slate-200"
        >
          <option value="All">All Statuses</option>
          <option value="Open">Open</option>
          <option value="Acknowledged">Acknowledged</option>
          <option value="Resolved">Resolved</option>
        </select>
      </div>

      {loading || !data ? (
        <LoadingState label="Loading SIEM alert queue..." />
      ) : data.alerts.length === 0 ? (
        <EmptyState
          icon={Bell}
          title="No Matching Security Alerts"
          description="Your environment has no alerts matching the selected filters."
        />
      ) : (
        <div className="glass-card rounded-2xl overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-900/70 border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="px-4 py-3 font-semibold">Alert ID</th>
                  <th className="px-4 py-3 font-semibold">Severity</th>
                  <th className="px-4 py-3 font-semibold">Title</th>
                  <th className="px-4 py-3 font-semibold">Source</th>
                  <th className="px-4 py-3 font-semibold">Status</th>
                  <th className="px-4 py-3 font-semibold">Timestamp</th>
                  <th className="px-4 py-3 font-semibold text-right">Triage</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {data.alerts.map((alert) => (
                  <tr
                    key={alert.id}
                    onClick={() => setSelected(alert)}
                    className="cursor-pointer hover:bg-slate-800/35 transition"
                  >
                    <td className="px-4 py-3 font-mono text-cyan-300 whitespace-nowrap">
                      {alert.alert_uid}
                    </td>
                    <td className="px-4 py-3">
                      <SeverityBadge value={alert.severity} />
                    </td>
                    <td className="px-4 py-3 font-medium text-white max-w-xs truncate">
                      {alert.title}
                    </td>
                    <td className="px-4 py-3 text-slate-300">{alert.source}</td>
                    <td className="px-4 py-3">
                      <SeverityBadge value={alert.status} />
                    </td>
                    <td className="px-4 py-3 text-slate-400 whitespace-nowrap">
                      {formatTime(alert.timestamp)}
                    </td>
                    <td
                      className="px-4 py-3 text-right whitespace-nowrap space-x-1.5"
                      onClick={(e) => e.stopPropagation()}
                    >
                      {alert.status === 'Open' && (
                        <button
                          onClick={() => handleAcknowledge(alert.id)}
                          className="inline-flex items-center gap-1 rounded-lg border border-amber-500/35 bg-amber-500/10 px-2 py-1 text-[11px] text-amber-300 hover:bg-amber-500/20"
                        >
                          <Clock className="h-3 w-3" /> Ack
                        </button>
                      )}
                      {alert.status !== 'Resolved' && (
                        <button
                          onClick={() => handleResolve(alert.id)}
                          className="inline-flex items-center gap-1 rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-2 py-1 text-[11px] text-emerald-300 hover:bg-emerald-500/20"
                        >
                          <CheckCircle2 className="h-3 w-3" /> Resolve
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <AlertDrawer
        alert={selected}
        onClose={() => setSelected(null)}
        onAcknowledge={handleAcknowledge}
        onResolve={handleResolve}
      />
    </div>
  );
};
