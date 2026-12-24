import React, { useCallback, useEffect, useState } from 'react';
import { Eye, Search, Skull, Terminal, X } from 'lucide-react';
import { api, formatTime } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { ProcessItem } from '../types';
import { SeverityBadge } from '../components/SeverityBadge';
import { ConfirmModal } from '../components/ConfirmModal';
import { EmptyState, LoadingState } from '../components/EmptyState';

export const ProcessMonitorPage: React.FC = () => {
  const { user } = useAuth();
  const [processes, setProcesses] = useState<ProcessItem[]>([]);
  const [totalCount, setTotalCount] = useState(0);
  const [search, setSearch] = useState('');
  const [riskFilter, setRiskFilter] = useState('All');
  const [sortBy, setSortBy] = useState('risk_score');
  const [loading, setLoading] = useState(true);
  const [selected, setSelected] = useState<ProcessItem | null>(null);
  const [terminateTarget, setTerminateTarget] = useState<ProcessItem | null>(null);
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'err'; msg: string } | null>(null);

  const loadProcesses = useCallback(async () => {
    try {
      const params = new URLSearchParams({
        search,
        risk_level: riskFilter,
        sort_by: sortBy,
        limit: '150',
      });
      const res = await api.get<{ total_count: number; processes: ProcessItem[] }>(
        `/processes?${params.toString()}`
      );
      setProcesses(res.processes);
      setTotalCount(res.total_count);
    } finally {
      setLoading(false);
    }
  }, [search, riskFilter, sortBy]);

  useEffect(() => {
    loadProcesses();
    const timer = setInterval(loadProcesses, 5000);
    return () => clearInterval(timer);
  }, [loadProcesses]);

  const handleTerminate = async () => {
    if (!terminateTarget) return;
    try {
      const res = await api.post<{ message: string }>(
        `/processes/${terminateTarget.pid}/terminate`,
        { confirm: true }
      );
      setFeedback({ type: 'ok', msg: res.message });
      setTerminateTarget(null);
      setSelected(null);
      loadProcesses();
    } catch (err) {
      setFeedback({
        type: 'err',
        msg: err instanceof Error ? err.message : 'Process termination failed.',
      });
      setTerminateTarget(null);
    }
  };

  return (
    <div className="space-y-5">
      {feedback && (
        <div
          className={`rounded-xl border px-4 py-3 text-sm flex items-center justify-between ${
            feedback.type === 'ok'
              ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
              : 'border-red-500/40 bg-red-500/10 text-red-300'
          }`}
        >
          <span>{feedback.msg}</span>
          <button onClick={() => setFeedback(null)} className="text-xs underline">
            Dismiss
          </button>
        </div>
      )}

      {/* Filter Bar */}
      <div className="glass-card rounded-2xl p-4 flex flex-col md:flex-row items-stretch md:items-center justify-between gap-3">
        <div className="relative flex-1">
          <Search className="absolute left-3.5 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-500" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search by PID, name, user, executable path, or command line..."
            className="w-full rounded-xl border border-slate-700/80 bg-[#050915] pl-10 pr-4 py-2 text-sm text-white placeholder-slate-500 focus:border-cyan-400 focus:outline-none"
          />
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <select
            value={riskFilter}
            onChange={(e) => setRiskFilter(e.target.value)}
            className="rounded-xl border border-slate-700/80 bg-[#050915] px-3 py-2 text-sm text-slate-200 focus:border-cyan-400 focus:outline-none"
          >
            <option value="All">All Risk Levels</option>
            <option value="Critical Risk">Critical Risk</option>
            <option value="High Risk">High Risk</option>
            <option value="Medium Risk">Medium Risk</option>
            <option value="Low Risk">Low Risk</option>
          </select>

          <select
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value)}
            className="rounded-xl border border-slate-700/80 bg-[#050915] px-3 py-2 text-sm text-slate-200 focus:border-cyan-400 focus:outline-none"
          >
            <option value="risk_score">Sort: Risk Score</option>
            <option value="cpu">Sort: CPU %</option>
            <option value="memory">Sort: RAM %</option>
            <option value="pid">Sort: PID</option>
            <option value="name">Sort: Name</option>
          </select>

          <span className="rounded-xl border border-slate-800 bg-slate-900/70 px-3 py-2 text-xs font-mono text-slate-400">
            {totalCount} matching
          </span>
        </div>
      </div>

      {loading ? (
        <LoadingState label="Inspecting active OS processes..." />
      ) : processes.length === 0 ? (
        <EmptyState
          icon={Terminal}
          title="No Matching Processes"
          description="Try clearing your search query or adjusting the risk filter."
        />
      ) : (
        <div className="glass-card rounded-2xl overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-900/70 border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="px-4 py-3 font-semibold">PID / PPID</th>
                  <th className="px-4 py-3 font-semibold">Process</th>
                  <th className="px-4 py-3 font-semibold">User</th>
                  <th className="px-4 py-3 font-semibold">Executable Path</th>
                  <th className="px-4 py-3 font-semibold">CPU</th>
                  <th className="px-4 py-3 font-semibold">RAM</th>
                  <th className="px-4 py-3 font-semibold">Score</th>
                  <th className="px-4 py-3 font-semibold">Risk</th>
                  <th className="px-4 py-3 font-semibold text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {processes.map((p) => (
                  <tr key={p.pid} className="hover:bg-slate-800/30 transition">
                    <td className="px-4 py-3 font-mono text-cyan-300 whitespace-nowrap">
                      {p.pid} <span className="text-slate-500">/ {p.ppid}</span>
                    </td>
                    <td className="px-4 py-3">
                      <p className="font-semibold text-white">{p.name}</p>
                      {p.parent_name && (
                        <p className="text-[11px] text-slate-500">parent: {p.parent_name}</p>
                      )}
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-300 max-w-[140px] truncate">
                      {p.username}
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-400 max-w-[240px] truncate">
                      {p.exe_path || 'Restricted / Unresolved'}
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-200">{p.cpu_percent.toFixed(1)}%</td>
                    <td className="px-4 py-3 font-mono text-slate-200">{p.memory_percent.toFixed(1)}%</td>
                    <td className="px-4 py-3 font-mono font-bold text-white">{p.risk_score}</td>
                    <td className="px-4 py-3">
                      <SeverityBadge value={p.risk_level} />
                    </td>
                    <td className="px-4 py-3 text-right whitespace-nowrap space-x-1.5">
                      <button
                        onClick={() => setSelected(p)}
                        className="inline-flex items-center gap-1 rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-1 text-[11px] font-medium text-cyan-300 hover:bg-cyan-500/20"
                      >
                        <Eye className="h-3 w-3" />
                        Inspect
                      </button>
                      {user?.role === 'admin' && p.pid > 4 && (
                        <button
                          onClick={() => setTerminateTarget(p)}
                          className="inline-flex items-center gap-1 rounded-lg border border-red-500/30 bg-red-500/10 px-2.5 py-1 text-[11px] font-medium text-red-300 hover:bg-red-500/20"
                        >
                          <Skull className="h-3 w-3" />
                          Kill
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

      {/* Process Detail Modal */}
      {selected && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-4">
          <div className="glass-card w-full max-w-2xl rounded-2xl p-6 max-h-[88vh] overflow-y-auto space-y-5">
            <div className="flex items-start justify-between gap-3">
              <div>
                <div className="flex items-center gap-2.5">
                  <h3 className="text-lg font-bold text-white">{selected.name}</h3>
                  <SeverityBadge value={selected.risk_level} />
                </div>
                <p className="text-xs font-mono text-cyan-300 mt-1">
                  PID {selected.pid} • PPID {selected.ppid} ({selected.parent_name || 'unknown'}) •
                  Score {selected.risk_score}/100
                </p>
              </div>
              <button
                onClick={() => setSelected(null)}
                className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
              <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3">
                <p className="text-slate-400">User</p>
                <p className="mt-1 font-mono text-white truncate">{selected.username}</p>
              </div>
              <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3">
                <p className="text-slate-400">CPU / RAM</p>
                <p className="mt-1 font-mono text-white">
                  {selected.cpu_percent.toFixed(1)}% / {selected.memory_percent.toFixed(1)}%
                </p>
              </div>
              <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3">
                <p className="text-slate-400">Threads / Sockets</p>
                <p className="mt-1 font-mono text-white">
                  {selected.threads} / {selected.connections_count}
                </p>
              </div>
              <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3">
                <p className="text-slate-400">Start Time</p>
                <p className="mt-1 font-mono text-white truncate">{formatTime(selected.start_time)}</p>
              </div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3.5 text-xs space-y-2">
              <p className="text-slate-400 uppercase tracking-wider font-semibold">Executable &amp; Command Line</p>
              <p className="font-mono text-cyan-300 break-all">{selected.exe_path || 'Restricted'}</p>
              <p className="font-mono text-slate-300 break-all">{selected.cmdline || 'N/A'}</p>
            </div>

            <div className="space-y-2">
              <p className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                Explainable Risk Assessment ({selected.reasons.length} rules triggered)
              </p>
              {selected.reasons.length === 0 ? (
                <div className="rounded-xl border border-emerald-500/25 bg-emerald-500/5 p-3 text-xs text-emerald-300">
                  No suspicious heuristics matched this process.
                </div>
              ) : (
                selected.reasons.map((r, i) => (
                  <div
                    key={i}
                    className="rounded-xl border border-slate-800 bg-slate-900/70 p-3.5 text-xs space-y-1"
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-white">{r.title}</span>
                      <span className="font-mono font-bold text-cyan-300">
                        {r.points >= 0 ? `+${r.points}` : r.points} pts
                      </span>
                    </div>
                    <p className="text-slate-300 leading-relaxed">{r.explanation}</p>
                  </div>
                ))
              )}
            </div>

            {user?.role === 'admin' && selected.pid > 4 && (
              <div className="flex justify-end pt-2 border-t border-slate-800">
                <button
                  onClick={() => setTerminateTarget(selected)}
                  className="inline-flex items-center gap-2 rounded-xl border border-red-500/40 bg-red-500/15 px-4 py-2 text-xs font-semibold text-red-300 hover:bg-red-500/25"
                >
                  <Skull className="h-4 w-4" />
                  Terminate Process (Admin)
                </button>
              </div>
            )}
          </div>
        </div>
      )}

      <ConfirmModal
        open={Boolean(terminateTarget)}
        title={`Terminate Process ${terminateTarget?.name} (PID ${terminateTarget?.pid})?`}
        description="Terminating an active OS process may interrupt running services. Confirm only if you have verified this process is unauthorized or safe to stop."
        confirmLabel="Terminate Process"
        onConfirm={handleTerminate}
        onCancel={() => setTerminateTarget(null)}
      />
    </div>
  );
};
