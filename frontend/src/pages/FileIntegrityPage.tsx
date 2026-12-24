import React, { useCallback, useEffect, useState } from 'react';
import { FileCheck2, FolderPlus, RefreshCw, ShieldAlert, Trash2 } from 'lucide-react';
import { api, formatTime } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { FimDirectory, FimEvent } from '../types';
import { SeverityBadge } from '../components/SeverityBadge';
import { StatCard } from '../components/StatCard';
import { EmptyState, LoadingState } from '../components/EmptyState';

interface IntegrityOverview {
  watcher_running: boolean;
  directories: FimDirectory[];
  events: FimEvent[];
  baseline_files: Array<{
    id: number;
    file_path: string;
    sha256: string;
    size_bytes: number;
    mode: string;
    updated_at: string;
  }>;
  total_baseline_files: number;
}

export const FileIntegrityPage: React.FC = () => {
  const { user } = useAuth();
  const [data, setData] = useState<IntegrityOverview | null>(null);
  const [loading, setLoading] = useState(true);
  const [eventFilter, setEventFilter] = useState('All');
  const [newPath, setNewPath] = useState('');
  const [recursive, setRecursive] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [message, setMessage] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  const loadData = useCallback(async () => {
    try {
      const res = await api.get<IntegrityOverview>(
        `/integrity/overview?event_type=${encodeURIComponent(eventFilter)}`
      );
      setData(res);
    } finally {
      setLoading(false);
    }
  }, [eventFilter]);

  useEffect(() => {
    loadData();
    const timer = setInterval(loadData, 6000);
    return () => clearInterval(timer);
  }, [loadData]);

  const handleAddDir = async (e: React.FormEvent) => {
    e.preventDefault();
    setMessage(null);
    try {
      await api.post('/integrity/directories', { path: newPath, recursive });
      setNewPath('');
      setMessage({ type: 'ok', text: 'Monitored directory added and SHA-256 baseline indexed.' });
      loadData();
    } catch (err) {
      setMessage({
        type: 'err',
        text: err instanceof Error ? err.message : 'Failed to add directory.',
      });
    }
  };

  const handleDeleteDir = async (id: number) => {
    try {
      await api.del(`/integrity/directories/${id}`);
      loadData();
    } catch (err) {
      setMessage({
        type: 'err',
        text: err instanceof Error ? err.message : 'Failed to remove directory.',
      });
    }
  };

  const handleVerifyScan = async () => {
    setScanning(true);
    setMessage(null);
    try {
      await api.post('/integrity/scan');
      setMessage({ type: 'ok', text: 'SHA-256 integrity verification scan completed.' });
      loadData();
    } catch (err) {
      setMessage({ type: 'err', text: err instanceof Error ? err.message : 'Scan failed.' });
    } finally {
      setScanning(false);
    }
  };

  if (loading || !data) return <LoadingState label="Loading File Integrity Baseline..." />;

  return (
    <div className="space-y-6">
      {message && (
        <div
          className={`rounded-xl border px-4 py-3 text-sm ${
            message.type === 'ok'
              ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
              : 'border-red-500/40 bg-red-500/10 text-red-300'
          }`}
        >
          {message.text}
        </div>
      )}

      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <StatCard
          title="Watchdog Monitor"
          value={data.watcher_running ? 'Active' : 'Stopped'}
          subtitle="Real-time filesystem event hooks"
          icon={FileCheck2}
          accent={data.watcher_running ? 'emerald' : 'amber'}
        />
        <StatCard
          title="Monitored Directories"
          value={data.directories.length}
          subtitle={`${data.total_baseline_files} SHA-256 baselined files`}
          icon={FolderPlus}
          accent="cyan"
        />
        <StatCard
          title="Integrity Violations"
          value={data.events.length}
          subtitle="Creations, modifications, deletions, hash changes"
          icon={ShieldAlert}
          accent={data.events.length > 0 ? 'red' : 'emerald'}
        />
      </div>

      {/* Monitored Directories & Add Form */}
      <div className="glass-card rounded-2xl p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-white">Monitored Sensitive Directories</h3>
            <p className="text-xs text-slate-400">
              Non-destructive SHA-256 verification. Whole-root recursive monitoring (/) is blocked by policy.
            </p>
          </div>
          <button
            onClick={handleVerifyScan}
            disabled={scanning}
            className="inline-flex items-center gap-2 rounded-xl border border-cyan-500/35 bg-cyan-500/15 px-3.5 py-2 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${scanning ? 'animate-spin' : ''}`} />
            Verify Baselines Now
          </button>
        </div>

        {user?.role === 'admin' && (
          <form onSubmit={handleAddDir} className="flex flex-col sm:flex-row gap-3">
            <input
              type="text"
              required
              value={newPath}
              onChange={(e) => setNewPath(e.target.value)}
              placeholder="Enter directory path (e.g., /etc/ssh or /var/www/html)"
              className="flex-1 rounded-xl border border-slate-700/80 bg-[#050915] px-3.5 py-2 text-sm text-white placeholder-slate-500 focus:border-cyan-400 focus:outline-none"
            />
            <label className="inline-flex items-center gap-2 text-xs text-slate-300 px-2">
              <input
                type="checkbox"
                checked={recursive}
                onChange={(e) => setRecursive(e.target.checked)}
                className="rounded border-slate-700 bg-slate-900 text-cyan-500"
              />
              Recursive
            </label>
            <button
              type="submit"
              className="rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 px-4 py-2 text-xs font-semibold text-white hover:opacity-95"
            >
              Add Directory
            </button>
          </form>
        )}

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {data.directories.map((d) => (
            <div
              key={d.id}
              className="rounded-xl border border-slate-800 bg-slate-900/60 p-3.5 flex items-center justify-between gap-3 text-xs"
            >
              <div className="min-w-0">
                <p className="font-mono font-semibold text-cyan-300 truncate">{d.path}</p>
                <p className="mt-1 text-slate-400">
                  {d.file_count} files • {d.recursive ? 'Recursive' : 'Top-level'} • Last scan:{' '}
                  {formatTime(d.last_scan_at)}
                </p>
              </div>
              {user?.role === 'admin' && (
                <button
                  onClick={() => handleDeleteDir(d.id)}
                  className="rounded-lg p-1.5 text-slate-400 hover:bg-red-500/15 hover:text-red-300"
                  title="Remove monitored directory"
                >
                  <Trash2 className="h-4 w-4" />
                </button>
              )}
            </div>
          ))}
        </div>
      </div>

      {/* Integrity Events Table */}
      <div className="glass-card rounded-2xl p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <h3 className="text-sm font-semibold text-white">File Integrity Events</h3>
          <select
            value={eventFilter}
            onChange={(e) => setEventFilter(e.target.value)}
            className="rounded-xl border border-slate-700/80 bg-[#050915] px-3 py-1.5 text-xs text-slate-200"
          >
            <option value="All">All Event Types</option>
            <option value="created">Created</option>
            <option value="modified">Modified</option>
            <option value="hash_mismatch">Hash Mismatch</option>
            <option value="permission_changed">Permission Changed</option>
            <option value="deleted">Deleted</option>
          </select>
        </div>

        {data.events.length === 0 ? (
          <EmptyState
            icon={FileCheck2}
            title="No Integrity Violations Recorded"
            description="All baselined files match their stored SHA-256 digests. You can trigger a safe FIM simulation from Threat Detection."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="pb-2.5 font-medium">Timestamp</th>
                  <th className="pb-2.5 font-medium">Event</th>
                  <th className="pb-2.5 font-medium">Severity</th>
                  <th className="pb-2.5 font-medium">File Path</th>
                  <th className="pb-2.5 font-medium">SHA-256 (Old → New)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {data.events.map((ev) => (
                  <tr key={ev.id}>
                    <td className="py-2.5 text-slate-400 whitespace-nowrap">
                      {formatTime(ev.timestamp)}
                    </td>
                    <td className="py-2.5 font-mono text-cyan-300">{ev.event_type}</td>
                    <td className="py-2.5">
                      <SeverityBadge value={ev.severity} />
                    </td>
                    <td className="py-2.5 font-mono text-white max-w-xs truncate">
                      {ev.file_path}
                    </td>
                    <td className="py-2.5 font-mono text-[11px] text-slate-400 max-w-xs truncate">
                      {ev.old_hash ? ev.old_hash.slice(0, 12) : '—'} →{' '}
                      {ev.new_hash ? ev.new_hash.slice(0, 12) : '—'}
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
