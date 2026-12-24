import React, { useEffect, useState } from 'react';
import { Save, Trash2, UserPlus } from 'lucide-react';
import { api } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { AlertSeverity, SentinelSettings, User } from '../types';
import { LoadingState } from '../components/EmptyState';

export const SettingsPage: React.FC = () => {
  const { user } = useAuth();
  const isAdmin = user?.role === 'admin';
  const [settings, setSettings] = useState<SentinelSettings | null>(null);
  const [users, setUsers] = useState<User[]>([]);
  const [allowlistText, setAllowlistText] = useState('');
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [statusMsg, setStatusMsg] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  // New user form (admin only)
  const [newUsername, setNewUsername] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [newFullName, setNewFullName] = useState('');
  const [newRole, setNewRole] = useState<'analyst' | 'admin'>('analyst');

  const loadSettings = async () => {
    try {
      const res = await api.get<{ settings: SentinelSettings }>('/settings');
      setSettings(res.settings);
      setAllowlistText(res.settings.allowlisted_processes.join(', '));
      if (isAdmin) {
        const uRes = await api.get<{ users: User[] }>('/auth/users');
        setUsers(uRes.users);
      }
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadSettings();
  }, [isAdmin]);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!settings || !isAdmin) return;
    setSaving(true);
    setStatusMsg(null);
    try {
      const payload = {
        ...settings,
        allowlisted_processes: allowlistText
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
      };
      const res = await api.put<{ settings: SentinelSettings; message: string }>(
        '/settings',
        payload
      );
      setSettings(res.settings);
      setStatusMsg({ type: 'ok', text: res.message });
    } catch (err) {
      setStatusMsg({
        type: 'err',
        text: err instanceof Error ? err.message : 'Failed to save settings.',
      });
    } finally {
      setSaving(false);
    }
  };

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    setStatusMsg(null);
    try {
      await api.post('/auth/users', {
        username: newUsername,
        password: newPassword,
        full_name: newFullName,
        role: newRole,
      });
      setNewUsername('');
      setNewPassword('');
      setNewFullName('');
      setStatusMsg({ type: 'ok', text: `User '${newUsername}' created.` });
      const uRes = await api.get<{ users: User[] }>('/auth/users');
      setUsers(uRes.users);
    } catch (err) {
      setStatusMsg({
        type: 'err',
        text: err instanceof Error ? err.message : 'Failed to create user.',
      });
    }
  };

  const handleDeleteUser = async (id: number) => {
    try {
      await api.del(`/auth/users/${id}`);
      setUsers((prev) => prev.filter((u) => u.id !== id));
    } catch (err) {
      setStatusMsg({
        type: 'err',
        text: err instanceof Error ? err.message : 'Failed to delete user.',
      });
    }
  };

  if (loading || !settings) return <LoadingState label="Loading SentinelOS configuration..." />;

  return (
    <div className="space-y-6">
      {!isAdmin && (
        <div className="rounded-xl border border-amber-500/35 bg-amber-500/10 px-4 py-3 text-xs text-amber-200">
          You are signed in as an <strong>Analyst</strong>. Configuration fields are read-only; sign in as an Administrator to persist changes.
        </div>
      )}

      {statusMsg && (
        <div
          className={`rounded-xl border px-4 py-3 text-sm ${
            statusMsg.type === 'ok'
              ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
              : 'border-red-500/40 bg-red-500/10 text-red-300'
          }`}
        >
          {statusMsg.text}
        </div>
      )}

      <form onSubmit={handleSave} className="space-y-6">
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
          {/* Thresholds & Frequency */}
          <div className="glass-card rounded-2xl p-5 space-y-4">
            <h3 className="text-sm font-semibold text-white">Monitoring &amp; Resource Thresholds</h3>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
              <div>
                <label className="block text-slate-400 mb-1">Monitoring Interval (sec)</label>
                <input
                  type="number"
                  min={2}
                  max={60}
                  disabled={!isAdmin}
                  value={settings.monitoring_interval_sec}
                  onChange={(e) =>
                    setSettings({ ...settings, monitoring_interval_sec: Number(e.target.value) })
                  }
                  className="w-full rounded-xl border border-slate-700 bg-[#050915] px-3 py-2 text-white"
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Anomaly Z-Score Threshold</label>
                <input
                  type="number"
                  step="0.1"
                  min={1}
                  max={10}
                  disabled={!isAdmin}
                  value={settings.anomaly_z_threshold}
                  onChange={(e) =>
                    setSettings({ ...settings, anomaly_z_threshold: Number(e.target.value) })
                  }
                  className="w-full rounded-xl border border-slate-700 bg-[#050915] px-3 py-2 text-white"
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">System CPU Alert Threshold (%)</label>
                <input
                  type="number"
                  min={10}
                  max={100}
                  disabled={!isAdmin}
                  value={settings.cpu_alert_threshold}
                  onChange={(e) =>
                    setSettings({ ...settings, cpu_alert_threshold: Number(e.target.value) })
                  }
                  className="w-full rounded-xl border border-slate-700 bg-[#050915] px-3 py-2 text-white"
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">System RAM Alert Threshold (%)</label>
                <input
                  type="number"
                  min={10}
                  max={100}
                  disabled={!isAdmin}
                  value={settings.ram_alert_threshold}
                  onChange={(e) =>
                    setSettings({ ...settings, ram_alert_threshold: Number(e.target.value) })
                  }
                  className="w-full rounded-xl border border-slate-700 bg-[#050915] px-3 py-2 text-white"
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Per-Process CPU Rule (%)</label>
                <input
                  type="number"
                  min={10}
                  max={100}
                  disabled={!isAdmin}
                  value={settings.process_cpu_threshold}
                  onChange={(e) =>
                    setSettings({ ...settings, process_cpu_threshold: Number(e.target.value) })
                  }
                  className="w-full rounded-xl border border-slate-700 bg-[#050915] px-3 py-2 text-white"
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Per-Process RAM Rule (%)</label>
                <input
                  type="number"
                  min={10}
                  max={100}
                  disabled={!isAdmin}
                  value={settings.process_ram_threshold}
                  onChange={(e) =>
                    setSettings({ ...settings, process_ram_threshold: Number(e.target.value) })
                  }
                  className="w-full rounded-xl border border-slate-700 bg-[#050915] px-3 py-2 text-white"
                />
              </div>
            </div>
          </div>

          {/* Alerts, FIM & Notifications */}
          <div className="glass-card rounded-2xl p-5 space-y-4">
            <h3 className="text-sm font-semibold text-white">Alerts, Modules &amp; Reporting</h3>
            <div className="space-y-3 text-xs">
              <div>
                <label className="block text-slate-400 mb-1">Minimum Persisted Alert Severity</label>
                <select
                  disabled={!isAdmin}
                  value={settings.alert_min_severity}
                  onChange={(e) =>
                    setSettings({
                      ...settings,
                      alert_min_severity: e.target.value as AlertSeverity,
                    })
                  }
                  className="w-full rounded-xl border border-slate-700 bg-[#050915] px-3 py-2 text-white"
                >
                  <option value="Informational">Informational (All)</option>
                  <option value="Low">Low and above</option>
                  <option value="Medium">Medium and above</option>
                  <option value="High">High and Critical only</option>
                  <option value="Critical">Critical only</option>
                </select>
              </div>

              <label className="flex items-center justify-between rounded-xl border border-slate-800 bg-slate-900/50 px-3.5 py-2.5">
                <span className="text-slate-200">File Integrity Monitoring (Watchdog)</span>
                <input
                  type="checkbox"
                  disabled={!isAdmin}
                  checked={settings.fim_enabled}
                  onChange={(e) => setSettings({ ...settings, fim_enabled: e.target.checked })}
                />
              </label>

              <label className="flex items-center justify-between rounded-xl border border-slate-800 bg-slate-900/50 px-3.5 py-2.5">
                <span className="text-slate-200">Network Activity Monitoring</span>
                <input
                  type="checkbox"
                  disabled={!isAdmin}
                  checked={settings.network_monitor_enabled}
                  onChange={(e) =>
                    setSettings({ ...settings, network_monitor_enabled: e.target.checked })
                  }
                />
              </label>

              <label className="flex items-center justify-between rounded-xl border border-slate-800 bg-slate-900/50 px-3.5 py-2.5">
                <span className="text-slate-200">Real-Time WebSocket Alert Notifications</span>
                <input
                  type="checkbox"
                  disabled={!isAdmin}
                  checked={settings.notifications_websocket}
                  onChange={(e) =>
                    setSettings({ ...settings, notifications_websocket: e.target.checked })
                  }
                />
              </label>

              <label className="flex items-center justify-between rounded-xl border border-slate-800 bg-slate-900/50 px-3.5 py-2.5">
                <span className="text-slate-200">Automatic Daily Report Generation</span>
                <input
                  type="checkbox"
                  disabled={!isAdmin}
                  checked={settings.auto_report_enabled}
                  onChange={(e) =>
                    setSettings({ ...settings, auto_report_enabled: e.target.checked })
                  }
                />
              </label>
            </div>
          </div>
        </div>

        {/* Process Rules & Allowlist */}
        <div className="glass-card rounded-2xl p-5 space-y-4">
          <h3 className="text-sm font-semibold text-white">
            Process Detection Rules &amp; False-Positive Allowlist
          </h3>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3 text-xs">
            {Object.entries(settings.process_rules).map(([ruleKey, enabled]) => (
              <label
                key={ruleKey}
                className="flex items-center justify-between rounded-xl border border-slate-800 bg-slate-900/60 px-3.5 py-2.5"
              >
                <span className="font-mono text-slate-200">{ruleKey}</span>
                <input
                  type="checkbox"
                  disabled={!isAdmin}
                  checked={enabled}
                  onChange={(e) =>
                    setSettings({
                      ...settings,
                      process_rules: {
                        ...settings.process_rules,
                        [ruleKey]: e.target.checked,
                      },
                    })
                  }
                />
              </label>
            ))}
          </div>

          <div className="text-xs">
            <label className="block text-slate-400 mb-1.5">
              Allowlisted Processes (comma-separated, reduces false positives)
            </label>
            <input
              type="text"
              disabled={!isAdmin}
              value={allowlistText}
              onChange={(e) => setAllowlistText(e.target.value)}
              className="w-full rounded-xl border border-slate-700 bg-[#050915] px-3.5 py-2 text-white font-mono"
            />
          </div>

          {isAdmin && (
            <div className="flex justify-end">
              <button
                type="submit"
                disabled={saving}
                className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 px-5 py-2.5 text-xs font-semibold text-white hover:opacity-95 disabled:opacity-50"
              >
                <Save className="h-4 w-4" />
                {saving ? 'Saving...' : 'Save Configuration to SQLite'}
              </button>
            </div>
          )}
        </div>
      </form>

      {/* Admin User Management */}
      {isAdmin && (
        <div className="glass-card rounded-2xl p-5 space-y-4">
          <h3 className="text-sm font-semibold text-white">Operator Accounts (RBAC)</h3>
          <form onSubmit={handleCreateUser} className="grid grid-cols-1 sm:grid-cols-5 gap-3 text-xs">
            <input
              type="text"
              required
              placeholder="Username"
              value={newUsername}
              onChange={(e) => setNewUsername(e.target.value)}
              className="rounded-xl border border-slate-700 bg-[#050915] px-3 py-2 text-white"
            />
            <input
              type="text"
              placeholder="Full Name"
              value={newFullName}
              onChange={(e) => setNewFullName(e.target.value)}
              className="rounded-xl border border-slate-700 bg-[#050915] px-3 py-2 text-white"
            />
            <input
              type="password"
              required
              placeholder="Password (8+ chars)"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              className="rounded-xl border border-slate-700 bg-[#050915] px-3 py-2 text-white"
            />
            <select
              value={newRole}
              onChange={(e) => setNewRole(e.target.value as 'analyst' | 'admin')}
              className="rounded-xl border border-slate-700 bg-[#050915] px-3 py-2 text-white"
            >
              <option value="analyst">Analyst</option>
              <option value="admin">Admin</option>
            </select>
            <button
              type="submit"
              className="inline-flex items-center justify-center gap-1.5 rounded-xl border border-cyan-500/35 bg-cyan-500/15 px-3 py-2 font-semibold text-cyan-200 hover:bg-cyan-500/25"
            >
              <UserPlus className="h-4 w-4" />
              Add User
            </button>
          </form>

          <div className="divide-y divide-slate-800/70 text-xs">
            {users.map((u) => (
              <div key={u.id} className="py-2.5 flex items-center justify-between">
                <div>
                  <span className="font-semibold text-white">{u.username}</span>{' '}
                  <span className="text-slate-400">({u.full_name || 'SOC Operator'})</span> •{' '}
                  <span className="font-mono text-cyan-300 uppercase">{u.role}</span>
                </div>
                {u.id !== user?.id && (
                  <button
                    onClick={() => handleDeleteUser(u.id)}
                    className="rounded-lg p-1.5 text-slate-400 hover:bg-red-500/15 hover:text-red-300"
                  >
                    <Trash2 className="h-4 w-4" />
                  </button>
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
