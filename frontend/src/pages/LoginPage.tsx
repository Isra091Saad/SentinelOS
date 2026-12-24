import React, { useState } from 'react';
import { motion } from 'framer-motion';
import { AlertCircle, Lock, ShieldCheck, User as UserIcon } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { Logo } from '../components/Logo';

export const LoginPage: React.FC = () => {
  const { login } = useAuth();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      await login(username, password);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen cyber-grid-bg flex items-center justify-center p-4">
      <motion.div
        initial={{ opacity: 0, y: 18 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.35 }}
        className="glass-card w-full max-w-md rounded-3xl p-8 border border-cyan-500/25 shadow-glow"
      >
        <div className="flex flex-col items-center text-center">
          <Logo />
          <h2 className="mt-6 text-2xl font-bold text-white tracking-tight">
            SOC Operator Authentication
          </h2>
          <p className="mt-1.5 text-sm text-slate-400">
            Sign in to access live system telemetry and threat intelligence.
          </p>
        </div>

        <form onSubmit={handleSubmit} className="mt-7 space-y-5">
          {error && (
            <div className="flex items-center gap-2.5 rounded-xl border border-red-500/40 bg-red-500/10 px-4 py-3 text-sm text-red-300">
              <AlertCircle className="h-4 w-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          <div>
            <label className="block text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
              Username
            </label>
            <div className="relative">
              <UserIcon className="absolute left-3.5 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-500" />
              <input
                type="text"
                required
                autoComplete="username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="admin or analyst"
                className="w-full rounded-xl border border-slate-700/80 bg-[#050915] pl-10 pr-4 py-2.5 text-sm text-white placeholder-slate-500 focus:border-cyan-400 focus:outline-none focus:ring-1 focus:ring-cyan-400"
              />
            </div>
          </div>

          <div>
            <label className="block text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
              Password
            </label>
            <div className="relative">
              <Lock className="absolute left-3.5 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-500" />
              <input
                type="password"
                required
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter password"
                className="w-full rounded-xl border border-slate-700/80 bg-[#050915] pl-10 pr-4 py-2.5 text-sm text-white placeholder-slate-500 focus:border-cyan-400 focus:outline-none focus:ring-1 focus:ring-cyan-400"
              />
            </div>
          </div>

          <button
            type="submit"
            disabled={submitting}
            className="w-full inline-flex items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 via-blue-600 to-purple-600 px-4 py-3 text-sm font-semibold text-white shadow-glow hover:opacity-95 transition disabled:opacity-50"
          >
            <ShieldCheck className="h-4 w-4" />
            {submitting ? 'Verifying Credentials...' : 'Authenticate to Console'}
          </button>
        </form>

        <div className="mt-6 rounded-xl border border-slate-800 bg-slate-900/60 p-3.5 text-xs text-slate-400 space-y-1">
          <p className="font-semibold text-slate-300">Bootstrap Accounts (First Launch)</p>
          <p>
            Admin: <code className="text-cyan-300">admin</code> /{' '}
            <code className="text-cyan-300">SentinelAdmin!2026</code>
          </p>
          <p>
            Analyst: <code className="text-cyan-300">analyst</code> /{' '}
            <code className="text-cyan-300">SentinelAnalyst!2026</code>
          </p>
        </div>
      </motion.div>
    </div>
  );
};
