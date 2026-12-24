import React from 'react';
import { Cpu, FileCheck2, Lock, Network, Radar, ShieldCheck } from 'lucide-react';
import { Logo } from '../components/Logo';

export const AboutPage: React.FC = () => {
  return (
    <div className="space-y-6 max-w-5xl">
      <div className="glass-card rounded-2xl p-6 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 border border-cyan-500/25">
        <Logo />
        <div className="text-xs font-mono text-slate-400">
          Version 1.0.0 • Python / Flask-SocketIO / React / TypeScript / SQLite
        </div>
      </div>

      <div className="glass-card rounded-2xl p-6 space-y-3 text-sm text-slate-300 leading-relaxed">
        <h2 className="text-base font-bold text-white">Architecture &amp; Mission</h2>
        <p>
          <strong>SentinelOS</strong> is a modular Linux-focused host security operations and system
          telemetry platform. It combines continuous resource monitoring, explainable behavioral
          process scoring, statistical resource anomaly detection, SHA-256 Watchdog file integrity
          verification, socket-level network visibility, and SIEM alert triage backed by SQLite.
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="glass-card rounded-2xl p-5 space-y-2 text-xs text-slate-300">
          <div className="flex items-center gap-2 text-sm font-semibold text-cyan-300">
            <Cpu className="h-4 w-4" /> Linux /proc &amp; psutil Telemetry
          </div>
          <p className="leading-relaxed">
            Collects live CPU, per-core load, memory, swap, disk partitions, and network I/O via
            psutil, enriched with Linux <code className="text-cyan-300">/proc/loadavg</code>,{' '}
            <code className="text-cyan-300">/proc/meminfo</code>,{' '}
            <code className="text-cyan-300">/proc/stat</code>, and{' '}
            <code className="text-cyan-300">/proc/&lt;pid&gt;/status</code> where running on Linux.
          </p>
        </div>

        <div className="glass-card rounded-2xl p-5 space-y-2 text-xs text-slate-300">
          <div className="flex items-center gap-2 text-sm font-semibold text-purple-300">
            <Radar className="h-4 w-4" /> Explainable Threat Scoring
          </div>
          <p className="leading-relaxed">
            Evaluates transparent rules (temp-directory execution, world-writable paths, anomalous
            service-to-shell parent-child chains, deleted running binaries, RUID/EUID privilege
            transitions, and unusual remote ports) with configurable thresholds and allowlist damping.
          </p>
        </div>

        <div className="glass-card rounded-2xl p-5 space-y-2 text-xs text-slate-300">
          <div className="flex items-center gap-2 text-sm font-semibold text-emerald-300">
            <FileCheck2 className="h-4 w-4" /> Non-Destructive File Integrity (FIM)
          </div>
          <p className="leading-relaxed">
            Monitors configured directories (such as <code className="text-cyan-300">/etc</code>,{' '}
            <code className="text-cyan-300">/usr/bin</code>,{' '}
            <code className="text-cyan-300">/usr/sbin</code>,{' '}
            <code className="text-cyan-300">/var/www</code>) using Watchdog and SHA-256 digests.
            SentinelOS never alters monitored files and blocks recursive root (<code>/</code>) scans.
          </p>
        </div>

        <div className="glass-card rounded-2xl p-5 space-y-2 text-xs text-slate-300">
          <div className="flex items-center gap-2 text-sm font-semibold text-blue-300">
            <Network className="h-4 w-4" /> Privilege &amp; Permission Boundaries
          </div>
          <p className="leading-relaxed">
            Runs cleanly as a standard user with graceful handling for{' '}
            <code className="text-cyan-300">AccessDenied</code> on protected PIDs, sockets, or{' '}
            <code className="text-cyan-300">/etc/shadow</code>. Running with elevated Linux
            capabilities or root unlocks full PID socket attribution and protected directory hashing.
          </p>
        </div>
      </div>

      <div className="glass-card rounded-2xl p-5 flex items-start gap-3 text-xs text-slate-300">
        <Lock className="h-5 w-5 text-cyan-400 shrink-0 mt-0.5" />
        <div>
          <p className="font-semibold text-white">Security &amp; Safe Operations</p>
          <p className="mt-1 leading-relaxed">
            Passwords are salted and hashed using Werkzeug scrypt/pbkdf2; sessions use HttpOnly
            cookies; administrative process termination requires explicit administrator role and
            confirmation; and simulation tools use strictly harmless temporary scripts.
          </p>
        </div>
      </div>

      <div className="glass-card rounded-2xl p-5 flex items-center gap-3 text-xs text-emerald-300">
        <ShieldCheck className="h-5 w-5 shrink-0" />
        <span>SentinelOS is actively enforcing real-time monitoring on this host.</span>
      </div>
    </div>
  );
};
