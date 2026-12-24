import React from 'react';
import { NavLink } from 'react-router-dom';
import {
  Activity,
  Bell,
  Cpu,
  FileBarChart2,
  FileCheck2,
  Info,
  LayoutDashboard,
  Network,
  Radar,
  Settings,
  Terminal,
  X,
} from 'lucide-react';
import { Logo } from './Logo';

export const NAV_ITEMS = [
  { to: '/', label: 'Dashboard', icon: LayoutDashboard },
  { to: '/system', label: 'System Monitoring', icon: Cpu },
  { to: '/processes', label: 'Process Monitor', icon: Terminal },
  { to: '/threats', label: 'Threat Detection', icon: Radar },
  { to: '/analytics', label: 'Resource Analytics', icon: Activity },
  { to: '/integrity', label: 'File Integrity', icon: FileCheck2 },
  { to: '/network', label: 'Network Monitor', icon: Network },
  { to: '/alerts', label: 'Security Alerts', icon: Bell },
  { to: '/reports', label: 'Reports', icon: FileBarChart2 },
  { to: '/settings', label: 'Settings', icon: Settings },
  { to: '/about', label: 'About SentinelOS', icon: Info },
];

interface SidebarProps {
  openMobile: boolean;
  onCloseMobile: () => void;
  openAlertsCount?: number;
}

export const Sidebar: React.FC<SidebarProps> = ({
  openMobile,
  onCloseMobile,
  openAlertsCount = 0,
}) => {
  const navContent = (
    <div className="flex h-full flex-col bg-[#060b18]/95 backdrop-blur-xl border-r border-cyan-500/15">
      <div className="flex items-center justify-between px-5 py-5 border-b border-slate-800/80">
        <Logo />
        <button
          onClick={onCloseMobile}
          className="lg:hidden rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
        >
          <X className="h-5 w-5" />
        </button>
      </div>

      <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-1">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const isAlerts = item.to === '/alerts';
          return (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.to === '/'}
              onClick={onCloseMobile}
              className={({ isActive }) =>
                `group flex items-center justify-between rounded-xl px-3.5 py-2.5 text-sm font-medium transition-all ${
                  isActive
                    ? 'bg-gradient-to-r from-cyan-500/20 via-blue-500/15 to-purple-500/10 text-cyan-300 border border-cyan-400/30 shadow-glow'
                    : 'text-slate-400 hover:bg-slate-800/50 hover:text-slate-100 border border-transparent'
                }`
              }
            >
              <span className="flex items-center gap-3">
                <Icon className="h-4 w-4 shrink-0" />
                <span>{item.label}</span>
              </span>
              {isAlerts && openAlertsCount > 0 && (
                <span className="rounded-full bg-red-500/20 border border-red-500/40 px-2 py-0.5 text-[11px] font-bold text-red-300">
                  {openAlertsCount}
                </span>
              )}
            </NavLink>
          );
        })}
      </nav>

      <div className="p-4 border-t border-slate-800/80">
        <div className="rounded-xl bg-slate-900/70 border border-slate-800 px-3.5 py-3 text-xs">
          <div className="flex items-center justify-between text-slate-300 font-medium">
            <span>Engine Telemetry</span>
            <span className="inline-flex items-center gap-1.5 text-emerald-400">
              <span className="h-2 w-2 rounded-full bg-emerald-400 animate-pulse" />
              Active
            </span>
          </div>
          <p className="mt-1 text-[11px] text-slate-500">
            psutil • Watchdog • SQLite SIEM
          </p>
        </div>
      </div>
    </div>
  );

  return (
    <>
      <aside className="hidden lg:block w-64 shrink-0 h-screen sticky top-0">{navContent}</aside>
      {openMobile && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="w-68 max-w-[82vw] h-full">{navContent}</div>
          <div className="flex-1 bg-black/60 backdrop-blur-sm" onClick={onCloseMobile} />
        </div>
      )}
    </>
  );
};
