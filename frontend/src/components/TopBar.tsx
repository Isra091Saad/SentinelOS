import React from 'react';
import { Bell, LogOut, Menu, RefreshCw, Shield, Wifi, WifiOff } from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { useSocket } from '../context/SocketContext';

interface TopBarProps {
  title: string;
  onOpenMobileMenu: () => void;
  onManualRefresh?: () => void;
  refreshing?: boolean;
  openAlertsCount?: number;
}

export const TopBar: React.FC<TopBarProps> = ({
  title,
  onOpenMobileMenu,
  onManualRefresh,
  refreshing = false,
  openAlertsCount = 0,
}) => {
  const { user, logout } = useAuth();
  const { connected, latestTelemetry } = useSocket();
  const navigate = useNavigate();

  const hostname = latestTelemetry?.system?.hostname || 'localhost';
  const osLabel = latestTelemetry?.system
    ? `${latestTelemetry.system.os} ${latestTelemetry.system.os_release}`
    : 'Telemetry Sensor';

  return (
    <header className="sticky top-0 z-30 border-b border-cyan-500/15 bg-[#050a17]/85 backdrop-blur-xl px-4 sm:px-6 py-3.5">
      <div className="flex items-center justify-between gap-4">
        <div className="flex items-center gap-3 min-w-0">
          <button
            onClick={onOpenMobileMenu}
            className="lg:hidden rounded-xl border border-slate-700/80 bg-slate-900/70 p-2 text-slate-300 hover:text-white"
            aria-label="Open navigation"
          >
            <Menu className="h-5 w-5" />
          </button>
          <div className="min-w-0">
            <h1 className="text-lg sm:text-xl font-bold tracking-tight text-white truncate">
              {title}
            </h1>
            <p className="text-xs text-slate-400 truncate font-mono">
              Node: {hostname} ({osLabel})
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2.5 sm:gap-3">
          {/* WebSocket Live Indicator */}
          <div
            className={`hidden sm:inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium ${
              connected
                ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-300'
                : 'border-amber-500/35 bg-amber-500/10 text-amber-300'
            }`}
          >
            {connected ? <Wifi className="h-3.5 w-3.5" /> : <WifiOff className="h-3.5 w-3.5" />}
            <span>{connected ? 'Live Stream' : 'Reconnecting'}</span>
          </div>

          {onManualRefresh && (
            <button
              onClick={onManualRefresh}
              disabled={refreshing}
              title="Run immediate monitoring cycle"
              className="inline-flex items-center gap-1.5 rounded-xl border border-cyan-500/25 bg-cyan-500/10 px-3 py-1.5 text-xs font-medium text-cyan-300 hover:bg-cyan-500/20 transition disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? 'animate-spin' : ''}`} />
              <span className="hidden md:inline">Scan Now</span>
            </button>
          )}

          <button
            onClick={() => navigate('/alerts')}
            className="relative rounded-xl border border-slate-700/80 bg-slate-900/70 p-2 text-slate-300 hover:border-cyan-400/40 hover:text-white transition"
            title="Security Alerts"
          >
            <Bell className="h-4 w-4" />
            {openAlertsCount > 0 && (
              <span className="absolute -right-1 -top-1 flex h-4 min-w-[16px] items-center justify-center rounded-full bg-red-500 px-1 text-[10px] font-bold text-white">
                {openAlertsCount > 99 ? '99+' : openAlertsCount}
              </span>
            )}
          </button>

          {user && (
            <div className="flex items-center gap-2.5 pl-2 border-l border-slate-800">
              <div className="hidden md:flex flex-col items-end leading-tight">
                <span className="text-xs font-semibold text-white">{user.username}</span>
                <span className="inline-flex items-center gap-1 text-[10px] uppercase tracking-wider text-cyan-400">
                  <Shield className="h-2.5 w-2.5" />
                  {user.role}
                </span>
              </div>
              <button
                onClick={logout}
                title="Sign out"
                className="rounded-xl border border-slate-700/80 bg-slate-900/70 p-2 text-slate-300 hover:border-red-500/40 hover:text-red-300 transition"
              >
                <LogOut className="h-4 w-4" />
              </button>
            </div>
          )}
        </div>
      </div>
    </header>
  );
};
