import React from 'react';

interface LogoProps {
  compact?: boolean;
}

export const Logo: React.FC<LogoProps> = ({ compact = false }) => {
  return (
    <div className="flex items-center gap-3 select-none">
      <div className="relative flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-cyan-500/20 via-blue-600/20 to-purple-600/25 border border-cyan-400/35 shadow-glow">
        <svg
          viewBox="0 0 40 40"
          fill="none"
          className="h-7 w-7"
          xmlns="http://www.w3.org/2000/svg"
          aria-label="SentinelOS Shield Logo"
        >
          <defs>
            <linearGradient id="shieldGrad" x1="6" y1="4" x2="34" y2="36" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor="#00f0ff" />
              <stop offset="55%" stopColor="#3b82f6" />
              <stop offset="100%" stopColor="#8b5cf6" />
            </linearGradient>
          </defs>
          <path
            d="M20 3.5L7 8.8V18.8C7 27.1 12.5 34.4 20 36.8C27.5 34.4 33 27.1 33 18.8V8.8L20 3.5Z"
            stroke="url(#shieldGrad)"
            strokeWidth="2.2"
            fill="rgba(0,240,255,0.08)"
          />
          <path
            d="M20 9.5L12 13V19C12 24.1 15.4 28.6 20 30.2C24.6 28.6 28 24.1 28 19V13L20 9.5Z"
            stroke="#00f0ff"
            strokeOpacity="0.45"
            strokeWidth="1.2"
          />
          <circle cx="20" cy="19.5" r="3.2" fill="#00f0ff" />
          <path d="M20 13.5V16.3M20 22.7V25.5M14 19.5H16.8M23.2 19.5H26" stroke="#00f0ff" strokeWidth="1.5" strokeLinecap="round" />
        </svg>
        <span className="absolute -right-0.5 -top-0.5 h-2.5 w-2.5 rounded-full bg-cyan-400 ring-2 ring-[#070c1a] animate-pulse" />
      </div>
      {!compact && (
        <div className="flex flex-col leading-tight">
          <span className="text-base font-bold tracking-wide text-white">
            Sentinel<span className="text-cyan-400">OS</span>
          </span>
          <span className="text-[10px] font-medium uppercase tracking-[0.18em] text-slate-400">
            SOC Defense Engine
          </span>
        </div>
      )}
    </div>
  );
};
