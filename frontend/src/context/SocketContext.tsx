import React, { createContext, useContext, useEffect, useState } from 'react';
import { io, Socket } from 'socket.io-client';
import { SecurityAlert, SystemSnapshot } from '../types';
import { useAuth } from './AuthContext';

export interface TelemetryUpdatePayload {
  system: SystemSnapshot;
  network_snapshot: {
    send_rate_kbps?: number;
    recv_rate_kbps?: number;
    active_connections?: number;
    listening_ports?: number;
    suspicious_connections?: number;
  };
  top_risky_processes: Array<{
    pid: number;
    name: string;
    cpu_percent: number;
    memory_percent: number;
    risk_score: number;
    risk_level: string;
  }>;
  anomalies_count: number;
}

interface SocketContextValue {
  connected: boolean;
  latestTelemetry: TelemetryUpdatePayload | null;
  liveAlerts: SecurityAlert[];
  dismissToast: (id: number) => void;
}

const SocketContext = createContext<SocketContextValue | undefined>(undefined);

export const SocketProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { user } = useAuth();
  const [connected, setConnected] = useState(false);
  const [latestTelemetry, setLatestTelemetry] = useState<TelemetryUpdatePayload | null>(null);
  const [liveAlerts, setLiveAlerts] = useState<SecurityAlert[]>([]);

  useEffect(() => {
    if (!user) {
      setConnected(false);
      setLatestTelemetry(null);
      return;
    }

    const socket: Socket = io({
      withCredentials: true,
      transports: ['websocket', 'polling'],
    });

    socket.on('connect', () => setConnected(true));
    socket.on('disconnect', () => setConnected(false));

    socket.on('telemetry_update', (payload: TelemetryUpdatePayload) => {
      setLatestTelemetry(payload);
    });

    socket.on('security_alert', (alert: SecurityAlert) => {
      setLiveAlerts((prev) => [alert, ...prev.slice(0, 4)]);
    });

    return () => {
      socket.disconnect();
    };
  }, [user]);

  const dismissToast = (id: number) => {
    setLiveAlerts((prev) => prev.filter((a) => a.id !== id));
  };

  return (
    <SocketContext.Provider value={{ connected, latestTelemetry, liveAlerts, dismissToast }}>
      {children}
    </SocketContext.Provider>
  );
};

export function useSocket(): SocketContextValue {
  const ctx = useContext(SocketContext);
  if (!ctx) throw new Error('useSocket must be used inside SocketProvider');
  return ctx;
}
