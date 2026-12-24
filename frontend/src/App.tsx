import React, { useEffect, useState } from 'react';
import { BrowserRouter, Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { AnimatePresence, motion } from 'framer-motion';
import { BellRing, X } from 'lucide-react';
import { AuthProvider, useAuth } from './context/AuthContext';
import { SocketProvider, useSocket } from './context/SocketContext';
import { api } from './services/api';
import { Sidebar } from './components/Sidebar';
import { TopBar } from './components/TopBar';
import { SeverityBadge } from './components/SeverityBadge';
import { LoadingState } from './components/EmptyState';

import { LoginPage } from './pages/LoginPage';
import { DashboardPage } from './pages/DashboardPage';
import { SystemMonitoringPage } from './pages/SystemMonitoringPage';
import { ProcessMonitorPage } from './pages/ProcessMonitorPage';
import { ThreatDetectionPage } from './pages/ThreatDetectionPage';
import { ResourceAnalyticsPage } from './pages/ResourceAnalyticsPage';
import { FileIntegrityPage } from './pages/FileIntegrityPage';
import { NetworkMonitorPage } from './pages/NetworkMonitorPage';
import { SecurityAlertsPage } from './pages/SecurityAlertsPage';
import { ReportsPage } from './pages/ReportsPage';
import { SettingsPage } from './pages/SettingsPage';
import { AboutPage } from './pages/AboutPage';

const ROUTE_TITLES: Record<string, string> = {
  '/': 'Security Operations Dashboard',
  '/system': 'System Monitoring',
  '/processes': 'Process Monitor',
  '/threats': 'Threat Detection Engine',
  '/analytics': 'Resource Analytics & Anomalies',
  '/integrity': 'File Integrity Monitoring (FIM)',
  '/network': 'Network Monitor',
  '/alerts': 'Security Alerts',
  '/reports': 'Security Reports & Exports',
  '/settings': 'Platform Settings',
  '/about': 'About SentinelOS',
};

const ProtectedShell: React.FC = () => {
  const location = useLocation();
  const { liveAlerts, dismissToast } = useSocket();
  const [mobileMenu, setMobileMenu] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [openAlertsCount, setOpenAlertsCount] = useState(0);

  const pageTitle = ROUTE_TITLES[location.pathname] || 'SentinelOS';

  const fetchAlertBadge = () => {
    api
      .get<{ counts: { open: number } }>('/alerts?limit=1')
      .then((res) => setOpenAlertsCount(res.counts.open))
      .catch(() => {});
  };

  useEffect(() => {
    fetchAlertBadge();
  }, [liveAlerts.length, location.pathname]);

  const handleManualScan = async () => {
    setRefreshing(true);
    try {
      await api.post('/system/refresh');
      fetchAlertBadge();
    } finally {
      setRefreshing(false);
    }
  };

  return (
    <div className="min-h-screen cyber-grid-bg flex text-slate-100">
      <Sidebar
        openMobile={mobileMenu}
        onCloseMobile={() => setMobileMenu(false)}
        openAlertsCount={openAlertsCount}
      />

      <div className="flex-1 min-w-0 flex flex-col">
        <TopBar
          title={pageTitle}
          onOpenMobileMenu={() => setMobileMenu(true)}
          onManualRefresh={handleManualScan}
          refreshing={refreshing}
          openAlertsCount={openAlertsCount}
        />

        <main className="flex-1 p-4 sm:p-6 max-w-[1600px] w-full mx-auto">
          <Routes>
            <Route path="/" element={<DashboardPage />} />
            <Route path="/system" element={<SystemMonitoringPage />} />
            <Route path="/processes" element={<ProcessMonitorPage />} />
            <Route path="/threats" element={<ThreatDetectionPage />} />
            <Route path="/analytics" element={<ResourceAnalyticsPage />} />
            <Route path="/integrity" element={<FileIntegrityPage />} />
            <Route path="/network" element={<NetworkMonitorPage />} />
            <Route path="/alerts" element={<SecurityAlertsPage />} />
            <Route path="/reports" element={<ReportsPage />} />
            <Route path="/settings" element={<SettingsPage />} />
            <Route path="/about" element={<AboutPage />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </main>
      </div>

      {/* Live WebSocket Security Alert Toasts */}
      <div className="fixed bottom-4 right-4 z-50 flex flex-col gap-2.5 max-w-sm w-full pointer-events-none px-4 sm:px-0">
        <AnimatePresence>
          {liveAlerts.slice(0, 3).map((alert) => (
            <motion.div
              key={alert.id}
              initial={{ opacity: 0, x: 40 }}
              animate={{ opacity: 1, x: 0 }}
              exit={{ opacity: 0, x: 40 }}
              className="pointer-events-auto glass-card rounded-2xl p-4 border border-cyan-400/35 shadow-glow"
            >
              <div className="flex items-start justify-between gap-2">
                <div className="flex items-center gap-2">
                  <BellRing className="h-4 w-4 text-cyan-400 shrink-0" />
                  <SeverityBadge value={alert.severity} />
                </div>
                <button
                  onClick={() => dismissToast(alert.id)}
                  className="rounded-lg p-0.5 text-slate-400 hover:text-white"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
              <p className="mt-2 text-xs font-semibold text-white">{alert.title}</p>
              <p className="mt-1 text-[11px] text-slate-400 line-clamp-2">{alert.description}</p>
            </motion.div>
          ))}
        </AnimatePresence>
      </div>
    </div>
  );
};

const RootRouter: React.FC = () => {
  const { user, loading } = useAuth();

  if (loading) {
    return (
      <div className="min-h-screen cyber-grid-bg flex items-center justify-center p-6">
        <div className="w-full max-w-sm">
          <LoadingState label="Verifying SentinelOS session..." />
        </div>
      </div>
    );
  }

  if (!user) {
    return <LoginPage />;
  }

  return (
    <SocketProvider>
      <ProtectedShell />
    </SocketProvider>
  );
};

export default function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <RootRouter />
      </AuthProvider>
    </BrowserRouter>
  );
}
