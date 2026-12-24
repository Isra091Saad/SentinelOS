import React, { useCallback, useEffect, useState } from 'react';
import { Download, FileBarChart2, FileSpreadsheet, FileText } from 'lucide-react';
import { api, formatTime, formatUptime } from '../services/api';
import { LoadingState } from '../components/EmptyState';

interface ReportPayload {
  report_uid: string;
  generated_at: string;
  generated_by: string;
  date_range: { start_date: string; end_date: string };
  system_info: {
    hostname: string;
    os: string;
    architecture: string;
    uptime_seconds: number;
    active_processes: number;
  };
  resource_summary: {
    cpu: { samples: number; avg: number; max: number; min: number };
    ram: { samples: number; avg: number; max: number; min: number };
  };
  process_summary: {
    total_flagged_events: number;
    risk_distribution: Record<string, number>;
  };
  resource_anomalies: unknown[];
  file_integrity_events: unknown[];
  network_summary: {
    samples: number;
    avg_send_kbps: number;
    avg_recv_kbps: number;
    max_active_connections: number;
  };
  alerts_summary: {
    total: number;
    severity_distribution: Record<string, number>;
  };
  recommendations: string[];
}

interface ReportHistoryRow {
  id: number;
  report_uid: string;
  title: string;
  format: string;
  generated_by: string;
  created_at: string;
}

export const ReportsPage: React.FC = () => {
  const [startDate, setStartDate] = useState('');
  const [endDate, setEndDate] = useState('');
  const [report, setReport] = useState<ReportPayload | null>(null);
  const [history, setHistory] = useState<ReportHistoryRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [exporting, setExporting] = useState('');

  const loadReport = useCallback(async () => {
    setLoading(true);
    try {
      const params = new URLSearchParams();
      if (startDate) params.set('start_date', new Date(startDate).toISOString());
      if (endDate) params.set('end_date', new Date(endDate).toISOString());
      const [prevRes, histRes] = await Promise.all([
        api.get<{ report: ReportPayload }>(`/reports/preview?${params.toString()}`),
        api.get<{ history: ReportHistoryRow[] }>('/reports/history'),
      ]);
      setReport(prevRes.report);
      setHistory(histRes.history);
    } finally {
      setLoading(false);
    }
  }, [startDate, endDate]);

  useEffect(() => {
    loadReport();
  }, [loadReport]);

  const handleExport = async (format: 'pdf' | 'csv' | 'json') => {
    setExporting(format);
    try {
      const params = new URLSearchParams({ format });
      if (startDate) params.set('start_date', new Date(startDate).toISOString());
      if (endDate) params.set('end_date', new Date(endDate).toISOString());
      await api.downloadFile(`/reports/export?${params.toString()}`, `sentinelos-report.${format}`);
      const histRes = await api.get<{ history: ReportHistoryRow[] }>('/reports/history');
      setHistory(histRes.history);
    } finally {
      setExporting('');
    }
  };

  if (loading || !report) return <LoadingState label="Compiling security audit report..." />;

  return (
    <div className="space-y-6">
      {/* Date Filter & Export Controls */}
      <div className="glass-card rounded-2xl p-5 flex flex-col lg:flex-row lg:items-end justify-between gap-4">
        <div className="flex flex-wrap items-end gap-3">
          <div>
            <label className="block text-xs font-medium text-slate-400 mb-1">Start Date</label>
            <input
              type="datetime-local"
              value={startDate}
              onChange={(e) => setStartDate(e.target.value)}
              className="rounded-xl border border-slate-700/80 bg-[#050915] px-3 py-2 text-xs text-white"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-400 mb-1">End Date</label>
            <input
              type="datetime-local"
              value={endDate}
              onChange={(e) => setEndDate(e.target.value)}
              className="rounded-xl border border-slate-700/80 bg-[#050915] px-3 py-2 text-xs text-white"
            />
          </div>
          <button
            onClick={loadReport}
            className="rounded-xl border border-cyan-500/35 bg-cyan-500/15 px-4 py-2 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25"
          >
            Apply Filter
          </button>
        </div>

        <div className="flex flex-wrap gap-2.5">
          <button
            disabled={Boolean(exporting)}
            onClick={() => handleExport('pdf')}
            className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 px-4 py-2 text-xs font-semibold text-white hover:opacity-95 disabled:opacity-50"
          >
            <FileText className="h-4 w-4" />
            {exporting === 'pdf' ? 'Generating PDF...' : 'Export PDF'}
          </button>
          <button
            disabled={Boolean(exporting)}
            onClick={() => handleExport('csv')}
            className="inline-flex items-center gap-2 rounded-xl border border-emerald-500/35 bg-emerald-500/15 px-4 py-2 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/25 disabled:opacity-50"
          >
            <FileSpreadsheet className="h-4 w-4" />
            Export CSV
          </button>
          <button
            disabled={Boolean(exporting)}
            onClick={() => handleExport('json')}
            className="inline-flex items-center gap-2 rounded-xl border border-purple-500/35 bg-purple-500/15 px-4 py-2 text-xs font-semibold text-purple-200 hover:bg-purple-500/25 disabled:opacity-50"
          >
            <Download className="h-4 w-4" />
            Export JSON
          </button>
        </div>
      </div>

      {/* Live Report Preview */}
      <div className="glass-card rounded-2xl p-6 space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-4 border-b border-slate-800">
          <div>
            <p className="text-xs font-mono text-cyan-400">{report.report_uid}</p>
            <h2 className="text-lg font-bold text-white flex items-center gap-2">
              <FileBarChart2 className="h-5 w-5 text-cyan-400" />
              SentinelOS Security &amp; Telemetry Audit Preview
            </h2>
          </div>
          <p className="text-xs text-slate-400">
            Generated by <span className="text-white">{report.generated_by}</span> •{' '}
            {formatTime(report.generated_at)}
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-1">
            <p className="font-semibold text-cyan-300 uppercase tracking-wider">Host Profile</p>
            <p className="text-white font-mono">{report.system_info.hostname}</p>
            <p className="text-slate-400">
              {report.system_info.os} ({report.system_info.architecture})
            </p>
            <p className="text-slate-400">Uptime: {formatUptime(report.system_info.uptime_seconds)}</p>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-1">
            <p className="font-semibold text-blue-300 uppercase tracking-wider">Resource Averages</p>
            <p className="text-white font-mono">
              CPU Avg: {report.resource_summary.cpu.avg}% (Max {report.resource_summary.cpu.max}%)
            </p>
            <p className="text-white font-mono">
              RAM Avg: {report.resource_summary.ram.avg}% (Max {report.resource_summary.ram.max}%)
            </p>
            <p className="text-slate-400">
              Net Avg: ↑ {report.network_summary.avg_send_kbps} / ↓{' '}
              {report.network_summary.avg_recv_kbps} KB/s
            </p>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-1">
            <p className="font-semibold text-purple-300 uppercase tracking-wider">Security Counts</p>
            <p className="text-white font-mono">Total Alerts: {report.alerts_summary.total}</p>
            <p className="text-slate-300 font-mono">
              Flagged Process Events: {report.process_summary.total_flagged_events}
            </p>
            <p className="text-slate-300 font-mono">
              FIM Events: {report.file_integrity_events.length} • Anomalies:{' '}
              {report.resource_anomalies.length}
            </p>
          </div>
        </div>

        <div>
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
            Recommendations
          </h3>
          <ul className="space-y-1.5 text-sm text-slate-200 list-disc pl-5">
            {report.recommendations.map((rec, i) => (
              <li key={i}>{rec}</li>
            ))}
          </ul>
        </div>
      </div>

      {/* Export History */}
      <div className="glass-card rounded-2xl p-5">
        <h3 className="text-sm font-semibold text-white mb-3">Export Audit Log</h3>
        {history.length === 0 ? (
          <p className="text-xs text-slate-500">No reports exported yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="pb-2 font-medium">Report ID</th>
                  <th className="pb-2 font-medium">Format</th>
                  <th className="pb-2 font-medium">Generated By</th>
                  <th className="pb-2 font-medium">Created</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {history.map((h) => (
                  <tr key={h.id}>
                    <td className="py-2 font-mono text-cyan-300">{h.report_uid}</td>
                    <td className="py-2 font-mono text-white">{h.format}</td>
                    <td className="py-2 text-slate-300">{h.generated_by}</td>
                    <td className="py-2 text-slate-400">{formatTime(h.created_at)}</td>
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
