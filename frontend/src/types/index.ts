export type UserRole = 'admin' | 'analyst';

export interface User {
  id: number;
  username: string;
  role: UserRole;
  full_name: string;
  created_at: string;
  last_login?: string | null;
}

export interface DiskPartition {
  device: string;
  mountpoint: string;
  fstype: string;
  total_gb: number;
  used_gb: number;
  free_gb: number;
  percent: number;
}

export interface SystemSnapshot {
  timestamp: string;
  hostname: string;
  os: string;
  os_release: string;
  architecture: string;
  python_version: string;
  cpu_percent: number;
  cpu_per_core: number[];
  cpu_count_logical: number;
  cpu_count_physical: number;
  cpu_freq_mhz: number | null;
  ram_percent: number;
  ram_used_mb: number;
  ram_available_mb: number;
  ram_total_mb: number;
  swap_percent: number;
  swap_used_mb: number;
  swap_total_mb: number;
  disk_percent: number;
  disk_used_gb: number;
  disk_total_gb: number;
  disk_read_kbps: number;
  disk_write_kbps: number;
  partitions: DiskPartition[];
  net_sent_kbps: number;
  net_recv_kbps: number;
  uptime_seconds: number;
  boot_time: string;
  active_processes: number;
  load_1m: number;
  load_5m: number;
  load_15m: number;
  logged_in_users: Array<{
    name: string;
    terminal: string;
    host: string;
    started: string;
  }>;
  linux_proc: {
    supported: boolean;
    platform: string;
    load_1m?: number;
    load_5m?: number;
    load_15m?: number;
    context_switches?: number;
    interrupts?: number;
    procs_running?: number;
    procs_blocked?: number;
    proc_meminfo_kb?: Record<string, number>;
    who_sessions?: string[];
  };
}

export interface ProcessRuleReason {
  rule: string;
  points: number;
  title: string;
  explanation: string;
}

export interface ProcessItem {
  pid: number;
  ppid: number;
  parent_name?: string;
  name: string;
  exe_path: string;
  username: string;
  cpu_percent: number;
  memory_percent: number;
  start_time: string;
  status: string;
  threads: number;
  cmdline: string;
  connections: Array<{
    local_addr: string;
    local_port: number;
    remote_addr: string;
    remote_port: number;
    status: string;
  }>;
  connections_count: number;
  risk_score: number;
  risk_level: 'Low Risk' | 'Medium Risk' | 'High Risk' | 'Critical Risk';
  reasons: ProcessRuleReason[];
}

export type AlertSeverity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Informational';
export type AlertStatus = 'Open' | 'Acknowledged' | 'Resolved';

export interface SecurityAlert {
  id: number;
  alert_uid: string;
  title: string;
  description: string;
  severity: AlertSeverity;
  source: string;
  timestamp: string;
  related_entity: string;
  recommended_steps: string;
  status: AlertStatus;
  acknowledged_by?: string | null;
  acknowledged_at?: string | null;
  resolved_by?: string | null;
  resolved_at?: string | null;
  metadata?: Record<string, unknown>;
}

export interface FimDirectory {
  id: number;
  path: string;
  recursive: number;
  enabled: number;
  added_by: string;
  created_at: string;
  last_scan_at?: string | null;
  file_count: number;
}

export interface FimEvent {
  id: number;
  timestamp: string;
  event_type: string;
  file_path: string;
  old_hash: string;
  new_hash: string;
  old_mode: string;
  new_mode: string;
  severity: AlertSeverity;
  details: string;
}

export interface NetworkConnection {
  timestamp: string;
  protocol: string;
  local_addr: string;
  local_port: number;
  remote_addr: string;
  remote_port: number;
  status: string;
  pid: number | null;
  process_name: string;
  is_suspicious: boolean | number;
  reason: string;
}

export interface NetworkInterface {
  name: string;
  is_up: boolean;
  speed_mbps: number;
  addresses: string[];
  bytes_sent_mb: number;
  bytes_recv_mb: number;
  packets_sent: number;
  packets_recv: number;
  errin: number;
  errout: number;
  dropin: number;
  dropout: number;
}

export interface ResourceAnomaly {
  id?: number;
  timestamp: string;
  metric_type: string;
  current_value: number;
  baseline_mean: number;
  baseline_stddev: number;
  threshold: number;
  z_score: number;
  pid?: number | null;
  process_name?: string;
  description: string;
  severity: AlertSeverity;
}

export interface SentinelSettings {
  monitoring_interval_sec: number;
  cpu_alert_threshold: number;
  ram_alert_threshold: number;
  process_cpu_threshold: number;
  process_ram_threshold: number;
  anomaly_z_threshold: number;
  fim_max_files_per_dir: number;
  fim_enabled: boolean;
  network_monitor_enabled: boolean;
  alert_min_severity: AlertSeverity;
  auto_report_enabled: boolean;
  auto_report_interval_hours: number;
  notifications_websocket: boolean;
  notifications_sound: boolean;
  process_rules: Record<string, boolean>;
  risk_thresholds: { medium: number; high: number; critical: number };
  allowlisted_processes: string[];
  suspicious_temp_dirs: string[];
}
