export type ServiceStatus = 'online' | 'degraded' | 'offline' | 'mock' | 'unconfigured' | 'pending';
export type ServiceMode = 'real' | 'mock';

export interface APIResponse<T> {
  success: boolean;
  data: T;
  error: string | null;
}

export interface ConnectivityDiagnostic {
  code: string;
  title: string;
  message: string;
  suggestions: string[];
  technical_detail: string;
}

export interface ConnectivityResult {
  service: string;
  label: string;
  category: string;
  description: string;
  status: ServiceStatus;
  mode: ServiceMode;
  checked_at: string | null;
  latency_ms: number | null;
  message: string;
  sample: unknown;
  diagnostic: ConnectivityDiagnostic | null;
}

export interface ConnectivityHistoryEntry {
  service: string;
  label: string;
  status: ServiceStatus;
  mode: ServiceMode;
  checked_at: string;
  latency_ms: number | null;
  message: string;
}

export interface ConnectivitySummary {
  online: number;
  degraded: number;
  offline: number;
  mock: number;
  unconfigured: number;
  pending: number;
  total: number;
}

export interface ConnectivitySnapshot {
  services: ConnectivityResult[];
  summary: ConnectivitySummary;
  history: ConnectivityHistoryEntry[];
  updated_at: string | null;
}

export interface ConnectivitySample {
  service: string;
  checked_at: string;
  status: ServiceStatus;
  sample: unknown;
}

export type GeoIPDownloadState = 'idle' | 'running' | 'completed' | 'failed' | 'disabled';

export interface GeoIPDownloadStatus {
  status: GeoIPDownloadState;
  phase: string;
  message: string;
  reason: string | null;
  current_database: string | null;
  progress_percent: number | null;
  bytes_downloaded: number;
  total_bytes: number | null;
  completed_databases: string[];
  started_at: string | null;
  finished_at: string | null;
}

export interface TrafficData {
  interface: string;
  rx_bytes_per_sec: number;
  tx_bytes_per_sec: number;
  rx_packets_per_sec: number;
  tx_packets_per_sec: number;
  timestamp: string;
}

interface TrafficWSMessage {
  type: 'traffic';
  data: { traffic: TrafficData[]; active_connections: number; timestamp: string };
}

interface ConnectivitySnapshotWSMessage {
  type: 'connectivity_snapshot';
  data: ConnectivitySnapshot;
}

interface ConnectivityUpdateWSMessage {
  type: 'connectivity_update';
  data: ConnectivityResult;
}

interface GeoIPDownloadWSMessage {
  type: 'geoip_download';
  data: GeoIPDownloadStatus;
}

interface ErrorWSMessage {
  type: 'error';
  data: { message: string };
}

export type WSMessage =
  | TrafficWSMessage
  | ConnectivitySnapshotWSMessage
  | ConnectivityUpdateWSMessage
  | GeoIPDownloadWSMessage
  | ErrorWSMessage;
