import { useState } from 'react';
import {
  Activity,
  Bell,
  Bot,
  Box,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  CircleDashed,
  Clock3,
  Database,
  Eye,
  Globe2,
  HardDrive,
  Network,
  Pause,
  Play,
  RefreshCw,
  Router,
  Server,
  ShieldAlert,
  TriangleAlert,
  WifiOff,
  type LucideIcon,
} from 'lucide-react';
import { useConnectivity } from '../hooks/useConnectivity';
import type { ConnectivityResult, ConnectivitySample, GeoIPDownloadStatus, ServiceStatus } from '../types';
import { ErrorDiagnosticPanel } from './ErrorDiagnosticPanel';
import { AdvancedTestsPanel } from './AdvancedTestsPanel';
import Layout from './Layout';

const icons: Record<string, LucideIcon> = {
  mikrotik: Router,
  wazuh: ShieldAlert,
  crowdsec: Network,
  glpi: Database,
  suricata: Activity,
  telegram: Bell,
  geoip: Globe2,
};

const statusMeta: Record<ServiceStatus, { label: string; className: string; icon: LucideIcon }> = {
  online: { label: 'Conectado', className: 'border-emerald-500/20 bg-emerald-500/10 text-emerald-400', icon: CheckCircle2 },
  degraded: { label: 'Degradado', className: 'border-amber-500/20 bg-amber-500/10 text-amber-400', icon: TriangleAlert },
  offline: { label: 'Sin conexión', className: 'border-red-500/20 bg-red-500/10 text-red-400', icon: WifiOff },
  mock: { label: 'Simulado', className: 'border-blue-500/20 bg-blue-500/10 text-blue-400', icon: Bot },
  unconfigured: { label: 'Sin configurar', className: 'border-orange-500/20 bg-orange-500/10 text-orange-400', icon: Box },
  pending: { label: 'Pendiente', className: 'border-surface-600 bg-surface-800 text-surface-400', icon: CircleDashed },
};

function formatDate(value: string | null) {
  if (!value) return 'Sin chequeos';
  return new Intl.DateTimeFormat('es-AR', { dateStyle: 'short', timeStyle: 'medium' }).format(new Date(value));
}

function formatBytes(value: number) {
  if (!value) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB'];
  const unit = Math.min(Math.floor(Math.log(value) / Math.log(1024)), units.length - 1);
  return `${(value / 1024 ** unit).toFixed(unit === 0 ? 0 : 1)} ${units[unit]}`;
}

function downloadFromSample(sample: unknown): GeoIPDownloadStatus | null {
  if (!sample || typeof sample !== 'object' || !('download' in sample)) return null;
  const download = (sample as { download?: unknown }).download;
  if (!download || typeof download !== 'object' || !('status' in download)) return null;
  return download as GeoIPDownloadStatus;
}

function GeoIPDownloadPanel({
  download,
  serviceStatus,
}: {
  download: GeoIPDownloadStatus | null;
  serviceStatus: ServiceStatus;
}) {
  const effective = download ?? {
    status: 'idle' as const,
    phase: 'idle',
    message: serviceStatus === 'online'
      ? 'Las bases locales están cargadas; no fue necesario descargarlas.'
      : 'Al verificar GeoIP se comprobarán las bases y, si faltan, se iniciará la descarga automática.',
    reason: null,
    current_database: null,
    progress_percent: null,
    bytes_downloaded: 0,
    total_bytes: null,
    completed_databases: [],
    started_at: null,
    finished_at: null,
  };
  const isRunning = effective.status === 'running';
  const isSuccess = effective.status === 'completed' || (effective.status === 'idle' && serviceStatus === 'online');
  const isFailed = effective.status === 'failed';
  const color = isRunning
    ? 'border-blue-500/25 bg-blue-500/10 text-blue-200'
    : isSuccess
      ? 'border-emerald-500/25 bg-emerald-500/10 text-emerald-200'
      : isFailed
        ? 'border-red-500/25 bg-red-500/10 text-red-200'
        : 'border-surface-700 bg-surface-900/50 text-surface-300';
  const phaseLabels: Record<string, string> = {
    idle: 'En espera',
    mock: 'Desactivada por modo mock',
    configuration: 'Configuración incompleta',
    starting: 'Preparando descarga',
    connecting: 'Conectando con MaxMind',
    downloading: 'Descargando archivo',
    extracting: 'Extrayendo archivo',
    installing: 'Validando e instalando',
    completed: 'Instalación completada',
    failed: 'Instalación fallida',
  };

  return (
    <div className={`mt-4 rounded-xl border p-3 ${color}`}>
      <div className="flex items-start gap-2.5">
        {isRunning
          ? <RefreshCw className="mt-0.5 h-4 w-4 shrink-0 animate-spin" />
          : isSuccess
            ? <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
            : <TriangleAlert className="mt-0.5 h-4 w-4 shrink-0" />}
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="text-xs font-semibold uppercase tracking-wide">Base GeoLite2</p>
            <span className="text-[11px] opacity-75">{phaseLabels[effective.phase] ?? effective.phase}</span>
          </div>
          <p className="mt-1 text-sm leading-relaxed">{effective.message}</p>
          {effective.current_database && (
            <p className="mt-1 text-xs opacity-80">Archivo actual: <span className="font-mono">{effective.current_database}</span></p>
          )}
          {isRunning && effective.progress_percent != null && (
            <div className="mt-2">
              <div className="mb-1 flex justify-between text-[11px] opacity-80">
                <span>{formatBytes(effective.bytes_downloaded)}{effective.total_bytes ? ` de ${formatBytes(effective.total_bytes)}` : ''}</span>
                <span>{effective.progress_percent.toFixed(1)}%</span>
              </div>
              <div className="h-1.5 overflow-hidden rounded-full bg-black/25">
                <div className="h-full rounded-full bg-blue-400 transition-all" style={{ width: `${Math.min(100, effective.progress_percent)}%` }} />
              </div>
            </div>
          )}
          {isRunning && effective.progress_percent == null && effective.bytes_downloaded > 0 && (
            <p className="mt-2 text-xs opacity-80">Descargados: {formatBytes(effective.bytes_downloaded)}</p>
          )}
          {effective.completed_databases.length > 0 && (
            <p className="mt-2 text-xs opacity-80">Completadas: {effective.completed_databases.join(', ')}</p>
          )}
          {effective.reason && (
            <div className="mt-2 rounded-lg bg-black/20 p-2 text-xs leading-relaxed">
              <span className="font-semibold">Motivo:</span> {effective.reason}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

function ServiceCard({
  service,
  checking,
  sample,
  onCheck,
  onToggleSample,
}: {
  service: ConnectivityResult;
  checking: boolean;
  sample?: ConnectivitySample;
  onCheck: () => void;
  onToggleSample: () => void;
}) {
  const Icon = icons[service.service] ?? Server;
  const meta = statusMeta[service.status];
  const StatusIcon = meta.icon;
  const effectiveGeoIPDownload = service.service === 'geoip'
    ? downloadFromSample(service.sample)
    : null;

  return (
    <article id={service.service} className="glass-card scroll-mt-24 p-5">
      <div className="flex items-start justify-between gap-4">
        <div className="flex min-w-0 items-start gap-3">
          <div className="rounded-xl bg-brand-500/10 p-2.5"><Icon className="h-6 w-6 text-brand-400" /></div>
          <div className="min-w-0">
            <p className="text-xs font-medium uppercase tracking-wider text-surface-500">{service.category}</p>
            <h2 className="mt-0.5 truncate text-lg font-semibold">{service.label}</h2>
          </div>
        </div>
        <span className={`inline-flex shrink-0 items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-semibold ${meta.className}`}>
          <StatusIcon className={`h-3.5 w-3.5 ${checking ? 'animate-spin' : ''}`} /> {checking ? 'Verificando' : meta.label}
        </span>
      </div>

      <p className="mt-4 min-h-10 text-sm leading-relaxed text-surface-400">{service.description}</p>
      <div className="mt-4 grid grid-cols-2 gap-3 rounded-xl border border-surface-800 bg-surface-900/40 p-3 text-sm">
        <div><p className="text-xs text-surface-500">Latencia</p><p className="mt-1 font-mono text-surface-200">{service.latency_ms == null ? '—' : `${service.latency_ms} ms`}</p></div>
        <div><p className="text-xs text-surface-500">Modo</p><p className="mt-1 font-medium capitalize text-surface-200">{service.mode}</p></div>
        <div className="col-span-2"><p className="text-xs text-surface-500">Último chequeo</p><p className="mt-1 text-surface-300">{formatDate(service.checked_at)}</p></div>
      </div>

      {service.service === 'geoip' && (
        <GeoIPDownloadPanel download={effectiveGeoIPDownload} serviceStatus={service.status} />
      )}

      {service.diagnostic && <ErrorDiagnosticPanel diagnostic={service.diagnostic} />}

      <AdvancedTestsPanel service={service.service} />

      <div className="mt-5 flex flex-wrap gap-2">
        <button type="button" className="btn btn-primary" onClick={onCheck} disabled={checking}>
          <RefreshCw className={`h-4 w-4 ${checking ? 'animate-spin' : ''}`} /> Probar conexión
        </button>
        <button type="button" className="btn btn-ghost" onClick={onToggleSample} disabled={service.status === 'pending'}>
          <Eye className="h-4 w-4" /> Muestra {sample ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
        </button>
      </div>

      {sample && (
        <pre className="mt-4 max-h-72 overflow-auto rounded-xl border border-surface-800 bg-black/30 p-4 text-xs leading-relaxed text-emerald-300">
          {JSON.stringify(sample.sample, null, 2)}
        </pre>
      )}
    </article>
  );
}

export default function ConnectivityPage() {
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [samples, setSamples] = useState<Record<string, ConnectivitySample | undefined>>({});
  const connectivity = useConnectivity(autoRefresh);
  const snapshot = connectivity.snapshot;

  async function toggleSample(service: string) {
    if (samples[service]) {
      setSamples((current) => ({ ...current, [service]: undefined }));
      return;
    }
    const result = await connectivity.getSample(service);
    setSamples((current) => ({ ...current, [service]: result }));
  }

  return (
    <Layout snapshot={snapshot} webSocketConnected={connectivity.isWebSocketConnected}>
      <section className="mb-8 flex flex-col justify-between gap-5 xl:flex-row xl:items-end">
        <div>
          <div className="mb-2 flex items-center gap-2 text-sm font-medium text-brand-400"><HardDrive className="h-4 w-4" /> Estado del ecosistema</div>
          <h2 className="text-3xl font-bold tracking-tight sm:text-4xl">Todas tus herramientas, una sola señal</h2>
          <p className="mt-3 max-w-3xl text-surface-400">Verificá disponibilidad, credenciales, latencia y datos básicos de cada integración sin entrar a siete consolas distintas.</p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button type="button" className="btn btn-ghost" onClick={() => setAutoRefresh((value) => !value)}>
            {autoRefresh ? <Pause className="h-4 w-4" /> : <Play className="h-4 w-4" />}
            Auto 30 s: {autoRefresh ? 'activo' : 'pausado'}
          </button>
          <button type="button" className="btn btn-primary" onClick={() => connectivity.checkAll()} disabled={connectivity.isCheckingAll}>
            <RefreshCw className={`h-4 w-4 ${connectivity.isCheckingAll ? 'animate-spin' : ''}`} /> Verificar todo
          </button>
        </div>
      </section>

      {connectivity.error && (
        <div className="mb-6 rounded-xl border border-red-500/20 bg-red-500/10 p-4 text-sm text-red-300">
          No se pudo contactar al backend: {connectivity.error.message}
        </div>
      )}

      <section className="mb-8 grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        {([
          ['Conectados', snapshot?.summary.online ?? 0, CheckCircle2, 'text-emerald-400'],
          ['Simulados', snapshot?.summary.mock ?? 0, Bot, 'text-blue-400'],
          ['Degradados', snapshot?.summary.degraded ?? 0, TriangleAlert, 'text-amber-400'],
          ['Sin conexión', snapshot?.summary.offline ?? 0, WifiOff, 'text-red-400'],
          ['Sin configurar', snapshot?.summary.unconfigured ?? 0, Box, 'text-orange-400'],
          ['Total', snapshot?.summary.total ?? 7, Server, 'text-brand-400'],
        ] as const).map(([label, value, Icon, color]) => (
          <div key={label} className="stat-card p-4">
            <div className="flex items-center justify-between"><span className="text-xs text-surface-400">{label}</span><Icon className={`h-4 w-4 ${color}`} /></div>
            <p className="mt-3 text-2xl font-bold">{value}</p>
          </div>
        ))}
      </section>

      {connectivity.isInitialLoading ? (
        <div className="glass-card flex min-h-72 items-center justify-center"><RefreshCw className="h-7 w-7 animate-spin text-brand-400" /></div>
      ) : (
        <section className="grid gap-5 xl:grid-cols-2">
          {snapshot?.services.map((service) => (
            <ServiceCard
              key={service.service}
              service={service}
              checking={connectivity.checkingService === service.service}
              sample={samples[service.service]}
              onCheck={() => void connectivity.checkService(service.service)}
              onToggleSample={() => void toggleSample(service.service)}
            />
          ))}
        </section>
      )}

      <section className="glass-card mt-8 overflow-hidden">
        <div className="flex items-center justify-between border-b border-surface-800 p-5">
          <div><h2 className="font-semibold">Actividad reciente</h2><p className="mt-1 text-sm text-surface-500">Historial en memoria de los últimos chequeos</p></div>
          <Clock3 className="h-5 w-5 text-surface-500" />
        </div>
        <div className="overflow-x-auto">
          <table className="data-table min-w-[720px]">
            <thead><tr><th>Servicio</th><th>Estado</th><th>Modo</th><th>Latencia</th><th>Fecha</th></tr></thead>
            <tbody>
              {snapshot?.history.length ? snapshot.history.slice(0, 20).map((entry, index) => (
                <tr key={`${entry.service}-${entry.checked_at}-${index}`}>
                  <td className="font-medium">{entry.label}</td>
                  <td><span className={`rounded-full border px-2 py-1 text-xs ${statusMeta[entry.status].className}`}>{statusMeta[entry.status].label}</span></td>
                  <td className="capitalize text-surface-400">{entry.mode}</td>
                  <td className="font-mono text-surface-300">{entry.latency_ms == null ? '—' : `${entry.latency_ms} ms`}</td>
                  <td className="text-surface-400">{formatDate(entry.checked_at)}</td>
                </tr>
              )) : <tr><td colSpan={5} className="py-10 text-center text-surface-500">El historial aparecerá después del primer chequeo.</td></tr>}
            </tbody>
          </table>
        </div>
      </section>
    </Layout>
  );
}
