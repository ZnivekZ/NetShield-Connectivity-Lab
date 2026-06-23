import { useEffect, useMemo, useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { Activity, Beaker, ChevronDown, ChevronUp, Play, Radio, ShieldCheck, TriangleAlert } from 'lucide-react';
import {
  integrationApi,
  type IntegrationTestDefinition,
  type IntegrationTestResult,
} from '../services/integrationApi';

interface LiveAlert {
  timestamp?: string;
  signature?: string;
  src_ip?: string;
  dst_ip?: string;
  severity?: number;
}

function useIntegrationEvents(enabled: boolean) {
  const [connected, setConnected] = useState(false);
  const [alerts, setAlerts] = useState<LiveAlert[]>([]);

  useEffect(() => {
    if (!enabled) return undefined;
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const socket = new WebSocket(`${protocol}//${window.location.host}/api/integrations/events`);
    socket.onopen = () => setConnected(true);
    socket.onclose = () => setConnected(false);
    socket.onmessage = (event) => {
      try {
        const message = JSON.parse(event.data) as { type: string; data: LiveAlert };
        if (message.type === 'suricata_alert') {
          setAlerts((current) => [message.data, ...current].slice(0, 50));
        }
      } catch {
        // El siguiente mensaje válido continúa normalmente.
      }
    };
    return () => socket.close();
  }, [enabled]);

  return { connected, alerts };
}

const statusStyle: Record<IntegrationTestResult['status'], string> = {
  passed: 'border-emerald-500/25 bg-emerald-500/10 text-emerald-300',
  mock: 'border-blue-500/25 bg-blue-500/10 text-blue-300',
  partial: 'border-amber-500/25 bg-amber-500/10 text-amber-300',
  failed: 'border-red-500/25 bg-red-500/10 text-red-300',
  skipped: 'border-surface-600 bg-surface-800 text-surface-300',
  unsupported: 'border-surface-600 bg-surface-800 text-surface-300',
};

function defaultsFor(test: IntegrationTestDefinition) {
  return Object.fromEntries(test.parameters.map((parameter) => [parameter.name, parameter.default ?? '']));
}

export function AdvancedTestsPanel({ service }: { service: string }) {
  const [expanded, setExpanded] = useState(false);
  const [results, setResults] = useState<Record<string, IntegrationTestResult>>({});
  const [params, setParams] = useState<Record<string, Record<string, unknown>>>({});
  const [error, setError] = useState<string | null>(null);
  const live = useIntegrationEvents(service === 'suricata' && expanded);
  const catalog = useQuery({
    queryKey: ['integration-tests', service],
    queryFn: () => integrationApi.getTests(service),
    enabled: expanded,
    staleTime: 60_000,
  });

  const run = useMutation({
    mutationFn: async ({ test, confirmed }: { test: IntegrationTestDefinition; confirmed: boolean }) =>
      integrationApi.runTest(service, test.id, params[test.id] ?? defaultsFor(test), confirmed),
    onSuccess: (result) => {
      setError(null);
      setResults((current) => ({ ...current, [result.test_id]: result }));
    },
    onError: (caught: Error) => setError(caught.message),
  });

  const suite = useMutation({
    mutationFn: () => integrationApi.runSuite(service),
    onSuccess: (response) => {
      setError(null);
      setResults((current) => ({
        ...current,
        ...Object.fromEntries(response.results.map((result) => [result.test_id, result])),
      }));
    },
    onError: (caught: Error) => setError(caught.message),
  });

  const runningTest = run.isPending ? run.variables?.test.id : null;
  const tests = catalog.data?.tests ?? [];
  const activeCount = useMemo(() => tests.filter((test) => test.category === 'active').length, [tests]);

  function execute(test: IntegrationTestDefinition) {
    let confirmed = false;
    if (test.category === 'active') {
      confirmed = window.confirm(`“${test.label}” producirá una acción real en ${catalog.data?.label}. ¿Continuar?`);
      if (!confirmed) return;
    }
    run.mutate({ test, confirmed });
  }

  return (
    <div className="mt-4 rounded-xl border border-surface-800 bg-surface-950/40">
      <button
        type="button"
        className="flex w-full items-center justify-between gap-3 p-3 text-left"
        onClick={() => setExpanded((value) => !value)}
      >
        <span className="flex items-center gap-2 text-sm font-semibold text-surface-200">
          <Beaker className="h-4 w-4 text-brand-400" /> Pruebas avanzadas
        </span>
        {expanded ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
      </button>

      {expanded && (
        <div className="border-t border-surface-800 p-3">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <p className="text-xs text-surface-400">
              Modo <span className="font-semibold uppercase text-surface-200">{catalog.data?.mode ?? '…'}</span>
              {activeCount > 0 && ` · ${activeCount} pruebas con efectos externos`}
            </p>
            <button type="button" className="btn btn-ghost" disabled={suite.isPending || catalog.isLoading} onClick={() => suite.mutate()}>
              <ShieldCheck className="h-4 w-4" /> {suite.isPending ? 'Ejecutando…' : 'Suite segura'}
            </button>
          </div>

          {error && <div className="mb-3 rounded-lg border border-red-500/20 bg-red-500/10 p-2 text-xs text-red-300">{error}</div>}
          {catalog.isLoading && <p className="py-4 text-center text-sm text-surface-500">Cargando catálogo…</p>}
          {catalog.error && <p className="py-3 text-sm text-red-300">{catalog.error.message}</p>}

          <div className="space-y-3">
            {tests.map((test) => {
              const result = results[test.id];
              return (
                <div key={test.id} className="rounded-lg border border-surface-800 bg-surface-900/50 p-3">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div>
                      <p className="text-sm font-medium text-surface-200">{test.label}</p>
                      <p className="mt-1 text-xs leading-relaxed text-surface-500">{test.description}</p>
                    </div>
                    <button type="button" className="btn btn-ghost" disabled={run.isPending || suite.isPending} onClick={() => execute(test)}>
                      <Play className="h-3.5 w-3.5" /> {runningTest === test.id ? 'Probando…' : 'Ejecutar'}
                    </button>
                  </div>

                  {test.parameters.length > 0 && (
                    <div className="mt-3 grid gap-2 sm:grid-cols-2">
                      {test.parameters.map((parameter) => (
                        <label key={parameter.name} className="text-xs text-surface-400">
                          {parameter.label}
                          <input
                            className="mt-1 w-full rounded-lg border border-surface-700 bg-surface-950 px-2.5 py-2 text-sm text-surface-200 outline-none focus:border-brand-500"
                            type={parameter.type === 'number' ? 'number' : 'text'}
                            min={parameter.min}
                            max={parameter.max}
                            value={String(params[test.id]?.[parameter.name] ?? parameter.default ?? '')}
                            onChange={(event) => setParams((current) => ({
                              ...current,
                              [test.id]: {
                                ...(current[test.id] ?? defaultsFor(test)),
                                [parameter.name]: parameter.type === 'number' ? Number(event.target.value) : event.target.value,
                              },
                            }))}
                          />
                        </label>
                      ))}
                    </div>
                  )}

                  {result && (
                    <div className="mt-3">
                      <div className="flex flex-wrap items-center gap-2 text-xs">
                        <span className={`rounded-full border px-2 py-1 font-semibold ${statusStyle[result.status]}`}>{result.status}</span>
                        <span className="text-surface-500">{result.duration_ms} ms</span>
                        <span className="text-surface-400">{result.summary}</span>
                      </div>
                      {result.diagnostic && (
                        <div className="mt-2 rounded-lg bg-red-500/10 p-2 text-xs text-red-200">
                          <p className="font-semibold">{result.diagnostic.title}</p>
                          <p className="mt-1">{result.diagnostic.message}</p>
                        </div>
                      )}
                      {result.data != null && (
                        <pre className="mt-2 max-h-64 overflow-auto rounded-lg bg-black/30 p-3 text-[11px] leading-relaxed text-emerald-300">
                          {JSON.stringify(result.data, null, 2)}
                        </pre>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>

          {service === 'suricata' && (
            <div className="mt-3 rounded-lg border border-surface-800 bg-surface-900/50 p-3">
              <div className="flex items-center justify-between gap-2">
                <p className="flex items-center gap-2 text-sm font-medium"><Radio className="h-4 w-4 text-red-400" /> Alertas en vivo</p>
                <span className={`text-xs ${live.connected ? 'text-emerald-400' : 'text-surface-500'}`}>{live.connected ? 'WebSocket conectado' : 'Desconectado'}</span>
              </div>
              {live.alerts.length === 0 ? (
                <p className="mt-3 text-xs text-surface-500">Esperando nuevas líneas de tipo alert en eve.json…</p>
              ) : (
                <div className="mt-3 max-h-52 space-y-2 overflow-auto">
                  {live.alerts.map((alert, index) => (
                    <div key={`${alert.timestamp}-${index}`} className="rounded-md border border-red-500/15 bg-red-500/5 p-2 text-xs">
                      <p className="flex items-center gap-1 font-medium text-red-200"><Activity className="h-3.5 w-3.5" /> {alert.signature || 'Alerta Suricata'}</p>
                      <p className="mt-1 text-surface-400">{alert.src_ip || '—'} → {alert.dst_ip || '—'} · severidad {alert.severity ?? '—'}</p>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {catalog.data && !catalog.data.side_effects_enabled && activeCount > 0 && (
            <p className="mt-3 flex items-start gap-2 text-xs text-amber-300">
              <TriangleAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" /> Las pruebas activas requieren ALLOW_SIDE_EFFECT_TESTS=true además de confirmación.
            </p>
          )}
        </div>
      )}
    </div>
  );
}
