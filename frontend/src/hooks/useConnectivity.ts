import { useEffect } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { connectivityApi } from '../services/api';
import type { ConnectivityResult, ConnectivitySnapshot, ServiceStatus } from '../types';
import { useWebSocket } from './useWebSocket';

function rebuildSummary(services: ConnectivityResult[]) {
  const summary = {
    online: 0,
    degraded: 0,
    offline: 0,
    mock: 0,
    unconfigured: 0,
    pending: 0,
    total: services.length,
  };
  services.forEach((service) => {
    summary[service.status as ServiceStatus] += 1;
  });
  return summary;
}

function mergeResult(snapshot: ConnectivitySnapshot | undefined, result: ConnectivityResult): ConnectivitySnapshot | undefined {
  if (!snapshot) return snapshot;
  const services = snapshot.services.map((service) => service.service === result.service ? result : service);
  return {
    ...snapshot,
    services,
    summary: rebuildSummary(services),
    updated_at: result.checked_at,
    history: result.checked_at ? [{
      service: result.service,
      label: result.label,
      status: result.status,
      mode: result.mode,
      checked_at: result.checked_at,
      latency_ms: result.latency_ms,
      message: result.message,
    }, ...snapshot.history].slice(0, 30) : snapshot.history,
  };
}

export function useConnectivity(autoRefresh: boolean) {
  const queryClient = useQueryClient();
  const { isConnected, lastMessage } = useWebSocket('/api/connectivity/ws');

  const catalogQuery = useQuery({
    queryKey: ['connectivity', 'catalog'],
    queryFn: connectivityApi.getServices,
    staleTime: 60_000,
  });

  const checksQuery = useQuery({
    queryKey: ['connectivity', 'checks'],
    queryFn: connectivityApi.checkAll,
    refetchInterval: autoRefresh ? 30_000 : false,
    refetchOnWindowFocus: false,
    retry: false,
  });

  const singleCheck = useMutation({
    mutationFn: connectivityApi.checkService,
    onSuccess: (result) => {
      queryClient.setQueryData<ConnectivitySnapshot>(['connectivity', 'checks'], (current) => mergeResult(current, result));
    },
  });

  useEffect(() => {
    if (lastMessage?.type === 'connectivity_snapshot') {
      queryClient.setQueryData(['connectivity', 'checks'], lastMessage.data);
    }
    if (lastMessage?.type === 'geoip_download') {
      queryClient.setQueryData<ConnectivitySnapshot>(['connectivity', 'checks'], (current) => {
        if (!current) return current;
        return {
          ...current,
          services: current.services.map((service) => {
            if (service.service !== 'geoip') return service;
            const sample = service.sample && typeof service.sample === 'object'
              ? service.sample as Record<string, unknown>
              : {};
            return {
              ...service,
              message: lastMessage.data.message,
              sample: { ...sample, download: lastMessage.data },
            };
          }),
        };
      });
    }
    if (lastMessage?.type === 'connectivity_update') {
      queryClient.setQueryData<ConnectivitySnapshot>(['connectivity', 'checks'], (current) => mergeResult(current, lastMessage.data));
    }
  }, [lastMessage, queryClient]);

  return {
    snapshot: checksQuery.data ?? catalogQuery.data,
    isInitialLoading: !checksQuery.data && (checksQuery.isLoading || catalogQuery.isLoading),
    isCheckingAll: checksQuery.isFetching,
    checkingService: singleCheck.isPending ? singleCheck.variables : null,
    error: checksQuery.error ?? catalogQuery.error,
    checkAll: checksQuery.refetch,
    checkService: singleCheck.mutateAsync,
    getSample: connectivityApi.getSample,
    isWebSocketConnected: isConnected,
  };
}
