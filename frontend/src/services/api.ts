import axios from 'axios';
import type {
  APIResponse,
  ConnectivityResult,
  ConnectivitySample,
  ConnectivitySnapshot,
} from '../types';

const api = axios.create({
  baseURL: '/api',
  timeout: 360_000,
});

function unwrap<T>(response: APIResponse<T>): T {
  if (!response.success) throw new Error(response.error || 'La operación no pudo completarse');
  return response.data;
}

export const connectivityApi = {
  getServices: () =>
    api.get<APIResponse<ConnectivitySnapshot>>('/connectivity/services').then((response) => unwrap(response.data)),
  getStatus: () =>
    api.get<APIResponse<ConnectivitySnapshot>>('/connectivity/status').then((response) => unwrap(response.data)),
  checkAll: () =>
    api.post<APIResponse<ConnectivitySnapshot>>('/connectivity/check').then((response) => unwrap(response.data)),
  checkService: (service: string) =>
    api.post<APIResponse<ConnectivityResult>>(`/connectivity/check/${service}`).then((response) => unwrap(response.data)),
  getSample: (service: string) =>
    api.get<APIResponse<ConnectivitySample>>(`/connectivity/sample/${service}`).then((response) => unwrap(response.data)),
};
