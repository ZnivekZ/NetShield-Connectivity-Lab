import axios from 'axios';

export type IntegrationTestStatus = 'passed' | 'failed' | 'partial' | 'skipped' | 'unsupported' | 'mock';
export type IntegrationTestCategory = 'read_only' | 'active' | 'lifecycle' | 'stream';

export interface IntegrationParameter {
  name: string;
  label: string;
  type: 'text' | 'number' | 'ip';
  default?: string | number;
  required?: boolean;
  min?: number;
  max?: number;
}

export interface IntegrationTestDefinition {
  id: string;
  label: string;
  description: string;
  category: IntegrationTestCategory;
  parameters: IntegrationParameter[];
}

export interface IntegrationTestCatalog {
  service: string;
  label: string;
  mode: 'real' | 'mock';
  side_effects_enabled: boolean;
  tests: IntegrationTestDefinition[];
}

export interface IntegrationTestResult {
  run_id: string;
  service: string;
  test_id: string;
  label: string;
  category: IntegrationTestCategory;
  status: IntegrationTestStatus;
  mode: 'real' | 'mock';
  started_at: string;
  duration_ms: number;
  summary: string;
  data: unknown;
  diagnostic: { title: string; message: string; suggestions: string[] } | null;
}

interface APIResponse<T> {
  success: boolean;
  data: T;
  error: string | null;
}

const client = axios.create({ baseURL: '/api', timeout: 360_000 });

function unwrap<T>(response: APIResponse<T>): T {
  if (!response.success) throw new Error(response.error || 'La prueba no pudo completarse');
  return response.data;
}

export const integrationApi = {
  getTests: (service: string) =>
    client.get<APIResponse<IntegrationTestCatalog>>(`/integrations/${service}/tests`)
      .then((response) => unwrap(response.data)),
  runTest: (service: string, testId: string, params: Record<string, unknown>, confirmSideEffects = false) =>
    client.post<APIResponse<IntegrationTestResult>>(`/integrations/${service}/tests/${testId}/run`, {
      params,
      confirm_side_effects: confirmSideEffects,
    }).then((response) => unwrap(response.data)),
  runSuite: (service: string) =>
    client.post<APIResponse<{ service: string; results: IntegrationTestResult[]; passed: number; failed: number }>>(
      `/integrations/${service}/suite`,
    ).then((response) => unwrap(response.data)),
};
