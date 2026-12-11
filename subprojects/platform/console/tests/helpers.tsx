import type { ReactElement } from 'react';
import { render } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter } from 'react-router-dom';
import { vi } from 'vitest';
import { LanguageProvider } from '../src/i18n/LanguageProvider';
import { SessionProvider } from '../src/state/SessionProvider';

export interface MockRoute {
  status?: number;
  body: unknown;
  delayMs?: number;
}

/**
 * Install a fetch mock that answers the console API routes.
 *
 * The mock returns a minimal response object so the test does not depend on
 * the Response implementation of the runtime. A route may declare a delay to
 * model a slow request.
 */
export function installFetchMock(routes: Record<string, MockRoute>) {
  const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const path = url.split('?')[0];
    const method = (init?.method ?? 'GET').toUpperCase();
    const route = routes[`${method} ${url}`] ?? routes[`${method} ${path}`] ?? routes[url] ?? routes[path];
    const status = route?.status ?? (route ? 200 : 404);
    const body =
      route?.body ??
      ({
        error: { code: 'not_found', message: `No mock route for ${method} ${path}`, fields: {}, request_id: 'req_test' },
      } as unknown);
    if (route?.delayMs) {
      await new Promise((resolve) => setTimeout(resolve, route.delayMs));
    }
    return {
      ok: status >= 200 && status < 300,
      status,
      headers: new Headers({ 'content-type': 'application/json', 'x-request-id': 'req_test' }),
      json: async () => body,
      text: async () => JSON.stringify(body),
    };
  });
  vi.stubGlobal('fetch', fetchMock);
  return fetchMock;
}

export function renderWithProviders(
  ui: ReactElement,
  route = '/',
  options: { queryClient?: QueryClient } = {},
) {
  const queryClient =
    options.queryClient ??
    new QueryClient({
      defaultOptions: { queries: { retry: false, gcTime: 0 } },
    });
  return render(
    <QueryClientProvider client={queryClient}>
      <LanguageProvider>
        <SessionProvider>
          <MemoryRouter initialEntries={[route]}>{ui}</MemoryRouter>
        </SessionProvider>
      </LanguageProvider>
    </QueryClientProvider>,
  );
}

export function envelope(data: unknown, extra: Record<string, unknown> = {}) {
  return {
    data,
    meta: { request_id: 'req_test', generated_at: '2026-12-09T05:00:00.000Z', ...extra },
  };
}

export const sessionPayload = {
  mode: 'demo',
  demo: true,
  role: 'analyst',
  subject: 'demo-analyst',
  tenants: ['tenant-demo'],
  roles: ['viewer', 'analyst', 'responder', 'admin'],
  replay_enabled: false,
  replay_executor_available: false,
  query_capacity: { limit: 8, available: 8 },
  limits: {
    default_page_size: 25,
    max_page_size: 100,
    default_query_limit: 100,
    max_query_limit: 1000,
    max_query_window_days: 7,
    max_timeline_page_size: 200,
  },
};

export const caseFixture = {
  case_id: 'case-2026-0001',
  tenant_id: 'tenant-demo',
  title: 'SQL injection campaign against the public web frontend',
  summary: 'Repeated injection attempts were blocked by edge policy.',
  advisory: 'Suggested next steps for the analyst. Not an automatic conclusion.',
  severity: 'critical',
  status: 'open',
  owner: 'unassigned',
  affected_entity_ids: ['asset-web-public'],
  evidence_count: 2,
  created_at: '2026-12-09T03:56:00.000Z',
  updated_at: '2026-12-09T04:46:00.000Z',
  version: 1,
};

export const timelineFixture = [
  {
    timeline_id: 'tl-00001',
    case_id: 'case-2026-0001',
    event_id: 'evt-00010001',
    tenant_id: 'tenant-demo',
    observed_at: '2026-12-09T03:55:00.000Z',
    event_type: 'detection',
    event_class: 'detection_finding',
    title: 'Blocked SQL injection attempt on public frontend',
    description: 'Edge policy rejected a request.',
    source_id: 'edge-main',
    source_type: 'highwall.edge',
    rule_ids: ['HW-WAF-001'],
    entity_ids: ['asset-web-public'],
    decision: 'blocked',
    severity: 'critical',
    evidence_digest: 'sha256:abc',
    redaction_note: 'Redacted at ingestion.',
    technique_candidates: ['T1190'],
    normalized: { action: 'block' },
  },
];

export const entityFixture = {
  tenant_id: 'tenant-demo',
  entity_id: 'asset-web-public',
  entity_type: 'asset',
  display_name: 'Public Web Frontend',
  aliases: [{ alias_type: 'hostname', alias_value: 'web-public-01', confidence: 1 }],
  attributes: { environment: 'production' },
  first_seen: '2026-11-02T08:00:00.000Z',
  last_seen: '2026-12-09T04:50:00.000Z',
  source_id: 'collector-gateway',
  neighbor_count: 1,
  has_neighbors: true,
};

export const approvalFixture = {
  approval_id: 'apr-2026-0041',
  tenant_id: 'tenant-demo',
  action_type: 'quarantine_endpoint',
  risk_level: 'R2',
  target_ids: ['device-lt-4412'],
  target_values: ['Laptop LT-4412'],
  reason: 'Credential dumping signature on the workstation.',
  requested_by: 'detection-engine',
  plan_sha256: 'sha256:plan',
  status: 'pending',
  created_at: '2026-12-09T02:00:00.000Z',
  expires_at: '2026-12-31T00:00:00.000Z',
  decided_at: null,
  decided_by: null,
  decision_comment: null,
  execution_status: 'not_started',
  executor_enabled: false,
  impact_scope: ['Device loses network access'],
  irreversible_risks: ['Forensic state can be lost'],
};

export const healthFixture = {
  api: { status: 'healthy', version: '0.1.0', mode: 'demo', demo: true, checked_at: '2026-12-09T04:50:00.000Z' },
  components: [
    {
      component_id: 'edge-main',
      name: 'HighWall Edge',
      kind: 'edge',
      status: 'healthy',
      last_success_at: '2026-12-09T04:50:00.000Z',
      latency_ms: 12,
      error_count: 0,
      backlog: 0,
      backlog_state: 'ok',
      message: 'Operating normally.',
      config_summary: { listen: 'edge-01.example.test' },
    },
    {
      component_id: 'event-bus',
      name: 'Kafka / Redpanda Event Bus',
      kind: 'event_bus',
      status: 'degraded',
      last_success_at: '2026-12-09T04:41:00.000Z',
      latency_ms: 480,
      error_count: 37,
      backlog: 4210,
      backlog_state: 'growing',
      message: 'Replica lag is above budget.',
      config_summary: { topic: 'highwall.events.v1', sasl_credentials: '<redacted>' },
    },
    {
      component_id: 'telemetry-store',
      name: 'ClickHouse Telemetry Store',
      kind: 'telemetry',
      status: 'stale',
      last_success_at: '2026-12-09T02:05:00.000Z',
      latency_ms: null,
      error_count: 0,
      backlog: 18300,
      backlog_state: 'unknown',
      message: 'No successful write since 02:05 UTC.',
      config_summary: { url: 'clickhouse.example.test:8443' },
    },
  ],
  summary: { healthy: 1, degraded: 1, stale: 1 },
};
