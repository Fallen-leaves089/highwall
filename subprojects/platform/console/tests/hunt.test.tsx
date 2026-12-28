import { describe, expect, it } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { HuntPage } from '../src/features/hunt/HuntPage';
import {
  agentEventFixture,
  envelope,
  entityFixture,
  installFetchMock,
  renderWithProviders,
  sessionPayload,
  timelineFixture,
} from './helpers';

const HUNT_SUMMARY = {
  matched: 1,
  limit: 100,
  truncated: false,
  scanned: 1,
  elapsed_ms: 4,
  window_start: '2026-12-09T00:00:00.000Z',
  window_end: '2026-12-10T00:00:00.000Z',
  sources: ['edge-main'],
};

describe('HuntPage', () => {
  it('rejects a result limit outside the budget before calling the API', async () => {
    const fetchMock = installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload) },
      'GET /api/v1/queries': { body: envelope([], { total: 0 }) },
    });
    renderWithProviders(<HuntPage />, '/hunt');

    const limit = await screen.findByLabelText('Result limit');
    fireEvent.change(limit, { target: { value: '5000' } });
    await userEvent.click(screen.getByRole('button', { name: /run query/i }));

    expect(await screen.findByTestId('hunt-error')).toHaveTextContent('The result limit must be between 1 and 1000.');
    const queryCalls = fetchMock.mock.calls.filter((call) => String(call[0]).includes('/api/v1/query'));
    expect(queryCalls).toHaveLength(0);
  });

  it('renders the result table and opens the event detail drawer', async () => {
    installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload) },
      'GET /api/v1/queries': { body: envelope([], { total: 0 }) },
      'POST /api/v1/query': {
        body: envelope({
          events: timelineFixture,
          summary: {
            matched: 1,
            limit: 100,
            truncated: false,
            scanned: 1,
            elapsed_ms: 4,
            window_start: '2026-12-09T00:00:00.000Z',
            window_end: '2026-12-10T00:00:00.000Z',
            sources: ['edge-main'],
          },
        }),
      },
    });
    renderWithProviders(<HuntPage />, '/hunt');

    await userEvent.click(await screen.findByRole('button', { name: /run query/i }));

    const table = await screen.findByTestId('hunt-table');
    expect(within(table).getByText('evt-00010001')).toBeInTheDocument();
    expect(within(table).getByTestId('decision-blocked')).toBeInTheDocument();

    await userEvent.click(within(table).getByTestId('hunt-event'));
    const drawer = await screen.findByTestId('event-drawer');
    expect(within(drawer).getByText('sha256:abc')).toBeInTheDocument();
    expect(within(drawer).getByText('Normalized fields')).toBeInTheDocument();
  });

  it('shows the replay dry run summary and refuses a real replay with the API reason', async () => {
    installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload) },
      'GET /api/v1/queries': { body: envelope([], { total: 0 }) },
      'POST /api/v1/query': {
        body: envelope({
          events: timelineFixture,
          summary: {
            matched: 1,
            limit: 100,
            truncated: false,
            scanned: 1,
            elapsed_ms: 4,
            window_start: '2026-12-09T00:00:00.000Z',
            window_end: '2026-12-10T00:00:00.000Z',
            sources: ['edge-main'],
          },
        }),
      },
      'POST /api/v1/replays/preview': {
        body: envelope({
          dry_run: true,
          matched: 1,
          limit: 100,
          window_start: '2026-12-09T00:00:00.000Z',
          window_end: '2026-12-10T00:00:00.000Z',
          targets: ['asset-web-public'],
          sources: ['edge-main'],
          plan_sha256: 'sha256:plan',
          generated_at: '2026-12-09T05:00:00.000Z',
        }),
      },
      'POST /api/v1/replays': {
        status: 409,
        body: {
          error: {
            code: 'replay_executor_unavailable',
            message: 'A real replay needs a configured replay executor.',
            fields: {},
            request_id: 'req_test',
          },
        },
      },
    });
    renderWithProviders(<HuntPage />, '/hunt');

    await userEvent.click(await screen.findByRole('button', { name: /run query/i }));
    await userEvent.click(await screen.findByTestId('replay-preview'));

    const preview = await screen.findByTestId('replay-preview-result');
    expect(within(preview).getByText('sha256:plan')).toBeInTheDocument();

    await userEvent.click(screen.getByTestId('replay-submit'));
    await userEvent.click(await screen.findByRole('button', { name: /submit replay/i }));

    await waitFor(() => {
      expect(screen.getByTestId('hunt-error')).toHaveTextContent('A real replay needs a configured replay executor.');
    });
  });

  it('opens the entity drawer from a hunt result', async () => {
    installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload) },
      'GET /api/v1/queries': { body: envelope([], { total: 0 }) },
      'POST /api/v1/query': {
        body: envelope({
          events: timelineFixture,
          summary: {
            matched: 1,
            limit: 100,
            truncated: false,
            scanned: 1,
            elapsed_ms: 4,
            window_start: '2026-12-09T00:00:00.000Z',
            window_end: '2026-12-10T00:00:00.000Z',
            sources: ['edge-main'],
          },
        }),
      },
      'GET /api/v1/entities/asset-web-public': { body: envelope(entityFixture) },
      'GET /api/v1/entities/asset-web-public/neighbors': { body: envelope([], { total: 0 }) },
      'GET /api/v1/entities/asset-web-public/cases': { body: envelope([], { total: 0 }) },
    });
    renderWithProviders(<HuntPage />, '/hunt');

    await userEvent.click(await screen.findByRole('button', { name: /run query/i }));
    await userEvent.click(await screen.findByTestId('hunt-entity'));

    expect(await screen.findByTestId('entity-drawer')).toBeInTheDocument();
  });

  it('shows the query budget of the deployment', async () => {
    installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload) },
      'GET /api/v1/queries': { body: envelope([], { total: 0 }) },
    });
    renderWithProviders(<HuntPage />, '/hunt');

    const budget = await screen.findByTestId('hunt-capacity');
    expect(budget).toHaveTextContent('8/8 free');
    expect(budget).toHaveTextContent('window limit 7 days');
  });

  it('offers a retry when the API refuses the query', async () => {
    const fetchMock = installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload) },
      'GET /api/v1/queries': { body: envelope([], { total: 0 }) },
      'POST /api/v1/query': {
        status: 503,
        body: {
          error: {
            code: 'query_capacity',
            message: 'The query service is at capacity. Retry in a moment.',
            fields: {},
            request_id: 'req_test',
          },
        },
      },
    });
    renderWithProviders(<HuntPage />, '/hunt');

    await userEvent.click(await screen.findByRole('button', { name: /run query/i }));
    const error = await screen.findByTestId('hunt-error');
    expect(error).toHaveTextContent('The query service is at capacity.');

    const before = fetchMock.mock.calls.filter((call) => String(call[0]).includes('/api/v1/query')).length;
    await userEvent.click(screen.getByTestId('hunt-retry'));
    await waitFor(() => {
      const after = fetchMock.mock.calls.filter((call) => String(call[0]).includes('/api/v1/query')).length;
      expect(after).toBeGreaterThan(before);
    });
  });

  it('sends the compatibility mode, the agent, the tool and the agent decision with the query', async () => {
    const fetchMock = installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload) },
      'GET /api/v1/queries': { body: envelope([], { total: 0 }) },
      'POST /api/v1/query': { body: envelope({ events: [], summary: HUNT_SUMMARY }) },
    });
    renderWithProviders(<HuntPage />, '/hunt');

    await userEvent.selectOptions(await screen.findByLabelText('Compatibility mode'), 'business_compatible');
    await userEvent.type(screen.getByLabelText('Agent ID'), 'analysis-agent');
    await userEvent.type(screen.getByLabelText('Tool ID'), 'browser-tool');
    await userEvent.selectOptions(screen.getByLabelText('Agent decision'), 'require_approval');
    await userEvent.click(screen.getByRole('button', { name: /run query/i }));

    await waitFor(() => {
      const call = fetchMock.mock.calls.find((entry) => String(entry[0]).includes('/api/v1/query'));
      expect(call).toBeDefined();
      const body = JSON.parse(String(call?.[1]?.body)) as Record<string, unknown>;
      expect(body.compatibility_mode).toBe('business_compatible');
      expect(body.agent_id).toBe('analysis-agent');
      expect(body.tool_id).toBe('browser-tool');
      expect(body.agent_decision).toBe('require_approval');
    });
  });

  it('refuses an agent identifier with a space before the request leaves the browser', async () => {
    const fetchMock = installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload) },
      'GET /api/v1/queries': { body: envelope([], { total: 0 }) },
      'POST /api/v1/query': { body: envelope({ events: [], summary: HUNT_SUMMARY }) },
    });
    renderWithProviders(<HuntPage />, '/hunt');

    await userEvent.type(await screen.findByLabelText('Agent ID'), 'analysis agent');
    await userEvent.click(screen.getByRole('button', { name: /run query/i }));

    expect(await screen.findByTestId('hunt-error')).toHaveTextContent(
      'The agent and tool identifiers may not contain spaces or control characters.',
    );
    const queryCalls = fetchMock.mock.calls.filter((call) => String(call[0]).includes('/api/v1/query'));
    expect(queryCalls).toHaveLength(0);
  });

  it('shows the compatibility mode and the agent decision of a result', async () => {
    installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload) },
      'GET /api/v1/queries': { body: envelope([], { total: 0 }) },
      'POST /api/v1/query': {
        body: envelope({ events: [agentEventFixture], summary: HUNT_SUMMARY }),
      },
    });
    renderWithProviders(<HuntPage />, '/hunt');

    await userEvent.click(await screen.findByRole('button', { name: /run query/i }));

    const table = await screen.findByTestId('hunt-table');
    expect(within(table).getByTestId('compatibility-strict')).toHaveTextContent('Strict');
    expect(within(table).getByTestId('agent-decision-allow')).toHaveTextContent('Agent allow');
    // The event decision and the agent decision are two different verdicts.
    expect(within(table).getByTestId('decision-observed')).toBeInTheDocument();
  });

  it('shows the agent gateway evidence in the event drawer', async () => {
    installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload) },
      'GET /api/v1/queries': { body: envelope([], { total: 0 }) },
      'POST /api/v1/query': {
        body: envelope({ events: [agentEventFixture], summary: HUNT_SUMMARY }),
      },
    });
    renderWithProviders(<HuntPage />, '/hunt');

    await userEvent.click(await screen.findByRole('button', { name: /run query/i }));
    const table = await screen.findByTestId('hunt-table');
    await userEvent.click(within(table).getByTestId('hunt-event'));

    const evidence = await screen.findByTestId('agent-evidence');
    expect(within(evidence).getByText('analysis-agent')).toBeInTheDocument();
    expect(within(evidence).getByText('browser-tool')).toBeInTheDocument();
    expect(within(evidence).getByText('read_report')).toBeInTheDocument();
    expect(within(evidence).getByText('svc-analyst')).toBeInTheDocument();
    expect(within(evidence).getByText('https://console.example.test/reports/2026-12-09')).toBeInTheDocument();
    expect(within(evidence).getByText('policy_match')).toBeInTheDocument();
    expect(within(evidence).getByText('rule-gw-0001')).toBeInTheDocument();
    expect(within(evidence).getByText('d'.repeat(64))).toBeInTheDocument();
  });
});
