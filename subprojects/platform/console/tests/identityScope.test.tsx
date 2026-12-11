import { describe, expect, it } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { AppShell } from '../src/components/AppShell';
import { HuntPage } from '../src/features/hunt/HuntPage';
import { envelope, installFetchMock, renderWithProviders, sessionPayload } from './helpers';

describe('Identity scope handling', () => {
  it('uses the tenant of the session instead of a hardcoded one', async () => {
    const fetchMock = installFetchMock({
      'GET /api/v1/session': {
        body: envelope({ ...sessionPayload, tenants: ['tenant-live-1'], demo: false }),
      },
      'GET /api/v1/queries': { body: envelope([], { total: 0 }) },
      'POST /api/v1/query': {
        body: envelope({
          events: [],
          summary: {
            matched: 0,
            limit: 100,
            truncated: false,
            scanned: 0,
            elapsed_ms: 1,
            window_start: '',
            window_end: '',
            sources: [],
          },
        }),
      },
    });
    renderWithProviders(<HuntPage />, '/hunt');

    const tenant = await screen.findByLabelText('Tenant');
    await waitFor(() => {
      expect(tenant).toHaveValue('tenant-live-1');
    });

    await userEvent.click(screen.getByTestId('hunt-run'));

    await waitFor(() => {
      const call = fetchMock.mock.calls.find((entry) => String(entry[0]).includes('/api/v1/query'));
      expect(call).toBeDefined();
      const body = JSON.parse(String(call?.[1]?.body));
      expect(body.tenant_id).toBe('tenant-live-1');
    });
  });

  it('keeps a tenant that the operator typed', async () => {
    const fetchMock = installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload) },
      'GET /api/v1/queries': { body: envelope([], { total: 0 }) },
      'POST /api/v1/query': {
        body: envelope({
          events: [],
          summary: {
            matched: 0,
            limit: 100,
            truncated: false,
            scanned: 0,
            elapsed_ms: 1,
            window_start: '',
            window_end: '',
            sources: [],
          },
        }),
      },
    });
    renderWithProviders(<HuntPage />, '/hunt');

    const tenant = await screen.findByLabelText('Tenant');
    await waitFor(() => {
      expect(tenant).toHaveValue('tenant-demo');
    });
    await userEvent.clear(tenant);
    await userEvent.type(tenant, 'tenant-other');
    await userEvent.click(screen.getByTestId('hunt-run'));

    await waitFor(() => {
      const call = fetchMock.mock.calls.find((entry) => String(entry[0]).includes('/api/v1/query'));
      const body = JSON.parse(String(call?.[1]?.body));
      expect(body.tenant_id).toBe('tenant-other');
    });
  });

  it('does not fall back to the demo presentation when the session fails', async () => {
    installFetchMock({
      'GET /api/v1/session': {
        status: 503,
        body: {
          error: { code: 'dependency_failure', message: 'The console API is unavailable.', fields: {}, request_id: 'req_test' },
        },
      },
      'GET /api/v1/cases': { body: envelope([], { page: 1, page_size: 25, total: 0 }) },
    });
    renderWithProviders(<AppShell />, '/cases');

    expect(await screen.findByTestId('session-error')).toBeInTheDocument();
    expect(screen.getByTestId('session-banner')).toBeInTheDocument();
    expect(screen.queryByTestId('demo-badge')).not.toBeInTheDocument();
    expect(screen.queryByTestId('role-switcher')).not.toBeInTheDocument();
  });

  it('shows a loading state until the session is known', async () => {
    installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload), delayMs: 50 },
      'GET /api/v1/cases': { body: envelope([], { page: 1, page_size: 25, total: 0 }) },
    });
    renderWithProviders(<AppShell />, '/cases');

    expect(await screen.findByTestId('session-loading')).toBeInTheDocument();
    expect(screen.queryByTestId('demo-badge')).not.toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getByTestId('demo-badge')).toBeInTheDocument();
    });
  });
});

describe('Hunt retry behaviour', () => {
  it('disables the retry while the query is pending', async () => {
    let calls = 0;
    const fetchMock = installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload) },
      'GET /api/v1/queries': { body: envelope([], { total: 0 }) },
      'POST /api/v1/query': {
        status: 503,
        delayMs: 120,
        body: {
          error: { code: 'query_capacity', message: 'The query service is at capacity.', fields: {}, request_id: 'req_test' },
        },
      },
    });
    const original = fetchMock.getMockImplementation();
    void original;
    renderWithProviders(<HuntPage />, '/hunt');

    await userEvent.click(await screen.findByTestId('hunt-run'));
    const retry = await screen.findByTestId('hunt-retry');
    expect(retry).toBeEnabled();

    calls = fetchMock.mock.calls.filter((call) => String(call[0]).includes('/api/v1/query')).length;
    await userEvent.click(retry);
    await waitFor(() => {
      expect(screen.getByTestId('hunt-retry')).toBeDisabled();
    });

    await userEvent.click(screen.getByTestId('hunt-retry'));
    await waitFor(() => {
      const after = fetchMock.mock.calls.filter((call) => String(call[0]).includes('/api/v1/query')).length;
      expect(after).toBe(calls + 1);
    });
  });
});
