import { describe, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient } from '@tanstack/react-query';
import { AppShell } from '../src/components/AppShell';
import { ApprovalsPage } from '../src/features/approvals/ApprovalsPage';
import { CaseDetailPage } from '../src/features/cases/CaseDetailPage';
import { HuntPage } from '../src/features/hunt/HuntPage';
import { Route, Routes } from 'react-router-dom';
import {
  approvalFixture,
  caseFixture,
  envelope,
  installFetchMock,
  renderWithProviders,
  sessionPayload,
} from './helpers';

const liveViewerSession = {
  ...sessionPayload,
  demo: false,
  role: 'viewer' as const,
  subject: 'operator@example.test',
  tenants: ['tenant-demo'],
};

/**
 * The capabilities of the interface follow the role of the session in live
 * mode. The local demo role must never widen them.
 */
describe('Live mode capabilities', () => {
  it('does not offer the case editor to a live viewer', async () => {
    installFetchMock({
      'GET /api/v1/session': { body: envelope(liveViewerSession) },
      'GET /api/v1/cases/case-2026-0001': { body: envelope(caseFixture) },
      'GET /api/v1/cases/case-2026-0001/timeline': { body: envelope([], { total: 0 }) },
    });
    renderWithProviders(
      <Routes>
        <Route path="/cases/:caseId" element={<CaseDetailPage />} />
      </Routes>,
      '/cases/case-2026-0001',
    );

    expect(await screen.findByRole('heading', { name: caseFixture.title })).toBeInTheDocument();
    expect(screen.queryByTestId('edit-case')).not.toBeInTheDocument();
    expect(await screen.findByTestId('edit-case-denied')).toBeInTheDocument();
  });

  it('does not offer the approval decision to a live viewer', async () => {
    installFetchMock({
      'GET /api/v1/session': { body: envelope(liveViewerSession) },
      'GET /api/v1/approvals': { body: envelope([approvalFixture], { total: 1 }) },
    });
    renderWithProviders(<ApprovalsPage />, '/approvals');

    await screen.findByTestId('approval-table');
    expect(await screen.findByTestId('decision-denied')).toBeInTheDocument();
    expect(screen.queryByTestId('approve-plan')).not.toBeInTheDocument();
    expect(screen.queryByTestId('reject-plan')).not.toBeInTheDocument();
  });

  it('does not offer the export to a live viewer', async () => {
    installFetchMock({
      'GET /api/v1/session': { body: envelope(liveViewerSession) },
      'GET /api/v1/queries': { body: envelope([], { total: 0 }) },
    });
    renderWithProviders(<HuntPage />, '/hunt');

    const exportButton = await screen.findByTestId('export-results');
    expect(exportButton).toBeDisabled();
  });

  it('shows the role of the session in live mode', async () => {
    installFetchMock({
      'GET /api/v1/session': { body: envelope(liveViewerSession) },
      'GET /api/v1/cases': { body: envelope([], { total: 0 }) },
    });
    renderWithProviders(<AppShell />, '/cases');

    expect(await screen.findByTestId('role-static')).toHaveTextContent('viewer');
    expect(screen.queryByTestId('role-switcher')).not.toBeInTheDocument();
  });
});

describe('Session refresh failure', () => {
  it('clears a previously loaded identity when the refresh fails', async () => {
    type MockResponse = {
      ok: boolean;
      status: number;
      headers: Headers;
      json: () => Promise<unknown>;
      text: () => Promise<string>;
    };
    let calls = 0;
    const fetchMock = vi.fn(async (_input: RequestInfo | URL, _init?: RequestInit): Promise<MockResponse> => {
      const url = String(_input);
      calls += 1;
      if (url.includes('/api/v1/session') && calls > 1) {
        return {
          ok: false,
          status: 503,
          headers: new Headers({ 'content-type': 'application/json' }),
          json: async () => ({
            error: { code: 'dependency_failure', message: 'The console API is unavailable.', fields: {}, request_id: 'req_test' },
          }),
          text: async () => '',
        };
      }
      const body = url.includes('/api/v1/session') ? envelope(sessionPayload) : envelope([], { total: 0 });
      return {
        ok: true,
        status: 200,
        headers: new Headers({ 'content-type': 'application/json' }),
        json: async () => body,
        text: async () => JSON.stringify(body),
      };
    });
    vi.stubGlobal('fetch', fetchMock);

    const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
    renderWithProviders(<AppShell />, '/cases', { queryClient });

    expect(await screen.findByTestId('demo-badge')).toBeInTheDocument();
    expect(screen.getByTestId('tenant-scope')).toHaveTextContent('tenant-demo');

    // The next refresh fails: the identity must not survive on screen.
    await queryClient.invalidateQueries({ queryKey: ['session'] });

    expect(await screen.findByTestId('session-error')).toBeInTheDocument();
    expect(screen.queryByTestId('demo-badge')).not.toBeInTheDocument();
    expect(screen.queryByTestId('tenant-scope')).not.toBeInTheDocument();
    expect(screen.getByTestId('session-banner')).toBeInTheDocument();
  });
});

describe('Retry follows the failed action', () => {
  it('retries the replay preview and not the query', async () => {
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
      'POST /api/v1/replays/preview': {
        status: 503,
        body: {
          error: { code: 'dependency_failure', message: 'The preview service is unavailable.', fields: {}, request_id: 'req_test' },
        },
      },
    });
    renderWithProviders(<HuntPage />, '/hunt');

    await userEvent.click(await screen.findByTestId('hunt-run'));
    await userEvent.click(await screen.findByTestId('replay-preview'));

    const retry = await screen.findByTestId('hunt-retry');
    expect(retry).toHaveTextContent('Retry preview');

    const before = fetchMock.mock.calls.length;
    await userEvent.click(retry);

    await waitFor(() => {
      const calls = fetchMock.mock.calls.slice(before);
      expect(calls.some((call) => String(call[0]).includes('/api/v1/replays/preview'))).toBe(true);
      expect(calls.some((call) => String(call[0]).includes('/api/v1/query'))).toBe(false);
    });
  });

  it('labels the query retry', async () => {
    installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload) },
      'GET /api/v1/queries': { body: envelope([], { total: 0 }) },
      'POST /api/v1/query': {
        status: 503,
        body: {
          error: { code: 'query_capacity', message: 'The query service is at capacity.', fields: {}, request_id: 'req_test' },
        },
      },
    });
    renderWithProviders(<HuntPage />, '/hunt');

    await userEvent.click(await screen.findByTestId('hunt-run'));
    const retry = await screen.findByTestId('hunt-retry');
    expect(retry).toHaveTextContent('Retry query');
  });
});
