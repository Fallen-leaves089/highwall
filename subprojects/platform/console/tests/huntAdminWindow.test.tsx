import { describe, expect, it } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { setActiveRole } from '../src/api/client';
import { HuntPage } from '../src/features/hunt/HuntPage';
import { envelope, installFetchMock, renderWithProviders, sessionPayload } from './helpers';

const liveAdminSession = {
  ...sessionPayload,
  demo: false,
  role: 'admin' as const,
  subject: 'admin@example.test',
  tenants: ['tenant-demo'],
};

const liveViewerSession = {
  ...sessionPayload,
  demo: false,
  role: 'viewer' as const,
  subject: 'viewer@example.test',
  tenants: ['tenant-demo'],
};

const wideWindow = {
  tenant_id: 'tenant-demo',
  start_time: '2026-01-01T00:00:00.000Z',
  end_time: '2026-12-09T00:00:00.000Z',
  limit: 100,
};

/**
 * The wide query window is an administrator capability. It has to follow
 * the role of the session in live mode, never the local demo role.
 */
describe('Hunt administrator window', () => {
  it('offers the wide window to a live administrator', async () => {
    const fetchMock = installFetchMock({
      'GET /api/v1/session': { body: envelope(liveAdminSession) },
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
            window_start: wideWindow.start_time,
            window_end: wideWindow.end_time,
            sources: [],
          },
        }),
      },
    });
    renderWithProviders(<HuntPage />, '/hunt');

    const confirmation = await screen.findByLabelText(/Confirm a query window wider than 7 days/i);
    expect(confirmation).toBeInTheDocument();

    await userEvent.type(screen.getByLabelText('From'), '2026-01-01T00:00');
    await userEvent.type(screen.getByLabelText('To'), '2026-12-09T00:00');
    await userEvent.click(confirmation);
    await userEvent.click(screen.getByTestId('hunt-run'));

    await waitFor(() => {
      const call = fetchMock.mock.calls.find((entry) => String(entry[0]).includes('/api/v1/query'));
      expect(call).toBeDefined();
      const body = JSON.parse(String(call?.[1]?.body));
      expect(body.confirm_wide_window).toBe(true);
    });
  });

  it('refuses the wide window for a live viewer even with a stale local admin role', async () => {
    setActiveRole('admin');
    const fetchMock = installFetchMock({
      'GET /api/v1/session': { body: envelope(liveViewerSession) },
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

    await screen.findByTestId('hunt-run');
    expect(screen.queryByLabelText(/Confirm a query window wider than 7 days/i)).not.toBeInTheDocument();

    await userEvent.type(screen.getByLabelText('From'), '2026-01-01T00:00');
    await userEvent.type(screen.getByLabelText('To'), '2026-12-09T00:00');
    await userEvent.click(screen.getByTestId('hunt-run'));

    expect(await screen.findByTestId('hunt-error')).toHaveTextContent(
      'The default query window is 7 days.',
    );
    const queryCalls = fetchMock.mock.calls.filter((call) => String(call[0]).includes('/api/v1/query'));
    expect(queryCalls).toHaveLength(0);
  });

  it('keeps the demo administrator capability for the local demo role', async () => {
    setActiveRole('admin');
    installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload) },
      'GET /api/v1/queries': { body: envelope([], { total: 0 }) },
    });
    renderWithProviders(<HuntPage />, '/hunt');

    expect(await screen.findByLabelText(/Confirm a query window wider than 7 days/i)).toBeInTheDocument();
  });
});
