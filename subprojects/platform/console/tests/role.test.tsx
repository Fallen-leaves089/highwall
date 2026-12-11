import { describe, expect, it } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { AppShell } from '../src/components/AppShell';
import { CasesPage } from '../src/features/cases/CasesPage';
import { caseFixture, envelope, installFetchMock, renderWithProviders, sessionPayload } from './helpers';

describe('Role handling', () => {
  it('sends the active demo role to the API', async () => {
    const fetchMock = installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload) },
      'GET /api/v1/cases': { body: envelope([caseFixture], { page: 1, page_size: 25, total: 1 }) },
    });
    renderWithProviders(<CasesPage />, '/cases');
    await screen.findByTestId('case-table');

    const headers = fetchMock.mock.calls.map((call) => (call[1]?.headers as Headers | undefined)?.get('x-workbench-role'));
    expect(headers.every((role) => role === 'analyst')).toBe(true);
  });

  it('switches the role from the shell and updates the request header', async () => {
    const fetchMock = installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload) },
      'GET /api/v1/cases': { body: envelope([caseFixture], { page: 1, page_size: 25, total: 1 }) },
    });
    renderWithProviders(<AppShell />, '/cases');
    await screen.findByTestId('role-switcher');

    await userEvent.selectOptions(screen.getByTestId('role-switcher'), 'viewer');

    await waitFor(() => {
      const headers = fetchMock.mock.calls
        .map((call) => (call[1]?.headers as Headers | undefined)?.get('x-workbench-role'))
        .filter((role): role is string => Boolean(role));
      expect(headers[headers.length - 1]).toBe('viewer');
    });
  });

  it('shows the demo badge', async () => {
    installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload) },
      'GET /api/v1/cases': { body: envelope([], { page: 1, page_size: 25, total: 0 }) },
    });
    renderWithProviders(<AppShell />, '/cases');
    expect(await screen.findByTestId('demo-badge')).toHaveTextContent('DEMO MODE');
  });

  it('shows the tenant scope of the identity', async () => {
    installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload) },
      'GET /api/v1/cases': { body: envelope([], { page: 1, page_size: 25, total: 0 }) },
    });
    renderWithProviders(<AppShell />, '/cases');
    expect(await screen.findByTestId('tenant-scope')).toHaveTextContent('tenant-demo');
  });

  it('reports a 403 from the API instead of hiding the action', async () => {
    installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload) },
      'GET /api/v1/audit': {
        status: 403,
        body: {
          error: {
            code: 'forbidden',
            message: 'This action requires the admin role or higher.',
            fields: {},
            request_id: 'req_test',
          },
        },
      },
    });
    const { fetchAudit } = await import('../src/api/workbench');
    await expect(fetchAudit()).rejects.toMatchObject({ status: 403, code: 'forbidden' });
  });
});
