import { describe, expect, it } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { CasesPage } from '../src/features/cases/CasesPage';
import {
  caseFixture,
  envelope,
  installFetchMock,
  renderWithProviders,
  sessionPayload,
} from './helpers';

describe('CasesPage', () => {
  it('renders the case queue with the required columns', async () => {
    installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload) },
      'GET /api/v1/cases': { body: envelope([caseFixture], { page: 1, page_size: 25, total: 1 }) },
    });
    renderWithProviders(<CasesPage />, '/cases');

    expect(await screen.findByTestId('case-table')).toBeInTheDocument();
    const table = within(screen.getByTestId('case-table'));
    expect(table.getByText('Severity')).toBeInTheDocument();
    expect(table.getByText('Status')).toBeInTheDocument();
    expect(table.getByText('Owner')).toBeInTheDocument();
    expect(table.getByText('Entities')).toBeInTheDocument();
    expect(table.getByText('Evidence')).toBeInTheDocument();
    expect(table.getByText('Updated')).toBeInTheDocument();
    expect(screen.getByText(caseFixture.title)).toBeInTheDocument();
    expect(screen.getByTestId('severity-critical')).toBeInTheDocument();
  });

  it('shows the empty state when no case matches the filters', async () => {
    installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload) },
      'GET /api/v1/cases': { body: envelope([], { page: 1, page_size: 25, total: 0 }) },
    });
    renderWithProviders(<CasesPage />, '/cases');

    expect(await screen.findByTestId('empty-state')).toBeInTheDocument();
    expect(screen.getByText('No cases match the current filters')).toBeInTheDocument();
  });

  it('shows a retryable error state when the queue cannot be loaded', async () => {
    installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload) },
      'GET /api/v1/cases': {
        status: 503,
        body: {
          error: { code: 'dependency_failure', message: 'The store is unavailable.', fields: {}, request_id: 'req_test' },
        },
      },
    });
    renderWithProviders(<CasesPage />, '/cases');

    expect(await screen.findByTestId('error-state')).toBeInTheDocument();
    expect(screen.getByText('The store is unavailable.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /retry/i })).toBeInTheDocument();
  });

  it('sends the severity filter to the API', async () => {
    const fetchMock = installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload) },
      'GET /api/v1/cases': { body: envelope([caseFixture], { page: 1, page_size: 25, total: 1 }) },
    });
    renderWithProviders(<CasesPage />, '/cases');
    await screen.findByTestId('case-table');

    await userEvent.selectOptions(screen.getByLabelText('Severity'), 'high');

    await waitFor(() => {
      const calls = fetchMock.mock.calls.map((call) => String(call[0]));
      expect(calls.some((url) => url.includes('severity=high'))).toBe(true);
    });
  });
});
