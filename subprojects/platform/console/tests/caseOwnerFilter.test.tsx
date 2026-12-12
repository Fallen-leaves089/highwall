// Tests for the owner select of the case queue.


import { describe, expect, it } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useLocation } from 'react-router-dom';
import { CasesPage } from '../src/features/cases/CasesPage';
import { caseFixture, envelope, installFetchMock, renderWithProviders, sessionPayload } from './helpers';

const owners = ['analyst-l1', 'analyst-l2', 'platform-ops', 'responder-1', 'unassigned'];

function LocationProbe() {
  const location = useLocation();
  return <output data-testid="location-search">{location.search}</output>;
}

describe('Case owner filter', () => {
  it('renders the owner options as a select like the other filters', async () => {
    installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload) },
      'GET /api/v1/cases/owners': { body: envelope({ owners }) },
      'GET /api/v1/cases': { body: envelope([caseFixture], { page: 1, page_size: 25, total: 1 }) },
    });
    renderWithProviders(<CasesPage />, '/cases');

    const select = (await screen.findByTestId('case-owner-select')) as HTMLSelectElement;
    await screen.findByRole('option', { name: 'analyst-l2' });
    expect(select.tagName).toBe('SELECT');

    await screen.findByRole('option', { name: 'analyst-l1' });
    await waitFor(() => {
      const options = [...select.options].map((option) => option.value);
      expect(options).toEqual(['', 'me', ...owners]);
    });
    expect(screen.getByRole('option', { name: 'All owners' })).toBeInTheDocument();
    expect(screen.getByRole('option', { name: 'Assigned to me' })).toBeInTheDocument();
  });

  it('sends the selected owner to the API', async () => {
    const fetchMock = installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload) },
      'GET /api/v1/cases/owners': { body: envelope({ owners }) },
      'GET /api/v1/cases': { body: envelope([caseFixture], { page: 1, page_size: 25, total: 1 }) },
    });
    renderWithProviders(<CasesPage />, '/cases');

    const select = await screen.findByTestId('case-owner-select');
    await screen.findByRole('option', { name: 'analyst-l2' });
    await userEvent.selectOptions(select, 'analyst-l2');

    await waitFor(() => {
      const call = fetchMock.mock.calls
        .map((entry) => String(entry[0]))
        .filter((url) => url.includes('/api/v1/cases?'))
        .pop();
      expect(call).toContain('owner=analyst-l2');
    });
  });

  it('keeps the owner filter in the URL', async () => {
    installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload) },
      'GET /api/v1/cases/owners': { body: envelope({ owners }) },
      'GET /api/v1/cases': { body: envelope([caseFixture], { page: 1, page_size: 25, total: 1 }) },
    });
    renderWithProviders(
      <>
        <CasesPage />
        <LocationProbe />
      </>,
      '/cases',
    );

    const select = await screen.findByTestId('case-owner-select');
    await screen.findByRole('option', { name: 'analyst-l2' });
    await userEvent.selectOptions(select, 'me');

    await waitFor(() => {
      expect(screen.getByTestId('location-search')).toHaveTextContent('owner=me');
    });
  });
});
