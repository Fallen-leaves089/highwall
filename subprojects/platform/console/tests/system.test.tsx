import { describe, expect, it } from 'vitest';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { SystemPage } from '../src/features/system/SystemPage';
import { envelope, healthFixture, installFetchMock, renderWithProviders, sessionPayload } from './helpers';

describe('SystemPage', () => {
  it('renders every component with its state and counters', async () => {
    installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload) },
      'GET /api/v1/health': { body: envelope(healthFixture) },
    });
    renderWithProviders(<SystemPage />, '/system');

    const table = await screen.findByTestId('health-table');
    expect(within(table).getByTestId('health-healthy')).toBeInTheDocument();
    expect(within(table).getByTestId('health-degraded')).toBeInTheDocument();
    expect(within(table).getByTestId('health-stale')).toBeInTheDocument();
    expect(within(table).getByText('4210')).toBeInTheDocument();
    expect(within(table).getByText('37')).toBeInTheDocument();
  });

  it('shows the masked configuration summary only', async () => {
    installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload) },
      'GET /api/v1/health': { body: envelope(healthFixture) },
    });
    renderWithProviders(<SystemPage />, '/system');

    await screen.findByTestId('health-table');
    await userEvent.click(screen.getAllByRole('button', { name: 'Config' })[0]);

    const config = await screen.findByTestId('config-summary');
    expect(within(config).getByText('edge-01.example.test')).toBeInTheDocument();
    expect(config.textContent).not.toContain('postgres://');
  });

  it('copies a redacted diagnostic summary', async () => {
    const writeText = vi.fn(async (_text: string) => undefined);
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true });

    installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload) },
      'GET /api/v1/health': { body: envelope(healthFixture) },
    });
    renderWithProviders(<SystemPage />, '/system');

    await screen.findByTestId('health-table');
    await userEvent.click(screen.getByTestId('copy-diagnostics'));

    await vi.waitFor(() => {
      expect(writeText).toHaveBeenCalled();
    });
    const copied = String(writeText.mock.calls[0][0]);
    expect(copied).toContain('HighWall APT Workbench');
    expect(copied).not.toContain('postgres://');
    expect(copied).not.toContain('password');
  });
});
