import { describe, expect, it } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { ApprovalsPage } from '../src/features/approvals/ApprovalsPage';
import { setActiveRole } from '../src/api/client';
import {
  approvalFixture,
  envelope,
  installFetchMock,
  renderWithProviders,
  sessionPayload,
} from './helpers';

function renderApprovals() {
  return renderWithProviders(<ApprovalsPage />, '/approvals');
}

describe('ApprovalsPage', () => {
  it('shows the risk, the impact scope and the plan hash', async () => {
    installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload) },
      'GET /api/v1/approvals': { body: envelope([approvalFixture], { page: 1, page_size: 25, total: 1 }) },
    });
    renderApprovals();

    const table = await screen.findByTestId('approval-table');
    expect(within(table).getByText('apr-2026-0041')).toBeInTheDocument();
    expect(within(table).getByTestId('risk-R2')).toBeInTheDocument();

    expect(await screen.findByTestId('plan-hash')).toHaveTextContent('sha256:plan');
    expect(screen.getByText('Device loses network access')).toBeInTheDocument();
    expect(screen.getByText('Forensic state can be lost')).toBeInTheDocument();
  });

  it('separates the approval status from the execution status', async () => {
    installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload) },
      'GET /api/v1/approvals': { body: envelope([approvalFixture], { page: 1, page_size: 25, total: 1 }) },
    });
    renderApprovals();

    await screen.findByTestId('approval-table');
    const execution = await screen.findByTestId('execution-status');
    expect(within(execution).getByText('not started')).toBeInTheDocument();
    expect(screen.getAllByTestId('approval-pending').length).toBeGreaterThan(0);
  });

  it('requires a decision comment and confirms before deciding', async () => {
    setActiveRole('responder');
    const fetchMock = installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload) },
      'GET /api/v1/approvals': { body: envelope([approvalFixture], { page: 1, page_size: 25, total: 1 }) },
      'POST /api/v1/approvals/apr-2026-0041/decision': {
        body: envelope({ ...approvalFixture, status: 'rejected', decided_by: 'demo-responder' }),
      },
    });
    renderApprovals();

    await screen.findByTestId('approval-table');
    await userEvent.click(screen.getByTestId('reject-plan'));

    expect(await screen.findByTestId('confirm-dialog')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: /reject plan/i }));

    expect(await screen.findByTestId('decision-error')).toHaveTextContent(
      'A decision comment is required and is written to the audit trail.',
    );
    const decisions = fetchMock.mock.calls.filter((call) => String(call[0]).includes('/decision'));
    expect(decisions).toHaveLength(0);
  });

  it('sends the plan hash with the decision', async () => {
    setActiveRole('responder');
    const fetchMock = installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload) },
      'GET /api/v1/approvals': { body: envelope([approvalFixture], { page: 1, page_size: 25, total: 1 }) },
      'POST /api/v1/approvals/apr-2026-0041/decision': {
        body: envelope({ ...approvalFixture, status: 'rejected', decided_by: 'demo-responder' }),
      },
    });
    renderApprovals();

    await screen.findByTestId('approval-table');
    await userEvent.type(screen.getByTestId('decision-comment'), 'Rotation would break the pipeline.');
    await userEvent.click(screen.getByTestId('reject-plan'));
    await userEvent.click(await screen.findByRole('button', { name: /reject plan/i }));

    await waitFor(() => {
      const decision = fetchMock.mock.calls.find((call) => String(call[0]).includes('/decision'));
      expect(decision).toBeDefined();
      const payload = JSON.parse(String(decision?.[1]?.body));
      expect(payload.decision).toBe('reject');
      expect(payload.plan_sha256).toBe('sha256:plan');
      expect(payload.comment).toContain('Rotation would break the pipeline.');
    });
  });

  it('hides the decision controls from the analyst role', async () => {
    setActiveRole('analyst');
    installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload) },
      'GET /api/v1/approvals': { body: envelope([approvalFixture], { page: 1, page_size: 25, total: 1 }) },
    });
    renderApprovals();

    await screen.findByTestId('approval-table');
    expect(await screen.findByTestId('decision-denied')).toBeInTheDocument();
    expect(screen.queryByTestId('approve-plan')).not.toBeInTheDocument();
  });
});
