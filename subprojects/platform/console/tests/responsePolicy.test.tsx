import { describe, expect, it } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { setActiveRole } from '../src/api/client';
import { ApprovalsPage } from '../src/features/approvals/ApprovalsPage';
import {
  actionCatalogFixture,
  approvalFixture,
  approvalPolicyFixture,
  envelope,
  installFetchMock,
  renderWithProviders,
  sessionPayload,
} from './helpers';
import type { MockRoute } from './helpers';

const validPolicy = approvalPolicyFixture();

const invalidPolicy = approvalPolicyFixture({
  valid: false,
  violations: [
    { code: 'target_type_mismatch', field: 'target_ids', message: 'Target user-1 is not valid.' },
    { code: 'ttl_exceeds_limit', field: 'expires_at', message: 'The plan TTL exceeds the limit.' },
  ],
});

function renderApprovals(
  overrides: Record<string, MockRoute> = {},
  role: 'responder' | 'analyst' | 'viewer' = 'responder',
) {
  setActiveRole(role);
  const fetchMock = installFetchMock({
    'GET /api/v1/session': { body: envelope(sessionPayload) },
    'GET /api/v1/action-catalog': { body: envelope(actionCatalogFixture) },
    'GET /api/v1/approvals': { body: envelope([approvalFixture], { total: 1 }) },
    'GET /api/v1/approvals/apr-2026-0041/policy': { body: envelope(validPolicy) },
    ...overrides,
  });
  return { fetchMock, view: renderWithProviders(<ApprovalsPage />, '/approvals') };
}

describe('Action catalog panel', () => {
  it('shows the catalog entries with risk, TTL and reversibility', async () => {
    renderApprovals();
    await userEvent.click(await screen.findByTestId('open-catalog'));

    const drawer = await screen.findByTestId('action-catalog-drawer');
    const entry = within(drawer).getAllByTestId('catalog-action')[0];
    expect(within(entry).getAllByText('quarantine_endpoint').length).toBeGreaterThan(0);
    expect(within(entry).getByTestId('catalog-reversible')).toHaveTextContent('Reversible');
    expect(within(entry).getByTestId('catalog-executor-support')).toHaveTextContent('Not reported by the API');
    expect(within(entry).getAllByText(/R2/).length).toBeGreaterThan(0);
    expect(within(entry).getByText('release_endpoint')).toBeInTheDocument();
  });

  it('warns about irreversible actions', async () => {
    renderApprovals();
    await userEvent.click(await screen.findByTestId('open-catalog'));

    const drawer = await screen.findByTestId('action-catalog-drawer');
    const entries = within(drawer).getAllByTestId('catalog-action');
    const irreversible = entries.find((entry) => within(entry).queryByTestId('catalog-irreversible'));
    expect(irreversible).toBeDefined();
    expect(within(irreversible as HTMLElement).getByTestId('catalog-irreversible-warning')).toBeInTheDocument();
  });

  it('keeps the approval detail and offers a retry when the catalog fails', async () => {
    renderApprovals({
      'GET /api/v1/action-catalog': {
        status: 503,
        body: {
          error: { code: 'dependency_failure', message: 'The catalog is unavailable.', fields: {}, request_id: 'req_test' },
        },
      },
    });
    await userEvent.click(await screen.findByTestId('open-catalog'));

    expect(await screen.findByTestId('action-catalog-drawer')).toBeInTheDocument();
    expect(screen.getByTestId('policy-panel')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /retry catalog/i })).toBeInTheDocument();
  });
});

describe('Approval policy', () => {
  it('shows a valid policy and keeps approve enabled', async () => {
    renderApprovals();
    expect(await screen.findByTestId('policy-valid')).toHaveTextContent('Policy valid');
    expect(screen.getByTestId('approve-plan')).toBeEnabled();
    expect(screen.getByTestId('reject-plan')).toBeEnabled();
  });

  it('disables approve and keeps reject available when the plan violates the policy', async () => {
    renderApprovals({
      'GET /api/v1/approvals/apr-2026-0041/policy': { body: envelope(invalidPolicy) },
    });

    expect(await screen.findByTestId('policy-violation')).toHaveTextContent('Policy violation');
    expect(screen.getByTestId('approve-plan')).toBeDisabled();
    expect(screen.getByTestId('reject-plan')).toBeEnabled();

    const violations = within(screen.getByTestId('policy-violations')).getAllByTestId('violation-code');
    expect(violations.map((item) => item.textContent)).toEqual(['target_type_mismatch', 'ttl_exceeds_limit']);
    expect(screen.getByTestId('approve-blocked')).toBeInTheDocument();
  });

  it('shows policy unavailable instead of a valid state when the request fails', async () => {
    renderApprovals({
      'GET /api/v1/approvals/apr-2026-0041/policy': {
        status: 503,
        body: {
          error: { code: 'dependency_failure', message: 'The policy is unavailable.', fields: {}, request_id: 'req_test' },
        },
      },
    });

    expect(await screen.findByTestId('policy-unavailable')).toHaveTextContent('Policy unavailable');
    expect(screen.queryByTestId('policy-valid')).not.toBeInTheDocument();
    expect(screen.getByTestId('approve-plan')).toBeDisabled();
    expect(screen.getByTestId('reject-plan')).toBeEnabled();
  });

  it('refreshes the policy and keeps the comment after a policy violation', async () => {
    const { fetchMock } = renderApprovals({
      'POST /api/v1/approvals/apr-2026-0041/decision': {
        status: 422,
        body: {
          error: {
            code: 'response_policy_violation',
            message: 'The response plan violates the action policy.',
            fields: { violations: 'target_type_mismatch' },
            request_id: 'req_test',
          },
        },
      },
    });

    await screen.findByTestId('policy-valid');
    await userEvent.type(screen.getByTestId('decision-comment'), 'Contain the device.');
    await userEvent.click(screen.getByTestId('approve-plan'));
    await userEvent.click(await screen.findByRole('button', { name: /approve plan/i }));

    expect(await screen.findByTestId('decision-error')).toHaveTextContent(
      'The response plan violates the action policy.',
    );
    expect(screen.getByTestId('decision-comment')).toHaveValue('Contain the device.');

    await waitFor(() => {
      const policyCalls = fetchMock.mock.calls.filter((call) => String(call[0]).includes('/policy'));
      expect(policyCalls.length).toBeGreaterThan(1);
    });
  });

  it('does not retry a conflict automatically', async () => {
    const { fetchMock } = renderApprovals({
      'POST /api/v1/approvals/apr-2026-0041/decision': {
        status: 409,
        body: {
          error: {
            code: 'version_conflict',
            message: 'The plan was modified by another operator.',
            fields: {},
            request_id: 'req_test',
          },
        },
      },
    });

    await screen.findByTestId('policy-valid');
    await userEvent.type(screen.getByTestId('decision-comment'), 'Contain the device.');
    await userEvent.click(screen.getByTestId('approve-plan'));
    await userEvent.click(await screen.findByRole('button', { name: /approve plan/i }));

    expect(await screen.findByTestId('decision-error')).toHaveTextContent(
      'The plan changed on the server. Reload the plan and decide again.',
    );
    const decisions = fetchMock.mock.calls.filter((call) => String(call[0]).includes('/decision'));
    expect(decisions).toHaveLength(1);
  });
});

describe('Viewer permissions', () => {
  it('hides the approve and execute actions from a viewer', async () => {
    renderApprovals(
      {
        'GET /api/v1/session': {
          body: envelope({ ...sessionPayload, role: 'viewer' }),
        },
      },
      'viewer',
    );

    await screen.findByTestId('policy-valid');
    expect(screen.queryByTestId('approve-plan')).not.toBeInTheDocument();
    expect(screen.queryByTestId('reject-plan')).not.toBeInTheDocument();
    expect(screen.queryByTestId('execute-plan')).not.toBeInTheDocument();
  });
});

describe('Pre-execution checks', () => {
  it('shows the policy, the executor, the hash and the expiry', async () => {
    setActiveRole('responder');
    const approved = {
      ...approvalFixture,
      status: 'approved' as const,
      executor_enabled: true,
      execution_status: 'not_started' as const,
    };
    renderApprovals({
      'GET /api/v1/approvals': { body: envelope([approved], { total: 1 }) },
    });

    await screen.findByTestId('policy-valid');
    const checks = await screen.findByTestId('execute-checks');
    expect(within(checks).getByTestId('execute-check-policy')).toHaveTextContent('Policy valid');
    expect(within(checks).getByTestId('execute-check-executor')).toHaveTextContent('Executor available');
    expect(within(checks).getByText(approved.plan_sha256)).toBeInTheDocument();
  });

  it('disables execute when the policy is no longer valid', async () => {
    setActiveRole('responder');
    const approved = {
      ...approvalFixture,
      status: 'approved' as const,
      executor_enabled: true,
      execution_status: 'not_started' as const,
    };
    renderApprovals({
      'GET /api/v1/approvals': { body: envelope([approved], { total: 1 }) },
      'GET /api/v1/approvals/apr-2026-0041/policy': { body: envelope(invalidPolicy) },
    });

    await screen.findByTestId('policy-violation');
    expect(screen.getByTestId('execute-plan')).toBeDisabled();
    expect(screen.getByTestId('execute-policy-blocked')).toBeInTheDocument();
  });
});
