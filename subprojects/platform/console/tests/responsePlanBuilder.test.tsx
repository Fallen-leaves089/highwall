import { describe, expect, it } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { setActiveRole } from '../src/api/client';
import { ApprovalsPage } from '../src/features/approvals/ApprovalsPage';
import type { ApprovalRecord, ResponsePlanPreview } from '../src/api/types';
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

const PENDING_KEY = 'highwall.workbench.plan.pending.tenant-demo.demo-analyst';

const policy = approvalPolicyFixture({ approval_id: 'apr-2026-0001' });

const preview: ResponsePlanPreview = {
  candidate: { ...approvalFixture, plan_sha256: 'sha256:preview' } as ApprovalRecord,
  policy,
  valid: true,
  final_plan_requires_submission: true,
};

function installApprovals(extra: Record<string, MockRoute> = {}) {
  return installFetchMock({
    'GET /api/v1/session': { body: envelope(sessionPayload) },
    'GET /api/v1/action-catalog': { body: envelope(actionCatalogFixture) },
    'GET /api/v1/approvals': { body: envelope([approvalFixture], { total: 1 }) },
    'GET /api/v1/approvals/apr-2026-0041/policy': { body: envelope(policy) },
    ...extra,
  });
}

async function openBuilder(role: 'analyst' | 'viewer' = 'analyst') {
  setActiveRole(role);
  const view = renderWithProviders(<ApprovalsPage />, '/approvals');
  const trigger = await screen.findByTestId('open-builder');
  await userEvent.click(trigger);
  await screen.findByTestId('response-plan-builder');
  return view;
}

async function fillPlan(actionType = 'quarantine_endpoint') {
  await userEvent.selectOptions(screen.getByTestId('plan-action'), actionType);
  await userEvent.type(screen.getByTestId('plan-target-id'), 'device-lt-4412');
  await userEvent.type(screen.getByTestId('plan-target-value'), 'Laptop LT-4412');
  await userEvent.type(screen.getByTestId('plan-reason'), 'Contain suspicious device');
}

describe('Response plan builder', () => {
  it('is only offered to an analyst or higher', async () => {
    setActiveRole('viewer');
    installApprovals();
    renderWithProviders(<ApprovalsPage />, '/approvals');
    await screen.findByTestId('open-catalog');
    expect(screen.queryByTestId('open-builder')).not.toBeInTheDocument();
  });

  it('shows the catalog limits of the selected action', async () => {
    installApprovals();
    await openBuilder();
    await userEvent.selectOptions(screen.getByTestId('plan-action'), 'rotate_service_credential');

    const definition = await screen.findByTestId('plan-action-definition');
    expect(within(definition).getByText('R1')).toBeInTheDocument();
    expect(within(definition).getByText('service_account')).toBeInTheDocument();
    expect(within(definition).getByText('4')).toBeInTheDocument();
  });

  it('blocks the submit until a valid preview exists', async () => {
    installApprovals({
      'POST /api/v1/approvals/plans/preview': { body: envelope(preview) },
    });
    await openBuilder();
    await fillPlan();

    expect(screen.getByTestId('plan-submit')).toBeDisabled();
    await userEvent.click(screen.getByTestId('plan-preview'));
    await screen.findByTestId('plan-preview-valid');
    expect(screen.getByTestId('plan-submit')).toBeEnabled();
  });

  it('requires an irreversible risk for an irreversible action', async () => {
    installApprovals({
      'POST /api/v1/approvals/plans/preview': { body: envelope(preview) },
    });
    await openBuilder();
    await userEvent.selectOptions(screen.getByTestId('plan-action'), 'rotate_service_credential');
    await userEvent.type(screen.getByTestId('plan-target-id'), 'user-service-acct');
    await userEvent.type(screen.getByTestId('plan-reason'), 'Rotate the credential');

    expect(await screen.findByTestId('plan-irreversible-required')).toBeInTheDocument();
    expect(screen.getByTestId('plan-preview')).toBeDisabled();
  });

  it('refuses a TTL above the catalog limit and offers the adjustment', async () => {
    installApprovals({
      'POST /api/v1/approvals/plans/preview': { body: envelope(preview) },
    });
    await openBuilder();
    await userEvent.selectOptions(screen.getByTestId('plan-action'), 'quarantine_endpoint');
    await userEvent.type(screen.getByTestId('plan-target-id'), 'device-lt-4412');
    await userEvent.type(screen.getByTestId('plan-reason'), 'Contain suspicious device');
    await userEvent.clear(screen.getByTestId('plan-ttl'));
    await userEvent.type(screen.getByTestId('plan-ttl'), '4000000');

    expect(await screen.findByTestId('plan-ttl-too-large')).toBeInTheDocument();
    expect(screen.getByTestId('plan-preview')).toBeDisabled();

    await userEvent.click(screen.getByTestId('plan-ttl-fix'));
    expect(screen.getByTestId('plan-ttl')).toHaveValue(2592000);
    expect(screen.queryByTestId('plan-ttl-too-large')).not.toBeInTheDocument();
  });

  it('creates the plan and shows the final plan hash of the pending approval', async () => {
    const created = { ...approvalFixture, approval_id: 'apr-2026-0099', plan_sha256: 'sha256:final' };
    installApprovals({
      'POST /api/v1/approvals/plans/preview': { body: envelope(preview) },
      'POST /api/v1/approvals': { body: envelope({ approval: created, created: true }) },
    });
    await openBuilder();
    await fillPlan();
    await userEvent.click(screen.getByTestId('plan-preview'));
    await screen.findByTestId('plan-preview-valid');
    await userEvent.click(screen.getByTestId('plan-submit'));

    // The console enters the generated pending approval and shows the hash the
    // server returned, not the preview hash.
    const banner = await screen.findByTestId('created-plan-banner');
    expect(banner.textContent).toContain('apr-2026-0099');
    expect(banner.textContent).toContain('sha256:final');
    expect(banner.textContent).not.toContain('sha256:preview');
  });

  it('freezes the submitted body so a retry cannot change the plan', async () => {
    const fetchMock = installApprovals({
      'POST /api/v1/approvals/plans/preview': { body: envelope(preview) },
      'POST /api/v1/approvals': { status: 0, body: {} },
    });
    await openBuilder();
    await fillPlan();
    await userEvent.click(screen.getByTestId('plan-preview'));
    await screen.findByTestId('plan-preview-valid');
    await userEvent.click(screen.getByTestId('plan-submit'));
    await screen.findByTestId('plan-outcome-unknown');

    // The draft is locked while the outcome is unknown.
    expect(screen.getByTestId('plan-target-id')).toBeDisabled();
    expect(screen.getByTestId('plan-reason')).toBeDisabled();

    await userEvent.click(screen.getByTestId('plan-retry-same-id'));

    await waitFor(() => {
      const submits = fetchMock.mock.calls.filter((call) => String(call[0]).endsWith('/api/v1/approvals'));
      expect(submits.length).toBeGreaterThanOrEqual(2);
      const bodies = submits.map((call) => String(call[1]?.body));
      expect(bodies[0]).toBe(bodies[1]);
    });
  });

  it('protects the draft when the drawer is closed with an unknown outcome', async () => {
    installApprovals({
      'POST /api/v1/approvals/plans/preview': { body: envelope(preview) },
      'POST /api/v1/approvals': { status: 0, body: {} },
    });
    await openBuilder();
    await fillPlan();
    await userEvent.click(screen.getByTestId('plan-preview'));
    await screen.findByTestId('plan-preview-valid');
    await userEvent.click(screen.getByTestId('plan-submit'));
    await screen.findByTestId('plan-outcome-unknown');

    const closeButtons = within(screen.getByTestId('response-plan-builder')).getAllByRole('button', {
      name: 'Close detail panel',
    });
    await userEvent.click(closeButtons[closeButtons.length - 1]);

    expect(await screen.findByTestId('confirm-dialog')).toBeInTheDocument();
    expect(screen.getByTestId('response-plan-builder')).toBeInTheDocument();
  });

  it('blocks the submit after an idempotency conflict', async () => {
    installApprovals({
      'POST /api/v1/approvals/plans/preview': { body: envelope(preview) },
      'POST /api/v1/approvals': {
        status: 409,
        body: {
          error: {
            code: 'idempotency_key_reused',
            message: 'The idempotency key was already used for a different response plan.',
            fields: {},
            request_id: 'req_test',
          },
        },
      },
    });
    await openBuilder();
    await fillPlan();
    await userEvent.click(screen.getByTestId('plan-preview'));
    await screen.findByTestId('plan-preview-valid');
    await userEvent.click(screen.getByTestId('plan-submit'));

    expect(await screen.findByTestId('plan-submit-error')).toHaveTextContent(
      'The idempotency key was already used for a different response plan.',
    );
    expect(screen.getByTestId('plan-conflict')).toBeInTheDocument();
    expect(screen.getByTestId('plan-submit')).toBeDisabled();
  });

  it('shows the concrete violation after a rejected submit', async () => {
    const violatingPreview: ResponsePlanPreview = {
      ...preview,
      valid: false,
      policy: {
        ...policy,
        valid: false,
        violations: [
          { code: 'target_type_mismatch', field: 'target_ids', message: 'Target user-1 is not valid.' },
        ],
      },
    };
    let previewCalls = 0;
    installApprovals({
      'POST /api/v1/approvals/plans/preview': {
        respond: (call) => {
          previewCalls += 1;
          return { body: envelope(call.index === 0 ? preview : violatingPreview) };
        },
      },
      'POST /api/v1/approvals': {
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

    await openBuilder();
    await fillPlan();
    await userEvent.click(screen.getByTestId('plan-preview'));
    await screen.findByTestId('plan-preview-valid');
    await userEvent.click(screen.getByTestId('plan-submit'));

    expect(await screen.findByTestId('plan-submit-error')).toHaveTextContent(
      'The response plan violates the action policy.',
    );
    // The refreshed preview reports the concrete violation.
    expect(await screen.findByTestId('plan-preview-violation')).toBeInTheDocument();
    const violations = within(screen.getByTestId('plan-preview-violations')).getAllByText('target_type_mismatch');
    expect(violations.length).toBeGreaterThan(0);
    expect(screen.getByTestId('plan-submit')).toBeDisabled();
    expect(previewCalls).toBeGreaterThanOrEqual(2);
  });

  it('restores an unconfirmed request after a reload instead of minting a new id', async () => {
    installApprovals({
      'POST /api/v1/approvals/plans/preview': { body: envelope(preview) },
      'POST /api/v1/approvals': { status: 0, body: {} },
    });
    const view = await openBuilder();
    await fillPlan();
    await userEvent.click(screen.getByTestId('plan-preview'));
    await screen.findByTestId('plan-preview-valid');
    await userEvent.click(screen.getByTestId('plan-submit'));
    await screen.findByTestId('plan-outcome-unknown');

    const stored = window.sessionStorage.getItem(PENDING_KEY);
    expect(stored).toBeTruthy();
    const pending = JSON.parse(stored as string) as {
      requestId: string;
      state: string;
      tenantId: string;
      actor: string;
      body: { target_ids: string[] };
    };
    expect(pending.body.target_ids).toEqual(['device-lt-4412']);
    expect(pending.tenantId).toBe('tenant-demo');
    expect(pending.actor).toBe('demo-analyst');
    expect(pending.state).toBe('unknown');

    // A reload must restore the same request id and keep the draft locked.
    view.unmount();
    renderWithProviders(<ApprovalsPage />, '/approvals');
    await userEvent.click(await screen.findByTestId('open-builder'));

    expect(await screen.findByTestId('plan-outcome-unknown')).toBeInTheDocument();
    expect(screen.getByTestId('plan-target-id')).toBeDisabled();
    const requestIdText = screen.getByText(/Draft request id:/).textContent ?? '';
    expect(requestIdText).toContain(pending.requestId);
  });

  it('stores the request id before the request leaves the browser', async () => {
    installApprovals({
      'POST /api/v1/approvals/plans/preview': { body: envelope(preview) },
      'POST /api/v1/approvals': {
        // The answer never arrives: the browser is reloaded while the plan is
        // still in flight.
        respond: () => new Promise<never>(() => undefined),
      },
    });

    const view = await openBuilder();
    await fillPlan();
    await userEvent.click(screen.getByTestId('plan-preview'));
    await screen.findByTestId('plan-preview-valid');
    await userEvent.click(screen.getByTestId('plan-submit'));

    // The request id and the frozen body are stored before the answer
    // arrives, not in the error callback.
    await waitFor(() => {
      expect(window.sessionStorage.getItem(PENDING_KEY)).toBeTruthy();
    });
    const stored = JSON.parse(window.sessionStorage.getItem(PENDING_KEY) as string) as {
      requestId: string;
      state: string;
      body: { target_ids: string[] };
    };
    expect(stored.state).toBe('in-flight');
    expect(stored.body.target_ids).toEqual(['device-lt-4412']);

    // A reload while the request is in flight keeps the same request id.
    view.unmount();
    renderWithProviders(<ApprovalsPage />, '/approvals');
    await userEvent.click(await screen.findByTestId('open-builder'));

    expect(await screen.findByTestId('plan-outcome-unknown')).toBeInTheDocument();
    const requestIdText = screen.getByText(/Draft request id:/).textContent ?? '';
    expect(requestIdText).toContain(stored.requestId);
  });

  it('does not restore a pending request of another tenant or identity', async () => {
    installApprovals();
    const body = {
      tenant_id: 'tenant-other',
      action_type: 'quarantine_endpoint',
      target_ids: ['device-other'],
      target_values: ['Other device'],
      reason: 'Another identity draft',
      ttl_seconds: 3600,
      impact_scope: [],
      irreversible_risks: [],
    };
    window.sessionStorage.setItem(
      'highwall.workbench.plan.pending.tenant-other.other-analyst',
      JSON.stringify({
        requestId: 'plan-other',
        tenantId: 'tenant-other',
        actor: 'other-analyst',
        body,
        state: 'unknown',
      }),
    );
    window.sessionStorage.setItem(
      'highwall.workbench.plan.pending.tenant-demo.other-analyst',
      JSON.stringify({
        requestId: 'plan-other',
        tenantId: 'tenant-demo',
        actor: 'other-analyst',
        body,
        state: 'unknown',
      }),
    );

    await openBuilder();

    // Another tenant or identity never sees the stored draft.
    expect(screen.queryByTestId('plan-outcome-unknown')).not.toBeInTheDocument();
    expect(screen.getByTestId('plan-target-id')).toHaveValue('');
    expect(screen.getByTestId('plan-reason')).toHaveValue('');
    expect(screen.getByText(/Draft request id:/).textContent ?? '').not.toContain('plan-other');
    expect(screen.getByText(/Draft request id:/).textContent ?? '').not.toContain('plan-collide');
  });

  it('keeps the scope parts unambiguous when a tenant id contains a separator', async () => {
    const scopedSession = { ...sessionPayload, subject: 'c', tenants: ['a.b'] };
    installApprovals({
      'GET /api/v1/session': { body: envelope(scopedSession) },
    });

    const body = {
      tenant_id: 'a.b',
      action_type: 'quarantine_endpoint',
      target_ids: ['device-collide'],
      target_values: ['Colliding device'],
      reason: 'A tenant id with a separator',
      ttl_seconds: 3600,
      impact_scope: [],
      irreversible_risks: [],
    };
    // "a.b" + "c" must not share the storage slot of "a" + "b.c": the
    // separator inside a scope part is encoded.
    window.sessionStorage.setItem(
      'highwall.workbench.plan.pending.a.b.c',
      JSON.stringify({
        requestId: 'plan-collide',
        tenantId: 'a.b',
        actor: 'c',
        body,
        state: 'unknown',
      }),
    );

    await openBuilder();

    expect(screen.queryByTestId('plan-outcome-unknown')).not.toBeInTheDocument();
    expect(screen.getByTestId('plan-target-id')).toHaveValue('');
  });

  it('shows the preview error and offers a retry', async () => {
    installApprovals({
      'POST /api/v1/approvals/plans/preview': {
        status: 503,
        body: {
          error: {
            code: 'dependency_failure',
            message: 'The preview service is unavailable.',
            fields: {},
            request_id: 'req_test',
          },
        },
      },
    });
    await openBuilder();
    await fillPlan();
    await userEvent.click(screen.getByTestId('plan-preview'));

    const error = await screen.findByTestId('plan-preview-error');
    expect(error).toHaveTextContent('The preview service is unavailable.');
    expect(screen.getByTestId('plan-preview-retry')).toBeInTheDocument();
    expect(screen.queryByTestId('plan-preview-valid')).not.toBeInTheDocument();
  });

  it('completes the correction loop after a policy violation', async () => {
    // The server tightens the TTL limit between the preview and the create.
    // The operator has to correct the TTL before the plan is accepted.
    const tightenedLimit = 86400;
    let serverTtlLimit = 2592000;
    const previewBodies: Array<{ ttl_seconds: number }> = [];
    const createBodies: Array<{ ttl_seconds: number }> = [];
    const violatingPreview: ResponsePlanPreview = {
      ...preview,
      valid: false,
      policy: {
        ...policy,
        valid: false,
        violations: [
          { code: 'ttl_exceeds_limit', field: 'expires_at', message: 'The plan TTL exceeds the limit.' },
        ],
      },
    };
    installApprovals({
      'POST /api/v1/approvals/plans/preview': {
        respond: (call) => {
          const body = call.body as { ttl_seconds: number };
          previewBodies.push(body);
          if (body.ttl_seconds > serverTtlLimit) {
            return { body: envelope(violatingPreview) };
          }
          return { body: envelope(preview) };
        },
      },      'POST /api/v1/approvals': {
        respond: (call) => {
          const body = call.body as { ttl_seconds: number };
          createBodies.push(body);
          // The policy was tightened, so the revalidation at create time fails.
          serverTtlLimit = tightenedLimit;
          if (body.ttl_seconds > serverTtlLimit) {
            return {
              status: 422,
              body: {
                error: {
                  code: 'response_policy_violation',
                  message: 'The response plan violates the action policy.',
                  fields: { violations: 'ttl_exceeds_limit' },
                  request_id: 'req_test',
                },
              },
            };
          }
          return {
            body: envelope({ approval: { ...approvalFixture, approval_id: 'apr-2026-0099' }, created: true }),
          };
        },
      },
    });

    await openBuilder();
    await fillPlan();
    await userEvent.clear(screen.getByTestId('plan-ttl'));
    await userEvent.type(screen.getByTestId('plan-ttl'), '100000');
    await userEvent.click(screen.getByTestId('plan-preview'));
    await screen.findByTestId('plan-preview-valid');
    await userEvent.click(screen.getByTestId('plan-submit'));

    // The refreshed preview reports the concrete violation.
    expect(await screen.findByTestId('plan-preview-violation')).toBeInTheDocument();
    expect(
      within(screen.getByTestId('plan-preview-violations')).getAllByText('ttl_exceeds_limit').length,
    ).toBeGreaterThan(0);
    expect(screen.getByTestId('plan-submit')).toBeDisabled();

    // The operator corrects the TTL and previews the corrected plan.
    await userEvent.clear(screen.getByTestId('plan-ttl'));
    await userEvent.type(screen.getByTestId('plan-ttl'), '3600');
    await userEvent.click(screen.getByTestId('plan-preview'));
    await screen.findByTestId('plan-preview-valid');
    expect(screen.getByTestId('plan-submit')).toBeEnabled();

    // The third preview really carries the corrected TTL.
    expect(previewBodies).toHaveLength(3);
    expect(previewBodies[0].ttl_seconds).toBe(100000);
    expect(previewBodies[1].ttl_seconds).toBe(100000);
    expect(previewBodies[2].ttl_seconds).toBe(3600);

    await userEvent.click(screen.getByTestId('plan-submit'));
    const banner = await screen.findByTestId('created-plan-banner');
    expect(banner.textContent).toContain('apr-2026-0099');
    expect(createBodies).toHaveLength(2);
    expect(createBodies[0].ttl_seconds).toBe(100000);
    expect(createBodies[1].ttl_seconds).toBe(3600);
  });

  it('reuses the same request id for a network retry', async () => {
    const fetchMock = installApprovals({
      'POST /api/v1/approvals/plans/preview': { body: envelope(preview) },
      'POST /api/v1/approvals': {
        status: 0,
        body: {},
      },
    });
    await openBuilder();
    await fillPlan();
    await userEvent.click(screen.getByTestId('plan-preview'));
    await screen.findByTestId('plan-preview-valid');
    await userEvent.click(screen.getByTestId('plan-submit'));

    expect(await screen.findByTestId('plan-outcome-unknown')).toBeInTheDocument();

    await userEvent.click(screen.getByTestId('plan-retry-same-id'));
    await waitFor(() => {
      const submits = fetchMock.mock.calls.filter((call) => String(call[0]).endsWith('/api/v1/approvals'));
      expect(submits.length).toBeGreaterThanOrEqual(2);
      const ids = submits.map((call) => (call[1]?.headers as Headers | undefined)?.get('x-request-id'));
      expect(ids[0]).toBeTruthy();
      expect(new Set(ids).size).toBe(1);
    });
  });

  it('asks before a new draft discards an unconfirmed submission', async () => {
    installApprovals({
      'POST /api/v1/approvals/plans/preview': { body: envelope(preview) },
      'POST /api/v1/approvals': { status: 0, body: {} },
    });
    await openBuilder();
    await fillPlan();
    await userEvent.click(screen.getByTestId('plan-preview'));
    await screen.findByTestId('plan-preview-valid');
    await userEvent.click(screen.getByTestId('plan-submit'));
    await screen.findByTestId('plan-outcome-unknown');

    await userEvent.click(screen.getByTestId('plan-reset'));
    expect(await screen.findByTestId('confirm-dialog')).toBeInTheDocument();
    expect(screen.getByText(/The last submission was not confirmed/)).toBeInTheDocument();
  });

  it('shows the server reason for an idempotency conflict', async () => {
    installApprovals({
      'POST /api/v1/approvals/plans/preview': { body: envelope(preview) },
      'POST /api/v1/approvals': {
        status: 409,
        body: {
          error: {
            code: 'idempotency_key_reused',
            message: 'The idempotency key was already used for a different response plan.',
            fields: {},
            request_id: 'req_test',
          },
        },
      },
    });
    await openBuilder();
    await fillPlan();
    await userEvent.click(screen.getByTestId('plan-preview'));
    await screen.findByTestId('plan-preview-valid');
    await userEvent.click(screen.getByTestId('plan-submit'));

    expect(await screen.findByTestId('plan-submit-error')).toHaveTextContent(
      'The idempotency key was already used for a different response plan.',
    );
  });

  it('refreshes the preview after a policy violation', async () => {
    const fetchMock = installApprovals({
      'POST /api/v1/approvals/plans/preview': { body: envelope(preview) },
      'POST /api/v1/approvals': {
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
    await openBuilder();
    await fillPlan();
    await userEvent.click(screen.getByTestId('plan-preview'));
    await screen.findByTestId('plan-preview-valid');
    await userEvent.click(screen.getByTestId('plan-submit'));

    expect(await screen.findByTestId('plan-submit-error')).toHaveTextContent(
      'The response plan violates the action policy.',
    );
    await waitFor(() => {
      const previews = fetchMock.mock.calls.filter((call) => String(call[0]).includes('/plans/preview'));
      expect(previews.length).toBeGreaterThanOrEqual(2);
    });
  });
});
