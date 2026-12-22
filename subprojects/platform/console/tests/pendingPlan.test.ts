import { describe, expect, it, beforeEach } from 'vitest';
import {
  EMPTY_DRAFT,
  draftFromBody,
  draftToPayload,
  encodeScopePart,
  newDraftRequestId,
  pendingRequestKey,
  readPendingRequest,
  writePendingRequest,
  type PendingRequest,
} from '../src/features/approvals/pendingPlan';
import type { ResponsePlanRequestBody } from '../src/api/types';

const BODY: ResponsePlanRequestBody = {
  tenant_id: 'tenant-demo',
  action_type: 'quarantine_endpoint',
  target_ids: ['device-lt-4412'],
  target_values: ['Laptop LT-4412'],
  reason: 'Contain suspicious device',
  ttl_seconds: 3600,
  impact_scope: ['Device loses network access'],
  irreversible_risks: [],
};

function pending(overrides: Partial<PendingRequest> = {}): PendingRequest {
  return {
    requestId: 'plan-1',
    tenantId: 'tenant-demo',
    actor: 'demo-analyst',
    body: BODY,
    state: 'unknown',
    ...overrides,
  };
}

describe('Pending request scope', () => {
  beforeEach(() => {
    window.sessionStorage.clear();
  });

  it('keeps the storage slot of two scopes apart', () => {
    expect(pendingRequestKey('a.b', 'c')).not.toBe(pendingRequestKey('a', 'b.c'));
  });

  it('encodes a separator inside a scope part', () => {
    expect(encodeScopePart('a.b')).toBe('a%2Eb');
    expect(pendingRequestKey('a.b', 'c')).toContain('a%2Eb');
  });

  it('does not restore the request of another tenant or identity', () => {
    writePendingRequest('tenant-other', 'other-analyst', pending({ tenantId: 'tenant-other', actor: 'other-analyst' }));
    writePendingRequest('tenant-demo', 'other-analyst', pending({ actor: 'other-analyst' }));

    expect(readPendingRequest('tenant-demo', 'demo-analyst')).toBeNull();
  });

  it('ignores a stored entry that does not belong to the scope', () => {
    window.sessionStorage.setItem(
      pendingRequestKey('tenant-demo', 'demo-analyst'),
      JSON.stringify(pending({ tenantId: 'tenant-other' })),
    );

    expect(readPendingRequest('tenant-demo', 'demo-analyst')).toBeNull();
  });

  it('ignores a stored entry that no longer parses', () => {
    window.sessionStorage.setItem(pendingRequestKey('tenant-demo', 'demo-analyst'), '{not json');

    expect(readPendingRequest('tenant-demo', 'demo-analyst')).toBeNull();
  });

  it('never reads or writes without a complete scope', () => {
    writePendingRequest('', 'demo-analyst', pending());

    expect(readPendingRequest('', 'demo-analyst')).toBeNull();
    expect(readPendingRequest('tenant-demo', '')).toBeNull();
    expect(window.sessionStorage.length).toBe(0);
  });

  it('round trips the request of one scope and drops it on request', () => {
    writePendingRequest('tenant-demo', 'demo-analyst', pending());

    expect(readPendingRequest('tenant-demo', 'demo-analyst')).toEqual(pending());

    writePendingRequest('tenant-demo', 'demo-analyst', null);

    expect(readPendingRequest('tenant-demo', 'demo-analyst')).toBeNull();
  });

  it('mints a request id per draft', () => {
    const first = newDraftRequestId();
    const second = newDraftRequestId();

    expect(first).toMatch(/^plan-[a-z0-9]+-[a-z0-9]+$/);
    expect(second).not.toBe(first);
  });
});

describe('Draft and request body', () => {
  it('restores the draft of a stored body', () => {
    expect(draftFromBody(BODY)).toEqual({
      actionType: 'quarantine_endpoint',
      targets: [{ targetId: 'device-lt-4412', targetValue: 'Laptop LT-4412' }],
      reason: 'Contain suspicious device',
      ttlSeconds: 3600,
      impactScope: ['Device loses network access'],
      irreversibleRisks: [],
    });
  });

  it('drops a target value without a target', () => {
    const draft = {
      ...EMPTY_DRAFT,
      actionType: 'quarantine_endpoint',
      targets: [
        { targetId: 'device-1', targetValue: 'Laptop' },
        { targetId: '', targetValue: 'Orphan value' },
      ],
    };

    const payload = draftToPayload(draft, 'tenant-demo');

    expect(payload.target_ids).toEqual(['device-1']);
    expect(payload.target_values).toEqual(['Laptop']);
  });

  it('keeps one target value per target id', () => {
    // The server refuses a value list whose length differs from the id list.
    const draft = {
      ...EMPTY_DRAFT,
      actionType: 'quarantine_endpoint',
      targets: [
        { targetId: 'device-1', targetValue: 'Laptop' },
        { targetId: 'device-2', targetValue: '' },
      ],
    };

    const payload = draftToPayload(draft, 'tenant-demo');

    expect(payload.target_ids).toEqual(['device-1', 'device-2']);
    expect(payload.target_values).toHaveLength(payload.target_ids.length);
    // The target without a label falls back to its own id.
    expect(payload.target_values).toEqual(['Laptop', 'device-2']);
  });

  it('falls back to the ids when no target carries a label', () => {
    const draft = {
      ...EMPTY_DRAFT,
      actionType: 'quarantine_endpoint',
      targets: [{ targetId: 'device-1', targetValue: '' }],
    };

    const payload = draftToPayload(draft, 'tenant-demo');

    expect(payload.target_values).toEqual(['device-1']);
  });

  it('sends no target values when there is no target', () => {
    const payload = draftToPayload({ ...EMPTY_DRAFT, actionType: 'quarantine_endpoint' }, 'tenant-demo');

    expect(payload.target_ids).toEqual([]);
    expect(payload.target_values).toEqual([]);
  });

  it('sends the tenant of the session with the body', () => {
    const payload = draftToPayload({ ...EMPTY_DRAFT, actionType: 'quarantine_endpoint' }, 'tenant-demo');

    expect(payload.tenant_id).toBe('tenant-demo');
    expect(payload.ttl_seconds).toBe(3600);
  });

  it('round trips a body through the draft', () => {
    const payload = draftToPayload(draftFromBody(BODY), 'tenant-demo');

    expect(payload).toEqual(BODY);
  });
});
