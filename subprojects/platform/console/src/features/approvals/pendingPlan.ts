/**
 * The draft and the lifecycle of its idempotency key.
 *
 * A response plan is created under a request id. When the server never
 * confirms the outcome, the id and the frozen body have to survive a reload
 * so a retry cannot produce a second plan under a new id.
 *
 * The stored request is bound to the tenant and to the trusted subject of the
 * session that created it. A browser tab that switches identity or tenant
 * must never restore the targets, the reason or the request id of the
 * previous identity.
 *
 * The module is deliberately free of React so the lifecycle can be tested
 * without rendering the drawer.
 */

import type { ResponsePlanRequestBody } from '../../api/types';

export interface TargetRow {
  targetId: string;
  targetValue: string;
}

export interface Draft {
  actionType: string;
  targets: TargetRow[];
  reason: string;
  ttlSeconds: number;
  impactScope: string[];
  irreversibleRisks: string[];
}

export const EMPTY_DRAFT: Draft = {
  actionType: '',
  targets: [{ targetId: '', targetValue: '' }],
  reason: '',
  ttlSeconds: 3600,
  impactScope: [],
  irreversibleRisks: [],
};

/**
 * The lifecycle of an unconfirmed request.
 *
 * `in-flight` means the request left the browser and no answer arrived yet.
 * `unknown` means the server never confirmed the result. `conflict` means the
 * server already holds a different plan under the same request id.
 */
export type PendingState = 'in-flight' | 'unknown' | 'conflict';

export interface PendingRequest {
  requestId: string;
  tenantId: string;
  actor: string;
  body: ResponsePlanRequestBody;
  state: PendingState;
}

export const PENDING_REQUEST_KEY = 'highwall.workbench.plan.pending';

/** Mint the idempotency key of a new draft. */
export function newDraftRequestId(): string {
  const random = Math.random().toString(36).slice(2, 10);
  return `plan-${Date.now().toString(36)}-${random}`;
}

/**
 * The storage key is scoped by tenant and by the trusted subject.
 *
 * A browser tab that switches identity or tenant must never restore the
 * targets, the reason or the request id of the previous identity.
 */
export function pendingRequestKey(tenantId: string, actor: string): string {
  return `${PENDING_REQUEST_KEY}.${encodeScopePart(tenantId)}.${encodeScopePart(actor)}`;
}

/**
 * Encode one scope part so that a separator inside a tenant id or a subject
 * cannot collide with another scope.
 */
export function encodeScopePart(value: string): string {
  return encodeURIComponent(value).replace(/\./g, '%2E');
}

/**
 * Read the unconfirmed request of one scope.
 *
 * A stored entry that does not belong to the scope, or that no longer parses,
 * is ignored: the operator then starts from an empty draft instead of
 * inheriting a foreign request id.
 */
export function readPendingRequest(tenantId: string, actor: string): PendingRequest | null {
  if (!tenantId || !actor) {
    return null;
  }
  try {
    const raw = window.sessionStorage.getItem(pendingRequestKey(tenantId, actor));
    if (!raw) {
      return null;
    }
    const parsed = JSON.parse(raw) as PendingRequest;
    if (!parsed.requestId || !parsed.body) {
      return null;
    }
    if (parsed.tenantId !== tenantId || parsed.actor !== actor) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

/**
 * Persist or drop the unconfirmed request of one scope.
 *
 * Storage is optional: a browser that refuses the write still keeps the
 * in memory snapshot that protects the retry.
 */
export function writePendingRequest(
  tenantId: string,
  actor: string,
  value: PendingRequest | null,
): void {
  if (!tenantId || !actor) {
    return;
  }
  try {
    const key = pendingRequestKey(tenantId, actor);
    if (value) {
      window.sessionStorage.setItem(key, JSON.stringify(value));
    } else {
      window.sessionStorage.removeItem(key);
    }
  } catch {
    // Storage is optional. The in memory snapshot still protects the retry.
  }
}

/** Restore the editable draft of a stored request. */
export function draftFromBody(body: ResponsePlanRequestBody): Draft {
  return {
    actionType: body.action_type,
    targets: body.target_ids.map((targetId, index) => ({
      targetId,
      targetValue: body.target_values[index] ?? '',
    })),
    reason: body.reason,
    ttlSeconds: body.ttl_seconds,
    impactScope: [...body.impact_scope],
    irreversibleRisks: [...body.irreversible_risks],
  };
}

/**
 * Build the request body of the draft.
 *
 * A target without an id is dropped. The server accepts either an empty list
 * of target values or exactly one value per target id, so a target without a
 * label falls back to its own id. That is the same fallback the server
 * applies to a plan that carries no labels at all.
 */
export function draftToPayload(draft: Draft, tenantId: string): ResponsePlanRequestBody {
  const targets = draft.targets
    .map((row) => ({ id: row.targetId.trim(), value: row.targetValue.trim() }))
    .filter((row) => row.id.length > 0);
  return {
    tenant_id: tenantId,
    action_type: draft.actionType,
    target_ids: targets.map((row) => row.id),
    target_values: targets.map((row) => (row.value.length > 0 ? row.value : row.id)),
    reason: draft.reason.trim(),
    ttl_seconds: Number(draft.ttlSeconds) || 0,
    impact_scope: draft.impactScope.map((item) => item.trim()).filter(Boolean),
    irreversible_risks: draft.irreversibleRisks.map((item) => item.trim()).filter(Boolean),
  };
}
