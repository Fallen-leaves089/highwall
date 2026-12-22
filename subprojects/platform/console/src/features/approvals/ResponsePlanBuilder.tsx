import { useCallback, useMemo, useRef, useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { Plus, Trash2 } from 'lucide-react';
import { ApiError } from '../../api/client';
import { createResponsePlan, fetchActionCatalog, previewResponsePlan } from '../../api/workbench';
import type { ApprovalRecord, ResponsePlanPreview, ResponsePlanRequestBody } from '../../api/types';
import { ConfirmDialog } from '../../components/ConfirmDialog';
import { Drawer } from '../../components/Drawer';
import { ErrorState, LoadingState } from '../../components/StateBlocks';
import { useTranslation } from '../../i18n/useTranslation';
import { actionDescription, actionTitle, findAction, violationMessage } from '../../i18n/responseTerms';
import { useSession } from '../../state/useSession';
import { PlanListEditor } from './PlanListEditor';
import {
  EMPTY_DRAFT,
  draftFromBody,
  draftToPayload,
  newDraftRequestId,
  readPendingRequest,
  writePendingRequest,
  type Draft,
  type PendingRequest,
  type PendingState,
} from './pendingPlan';

interface ResponsePlanBuilderProps {
  open: boolean;
  onClose: () => void;
  onCreated: (approval: ApprovalRecord) => void;
}

/**
 * The submission state of the draft.
 *
 * `unknown` means the server never confirmed the result. The submitted body
 * is then frozen and the draft is locked: the operator may retry the frozen
 * request with the same id, or explicitly abandon it. Editing the draft would
 * turn the retry into a different plan under the same id.
 */
type SubmissionState = 'idle' | 'pending' | 'unknown' | 'confirmed' | 'conflict';

export function ResponsePlanBuilder({ open, onClose, onCreated }: ResponsePlanBuilderProps) {
  const { t } = useTranslation();
  const { session } = useSession();
  const tenantId = session?.tenants[0] ?? '';
  const actor = session?.subject ?? '';

  /**
   * An unconfirmed request survives a reload.
   *
   * The stored request is bound to the tenant and to the trusted subject of
   * the current session, so another identity in the same browser tab never
   * sees the targets, the reason or the request id of a previous identity.
   * The parent remounts the drawer when the session changes, so the restore
   * always runs against the identity that is on screen.
   */
  const [pendingRequest] = useState(() => readPendingRequest(tenantId, actor));
  const [draft, setDraft] = useState<Draft>(() =>
    pendingRequest ? draftFromBody(pendingRequest.body) : EMPTY_DRAFT,
  );
  const [preview, setPreview] = useState<ResponsePlanPreview | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [previewError, setPreviewError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(() =>
    pendingRequest ? t('approvals.builderRestored') : null,
  );
  const [created, setCreated] = useState<ApprovalRecord | null>(null);
  const [submission, setSubmission] = useState<SubmissionState>(() =>
    pendingRequest ? (pendingRequest.state === 'conflict' ? 'conflict' : 'unknown') : 'idle',
  );
  const [abandonOpen, setAbandonOpen] = useState(false);
  const [requestId, setRequestId] = useState(
    () => pendingRequest?.requestId ?? newDraftRequestId(),
  );
  // The body that was sent with the current request id. A retry has to send
  // exactly this snapshot, never the current draft.
  const submittedBodyRef = useRef<ResponsePlanRequestBody | null>(pendingRequest?.body ?? null);

  const catalogQuery = useQuery({
    queryKey: ['action-catalog'],
    queryFn: fetchActionCatalog,
    enabled: open,
  });
  const actions = useMemo(() => catalogQuery.data?.data.actions ?? [], [catalogQuery.data]);

  const persistPending = useCallback(
    (body: ResponsePlanRequestBody, state: PendingState) => {
      const pending: PendingRequest = { requestId, tenantId, actor, body, state };
      writePendingRequest(tenantId, actor, pending);
    },
    [actor, requestId, tenantId],
  );

  const clearPending = useCallback(() => {
    writePendingRequest(tenantId, actor, null);
  }, [actor, tenantId]);

  const update = useCallback((change: Partial<Draft>) => {
    setDraft((current) => ({ ...current, ...change }));
    setPreview(null);
    setCreated(null);
    setNotice(null);
  }, []);

  const payload = useCallback((): ResponsePlanRequestBody => draftToPayload(draft, tenantId), [draft, tenantId]);

  const definition = useMemo(
    () => findAction(actions, draft.actionType),
    [actions, draft.actionType],
  );

  const limit = definition?.max_ttl_seconds ?? 0;
  const targetCount = draft.targets.filter((row) => row.targetId.trim()).length;
  const missingTargets = targetCount === 0;
  const tooManyTargets = definition ? targetCount > definition.max_targets : false;
  const ttlTooLarge = limit > 0 && Number(draft.ttlSeconds) > limit;
  const missingReason = draft.reason.trim().length === 0;
  const missingIrreversibleRisk =
    definition !== undefined && !definition.reversible && draft.irreversibleRisks.every((item) => item.trim().length === 0);
  const missingTenant = tenantId.length === 0;
  const formValid =
    Boolean(draft.actionType) &&
    !missingTargets &&
    !tooManyTargets &&
    !ttlTooLarge &&
    !missingReason &&
    !missingIrreversibleRisk &&
    !missingTenant;

  // The draft is locked while a submission is in flight or unconfirmed.
  const locked = submission === 'pending' || submission === 'unknown';

  const previewMutation = useMutation({
    mutationFn: (body: ResponsePlanRequestBody) => previewResponsePlan(body),
    onSuccess: (envelope) => {
      setPreview(envelope.data);
      setPreviewError(null);
    },
    onError: (error) => {
      setPreview(null);
      setPreviewError(
        error instanceof ApiError ? error.message : t('approvals.builderPreviewFailed'),
      );
    },
  });

  const submitMutation = useMutation({
    mutationFn: (variables: { body: ResponsePlanRequestBody; requestId: string }) =>
      createResponsePlan(variables.body, variables.requestId),
    onSuccess: (envelope) => {
      setCreated(envelope.data.approval);
      setPreview(null);
      setSubmitError(null);
      setNotice(null);
      setSubmission('confirmed');
      clearPending();
      onCreated(envelope.data.approval);
    },
    onError: (error) => {
      if (error instanceof ApiError && error.status === 409) {
        // The server knows this request id and it holds a different plan.
        setSubmitError(error.message);
        setSubmission('conflict');
        setPreview(null);
        // The id stays reserved: a reload must not mint a new id for the same
        // draft.
        const frozen = submittedBodyRef.current;
        if (frozen) {
          persistPending(frozen, 'conflict');
        }
        return;
      }
      if (error instanceof ApiError && error.status === 422) {
        // The plan was rejected before it was created, so the request id was
        // not consumed. The server revalidates risk, TTL and target rules.
        setSubmitError(error.message);
        setSubmission('idle');
        setPreview(null);
        clearPending();
        previewMutation.mutate(payload());
        return;
      }
      if (error instanceof ApiError && (error.status === 0 || error.status >= 500)) {
        // The outcome is unknown: the plan may already exist on the server.
        setSubmitError(error.message);
        setSubmission('unknown');
        const frozen = submittedBodyRef.current;
        if (frozen) {
          persistPending(frozen, 'unknown');
        }
        return;
      }
      // Every other rejection means the plan was not created.
      setSubmitError(error instanceof ApiError ? error.message : t('approvals.builderConflict'));
      setSubmission('idle');
      clearPending();
    },
  });

  const submit = useCallback(() => {
    const body = payload();
    submittedBodyRef.current = body;
    // The request id and the frozen body are persisted before the request is
    // sent. A reload or a crash while the request is in flight must not
    // produce a second plan under a new id.
    persistPending(body, 'in-flight');
    setSubmitError(null);
    setSubmission('pending');
    submitMutation.mutate({ body, requestId });
  }, [payload, persistPending, requestId, submitMutation]);

  const retrySubmitted = useCallback(() => {
    const body = submittedBodyRef.current;
    if (!body) {
      return;
    }
    persistPending(body, 'in-flight');
    setSubmission('pending');
    submitMutation.mutate({ body, requestId });
  }, [persistPending, requestId, submitMutation]);

  const clampTtlToLimit = useCallback(() => {
    if (!definition || limit <= 0) {
      return;
    }
    if (Number(draft.ttlSeconds) <= limit) {
      return;
    }
    setDraft((current) => ({ ...current, ttlSeconds: limit }));
    setNotice(t('approvals.builderTtlAdjusted'));
  }, [definition, draft.ttlSeconds, limit, t]);

  const startNewDraft = useCallback(() => {
    setDraft(EMPTY_DRAFT);
    setPreview(null);
    setSubmitError(null);
    setPreviewError(null);
    setNotice(null);
    setCreated(null);
    setSubmission('idle');
    submittedBodyRef.current = null;
    clearPending();
    setRequestId(newDraftRequestId());
  }, [clearPending]);

  const requestAbandon = useCallback(() => {
    if (submission === 'pending') {
      // The request is in flight; closing would lose its outcome.
      return;
    }
    if (submission === 'unknown') {
      setAbandonOpen(true);
      return;
    }
    startNewDraft();
    onClose();
  }, [onClose, startNewDraft, submission]);

  return (
    <Drawer
      open={open}
      title={t('approvals.builderTitle')}
      subtitle={t('approvals.builderDescription')}
      onClose={requestAbandon}
      testId="response-plan-builder"
    >
      {catalogQuery.isPending ? (
        <LoadingState label={t('approvals.catalogLoading')} />
      ) : catalogQuery.isError ? (
        <ErrorState
          title={t('approvals.catalogUnavailable')}
          message={catalogQuery.error instanceof Error ? catalogQuery.error.message : t('approvals.catalogUnavailableDescription')}
          onRetry={() => void catalogQuery.refetch()}
          retryLabel={t('approvals.catalogRetry')}
        />
      ) : (
        <div className="drawer__stack">
          <section className="detail-block">
            <h3 className="detail-block__title">{t('approvals.builderAction')}</h3>
            <label htmlFor="plan-action">
              {t('approvals.builderAction')}
              <select
                id="plan-action"
                value={draft.actionType}
                disabled={locked}
                onChange={(event) => {
                  const actionType = event.target.value;
                  const next = findAction(actions, actionType);
                  update({
                    actionType,
                    ttlSeconds:
                      next && Number(draft.ttlSeconds) > next.max_ttl_seconds ? next.max_ttl_seconds : draft.ttlSeconds,
                  });
                }}
                data-testid="plan-action"
              >
                <option value="">{t('approvals.builderChooseAction')}</option>
                {actions.map((action) => (
                  <option key={action.action_type} value={action.action_type}>
                    {actionTitle(t, action.action_type, action.title)}
                  </option>
                ))}
              </select>
            </label>
            {definition ? (
              <>
                <p className="prose">{actionDescription(t, definition.action_type, definition.description)}</p>
                <dl className="detail-grid" data-testid="plan-action-definition">
                  <div>
                    <dt>{t('approvals.catalogMinRisk')}</dt>
                    <dd>{definition.risk_level}</dd>
                  </div>
                  <div>
                    <dt>{t('approvals.catalogTargetType')}</dt>
                    <dd className="mono">{definition.target_type}</dd>
                  </div>
                  <div>
                    <dt>{t('approvals.catalogMaxTtl')}</dt>
                    <dd>{t('approvals.ttlSeconds', { seconds: definition.max_ttl_seconds })}</dd>
                  </div>
                  <div>
                    <dt>{t('approvals.catalogMaxTargets')}</dt>
                    <dd>{definition.max_targets}</dd>
                  </div>
                  <div>
                    <dt>{t('approvals.catalogReversible')}</dt>
                    <dd>{definition.reversible ? t('common.yes') : t('common.no')}</dd>
                  </div>
                  <div>
                    <dt>{t('approvals.catalogApprovalRoles')}</dt>
                    <dd>{definition.approval_roles.join(', ') || '—'}</dd>
                  </div>
                </dl>
              </>
            ) : null}
            {missingTenant ? (
              <p className="inline-error" data-testid="plan-no-tenant">
                {t('approvals.builderNoTenant')}
              </p>
            ) : null}
          </section>

          <section className="detail-block">
            <h3 className="detail-block__title">{t('approvals.builderTargets')}</h3>
            {draft.targets.map((row, index) => (
              <div className="list-row" key={`target-${index}`}>
                <label htmlFor={`plan-target-id-${index}`}>
                  {t('approvals.builderTargetId')}
                  <input
                    id={`plan-target-id-${index}`}
                    type="text"
                    value={row.targetId}
                    disabled={locked}
                    onChange={(event) => {
                      const targets = draft.targets.map((item, itemIndex) =>
                        itemIndex === index ? { ...item, targetId: event.target.value } : item,
                      );
                      update({ targets });
                    }}
                    data-testid="plan-target-id"
                  />
                </label>
                <label htmlFor={`plan-target-value-${index}`}>
                  {t('approvals.builderTargetValue')}
                  <input
                    id={`plan-target-value-${index}`}
                    type="text"
                    value={row.targetValue}
                    disabled={locked}
                    onChange={(event) => {
                      const targets = draft.targets.map((item, itemIndex) =>
                        itemIndex === index ? { ...item, targetValue: event.target.value } : item,
                      );
                      update({ targets });
                    }}
                    data-testid="plan-target-value"
                  />
                </label>
                <button
                  type="button"
                  className="icon-button"
                  aria-label={t('approvals.builderRemoveTarget')}
                  title={t('approvals.builderRemoveTarget')}
                  disabled={locked}
                  onClick={() => update({ targets: draft.targets.filter((_, itemIndex) => itemIndex !== index) })}
                >
                  <Trash2 size={14} aria-hidden="true" />
                </button>
              </div>
            ))}
            <div className="detail-block__actions">
              <button
                type="button"
                className="button button--secondary"
                disabled={locked}
                onClick={() => update({ targets: [...draft.targets, { targetId: '', targetValue: '' }] })}
                data-testid="plan-add-target"
              >
                <Plus size={14} aria-hidden="true" />
                {t('approvals.builderAddTarget')}
              </button>
            </div>
            {missingTargets ? (
              <p className="inline-error" data-testid="plan-no-targets">
                {t('approvals.builderNoTargets')}
              </p>
            ) : null}
            {tooManyTargets ? (
              <p className="inline-error" data-testid="plan-too-many-targets">
                {t('approvals.builderTargetsTooMany')}
              </p>
            ) : null}
          </section>

          <section className="detail-block">
            <h3 className="detail-block__title">{t('approvals.builderReason')}</h3>
            <label htmlFor="plan-reason">
              {t('approvals.builderReason')}
              <textarea
                id="plan-reason"
                rows={3}
                value={draft.reason}
                disabled={locked}
                onChange={(event) => update({ reason: event.target.value })}
                data-testid="plan-reason"
              />
            </label>
            <label htmlFor="plan-ttl">
              {t('approvals.builderTtl')}
              <input
                id="plan-ttl"
                type="number"
                min={60}
                max={limit || undefined}
                value={draft.ttlSeconds}
                disabled={locked}
                onChange={(event) => update({ ttlSeconds: Number(event.target.value) })}
                data-testid="plan-ttl"
              />
            </label>
            {ttlTooLarge ? (
              <p className="inline-error" data-testid="plan-ttl-too-large">
                {t('approvals.builderTtlTooLarge')}{' '}
                <button type="button" className="link-button" onClick={clampTtlToLimit} data-testid="plan-ttl-fix">
                  {t('approvals.builderTtlAdjust')}
                </button>
              </p>
            ) : null}
          </section>

          <PlanListEditor
            title={t('approvals.builderImpactScope')}
            items={draft.impactScope}
            listTestId="plan-impact-list"
            itemKeyPrefix="impact"
            removeLabel={t('approvals.builderRemoveImpact')}
            addLabel={t('approvals.builderAddImpact')}
            addTestId="plan-add-impact"
            disabled={locked}
            onChange={(impactScope) => update({ impactScope })}
          />

          <PlanListEditor
            title={t('approvals.builderIrreversibleRisks')}
            items={draft.irreversibleRisks}
            listTestId="plan-risk-list"
            itemKeyPrefix="risk"
            removeLabel={t('approvals.builderRemoveIrreversible')}
            addLabel={t('approvals.builderAddIrreversible')}
            addTestId="plan-add-risk"
            disabled={locked}
            onChange={(irreversibleRisks) => update({ irreversibleRisks })}
          >
            {missingIrreversibleRisk ? (
              <p className="inline-error" data-testid="plan-irreversible-required">
                {t('approvals.builderIrreversibleRequired')}
              </p>
            ) : null}
          </PlanListEditor>

          <section className="detail-block">
            <h3 className="detail-block__title">{t('approvals.policyTitle')}</h3>
            {preview ? (
              <>
                <p
                  className={`badge ${preview.valid ? 'badge--positive' : 'badge--critical'}`}
                  data-testid={preview.valid ? 'plan-preview-valid' : 'plan-preview-violation'}
                >
                  {preview.valid ? t('approvals.policyValid') : t('approvals.policyViolation')}
                </p>
                <dl className="detail-grid">
                  <div>
                    <dt>{t('approvals.planHash')}</dt>
                    <dd className="mono break-all">{preview.candidate.plan_sha256}</dd>
                  </div>
                  <div>
                    <dt>{t('approvals.expires')}</dt>
                    <dd>{preview.candidate.expires_at}</dd>
                  </div>
                </dl>
                {preview.policy.violations.length > 0 ? (
                  <ul className="violation-list" data-testid="plan-preview-violations">
                    {preview.policy.violations.map((violation) => (
                      <li key={`${violation.code}-${violation.field}`} className="violation-list__item">
                        <span className="mono violation-list__code">{violation.code}</span>
                        <span className="violation-list__message">{violationMessage(t, violation)}</span>
                      </li>
                    ))}
                  </ul>
                ) : null}
              </>
            ) : (
              <p className="muted small">{t('approvals.policyLoading')}</p>
            )}
            {submitError ? (
              <p className="inline-error" role="alert" data-testid="plan-submit-error">
                {submitError}
              </p>
            ) : null}
            {previewError ? (
              <p className="inline-error" role="alert" data-testid="plan-preview-error">
                {previewError}{' '}
                <button
                  type="button"
                  className="link-button"
                  onClick={() => previewMutation.mutate(payload())}
                  data-testid="plan-preview-retry"
                >
                  {t('approvals.builderPreviewRetry')}
                </button>
              </p>
            ) : null}
            {notice ? (
              <p className="inline-note" data-testid="plan-notice">
                {notice}
              </p>
            ) : null}
            {submission === 'unknown' ? (
              <p className="inline-note" data-testid="plan-outcome-unknown">
                {t('approvals.builderOutcomeUnknown')}
              </p>
            ) : null}
            {submission === 'conflict' ? (
              <p className="inline-note" data-testid="plan-conflict">
                {t('approvals.builderConflict')}
              </p>
            ) : null}
            {created ? (
              <p className="inline-note" data-testid="plan-created">
                {t('approvals.builderCreated', { approval_id: created.approval_id })} {created.plan_sha256}
              </p>
            ) : null}
            <p className="muted small mono">
              {t('approvals.builderDraftId')}: {requestId}
            </p>
          </section>

          <div className="drawer__actions">
            <button
              type="button"
              className="button button--secondary"
              onClick={() => {
                setSubmitError(null);
                setPreviewError(null);
                previewMutation.mutate(payload());
              }}
              disabled={!formValid || previewMutation.isPending || locked}
              data-testid="plan-preview"
            >
              {previewMutation.isPending ? t('approvals.builderPreviewing') : t('approvals.builderPreview')}
            </button>
            <button
              type="button"
              className="button button--primary"
              onClick={submit}
              disabled={
                !preview ||
                !preview.valid ||
                submitMutation.isPending ||
                submission === 'conflict' ||
                submission === 'unknown'
              }
              data-testid="plan-submit"
            >
              {submitMutation.isPending ? t('approvals.builderSubmitting') : t('approvals.builderSubmit')}
            </button>
            {submission === 'unknown' ? (
              <button
                type="button"
                className="button button--secondary"
                onClick={retrySubmitted}
                disabled={submitMutation.isPending}
                data-testid="plan-retry-same-id"
              >
                {t('approvals.builderRetrySameId')}
              </button>
            ) : null}
            <button type="button" className="button button--ghost" onClick={requestAbandon} data-testid="plan-reset">
              {t('approvals.builderReset')}
            </button>
          </div>
        </div>
      )}

      <ConfirmDialog
        open={abandonOpen}
        title={t('approvals.builderAbandonTitle')}
        description={t('approvals.builderAbandonDescription')}
        impact={[t('approvals.builderDraftId') + ': ' + requestId]}
        confirmLabel={t('approvals.builderAbandonConfirm')}
        tone="danger"
        onConfirm={() => {
          setAbandonOpen(false);
          startNewDraft();
          onClose();
        }}
        onCancel={() => setAbandonOpen(false)}
      />
    </Drawer>
  );
}
