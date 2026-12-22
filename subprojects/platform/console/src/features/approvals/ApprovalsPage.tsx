import { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { BookOpen, Play, ShieldCheck, ShieldX } from 'lucide-react';
import { ApiError } from '../../api/client';
import {
  decideApproval,
  executeApproval,
  fetchApprovalPolicy,
  fetchApprovals,
} from '../../api/workbench';
import { ApprovalStatusBadge, RiskBadge } from '../../components/Badges';
import { ActionCatalogPanel } from './ActionCatalogPanel';
import { ApprovalPolicyPanel, type PolicyViewState } from './ApprovalPolicyPanel';
import { ResponsePlanBuilder } from './ResponsePlanBuilder';
import { ConfirmDialog } from '../../components/ConfirmDialog';
import { EmptyState, ErrorState, LoadingState } from '../../components/StateBlocks';
import { useTranslation } from '../../i18n/useTranslation';
import { useSession } from '../../state/useSession';
import type { ApprovalDecisionBody, ApprovalRecord, ApprovalStatus } from '../../api/types';

const STATUS_FILTERS: ('' | ApprovalStatus)[] = ['pending', 'approved', 'rejected', 'expired', ''];

function remainingTtl(expiresAt: string, now: number): string {
  const expires = new Date(expiresAt).getTime();
  if (Number.isNaN(expires)) {
    return 'unknown';
  }
  const delta = Math.round((expires - now) / 60000);
  if (delta <= 0) {
    return 'expired';
  }
  if (delta < 60) {
    return `${delta} min left`;
  }
  const hours = Math.round(delta / 60);
  if (hours < 48) {
    return `${hours} h left`;
  }
  return `${Math.round(hours / 24)} d left`;
}

/**
 * The scope the operator confirms.
 *
 * Both confirmation dialogs list the same plan, action and targets. Only the
 * execution dialog adds the risk of the action.
 */
function approvalImpact(approval: ApprovalRecord | undefined, options: { risk?: boolean } = {}): string[] {
  if (!approval) {
    return [];
  }
  return [
    `Plan: ${approval.approval_id}`,
    `Action: ${approval.action_type}`,
    ...(options.risk ? [`Risk: ${approval.risk_level}`] : []),
    `Targets: ${approval.target_ids.join(', ')}`,
    `Impact: ${approval.impact_scope.join(' ')}`,
  ];
}

export function ApprovalsPage() {
  const queryClient = useQueryClient();
  const { formatTimestamp, canDecideApprovals, canCreatePlans, session } = useSession();
  const { t } = useTranslation();

  const [status, setStatus] = useState('pending');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [comment, setComment] = useState('');
  const [decisionError, setDecisionError] = useState<string | null>(null);
  const [confirmDecision, setConfirmDecision] = useState<'approve' | 'reject' | null>(null);
  const [executionError, setExecutionError] = useState<string | null>(null);
  const [confirmExecution, setConfirmExecution] = useState(false);
  const [acknowledgeIrreversible, setAcknowledgeIrreversible] = useState(false);
  const [now, setNow] = useState(() => Date.now());
  const [catalogOpen, setCatalogOpen] = useState(false);
  const [builderOpen, setBuilderOpen] = useState(false);
  const [createdPlan, setCreatedPlan] = useState<ApprovalRecord | null>(null);

  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 30000);
    return () => window.clearInterval(timer);
  }, []);

  const approvalsQuery = useQuery({
    queryKey: ['approvals', status],
    queryFn: () => fetchApprovals(status || undefined),
  });

  const approvals = approvalsQuery.data?.items ?? [];
  const selected: ApprovalRecord | undefined = approvals.find((item) => item.approval_id === selectedId) ?? approvals[0];
  const selectedApprovalId = selected?.approval_id ?? '';

  const policyQuery = useQuery({
    queryKey: ['approval-policy', selectedApprovalId],
    queryFn: () => fetchApprovalPolicy(selectedApprovalId),
    enabled: Boolean(selectedApprovalId),
  });

  const policyState: PolicyViewState = policyQuery.isPending
    ? { kind: 'loading' }
    : policyQuery.isError
      ? {
          kind: 'unavailable',
          message:
            policyQuery.error instanceof Error
              ? policyQuery.error.message
              : t('approvals.policyUnavailable'),
        }
      : { kind: 'ready', policy: policyQuery.data.data };
  const policyValid = policyState.kind === 'ready' && policyState.policy.valid;
  const policyBlocked = policyState.kind !== 'ready' || !policyState.policy.valid;

  const decisionMutation = useMutation({
    mutationFn: (payload: ApprovalDecisionBody) => decideApproval(selectedApprovalId, payload),
    onSuccess: async () => {
      setConfirmDecision(null);
      setComment('');
      setDecisionError(null);
      await queryClient.invalidateQueries({ queryKey: ['approvals'] });
    },
    onError: (error) => {
      setConfirmDecision(null);
      setDecisionError(
        error instanceof ApiError ? error.message : t('approvals.decisionError'),
      );
      if (error instanceof ApiError && error.status === 422) {
        // The server revalidates the plan. The comment stays and the policy
        // report is refreshed so the operator sees the current violations.
        void queryClient.invalidateQueries({ queryKey: ['approval-policy', selectedApprovalId] });
        return;
      }
      if (error instanceof ApiError && error.status === 409) {
        // Version, hash or expiry conflicts are never retried automatically.
        setDecisionError(t('approvals.policyConflict'));
      }
    },
  });

  const executionMutation = useMutation({
    mutationFn: () => {
      if (!selected) {
        throw new Error('No response plan is selected.');
      }
      return executeApproval(selected.approval_id, {
        plan_sha256: selected.plan_sha256,
        confirmation: `execute:${selected.approval_id}:${selected.plan_sha256}`,
        acknowledge_irreversible: acknowledgeIrreversible,
      });
    },
    onSuccess: async () => {
      setConfirmExecution(false);
      setExecutionError(null);
      setAcknowledgeIrreversible(false);
      await queryClient.invalidateQueries({ queryKey: ['approvals'] });
    },
    onError: (error) => {
      setConfirmExecution(false);
      setExecutionError(error instanceof ApiError ? error.message : 'The response action could not be executed.');
    },
  });

  const submitDecision = () => {
    if (!selected) {
      return;
    }
    if (!comment.trim()) {
      setDecisionError('A decision comment is required and is written to the audit trail.');
      return;
    }
    decisionMutation.mutate({
      decision: confirmDecision ?? 'approve',
      comment: comment.trim(),
      plan_sha256: selected.plan_sha256,
    });
  };

  return (
    <section className="page" aria-labelledby="approvals-heading">
      <div className="page__header">
        <div>
          <h1 className="page__title" id="approvals-heading">
            {t('approvals.title')}
          </h1>
          <p className="page__subtitle">
            {t('approvals.subtitle')}
          </p>
        </div>
      </div>

      <div className="filter-bar filter-bar--compact">
        <div className="filter-bar__actions">
          <button
            type="button"
            className="button button--secondary"
            onClick={() => setCatalogOpen(true)}
            data-testid="open-catalog"
          >
            <BookOpen size={14} aria-hidden="true" />
            {t('approvals.catalogTitle')}
          </button>
          {canCreatePlans ? (
            <button
              type="button"
              className="button button--primary"
              onClick={() => {
                // A new draft must not keep the banner of the previous plan.
                setCreatedPlan(null);
                setBuilderOpen(true);
              }}
              data-testid="open-builder"
            >
              {t('approvals.builderTitle')}
            </button>
          ) : null}
        </div>
        <div className="filter-bar__field">
          <label htmlFor="approval-status">{t('common.status')}</label>
          <select
            id="approval-status"
            value={status}
            onChange={(event) => {
              setStatus(event.target.value);
              setSelectedId(null);
              setCreatedPlan(null);
            }}
            data-testid="approval-status-filter"
          >
            {STATUS_FILTERS.map((item) => (
              <option key={item || 'all'} value={item}>
                {item ? item.replace('_', ' ') : t('common.allStatuses')}
              </option>
            ))}
          </select>
        </div>
      </div>

      <div className="approval-layout">
        <div className="panel">
          {approvalsQuery.isPending ? (
            <LoadingState label={t('common.loading')} />
          ) : approvalsQuery.isError ? (
            <ErrorState
              message={
                approvalsQuery.error instanceof ApiError
                  ? approvalsQuery.error.message
                  : 'The approval queue could not be loaded.'
              }
              onRetry={() => void approvalsQuery.refetch()}
            />
          ) : approvals.length === 0 ? (
            <EmptyState
              title={t('approvals.emptyTitle')}
              description={t('approvals.emptyDescription')}
            />
          ) : (
            <div className="table-wrapper">
              <table className="data-table" data-testid="approval-table">
                <thead>
                  <tr>
                    <th scope="col">{t('approvals.colPlan')}</th>
                    <th scope="col">{t('approvals.colAction')}</th>
                    <th scope="col">{t('approvals.colRisk')}</th>
                    <th scope="col">{t('approvals.colTarget')}</th>
                    <th scope="col">{t('approvals.colStatus')}</th>
                    <th scope="col">{t('approvals.colCreated')}</th>
                  </tr>
                </thead>
                <tbody>
                  {approvals.map((item) => (
                    <tr
                      key={item.approval_id}
                      className={`data-table__row${item.approval_id === selectedId ? ' data-table__row--selected' : ''}`}
                      onClick={() => {
                        setSelectedId(item.approval_id);
                        setComment('');
                        setDecisionError(null);
                        setExecutionError(null);
                        setAcknowledgeIrreversible(false);
                        setCreatedPlan(null);
                      }}
                    >
                      <td className="mono">{item.approval_id}</td>
                      <td>{item.action_type.replace(/_/g, ' ')}</td>
                      <td>
                        <RiskBadge risk={item.risk_level} />
                      </td>
                      <td className="mono">{item.target_ids.join(', ')}</td>
                      <td>
                        <ApprovalStatusBadge status={item.status} />
                      </td>
                      <td>{formatTimestamp(item.created_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <aside className="approval-detail" aria-label="Response plan detail">
          {!selected ? (
            <EmptyState
              title={t('approvals.noPlanTitle')}
              description={t('approvals.noPlanDescription')}
            />
          ) : (
            <div className="drawer__stack">
              <section className="detail-block">
                <h2 className="detail-block__title">{selected.action_type.replace(/_/g, ' ')}</h2>
                <div className="detail-block__badges">
                  <RiskBadge risk={selected.risk_level} />
                  <ApprovalStatusBadge status={selected.status} />
                </div>
                <dl className="detail-grid">
                  <div>
                    <dt>{t('approvals.planId')}</dt>
                    <dd className="mono">{selected.approval_id}</dd>
                  </div>
                  <div>
                    <dt>{t('approvals.requestedBy')}</dt>
                    <dd>{selected.requested_by}</dd>
                  </div>
                  <div>
                    <dt>{t('common.created')}</dt>
                    <dd>{formatTimestamp(selected.created_at)}</dd>
                  </div>
                  <div>
                    <dt>{t('approvals.expires')}</dt>
                    <dd>
                      {formatTimestamp(selected.expires_at)}{' '}
                      <span className="muted">({remainingTtl(selected.expires_at, now)})</span>
                    </dd>
                  </div>
                  <div>
                    <dt>{t('approvals.approvalStatus')}</dt>
                    <dd>
                      <ApprovalStatusBadge status={selected.status} />
                    </dd>
                  </div>
                  <div>
                    <dt>{t('approvals.executionStatus')}</dt>
                    <dd data-testid="execution-status">
                      <span className="chip">{selected.execution_status.replace(/_/g, ' ')}</span>
                    </dd>
                  </div>
                </dl>
                {selected.status !== 'pending' ? (
                  <dl className="detail-grid">
                    <div>
                      <dt>{t('approvals.decidedBy')}</dt>
                      <dd>{selected.decided_by ?? '—'}</dd>
                    </div>
                    <div>
                      <dt>{t('approvals.decidedAt')}</dt>
                      <dd>{formatTimestamp(selected.decided_at)}</dd>
                    </div>
                    <div>
                      <dt>{t('approvals.decisionComment')}</dt>
                      <dd>{selected.decision_comment ?? '—'}</dd>
                    </div>
                  </dl>
                ) : null}
              </section>

              <ApprovalPolicyPanel
                state={policyState}
                onRetry={() => void policyQuery.refetch()}
              />

              <section className="detail-block">
                <h3 className="detail-block__title">{t('approvals.targets')}</h3>
                <table className="data-table data-table--compact">
                  <thead>
                    <tr>
                      <th scope="col">{t('approvals.stableId')}</th>
                      <th scope="col">{t('approvals.normalizedValue')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {selected.target_ids.map((targetId, index) => (
                      <tr key={targetId}>
                        <td className="mono">{targetId}</td>
                        <td>{selected.target_values[index] ?? '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </section>

              <section className="detail-block">
                <h3 className="detail-block__title">{t('approvals.reason')}</h3>
                <p className="prose">{selected.reason}</p>
              </section>

              <section className="detail-block">
                <h3 className="detail-block__title">{t('approvals.impactScope')}</h3>
                <ul className="bullet-list">
                  {selected.impact_scope.map((entry) => (
                    <li key={entry}>{entry}</li>
                  ))}
                </ul>
              </section>

              <section className="detail-block detail-block--danger">
                <h3 className="detail-block__title">{t('approvals.irreversibleRisks')}</h3>
                <ul className="bullet-list">
                  {selected.irreversible_risks.map((entry) => (
                    <li key={entry}>{entry}</li>
                  ))}
                </ul>
              </section>

              <section className="detail-block">
                <h3 className="detail-block__title">{t('approvals.planHash')}</h3>
                <p className="mono break-all" data-testid="plan-hash">
                  {selected.plan_sha256}
                </p>
                <p className="muted small">
                  {t('approvals.planHashNote')}
                </p>
              </section>

              {selected.status === 'approved' ? (
                <section className="detail-block">
                  <h3 className="detail-block__title">{t('approvals.execution')}</h3>
                  {selected.execution ? (
                    <dl className="detail-grid" data-testid="execution-record">
                      <div>
                        <dt>{t('approvals.executionId')}</dt>
                        <dd className="mono break-all">{selected.execution.execution_id}</dd>
                      </div>
                      <div>
                        <dt>{t('approvals.attempt')}</dt>
                        <dd>{selected.execution.attempt}</dd>
                      </div>
                      <div>
                        <dt>{t('approvals.updated')}</dt>
                        <dd>{formatTimestamp(selected.execution.updated_at)}</dd>
                      </div>
                      <div>
                        <dt>{t('approvals.result')}</dt>
                        <dd>{selected.execution.result_summary || selected.execution.error_code || t('approvals.noResult')}</dd>
                      </div>
                    </dl>
                  ) : (
                    <p className="muted small">{t('approvals.notExecuted')}</p>
                  )}

                  {!selected.executor_enabled ? (
                    <p className="muted" data-testid="executor-unavailable">
                      {t('approvals.executorUnavailable')}
                    </p>
                  ) : selected.execution_status === 'succeeded' ? (
                    <p className="muted" data-testid="execution-complete">
                      {t('approvals.executionComplete')}
                    </p>
                  ) : canDecideApprovals ? (
                    <>
                      {selected.risk_level === 'R3' ? (
                        <label className="checkbox">
                          <input
                            type="checkbox"
                            checked={acknowledgeIrreversible}
                            onChange={(event) => setAcknowledgeIrreversible(event.target.checked)}
                          />
                          {t('approvals.acknowledgeIrreversible')}
                        </label>
                      ) : null}
                      {executionError ? (
                        <p className="inline-error" role="alert" data-testid="execution-error">
                          {executionError}
                        </p>
                      ) : null}
                      <h4 className="detail-block__subtitle">{t('approvals.executeChecks')}</h4>
                      <dl className="detail-grid" data-testid="execute-checks">
                        <div>
                          <dt>{t('approvals.executeChecksPolicy')}</dt>
                          <dd data-testid="execute-check-policy">
                            {policyState.kind === 'loading' ? (
                              <span className="muted">{t('approvals.policyChecking')}</span>
                            ) : policyState.kind === 'ready' && policyState.policy.valid ? (
                              <span className="badge badge--positive">{t('approvals.policyValid')}</span>
                            ) : policyState.kind === 'ready' ? (
                              <span className="badge badge--critical">{t('approvals.policyViolation')}</span>
                            ) : (
                              <span className="badge badge--medium">{t('approvals.policyUnavailable')}</span>
                            )}
                          </dd>
                        </div>
                        <div>
                          <dt>{t('approvals.executeChecksExecutor')}</dt>
                          <dd data-testid="execute-check-executor">
                            {selected.executor_enabled ? (
                              <span className="badge badge--positive">{t('approvals.executorAvailable')}</span>
                            ) : (
                              <span className="muted">{t('approvals.executorSupportUnknown')}</span>
                            )}
                          </dd>
                        </div>
                        <div>
                          <dt>{t('approvals.executeChecksHash')}</dt>
                          <dd className="mono break-all">{selected.plan_sha256}</dd>
                        </div>
                        <div>
                          <dt>{t('approvals.executeChecksExpiry')}</dt>
                          <dd>
                            {formatTimestamp(selected.expires_at)}{' '}
                            <span className="muted">({remainingTtl(selected.expires_at, now)})</span>
                          </dd>
                        </div>
                        <div>
                          <dt>{t('approvals.executeChecksIrreversible')}</dt>
                          <dd>
                            {selected.risk_level === 'R3'
                              ? t('approvals.executeChecksRequired')
                              : t('approvals.executeChecksNotRequired')}
                          </dd>
                        </div>
                      </dl>
                      {policyBlocked ? (
                        <p className="inline-error" data-testid="execute-policy-blocked">
                          {t('approvals.approveBlocked')}
                        </p>
                      ) : null}
                      <div className="detail-block__actions">
                        <button
                          type="button"
                          className="button button--danger"
                          onClick={() => setConfirmExecution(true)}
                          disabled={
                            executionMutation.isPending ||
                            policyBlocked ||
                            (selected.risk_level === 'R3' && !acknowledgeIrreversible)
                          }
                          data-testid="execute-plan"
                        >
                          <Play size={14} aria-hidden="true" />
                          {t('approvals.executeButton')}
                        </button>
                      </div>
                    </>
                  ) : (
                    <p className="muted" data-testid="execution-denied">
                      The responder role is required to execute a response plan.
                    </p>
                  )}
                </section>
              ) : null}

              {selected.status === 'pending' ? (
                <section className="detail-block">
                  <h3 className="detail-block__title">{t('approvals.decision')}</h3>
                  {canDecideApprovals ? (
                    <>
                      <label htmlFor="decision-comment">
                        {t('approvals.commentLabel')}
                        <textarea
                          id="decision-comment"
                          rows={3}
                          value={comment}
                          onChange={(event) => setComment(event.target.value)}
                          data-testid="decision-comment"
                        />
                      </label>
                      {decisionError ? (
                        <p className="inline-error" role="alert" data-testid="decision-error">
                          {decisionError}
                        </p>
                      ) : null}
                      {policyBlocked ? (
                        <p className="inline-error" data-testid="approve-blocked">
                          {t('approvals.approveBlocked')}
                        </p>
                      ) : null}
                      <div className="detail-block__actions">
                        <button
                          type="button"
                          className="button button--primary"
                          onClick={() => setConfirmDecision('approve')}
                          disabled={!policyValid}
                          data-testid="approve-plan"
                        >
                          <ShieldCheck size={14} aria-hidden="true" />
                          {t('approvals.approve')}
                        </button>
                        <button
                          type="button"
                          className="button button--danger"
                          onClick={() => setConfirmDecision('reject')}
                          data-testid="reject-plan"
                        >
                          <ShieldX size={14} aria-hidden="true" />
                          {t('approvals.reject')}
                        </button>
                      </div>
                    </>
                  ) : (
                    <p className="muted" data-testid="decision-denied">
                      {t('approvals.decisionDenied')}
                    </p>
                  )}
                </section>
              ) : null}

              <p className="muted small">
                {t('approvals.executorNote')}
              </p>
            </div>
          )}
        </aside>
      </div>

      <ActionCatalogPanel open={catalogOpen} onClose={() => setCatalogOpen(false)} />

      {createdPlan ? (
        <p className="inline-note" data-testid="created-plan-banner">
          {t('approvals.builderCreated', { approval_id: createdPlan.approval_id })}{' '}
          <span className="mono">{createdPlan.plan_sha256}</span>
        </p>
      ) : null}

      {builderOpen ? (
        <ResponsePlanBuilder
          // A new identity or a new tenant gets a fresh drawer. The pending
          // request of another identity is never restored into it.
          key={`${session?.tenants[0] ?? ''}|${session?.subject ?? ''}`}
          open
          onClose={() => setBuilderOpen(false)}
          onCreated={(approval) => {
            // The console enters the generated pending approval and shows the
            // final plan hash that the server returned.
            setBuilderOpen(false);
            setCreatedPlan(approval);
            setSelectedId(approval.approval_id);
            void queryClient.invalidateQueries({ queryKey: ['approvals'] });
          }}
        />
      ) : null}

      <ConfirmDialog
        open={confirmDecision !== null}
        title={confirmDecision === 'approve' ? t('approvals.approveTitle') : t('approvals.rejectTitle')}
        description={
          confirmDecision === 'approve'
            ? t('approvals.approveDescription')
            : t('approvals.rejectDescription')
        }
        impact={approvalImpact(selected)}
        confirmLabel={confirmDecision === 'approve' ? t('approvals.approvePlan') : t('approvals.rejectPlan')}
        tone={confirmDecision === 'approve' ? 'default' : 'danger'}
        busy={decisionMutation.isPending}
        onConfirm={submitDecision}
        onCancel={() => setConfirmDecision(null)}
      />

      <ConfirmDialog
        open={confirmExecution}
        title={t('approvals.executeTitle')}
        description={t('approvals.executeDescription')}
        impact={approvalImpact(selected, { risk: true })}
        confirmLabel={t('approvals.executeButton')}
        tone="danger"
        busy={executionMutation.isPending}
        onConfirm={() => executionMutation.mutate()}
        onCancel={() => setConfirmExecution(false)}
      />

      <p className="page__footnote">
        <Link to="/cases">{t('case.backToQueue')}</Link>
      </p>
    </section>
  );
}
