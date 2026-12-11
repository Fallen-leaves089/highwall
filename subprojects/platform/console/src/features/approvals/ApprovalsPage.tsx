import { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { Play, ShieldCheck, ShieldX } from 'lucide-react';
import { ApiError } from '../../api/client';
import { decideApproval, executeApproval, fetchApprovals } from '../../api/workbench';
import { ApprovalStatusBadge, RiskBadge } from '../../components/Badges';
import { ConfirmDialog } from '../../components/ConfirmDialog';
import { EmptyState, ErrorState, LoadingState } from '../../components/StateBlocks';
import { useTranslation } from '../../i18n/useTranslation';
import { useSession } from '../../state/useSession';
import type { ApprovalRecord } from '../../api/types';

const STATUS_FILTERS = ['pending', 'approved', 'rejected', 'expired', ''];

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

export function ApprovalsPage() {
  const queryClient = useQueryClient();
  const { formatTimestamp, canDecideApprovals } = useSession();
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

  const decisionMutation = useMutation({
    mutationFn: (payload: { decision: 'approve' | 'reject'; comment: string; plan_sha256: string }) =>
      decideApproval(selectedApprovalId, payload),
    onSuccess: async () => {
      setConfirmDecision(null);
      setComment('');
      setDecisionError(null);
      await queryClient.invalidateQueries({ queryKey: ['approvals'] });
    },
    onError: (error) => {
      setConfirmDecision(null);
      setDecisionError(error instanceof ApiError ? error.message : 'The decision could not be recorded.');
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
        <div className="filter-bar__field">
          <label htmlFor="approval-status">{t('common.status')}</label>
          <select
            id="approval-status"
            value={status}
            onChange={(event) => {
              setStatus(event.target.value);
              setSelectedId(null);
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
                      <div className="detail-block__actions">
                        <button
                          type="button"
                          className="button button--danger"
                          onClick={() => setConfirmExecution(true)}
                          disabled={executionMutation.isPending || (selected.risk_level === 'R3' && !acknowledgeIrreversible)}
                          data-testid="execute-plan"
                        >
                          <Play size={14} aria-hidden="true" />
                          Execute plan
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
                      <div className="detail-block__actions">
                        <button
                          type="button"
                          className="button button--primary"
                          onClick={() => setConfirmDecision('approve')}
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

      <ConfirmDialog
        open={confirmDecision !== null}
        title={confirmDecision === 'approve' ? t('approvals.approveTitle') : t('approvals.rejectTitle')}
        description={
          confirmDecision === 'approve'
            ? t('approvals.approveDescription')
            : t('approvals.rejectDescription')
        }
        impact={
          selected
            ? [
                `Plan: ${selected.approval_id}`,
                `Action: ${selected.action_type}`,
                `Targets: ${selected.target_ids.join(', ')}`,
                `Impact: ${selected.impact_scope.join(' ')}`,
              ]
            : []
        }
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
        impact={
          selected
            ? [
                `Plan: ${selected.approval_id}`,
                `Action: ${selected.action_type}`,
                `Risk: ${selected.risk_level}`,
                `Targets: ${selected.target_ids.join(', ')}`,
                `Impact: ${selected.impact_scope.join(' ')}`,
              ]
            : []
        }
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
