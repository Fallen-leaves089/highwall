import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ArrowUpRight, Radar } from 'lucide-react';
import { Link } from 'react-router-dom';
import { ApiError } from '../../api/client';
import { fetchCaseDrafts, fetchFindings, promoteCaseDraft } from '../../api/workbench';
import { SeverityBadge } from '../../components/Badges';
import { ConfirmDialog } from '../../components/ConfirmDialog';
import { EmptyState, ErrorState, LoadingState } from '../../components/StateBlocks';
import { useTranslation } from '../../i18n/useTranslation';
import { useSession } from '../../state/useSession';
import type { CaseDraft, DetectionFinding } from '../../api/types';

function priorityTone(priority: DetectionFinding['priority']): string {
  return priority === 'P0' ? 'critical' : priority === 'P1' ? 'high' : 'medium';
}

export function DetectionsPage() {
  const { t } = useTranslation();
  const { formatTimestamp, canEditCases } = useSession();
  const queryClient = useQueryClient();
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [confirmPromote, setConfirmPromote] = useState(false);
  const [promotionError, setPromotionError] = useState<string | null>(null);
  const [promotedCaseId, setPromotedCaseId] = useState<string | null>(null);

  const findingsQuery = useQuery({
    queryKey: ['findings'],
    queryFn: () => fetchFindings(200),
  });
  const draftsQuery = useQuery({
    queryKey: ['case-drafts'],
    queryFn: () => fetchCaseDrafts(200, 'draft'),
  });

  const findings = findingsQuery.data?.items ?? [];
  const drafts = draftsQuery.data?.items ?? [];
  const selected: CaseDraft | undefined =
    drafts.find((item) => item.case_draft_id === selectedId) ?? drafts[0];

  const promoteMutation = useMutation({
    mutationFn: () => {
      if (!selected) {
        throw new Error('No case draft is selected.');
      }
      return promoteCaseDraft(selected.case_draft_id);
    },
    onSuccess: async (result) => {
      setConfirmPromote(false);
      setPromotionError(null);
      setPromotedCaseId(result.data.case.case_id);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['case-drafts'] }),
        queryClient.invalidateQueries({ queryKey: ['cases'] }),
      ]);
    },
    onError: (error) => {
      setConfirmPromote(false);
      setPromotionError(
        error instanceof ApiError ? error.message : 'The case draft could not be promoted.',
      );
    },
  });

  return (
    <section className="page" aria-labelledby="detections-heading">
      <div className="page__header">
        <div>
          <h1 className="page__title" id="detections-heading">
            {t('detections.title')}
          </h1>
          <p className="page__subtitle">{t('detections.subtitle')}</p>
        </div>
      </div>

      <div className="approval-layout">
        <div className="panel">
          <div className="detail-block">
            <h2 className="detail-block__title">{t('detections.findings')}</h2>
            {findingsQuery.isPending ? (
              <LoadingState label={t('common.loading')} />
            ) : findingsQuery.isError ? (
              <ErrorState
                message={t('detections.loadError')}
                onRetry={() => void findingsQuery.refetch()}
              />
            ) : findings.length === 0 ? (
              <EmptyState
                title={t('detections.emptyFindings')}
                description={t('detections.selectDraft')}
              />
            ) : (
              <div className="table-wrapper">
                <table className="data-table" data-testid="finding-table">
                  <thead>
                    <tr>
                      <th scope="col">{t('detections.rule')}</th>
                      <th scope="col">{t('detections.priority')}</th>
                      <th scope="col">{t('detections.window')}</th>
                      <th scope="col">{t('detections.entities')}</th>
                      <th scope="col">{t('detections.evidence')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {findings.map((finding) => (
                      <tr key={finding.finding_id} className="data-table__row">
                        <td>
                          <div className="mono">{finding.rule_id}</div>
                          <div className="muted small">
                            {finding.techniques.join(', ')} · v{finding.rule_version}
                          </div>
                        </td>
                        <td>
                          <span className={`badge badge--${priorityTone(finding.priority)}`}>
                            {finding.priority}
                          </span>
                        </td>
                        <td>{formatTimestamp(finding.window_start)}</td>
                        <td className="mono">{finding.entity_ids.join(', ') || '—'}</td>
                        <td>{finding.evidence.length}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          <div className="detail-block">
            <h2 className="detail-block__title">{t('detections.caseDrafts')}</h2>
            {draftsQuery.isPending ? (
              <LoadingState label={t('common.loading')} />
            ) : draftsQuery.isError ? (
              <ErrorState
                message={t('detections.loadError')}
                onRetry={() => void draftsQuery.refetch()}
              />
            ) : drafts.length === 0 ? (
              <EmptyState
                title={t('detections.emptyDrafts')}
                description={t('detections.selectDraft')}
              />
            ) : (
              <div className="table-wrapper">
                <table className="data-table" data-testid="case-draft-table">
                  <thead>
                    <tr>
                      <th scope="col">{t('detections.draftDetail')}</th>
                      <th scope="col">{t('common.severity')}</th>
                      <th scope="col">{t('detections.findingCount')}</th>
                      <th scope="col">{t('detections.entities')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {drafts.map((draft) => (
                      <tr
                        key={draft.case_draft_id}
                        className={`data-table__row${draft.case_draft_id === selected?.case_draft_id ? ' data-table__row--selected' : ''}`}
                        onClick={() => {
                          setSelectedId(draft.case_draft_id);
                          setPromotionError(null);
                          setPromotedCaseId(null);
                        }}
                      >
                        <td>{draft.title}</td>
                        <td>
                          <SeverityBadge severity={draft.severity} />
                        </td>
                        <td>{draft.finding_ids.length}</td>
                        <td className="mono">{draft.entity_ids.join(', ') || '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>

        <aside className="approval-detail" aria-label={t('detections.draftDetail')}>
          {!selected ? (
            <EmptyState title={t('detections.selectDraft')} description="" />
          ) : (
            <div className="drawer__stack">
              <section className="detail-block">
                <h2 className="detail-block__title">{selected.title}</h2>
                <div className="detail-block__badges">
                  <SeverityBadge severity={selected.severity} />
                  <span className="chip">{selected.status}</span>
                </div>
                <p className="prose">{selected.summary}</p>
                <dl className="detail-grid">
                  <div>
                    <dt>{t('common.created')}</dt>
                    <dd>{formatTimestamp(selected.created_at)}</dd>
                  </div>
                  <div>
                    <dt>{t('detections.window')}</dt>
                    <dd>
                      {formatTimestamp(selected.window_start)} → {formatTimestamp(selected.window_end)}
                    </dd>
                  </div>
                  <div>
                    <dt>{t('detections.findingCount')}</dt>
                    <dd>{selected.finding_ids.length}</dd>
                  </div>
                  <div>
                    <dt>{t('detections.entities')}</dt>
                    <dd className="mono">{selected.entity_ids.join(', ') || '—'}</dd>
                  </div>
                </dl>
              </section>

              <section className="detail-block">
                <h3 className="detail-block__title">{t('detections.evidence')}</h3>
                <ul className="bullet-list mono small">
                  {selected.finding_ids.map((findingId) => (
                    <li key={findingId}>{findingId}</li>
                  ))}
                </ul>
              </section>

              <section className="detail-block">
                {promotedCaseId ? (
                  <p className="inline-success" data-testid="case-promoted">
                    {t('detections.promoted', { caseId: promotedCaseId })}{' '}
                    <Link to={`/cases/${encodeURIComponent(promotedCaseId)}`}>
                      {t('case.breadcrumb')} <ArrowUpRight size={12} aria-hidden="true" />
                    </Link>
                  </p>
                ) : null}
                {promotionError ? (
                  <p className="inline-error" role="alert" data-testid="promotion-error">
                    {promotionError}
                  </p>
                ) : null}
                {canEditCases ? (
                  <button
                    type="button"
                    className="button button--primary"
                    onClick={() => setConfirmPromote(true)}
                    disabled={promoteMutation.isPending}
                    data-testid="promote-draft"
                  >
                    <Radar size={14} aria-hidden="true" />
                    {t('detections.promote')}
                  </button>
                ) : (
                  <p className="muted" data-testid="promotion-denied">
                    {t('detections.promoteDenied')}
                  </p>
                )}
              </section>
            </div>
          )}
        </aside>
      </div>

      <ConfirmDialog
        open={confirmPromote}
        title={t('detections.promote')}
        description={t('detections.caseCreated')}
        impact={
          selected
            ? [
                selected.title,
                `${t('detections.findingCount')}: ${selected.finding_ids.length}`,
                `${t('detections.entities')}: ${selected.entity_ids.join(', ') || '—'}`,
              ]
            : []
        }
        confirmLabel={t('detections.promote')}
        tone="default"
        busy={promoteMutation.isPending}
        onConfirm={() => promoteMutation.mutate()}
        onCancel={() => setConfirmPromote(false)}
      />
    </section>
  );
}
