import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { Crosshair, Fingerprint, Info, Pencil, ShieldQuestion } from 'lucide-react';
import { fetchCase, fetchTimeline, updateCase } from '../../api/workbench';
import { ApiError } from '../../api/client';
import { CaseStatusBadge, AgentDecisionBadge, CompatibilityModeBadge, DecisionBadge, SeverityBadge } from '../../components/Badges';
import { ConfirmDialog } from '../../components/ConfirmDialog';
import { EntityChip } from '../../components/EntityChip';
import { EmptyState, ErrorState, LoadingState } from '../../components/StateBlocks';
import { useTranslation } from '../../i18n/useTranslation';
import { useSession } from '../../state/useSession';
import { EntityDrawer } from '../entities/EntityDrawer';
import type { CaseStatus, CaseUpdateBody, TimelineEventType } from '../../api/types';

const STATUS_OPTIONS: CaseStatus[] = ['open', 'triage', 'contained', 'closed', 'false_positive'];
const EVENT_TYPES: TimelineEventType[] = [
  'agent',
  'detection',
  'identity',
  'network',
  'endpoint',
  'response',
  'access',
  'policy',
];
const SOURCE_TYPES = [
  'highwall.edge',
  'highwall.collector',
  'sim.idp',
  'sim.edr',
  'sim.netflow',
  'agent',
];

export function CaseDetailPage() {
  const { caseId = '' } = useParams();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { formatTimestamp, canEditCases } = useSession();
  const { t } = useTranslation();

  const [eventType, setEventType] = useState('');
  const [sourceId, setSourceId] = useState('');
  const [sourceType, setSourceType] = useState('');
  const [timelinePage, setTimelinePage] = useState(1);
  const [draftStatus, setDraftStatus] = useState<CaseStatus | ''>('');
  const [draftOwner, setDraftOwner] = useState('');
  const [editing, setEditing] = useState(false);
  const [mutationError, setMutationError] = useState<string | null>(null);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [entityId, setEntityId] = useState<string | null>(null);

  const caseQuery = useQuery({
    queryKey: ['case', caseId],
    queryFn: () => fetchCase(caseId),
    enabled: Boolean(caseId),
  });

  const timelineQuery = useQuery({
    queryKey: ['case-timeline', caseId, eventType, sourceId, sourceType, timelinePage],
    queryFn: () =>
      fetchTimeline(caseId, {
        event_type: eventType,
        source_id: sourceId,
        source_type: sourceType,
        page: timelinePage,
        page_size: 25,
      }),
    enabled: Boolean(caseId),
  });

  const updateMutation = useMutation({
    mutationFn: (payload: CaseUpdateBody) => updateCase(caseId, payload),
    onSuccess: async () => {
      setEditing(false);
      setConfirmOpen(false);
      setMutationError(null);
      await queryClient.invalidateQueries({ queryKey: ['case', caseId] });
      await queryClient.invalidateQueries({ queryKey: ['cases'] });
    },
    onError: (error) => {
      setMutationError(error instanceof ApiError ? error.message : 'The case could not be updated.');
    },
  });

  const record = caseQuery.data?.data;
  const events = timelineQuery.data?.items ?? [];
  const timelineTotal = timelineQuery.data?.meta.total ?? 0;

  const startEditing = () => {
    if (!record) {
      return;
    }
    setDraftStatus(record.status);
    setDraftOwner(record.owner);
    setMutationError(null);
    setEditing(true);
  };

  const submitUpdate = () => {
    if (!record) {
      return;
    }
    const payload: CaseUpdateBody = { version: record.version };
    if (draftStatus && draftStatus !== record.status) {
      payload.status = draftStatus;
    }
    if (draftOwner.trim() && draftOwner.trim() !== record.owner) {
      payload.owner = draftOwner.trim();
    }
    if (!payload.status && !payload.owner) {
      setMutationError('Change the status, the owner, or both.');
      return;
    }
    updateMutation.mutate(payload);
  };

  const openInHunt = (targetEntityId?: string) => {
    const search = new URLSearchParams();
    search.set('tenant_id', record?.tenant_id ?? 'tenant-demo');
    if (targetEntityId) {
      search.set('entity_id', targetEntityId);
    }
    if (record?.created_at) {
      search.set('start_time', record.created_at);
    }
    if (record?.updated_at) {
      search.set('end_time', record.updated_at);
    }
    navigate(`/hunt?${search.toString()}`);
  };

  if (caseQuery.isPending) {
    return (
      <section className="page">
        <LoadingState label={t('common.loading')} />
      </section>
    );
  }

  if (caseQuery.isError || !record) {
    return (
      <section className="page">
        <ErrorState
          title={t('case.loadErrorTitle')}
          message={
            caseQuery.error instanceof ApiError
              ? caseQuery.error.message
              : t('case.loadErrorDescription')
          }
          onRetry={() => void caseQuery.refetch()}
        />
        <p className="page__footnote">
          <Link to="/cases">{t('case.backToQueue')}</Link>
        </p>
      </section>
    );
  }

  return (
    <section className="page" aria-labelledby="case-heading">
      <nav className="breadcrumb" aria-label="Breadcrumb">
        <Link to="/cases">{t('case.breadcrumb')}</Link>
        <span aria-hidden="true">/</span>
        <span className="mono">{record.case_id}</span>
      </nav>

      <header className="case-header">
        <div className="case-header__main">
          <div className="case-header__badges">
            <SeverityBadge severity={record.severity} />
            <CaseStatusBadge status={record.status} />
          </div>
          <h1 className="page__title" id="case-heading">
            {record.title}
          </h1>
          <p className="case-header__meta">
            <span className="mono">{record.case_id}</span>
            <span>{t('cases.colOwner')}</span>
            <strong>{record.owner}</strong>
            <span>{t('cases.colUpdated')}</span>
            <strong>{formatTimestamp(record.updated_at)}</strong>
          </p>
        </div>
        <div className="case-header__actions">
          <button type="button" className="button button--secondary" onClick={() => openInHunt()}>
            <Crosshair size={14} aria-hidden="true" />
            {t('case.openInHunt')}
          </button>
          {canEditCases ? (
            <button type="button" className="button button--secondary" onClick={startEditing} data-testid="edit-case">
              <Pencil size={14} aria-hidden="true" />
              {t('case.edit')}
            </button>
          ) : (
            <p className="muted" data-testid="edit-case-denied">
              {t('case.editDenied')}
            </p>
          )}
        </div>
      </header>

      {mutationError ? (
        <p className="inline-error" role="alert" data-testid="case-mutation-error">
          {mutationError}
        </p>
      ) : null}

      {editing ? (
        <section className="detail-block edit-panel" data-testid="case-edit-panel" aria-label="Edit case">
          <h2 className="detail-block__title">{t('case.editTitle')}</h2>
          <div className="form-grid">
            <label htmlFor="edit-status">
              Status
              <select
                id="edit-status"
                value={draftStatus}
                onChange={(event) => setDraftStatus(event.target.value as CaseStatus)}
              >
                {STATUS_OPTIONS.map((item) => (
                  <option key={item} value={item}>
                    {item.replace('_', ' ')}
                  </option>
                ))}
              </select>
            </label>
            <label htmlFor="edit-owner">
              Owner
              <input
                id="edit-owner"
                type="text"
                value={draftOwner}
                onChange={(event) => setDraftOwner(event.target.value)}
              />
            </label>
          </div>
          <div className="edit-panel__actions">
            <button
              type="button"
              className="button button--secondary"
              onClick={() => {
                setEditing(false);
                setConfirmOpen(false);
              }}
            >
              {t('common.cancel')}
            </button>
            <button type="button" className="button button--primary" onClick={() => setConfirmOpen(true)}>
              {t('case.reviewChange')}
            </button>
          </div>
        </section>
      ) : null}

      <div className="case-layout">
        <div className="case-layout__main">
          <section className="detail-block">
            <h2 className="detail-block__title">{t('case.summary')}</h2>
            <p className="prose">{record.summary}</p>
          </section>

          <section className="detail-block detail-block--advisory">
            <h2 className="detail-block__title">
              <ShieldQuestion size={15} aria-hidden="true" />
              {t('case.advisory')}
            </h2>
            <p className="prose">{record.advisory}</p>
            <p className="advisory-note">
              <Info size={13} aria-hidden="true" />
              {t('case.advisoryNote')}
            </p>
          </section>

          <section className="detail-block">
            <div className="detail-block__header">
              <h2 className="detail-block__title">{t('case.timeline')}</h2>
              <div className="detail-block__filters">
                <label htmlFor="timeline-event-type">
                  {t('case.eventType')}
                  <select
                    id="timeline-event-type"
                    value={eventType}
                    onChange={(event) => {
                      setEventType(event.target.value);
                      setTimelinePage(1);
                    }}
                  >
                    <option value="">{t('common.allTypes')}</option>
                    {EVENT_TYPES.map((item) => (
                      <option key={item} value={item}>
                        {item}
                      </option>
                    ))}
                  </select>
                </label>
                <label htmlFor="timeline-source">
                  {t('case.source')}
                  <input
                    id="timeline-source"
                    type="text"
                    value={sourceId}
                    placeholder={t('common.allSources')}
                    onChange={(event) => {
                      setSourceId(event.target.value);
                      setTimelinePage(1);
                    }}
                  />
                </label>
                <label htmlFor="timeline-role">
                  {t('case.sensorRole')}
                  <select
                    id="timeline-role"
                    value={sourceType}
                    onChange={(event) => {
                      setSourceType(event.target.value);
                      setTimelinePage(1);
                    }}
                  >
                    <option value="">{t('common.allRoles')}</option>
                    {SOURCE_TYPES.map((item) => (
                      <option key={item} value={item}>
                        {item}
                      </option>
                    ))}
                  </select>
                </label>
              </div>
            </div>

            {timelineQuery.isPending ? (
              <LoadingState label={t('common.loading')} />
            ) : timelineQuery.isError ? (
              <ErrorState
                message="The timeline could not be loaded."
                onRetry={() => void timelineQuery.refetch()}
              />
            ) : events.length === 0 ? (
              <EmptyState
                title={t('case.timelineEmptyTitle')}
                description={t('case.timelineEmptyDescription')}
              />
            ) : (
              <ol className="timeline" data-testid="timeline">
                {events.map((event) => (
                  <li key={event.timeline_id} className="timeline__item">
                    <div className="timeline__time">{formatTimestamp(event.observed_at)}</div>
                    <div className="timeline__body">
                      <p className="timeline__title">{event.title}</p>
                      <p className="timeline__description">{event.description}</p>
                      <div className="timeline__meta">
                        <span className="chip">{event.source_id}</span>
                        <DecisionBadge decision={event.decision} />
                        <span className="chip">{event.event_type}</span>
                        {event.compatibility_mode ? (
                          <CompatibilityModeBadge mode={event.compatibility_mode} />
                        ) : null}
                        {event.agent ? <AgentDecisionBadge decision={event.agent.decision} /> : null}
                        {event.rule_ids.map((rule) => (
                          <span key={rule} className="chip chip--rule">
                            {rule}
                          </span>
                        ))}
                        <span className="chip chip--mono">event {event.event_id}</span>
                      </div>
                      {event.entity_ids.length > 0 ? (
                        <div className="timeline__entities">
                          {event.entity_ids.map((id) => (
                            <EntityChip
                              key={id}
                              entityId={id}
                              onSelect={setEntityId}
                              testId="timeline-entity"
                            />
                          ))}
                        </div>
                      ) : null}
                    </div>
                  </li>
                ))}
              </ol>
            )}

            {timelineTotal > 25 ? (
              <div className="timeline__pagination">
                <button
                  type="button"
                  className="button button--ghost"
                  onClick={() => setTimelinePage((page) => Math.max(1, page - 1))}
                  disabled={timelinePage <= 1}
                >
                  {t('case.prevEvents')}
                </button>
                <span>
                  Page {timelinePage} of {Math.ceil(timelineTotal / 25)}
                </span>
                <button
                  type="button"
                  className="button button--ghost"
                  onClick={() => setTimelinePage((page) => page + 1)}
                  disabled={timelinePage >= Math.ceil(timelineTotal / 25)}
                >
                  {t('case.nextEvents')}
                </button>
              </div>
            ) : null}
          </section>

          <section className="detail-block">
            <h2 className="detail-block__title">
              <Fingerprint size={15} aria-hidden="true" />
              {t('case.evidence')}
            </h2>
            {events.length === 0 ? (
              <p className="muted">{t('case.noEvidence')}</p>
            ) : (
              <div className="table-wrapper">
                <table className="data-table data-table--compact" data-testid="evidence-table">
                  <thead>
                    <tr>
                      <th scope="col">{t('common.eventId')}</th>
                      <th scope="col">{t('case.source')}</th>
                      <th scope="col">{t('common.rule')}</th>
                      <th scope="col">{t('case.compatibilityMode')}</th>
                      <th scope="col">{t('case.agentDecision')}</th>
                      <th scope="col">{t('common.observed')}</th>
                      <th scope="col">{t('common.integrity')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {events.map((event) => (
                      <tr key={`evidence-${event.timeline_id}`}>
                        <td className="mono">{event.event_id}</td>
                        <td>{event.source_id}</td>
                        <td className="mono">{event.rule_ids.join(', ') || '—'}</td>
                        <td>
                          {event.compatibility_mode ? (
                            <CompatibilityModeBadge mode={event.compatibility_mode} />
                          ) : (
                            <span className="muted">—</span>
                          )}
                        </td>
                        <td>
                          {event.agent ? (
                            <AgentDecisionBadge decision={event.agent.decision} />
                          ) : (
                            <span className="muted">—</span>
                          )}
                        </td>
                        <td>{formatTimestamp(event.observed_at)}</td>
                        <td className="mono" title={event.evidence_digest}>
                          {event.evidence_digest.slice(0, 18)}…
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            <p className="muted small">{t('case.redactionPolicy')} {events[0]?.redaction_note ?? ''}</p>
          </section>
        </div>

        <aside className="case-layout__side" aria-label="Case entities">
          <section className="detail-block">
            <h2 className="detail-block__title">{t('case.entities')}</h2>
            <ul className="entity-list" data-testid="case-entities">
              {(record.affected_entities ?? []).map((entity) => (
                <li key={entity.entity_id}>
                  <button
                    type="button"
                    className="entity-list__button"
                    onClick={() => setEntityId(entity.entity_id)}
                    data-testid="case-entity"
                  >
                    <span className="entity-list__name">{entity.display_name || entity.entity_id}</span>
                    <span className="entity-list__meta">
                      <span className="chip">{entity.entity_type}</span>
                      <span className="mono muted">{entity.entity_id}</span>
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          </section>

          <section className="detail-block">
            <h2 className="detail-block__title">{t('case.facts')}</h2>
            <dl className="detail-grid">
              <div>
                <dt>{t('common.tenant')}</dt>
                <dd className="mono">{record.tenant_id}</dd>
              </div>
              <div>
                <dt>{t('common.created')}</dt>
                <dd>{formatTimestamp(record.created_at)}</dd>
              </div>
              <div>
                <dt>{t('case.entities')}</dt>
                <dd>{record.affected_entity_ids.length}</dd>
              </div>
              <div>
                <dt>{t('case.evidenceItems')}</dt>
                <dd>{record.evidence_count}</dd>
              </div>
              <div>
                <dt>{t('case.revision')}</dt>
                <dd>{record.version}</dd>
              </div>
            </dl>
          </section>
        </aside>
      </div>

      <ConfirmDialog
        open={confirmOpen}
        title={t('case.applyTitle')}
        description={t('case.applyDescription')}
        impact={[
          t('case.statusChange', { from: record.status, to: draftStatus || record.status }),
          t('case.ownerChange', { from: record.owner, to: draftOwner || record.owner }),
        ]}
        confirmLabel={t('case.applyButton')}
        busy={updateMutation.isPending}
        onConfirm={submitUpdate}
        onCancel={() => setConfirmOpen(false)}
      />

      <EntityDrawer
        entityId={entityId}
        onClose={() => setEntityId(null)}
        onOpenEntity={(id) => setEntityId(id)}
        onOpenInHunt={(id) => {
          setEntityId(null);
          openInHunt(id);
        }}
      />
    </section>
  );
}
