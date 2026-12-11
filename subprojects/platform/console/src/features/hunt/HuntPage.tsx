import { useMemo, useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { useSearchParams } from 'react-router-dom';
import { Download, PlayCircle, RefreshCw, Save, Search } from 'lucide-react';
import { ApiError } from '../../api/client';
import {
  exportQuery,
  fetchSavedQueries,
  previewReplay,
  runQuery,
  saveQuery,
  submitReplay,
} from '../../api/workbench';
import type { QueryRequestBody, TimelineEvent } from '../../api/types';
import { DecisionBadge, SeverityBadge } from '../../components/Badges';
import { ConfirmDialog } from '../../components/ConfirmDialog';
import { Drawer } from '../../components/Drawer';
import { EmptyState, ErrorState, LoadingState } from '../../components/StateBlocks';
import { useTranslation } from '../../i18n/useTranslation';
import { useSession } from '../../state/useSession';
import { EntityDrawer } from '../entities/EntityDrawer';

const SOURCES = ['', 'edge-main', 'collector-gateway', 'idp-sim', 'edr-sim', 'net-flow-sim'];
const EVENT_CLASSES = [
  '',
  'detection_finding',
  'network_detection',
  'authentication',
  'authentication_observation',
  'iam_change',
  'process_activity',
  'api_activity',
  'policy_decision',
  'storage_access',
  'session',
  'network_activity',
  'user_inventory',
  'security_control',
];
const EVENT_TYPES = ['', 'detection', 'identity', 'network', 'endpoint', 'response', 'access', 'policy'];

const DEFAULT_FORM = {
  tenant_id: '',
  source_id: '',
  event_class: '',
  event_type: '',
  entity_id: '',
  keyword: '',
  start_time: '',
  end_time: '',
  limit: 100,
  confirm_wide_window: false,
};

const RETRY_LABEL: Record<'query' | 'preview' | 'replay', 'hunt.retryQuery' | 'hunt.retryPreview' | 'hunt.retryReplay'> = {
  query: 'hunt.retryQuery',
  preview: 'hunt.retryPreview',
  replay: 'hunt.retryReplay',
};

function toLocalInput(value: string): string {
  if (!value) {
    return '';
  }
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) {
    return '';
  }
  const offset = parsed.getTimezoneOffset() * 60000;
  return new Date(parsed.getTime() - offset).toISOString().slice(0, 16);
}

function fromLocalInput(value: string): string {
  if (!value) {
    return '';
  }
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) {
    return '';
  }
  return parsed.toISOString();
}

export function HuntPage() {
  const [params, setParams] = useSearchParams();
  const { formatTimestamp, effectiveRole, canExport, session } = useSession();
  const { t } = useTranslation();

  const [form, setForm] = useState(() => {
    const next = { ...DEFAULT_FORM };
    params.forEach((value, key) => {
      if (key in next) {
        (next as Record<string, string | number | boolean>)[key] = key === 'limit' ? Number(value) : value;
      }
    });
    return next;
  });
  const [applied, setApplied] = useState<QueryRequestBody | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [errorSource, setErrorSource] = useState<'query' | 'preview' | 'replay' | null>(null);
  const [selectedEvent, setSelectedEvent] = useState<TimelineEvent | null>(null);
  const [entityId, setEntityId] = useState<string | null>(null);
  const [queryName, setQueryName] = useState('');
  const [savedMessage, setSavedMessage] = useState<string | null>(null);
  const [exportMessage, setExportMessage] = useState<string | null>(null);
  const [replayConfirmOpen, setReplayConfirmOpen] = useState(false);
  const [replayPlanHash, setReplayPlanHash] = useState('');

  const savedQueriesQuery = useQuery({ queryKey: ['saved-queries'], queryFn: fetchSavedQueries });

  const queryMutation = useMutation({
    mutationFn: (body: QueryRequestBody) => runQuery(body),
    onSuccess: () => {
      setFormError(null);
      setErrorSource(null);
    },
    onError: (error) => {
      setFormError(error instanceof ApiError ? error.message : t('hunt.errQuery'));
      setErrorSource('query');
    },
  });

  const previewMutation = useMutation({
    mutationFn: (body: QueryRequestBody) => previewReplay(body),
    onSuccess: (envelope) => {
      setFormError(null);
      setErrorSource(null);
      setReplayPlanHash(envelope.data.plan_sha256);
    },
    onError: (error) => {
      setFormError(error instanceof ApiError ? error.message : t('hunt.errPreview'));
      setErrorSource('preview');
    },
  });

  const replayMutation = useMutation({
    mutationFn: (body: QueryRequestBody) => submitReplay({ ...body, confirmation: replayPlanHash }),
    onSuccess: () => {
      setFormError(null);
      setErrorSource(null);
    },
    onError: (error) => {
      setFormError(error instanceof ApiError ? error.message : t('hunt.errReplay'));
      setErrorSource('replay');
    },
  });

  const exportMutation = useMutation({
    mutationFn: (body: QueryRequestBody) => exportQuery({ ...body, max_rows: 500 }),
    onSuccess: (envelope) => {
      const payload = envelope.data;
      const blob = new Blob([payload.content], { type: payload.content_type });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = 'highwall-hunt-export.jsonl';
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
      setExportMessage(t('hunt.exported', { rows: payload.row_count }));
    },
    onError: (error) => {
      setExportMessage(error instanceof ApiError ? error.message : 'The export failed.');
    },
  });

  const saveMutation = useMutation({
    mutationFn: (name: string) => saveQuery(name, { ...form }),
    onSuccess: (envelope) => {
      setSavedMessage(t('hunt.saved', { name: envelope.data.name }));
      setQueryName('');
      void savedQueriesQuery.refetch();
    },
    onError: (error) => {
      setSavedMessage(error instanceof ApiError ? error.message : t('hunt.errSave'));
    },
  });

  const updateForm = (key: string, value: string | number | boolean) => {
    if (key === 'tenant_id') {
      setTenantTouched(true);
    }
    setForm((previous) => ({ ...previous, [key]: value }));
  };

  const windowDays = useMemo(() => {
    if (!form.start_time || !form.end_time) {
      return null;
    }
    const start = new Date(form.start_time).getTime();
    const end = new Date(form.end_time).getTime();
    if (Number.isNaN(start) || Number.isNaN(end)) {
      return null;
    }
    return (end - start) / 86400000;
  }, [form.end_time, form.start_time]);

  // The tenant comes from the identity scope of the session. A tenant that the
  // operator typed, or that arrived in the URL, wins. An emptied field stays
  // empty instead of silently falling back to the session tenant.
  const [tenantTouched, setTenantTouched] = useState(false);
  const sessionTenant = session?.tenants[0] ?? '';
  const effectiveTenant = tenantTouched ? form.tenant_id : form.tenant_id || sessionTenant;
  const scopeKnown = effectiveTenant.length > 0;

  const submit = (event: React.FormEvent) => {
    event.preventDefault();
    setFormError(null);
    setErrorSource(null);
    setExportMessage(null);

    if (!scopeKnown) {
      setFormError(t('hunt.errScope'));
      return;
    }
    if (form.limit < 1 || form.limit > 1000) {
      setFormError(t('hunt.errLimit'));
      return;
    }
    if (windowDays !== null && windowDays < 0) {
      setFormError(t('hunt.errWindow'));
      return;
    }
    if (windowDays !== null && windowDays > 7 && effectiveRole !== 'admin') {
      setFormError(t('hunt.errWide'));
      return;
    }
    if (windowDays !== null && windowDays > 7 && !form.confirm_wide_window) {
      setFormError(t('hunt.errWideConfirm'));
      return;
    }

    const body: QueryRequestBody = {
      tenant_id: effectiveTenant,
      source_id: form.source_id,
      event_class: form.event_class,
      event_type: form.event_type,
      entity_id: form.entity_id,
      keyword: form.keyword,
      start_time: fromLocalInput(form.start_time),
      end_time: fromLocalInput(form.end_time),
      limit: form.limit,
      confirm_wide_window: form.confirm_wide_window,
    };
    setApplied(body);
    queryMutation.mutate(body);
    const next = new URLSearchParams();
    Object.entries(body).forEach(([key, value]) => {
      if (value !== '' && value !== false && value !== undefined) {
        next.set(key, String(value));
      }
    });
    setParams(next, { replace: true });
  };

  const results = queryMutation.data?.data.events ?? [];
  const summary = queryMutation.data?.data.summary;

  return (
    <section className="page" aria-labelledby="hunt-heading">
      <div className="page__header">
        <div>
          <h1 className="page__title" id="hunt-heading">
            {t('hunt.title')}
          </h1>
          <p className="page__subtitle">
            {t('hunt.subtitle')}
          </p>
        </div>
        {session ? (
          <p className="muted small" data-testid="hunt-capacity">
            {t('hunt.budget', {
              available: session.query_capacity.available,
              limit: session.query_capacity.limit,
              days: session.limits.max_query_window_days,
              max: session.limits.max_query_limit,
            })}
          </p>
        ) : null}
      </div>

      <form className="hunt-form" onSubmit={submit} aria-label="Hunt query">
        <div className="hunt-form__grid">
          <div className="form-field">
            <label htmlFor="hunt-tenant">{t('common.tenant')}</label>
            <input
              id="hunt-tenant"
              type="text"
              value={effectiveTenant}
              placeholder={sessionTenant ? sessionTenant : 'waiting for the identity scope'}
              onChange={(event) => updateForm('tenant_id', event.target.value)}
              aria-describedby="hunt-tenant-hint"
            />
            <span id="hunt-tenant-hint" className="field-hint">
              {!session
                ? 'The tenant scope of the identity is not known yet.'
                : tenantTouched && !effectiveTenant
                  ? `Choose one of: ${session.tenants.join(', ')}`
                  : `From the identity scope: ${session.tenants.join(', ')}`}
            </span>
          </div>
          <label htmlFor="hunt-source">
            {t('hunt.source')}
            <select
              id="hunt-source"
              value={form.source_id}
              onChange={(event) => updateForm('source_id', event.target.value)}
            >
              {SOURCES.map((item) => (
                <option key={item || 'all'} value={item}>
                  {item || 'All sources'}
                </option>
              ))}
            </select>
          </label>
          <label htmlFor="hunt-class">
            {t('hunt.eventClass')}
            <select
              id="hunt-class"
              value={form.event_class}
              onChange={(event) => updateForm('event_class', event.target.value)}
            >
              {EVENT_CLASSES.map((item) => (
                <option key={item || 'all'} value={item}>
                  {item || 'All classes'}
                </option>
              ))}
            </select>
          </label>
          <label htmlFor="hunt-event-type">
            {t('hunt.eventType')}
            <select
              id="hunt-event-type"
              value={form.event_type}
              onChange={(event) => updateForm('event_type', event.target.value)}
            >
              {EVENT_TYPES.map((item) => (
                <option key={item || 'all'} value={item}>
                  {item || 'All types'}
                </option>
              ))}
            </select>
          </label>
          <label htmlFor="hunt-entity">
            {t('hunt.entityId')}
            <input
              id="hunt-entity"
              type="text"
              value={form.entity_id}
              placeholder={t('hunt.entityIdPlaceholder')}
              onChange={(event) => updateForm('entity_id', event.target.value)}
            />
          </label>
          <label htmlFor="hunt-keyword">
            {t('hunt.keyword')}
            <input
              id="hunt-keyword"
              type="search"
              value={form.keyword}
              placeholder={t('hunt.keywordPlaceholder')}
              onChange={(event) => updateForm('keyword', event.target.value)}
            />
          </label>
          <label htmlFor="hunt-start">
            {t('hunt.from')}
            <input
              id="hunt-start"
              type="datetime-local"
              value={toLocalInput(form.start_time)}
              onChange={(event) => updateForm('start_time', event.target.value)}
            />
          </label>
          <label htmlFor="hunt-end">
            {t('hunt.to')}
            <input
              id="hunt-end"
              type="datetime-local"
              value={toLocalInput(form.end_time)}
              onChange={(event) => updateForm('end_time', event.target.value)}
            />
          </label>
          <label htmlFor="hunt-limit">
            {t('hunt.resultLimit')}
            <input
              id="hunt-limit"
              type="number"
              inputMode="numeric"
              value={form.limit}
              onChange={(event) => updateForm('limit', Number(event.target.value))}
            />
          </label>
        </div>

        {effectiveRole === 'admin' ? (
          <label className="checkbox">
            <input
              type="checkbox"
              checked={form.confirm_wide_window}
              onChange={(event) => updateForm('confirm_wide_window', event.target.checked)}
            />
            {t('hunt.confirmWide')}
          </label>
        ) : null}

        {formError ? (
          <div className="inline-error inline-error--with-action" role="alert" data-testid="hunt-error">
            <span>{formError}</span>
            {applied && errorSource ? (
              <button
                type="button"
                className="button button--secondary"
                onClick={() => {
                  if (errorSource === 'preview') {
                    previewMutation.mutate(applied);
                  } else if (errorSource === 'replay') {
                    replayMutation.mutate(applied);
                  } else {
                    queryMutation.mutate(applied);
                  }
                }}
                disabled={queryMutation.isPending || previewMutation.isPending || replayMutation.isPending}
                data-testid="hunt-retry"
              >
                <RefreshCw size={14} aria-hidden="true" />
                {t(RETRY_LABEL[errorSource])}
              </button>
            ) : null}
          </div>
        ) : null}

        <div className="hunt-form__actions">
          <button
            type="submit"
            className="button button--primary"
            disabled={queryMutation.isPending || !scopeKnown}
            data-testid="hunt-run"
          >
            <Search size={14} aria-hidden="true" />
            {queryMutation.isPending ? t('common.working') : t('hunt.run')}
          </button>
          <button
            type="button"
            className="button button--secondary"
            disabled={!applied || previewMutation.isPending}
            onClick={() => applied && previewMutation.mutate(applied)}
            data-testid="replay-preview"
          >
            <PlayCircle size={14} aria-hidden="true" />
            {t('hunt.replayPreview')}
          </button>
          <button
            type="button"
            className="button button--secondary"
            disabled={!canExport || !applied || exportMutation.isPending}
            onClick={() => applied && exportMutation.mutate(applied)}
            data-testid="export-results"
          >
            <Download size={14} aria-hidden="true" />
            {t('hunt.export')}
          </button>
          <button
            type="button"
            className="button button--danger"
            disabled={!applied || !replayPlanHash || replayMutation.isPending}
            onClick={() => setReplayConfirmOpen(true)}
            data-testid="replay-submit"
          >
            {t('hunt.replaySubmit')}
          </button>
        </div>

        <p className="muted small">
          {t('hunt.replayNote')}
        </p>
        {exportMessage ? (
          <p className="inline-note" role="status" data-testid="export-message">
            {exportMessage}
          </p>
        ) : null}
        {savedMessage ? (
          <p className="inline-note" role="status" data-testid="save-message">
            {savedMessage}
          </p>
        ) : null}
      </form>

      {previewMutation.data ? (
        <section className="detail-block" data-testid="replay-preview-result">
          <h2 className="detail-block__title">{t('hunt.previewTitle')}</h2>
          <dl className="detail-grid">
            <div>
              <dt>{t('hunt.matchedEvents')}</dt>
              <dd>{previewMutation.data.data.matched}</dd>
            </div>
            <div>
              <dt>{t('hunt.window')}</dt>
              <dd>
                {formatTimestamp(previewMutation.data.data.window_start)} →{' '}
                {formatTimestamp(previewMutation.data.data.window_end)}
              </dd>
            </div>
            <div>
              <dt>{t('hunt.sources')}</dt>
              <dd>{previewMutation.data.data.sources.join(', ') || '—'}</dd>
            </div>
            <div>
              <dt>{t('hunt.targets')}</dt>
              <dd>{previewMutation.data.data.targets.join(', ') || '—'}</dd>
            </div>
            <div>
              <dt>{t('hunt.planHash')}</dt>
              <dd className="mono">{previewMutation.data.data.plan_sha256}</dd>
            </div>
          </dl>
          <p className="muted small">{t('hunt.previewNote')}</p>
        </section>
      ) : null}

      <section className="detail-block">
        <div className="detail-block__header">
          <h2 className="detail-block__title">{t('hunt.results')}</h2>
          {summary ? (
            <p className="muted" data-testid="hunt-summary">
              {t('hunt.summary', {
                matched: summary.matched,
                limit: summary.limit,
                elapsed: summary.elapsed_ms,
                from: formatTimestamp(summary.window_start),
                to: formatTimestamp(summary.window_end),
              })}
            </p>
          ) : null}
        </div>

        {queryMutation.isPending ? (
          <LoadingState label={t('hunt.loading')} />
        ) : queryMutation.isError ? (
          <ErrorState
            message={
              queryMutation.error instanceof ApiError
                ? queryMutation.error.message
                : 'The hunt query failed.'
            }
            onRetry={() => applied && queryMutation.mutate(applied)}
          />
        ) : !queryMutation.data ? (
          <EmptyState
            title={t('hunt.emptyTitle')}
            description={t('hunt.emptyDescription')}
          />
        ) : results.length === 0 ? (
          <EmptyState
            title={t('hunt.noResultsTitle')}
            description={t('hunt.noResultsDescription')}
          />
        ) : (
          <div className="table-wrapper">
            <table className="data-table" data-testid="hunt-table">
              <thead>
                <tr>
                  <th scope="col">{t('common.observed')}</th>
                  <th scope="col">{t('hunt.eventType')}</th>
                  <th scope="col">{t('hunt.source')}</th>
                  <th scope="col">{t('case.entities')}</th>
                  <th scope="col">{t('hunt.decision')}</th>
                  <th scope="col">{t('common.eventId')}</th>
                </tr>
              </thead>
              <tbody>
                {results.map((event) => (
                  <tr key={event.timeline_id} className="data-table__row">
                    <td>{formatTimestamp(event.observed_at)}</td>
                    <td>
                      <span className="chip">{event.event_type}</span>
                    </td>
                    <td>{event.source_id}</td>
                    <td>
                      <div className="cell-chips">
                        {event.entity_ids.map((id) => (
                          <button
                            key={id}
                            type="button"
                            className="chip-button"
                            onClick={() => setEntityId(id)}
                            data-testid="hunt-entity"
                          >
                            {id}
                          </button>
                        ))}
                      </div>
                    </td>
                    <td>
                      <DecisionBadge decision={event.decision} />
                    </td>
                    <td>
                      <button
                        type="button"
                        className="link-button"
                        onClick={() => setSelectedEvent(event)}
                        data-testid="hunt-event"
                      >
                        {event.event_id}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="detail-block">
        <h2 className="detail-block__title">{t('hunt.savedQueries')}</h2>
        <div className="saved-queries">
          <input
            type="text"
            value={queryName}
            placeholder={t('hunt.queryName')}
            aria-label={t('hunt.savedQueryName')}
            onChange={(event) => setQueryName(event.target.value)}
          />
          <button
            type="button"
            className="button button--secondary"
            disabled={!canExport || !queryName.trim()}
            onClick={() => saveMutation.mutate(queryName.trim())}
            data-testid="save-query"
          >
            <Save size={14} aria-hidden="true" />
            {t('hunt.saveQuery')}
          </button>
        </div>
        {savedQueriesQuery.isPending ? (
          <LoadingState label={t('common.loading')} />
        ) : savedQueriesQuery.isError ? (
          <ErrorState
            message="The saved queries could not be loaded."
            onRetry={() => void savedQueriesQuery.refetch()}
          />
        ) : (savedQueriesQuery.data?.items.length ?? 0) === 0 ? (
          <p className="muted">{t('hunt.noSavedQueries')}</p>
        ) : (
          <ul className="link-list">
            {savedQueriesQuery.data?.items.map((query) => (
              <li key={query.query_id}>
                <button
                  type="button"
                  className="link-button"
                  onClick={() => {
                    const parameters = query.parameters as Partial<typeof DEFAULT_FORM>;
                    setForm({ ...DEFAULT_FORM, ...parameters });
                  }}
                >
                  {query.name}
                </button>
                <span className="muted small">
                  {' '}
                  by {query.created_by} · {formatTimestamp(query.updated_at)}
                </span>
              </li>
            ))}
          </ul>
        )}
      </section>

      <Drawer
        open={Boolean(selectedEvent)}
        title={selectedEvent?.title ?? 'Event'}
        subtitle={selectedEvent?.event_id}
        onClose={() => setSelectedEvent(null)}
        testId="event-drawer"
      >
        {selectedEvent ? (
          <div className="drawer__stack">
            <section className="detail-block">
              <h3 className="detail-block__title">{t('hunt.normalizedEvent')}</h3>
              <dl className="detail-grid">
                <div>
                  <dt>{t('common.observed')}</dt>
                  <dd>{formatTimestamp(selectedEvent.observed_at)}</dd>
                </div>
                <div>
                  <dt>{t('hunt.eventClassLabel')}</dt>
                  <dd className="mono">{selectedEvent.event_class}</dd>
                </div>
                <div>
                  <dt>{t('hunt.sourceLabel')}</dt>
                  <dd className="mono">{selectedEvent.source_id}</dd>
                </div>
                <div>
                  <dt>{t('hunt.decision')}</dt>
                  <dd>
                    <DecisionBadge decision={selectedEvent.decision} />
                  </dd>
                </div>
                <div>
                  <dt>{t('common.severity')}</dt>
                  <dd>
                    <SeverityBadge severity={selectedEvent.severity} />
                  </dd>
                </div>
                <div>
                  <dt>{t('hunt.rules')}</dt>
                  <dd className="mono">{selectedEvent.rule_ids.join(', ') || '—'}</dd>
                </div>
              </dl>
              <p className="prose">{selectedEvent.description}</p>
            </section>

            <section className="detail-block">
              <h3 className="detail-block__title">{t('hunt.evidenceSummary')}</h3>
              <dl className="detail-grid">
                <div>
                  <dt>{t('common.eventId')}</dt>
                  <dd className="mono">{selectedEvent.event_id}</dd>
                </div>
                <div>
                  <dt>{t('hunt.integrityDigest')}</dt>
                  <dd className="mono">{selectedEvent.evidence_digest}</dd>
                </div>
                <div>
                  <dt>{t('hunt.techniques')}</dt>
                  <dd className="mono">{selectedEvent.technique_candidates.join(', ') || '—'}</dd>
                </div>
              </dl>
              <p className="muted small">{selectedEvent.redaction_note}</p>
            </section>

            <section className="detail-block">
              <h3 className="detail-block__title">{t('hunt.normalizedFields')}</h3>
              <table className="data-table data-table--compact">
                <tbody>
                  {Object.entries(selectedEvent.normalized).map(([key, value]) => (
                    <tr key={key}>
                      <td className="mono">{key}</td>
                      <td>{typeof value === 'object' ? JSON.stringify(value) : String(value)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>

            {selectedEvent.entity_ids.length > 0 ? (
              <section className="detail-block">
                <h3 className="detail-block__title">{t('case.entities')}</h3>
                <div className="cell-chips">
                  {selectedEvent.entity_ids.map((id) => (
                    <button key={id} type="button" className="chip-button" onClick={() => setEntityId(id)}>
                      {id}
                    </button>
                  ))}
                </div>
              </section>
            ) : null}
          </div>
        ) : null}
      </Drawer>

      <EntityDrawer
        entityId={entityId}
        onClose={() => setEntityId(null)}
        onOpenEntity={(id) => setEntityId(id)}
        onOpenInHunt={(id) => {
          setEntityId(null);
          updateForm('entity_id', id);
        }}
      />

      <ConfirmDialog
        open={replayConfirmOpen}
        title={t('hunt.replayConfirmTitle')}
        description={t('hunt.replayConfirmDescription')}
        impact={[
          t('hunt.replayConfirmHash', { hash: replayPlanHash || 'not available' }),
          t('hunt.replayConfirmMatched', { count: previewMutation.data?.data.matched ?? 0 }),
          t('hunt.replayConfirmAudit'),
        ]}
        confirmLabel="Submit replay"
        tone="danger"
        onConfirm={() => {
          setReplayConfirmOpen(false);
          if (applied) {
            replayMutation.mutate(applied);
          }
        }}
        onCancel={() => setReplayConfirmOpen(false)}
      />
    </section>
  );
}
