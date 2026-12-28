import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { ClipboardCopy, Check } from 'lucide-react';
import { fetchHealth } from '../../api/workbench';
import { HealthBadge } from '../../components/Badges';
import { EmptyState, ErrorState, LoadingState } from '../../components/StateBlocks';
import { useTranslation } from '../../i18n/useTranslation';
import { useSession } from '../../state/useSession';

function formatConfigValue(value: unknown): string {
  if (value === null || value === undefined) {
    return '—';
  }
  if (typeof value === 'object') {
    return JSON.stringify(value);
  }
  return String(value);
}

/**
 * Build a diagnostic summary.
 *
 * The summary only contains component names, states, counters and masked
 * configuration values. It never contains a credential.
 */
function buildDiagnosticSummary(
  components: {
    component_id: string;
    name: string;
    status: string;
    last_success_at: string | null;
    latency_ms: number | null;
    error_count: number;
    backlog: number;
    backlog_state: string;
  }[],
  mode: string,
): string {
  const lines = [
    'HighWall APT Workbench - platform health summary',
    `mode: ${mode}`,
    `components: ${components.length}`,
    '',
  ];
  components.forEach((component) => {
    lines.push(
      [
        component.component_id,
        `status=${component.status}`,
        `last_success=${component.last_success_at ?? 'never'}`,
        `latency_ms=${component.latency_ms ?? 'n/a'}`,
        `errors=${component.error_count}`,
        `backlog=${component.backlog}`,
        `backlog_state=${component.backlog_state}`,
      ].join(' '),
    );
  });
  lines.push('');
  lines.push('No credentials, tokens, DSNs or private keys are included in this summary.');
  return lines.join('\n');
}

export function SystemPage() {
  const { formatTimestamp } = useSession();
  const { t } = useTranslation();
  const [copied, setCopied] = useState(false);
  const [expanded, setExpanded] = useState<string | null>(null);

  const healthQuery = useQuery({ queryKey: ['health'], queryFn: fetchHealth });

  const payload = healthQuery.data?.data;
  const components = payload?.components ?? [];
  const summary = useMemo(() => payload?.summary ?? {}, [payload]);

  const copySummary = async () => {
    if (!payload) {
      return;
    }
    const text = buildDiagnosticSummary(components, payload.api.mode);
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2500);
    } catch {
      setCopied(false);
    }
  };

  return (
    <section className="page" aria-labelledby="system-heading">
      <div className="page__header">
        <div>
          <h1 className="page__title" id="system-heading">
            {t('system.title')}
          </h1>
          <p className="page__subtitle">
            {t('system.subtitle')}
          </p>
        </div>
        <button
          type="button"
          className="button button--secondary"
          onClick={() => void copySummary()}
          disabled={components.length === 0}
          data-testid="copy-diagnostics"
        >
          {copied ? <Check size={14} aria-hidden="true" /> : <ClipboardCopy size={14} aria-hidden="true" />}
          {copied ? t('system.copied') : t('system.copy')}
        </button>
      </div>

      {healthQuery.isPending ? (
        <LoadingState label={t('common.loading')} />
      ) : healthQuery.isError || !payload ? (
        <ErrorState
          title={t('common.errorTitle')}
          message={
            healthQuery.error instanceof Error
              ? healthQuery.error.message
              : t('system.loadError')
          }
          onRetry={() => void healthQuery.refetch()}
        />
      ) : (
        <>
          <div className="status-summary" data-testid="health-summary">
            {['healthy', 'degraded', 'stale', 'broken', 'disabled'].map((status) => (
              <div key={status} className="status-summary__item">
                <span className="status-summary__count">{summary[status] ?? 0}</span>
                <HealthBadge status={status as 'healthy'} />
              </div>
            ))}
          </div>

          <div className="panel">
            {components.length === 0 ? (
              <EmptyState
                title={t('system.emptyTitle')}
                description={t('system.emptyDescription')}
              />
            ) : (
              <div className="table-wrapper">
                <table className="data-table" data-testid="health-table">
                  <thead>
                    <tr>
                      <th scope="col">{t('system.colComponent')}</th>
                      <th scope="col">{t('system.colStatus')}</th>
                      <th scope="col">{t('system.colLastSuccess')}</th>
                      <th scope="col" className="col-numeric">
                        {t('system.colLatency')}
                      </th>
                      <th scope="col" className="col-numeric">
                        {t('system.colErrors')}
                      </th>
                      <th scope="col" className="col-numeric">
                        {t('system.colBacklog')}
                      </th>
                      <th scope="col">{t('system.colMessage')}</th>
                      <th scope="col">
                        <span className="visually-hidden">{t('system.configButton')}</span>
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {components.map((component) => (
                      <tr key={component.component_id}>
                        <td>
                          <span className="cell-title">{component.name}</span>
                          <span className="mono muted"> {component.component_id}</span>
                        </td>
                        <td>
                          <HealthBadge status={component.status} />
                        </td>
                        <td>{formatTimestamp(component.last_success_at)}</td>
                        <td className="col-numeric">{component.latency_ms === null ? '—' : `${component.latency_ms} ms`}</td>
                        <td className="col-numeric">{component.error_count}</td>
                        <td className="col-numeric">
                          {component.backlog} <span className="muted small">({component.backlog_state})</span>
                        </td>
                        <td className="col-message">
                          <span className="message-cell">{component.message}</span>
                        </td>
                        <td>
                          <button
                            type="button"
                            className="button button--ghost"
                            aria-expanded={expanded === component.component_id}
                            onClick={() =>
                              setExpanded((current) =>
                                current === component.component_id ? null : component.component_id,
                              )
                            }
                          >
                            {expanded === component.component_id ? t('system.hideConfig') : t('system.configButton')}
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {expanded ? (
            <section className="detail-block" data-testid="config-summary">
              <h2 className="detail-block__title">{t('system.configSummary')}</h2>
              <p className="muted small">
                {t('system.configNote')}
              </p>
              <table className="data-table data-table--compact">
                <thead>
                  <tr>
                    <th scope="col">{t('system.configKey')}</th>
                    <th scope="col">{t('system.configValue')}</th>
                  </tr>
                </thead>
                <tbody>
                  {Object.entries(
                    components.find((component) => component.component_id === expanded)?.config_summary ?? {},
                  ).map(([key, value]) => (
                    <tr key={key}>
                      <td className="mono">{key}</td>
                      <td className="mono break-all">{formatConfigValue(value)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>
          ) : null}

          <section className="detail-block">
            <h2 className="detail-block__title">{t('system.consoleApi')}</h2>
            <dl className="detail-grid">
              <div>
                <dt>{t('common.status')}</dt>
                <dd>{payload.api.status}</dd>
              </div>
              <div>
                <dt>{t('common.version')}</dt>
                <dd className="mono">{payload.api.version}</dd>
              </div>
              <div>
                <dt>{t('common.mode')}</dt>
                <dd>{payload.api.mode}</dd>
              </div>
              <div>
                <dt>{t('common.lastCheck')}</dt>
                <dd>{formatTimestamp(payload.api.checked_at)}</dd>
              </div>
              {payload.api.query_capacity ? (
                <div>
                  <dt>{t('system.queryBudget')}</dt>
                  <dd data-testid="health-query-capacity">
                    {payload.api.query_capacity.available}/{payload.api.query_capacity.limit} free
                  </dd>
                </div>
              ) : null}
            </dl>
          </section>
        </>
      )}
    </section>
  );
}
