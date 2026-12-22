import { useQuery } from '@tanstack/react-query';
import { AlertTriangle, ShieldCheck, ShieldX } from 'lucide-react';
import { fetchActionCatalog } from '../../api/workbench';
import type { ActionCatalogEntry } from '../../api/types';
import { RiskBadge } from '../../components/Badges';
import { Drawer } from '../../components/Drawer';
import { ErrorState, LoadingState } from '../../components/StateBlocks';
import { useTranslation } from '../../i18n/useTranslation';
import { actionDescription, actionTitle } from '../../i18n/responseTerms';

interface ActionCatalogPanelProps {
  open: boolean;
  onClose: () => void;
}

function formatTtl(seconds: number, format: (value: number) => string): string {
  if (seconds <= 0) {
    return format(0);
  }
  if (seconds % 86400 === 0) {
    return `${Math.round(seconds / 86400)} ${format(86400).slice(1)}`.trim();
  }
  return format(seconds);
}

/**
 * Read-only catalog of the typed response actions.
 *
 * The panel never edits, adds or removes an action and it never guesses
 * whether the deployment executor supports an action: the API does not report
 * that yet, so the panel says so instead of implying support.
 */
export function ActionCatalogPanel({ open, onClose }: ActionCatalogPanelProps) {
  const { t } = useTranslation();
  const catalogQuery = useQuery({
    queryKey: ['action-catalog'],
    queryFn: fetchActionCatalog,
    enabled: open,
  });

  const catalog = catalogQuery.data?.data;
  const actions: ActionCatalogEntry[] = catalog?.actions ?? [];

  return (
    <Drawer
      open={open}
      title={t('approvals.catalogTitle')}
      subtitle={catalog ? catalog.schema_version : t('approvals.catalogDescription')}
      onClose={onClose}
      testId="action-catalog-drawer"
    >
      {catalogQuery.isPending ? (
        <LoadingState label={t('approvals.catalogLoading')} />
      ) : catalogQuery.isError || !catalog ? (
        <ErrorState
          title={t('approvals.catalogUnavailable')}
          message={
            catalogQuery.error instanceof Error
              ? catalogQuery.error.message
              : t('approvals.catalogUnavailableDescription')
          }
          onRetry={() => void catalogQuery.refetch()}
          retryLabel={t('approvals.catalogRetry')}
        />
      ) : (
        <div className="drawer__stack">
          <p className="muted small">{t('approvals.catalogDescription')}</p>
          {actions.map((action) => (
            <section className="detail-block" key={action.action_type} data-testid="catalog-action">
              <h3 className="detail-block__title">
                {actionTitle(t, action.action_type, action.title)}
              </h3>
              <p className="muted small mono">{action.action_type}</p>
              <p className="prose">
                {actionDescription(t, action.action_type, action.description)}
              </p>
              <div className="detail-block__badges">
                <RiskBadge risk={action.risk_level} />
                {action.reversible ? (
                  <span className="badge badge--positive" data-testid="catalog-reversible">
                    <ShieldCheck size={12} aria-hidden="true" />
                    {t('approvals.catalogReversible')}
                  </span>
                ) : (
                  <span className="badge badge--critical" data-testid="catalog-irreversible">
                    <ShieldX size={12} aria-hidden="true" />
                    {t('approvals.catalogIrreversible')}
                  </span>
                )}
              </div>
              <dl className="detail-grid">
                <div>
                  <dt>{t('approvals.catalogActionType')}</dt>
                  <dd className="mono">{action.action_type}</dd>
                </div>
                <div>
                  <dt>{t('approvals.catalogMinRisk')}</dt>
                  <dd>
                    <RiskBadge risk={action.risk_level} />
                  </dd>
                </div>
                <div>
                  <dt>{t('approvals.catalogTargetType')}</dt>
                  <dd className="mono">{action.target_type}</dd>
                </div>
                <div>
                  <dt>{t('approvals.catalogMaxTargets')}</dt>
                  <dd>{action.max_targets}</dd>
                </div>
                <div>
                  <dt>{t('approvals.catalogMaxTtl')}</dt>
                  <dd>{formatTtl(action.max_ttl_seconds, (value) => t('approvals.ttlSeconds', { seconds: value }))}</dd>
                </div>
                <div>
                  <dt>{t('approvals.catalogReversible')}</dt>
                  <dd>{action.reversible ? t('common.yes') : t('common.no')}</dd>
                </div>
                <div>
                  <dt>{t('approvals.catalogRollback')}</dt>
                  <dd className="mono">{action.rollback_action ?? t('approvals.catalogNoRollback')}</dd>
                </div>
                <div>
                  <dt>{t('approvals.catalogApprovalRoles')}</dt>
                  <dd>{action.approval_roles.join(', ') || '—'}</dd>
                </div>
                <div>
                  <dt>{t('approvals.catalogExecutionRoles')}</dt>
                  <dd>{action.execution_roles.join(', ') || '—'}</dd>
                </div>
                <div>
                  <dt>{t('approvals.catalogExecutorSupport')}</dt>
                  <dd data-testid="catalog-executor-support">{t('approvals.catalogExecutorUnknown')}</dd>
                </div>
              </dl>
              {action.reversible ? null : (
                <p className="advisory-note" data-testid="catalog-irreversible-warning">
                  <AlertTriangle size={13} aria-hidden="true" />
                  {t('approvals.catalogIrreversibleWarning')}
                </p>
              )}
            </section>
          ))}
        </div>
      )}
    </Drawer>
  );
}
