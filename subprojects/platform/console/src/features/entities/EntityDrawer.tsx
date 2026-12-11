import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { Crosshair, ExternalLink } from 'lucide-react';
import { fetchEntity, fetchEntityCases, fetchNeighbors } from '../../api/workbench';
import { Drawer } from '../../components/Drawer';
import { EmptyState, ErrorState, LoadingState } from '../../components/StateBlocks';
import { useTranslation } from '../../i18n/useTranslation';
import { useSession } from '../../state/useSession';

interface EntityDrawerProps {
  entityId: string | null;
  onClose: () => void;
  onOpenEntity: (entityId: string) => void;
  onOpenInHunt: (entityId: string) => void;
}

export function EntityDrawer({ entityId, onClose, onOpenEntity, onOpenInHunt }: EntityDrawerProps) {
  const { formatTimestamp } = useSession();
  const { t } = useTranslation();

  const entityQuery = useQuery({
    queryKey: ['entity', entityId],
    queryFn: () => fetchEntity(entityId as string),
    enabled: Boolean(entityId),
  });
  const neighborsQuery = useQuery({
    queryKey: ['entity-neighbors', entityId],
    queryFn: () => fetchNeighbors(entityId as string),
    enabled: Boolean(entityId),
  });
  const casesQuery = useQuery({
    queryKey: ['entity-cases', entityId],
    queryFn: () => fetchEntityCases(entityId as string),
    enabled: Boolean(entityId),
  });

  const entity = entityQuery.data?.data;
  const neighbors = neighborsQuery.data?.items ?? [];
  const relatedCases = casesQuery.data?.items ?? [];

  return (
    <Drawer
      open={Boolean(entityId)}
      title={entity?.display_name ?? entityId ?? 'Entity'}
      subtitle={entity ? `${entity.entity_type} · ${entity.entity_id}` : undefined}
      onClose={onClose}
      testId="entity-drawer"
    >
      {entityQuery.isPending ? (
        <LoadingState label={t('entity.loading')} />
      ) : entityQuery.isError || !entity ? (
        <ErrorState
          message={
            entityQuery.error instanceof Error
              ? entityQuery.error.message
              : t('entity.loadError')
          }
          onRetry={() => void entityQuery.refetch()}
        />
      ) : (
        <div className="drawer__stack">
          <section className="detail-block">
            <h3 className="detail-block__title">{t('entity.identity')}</h3>
            <dl className="detail-grid">
              <div>
                <dt>{t('entity.entityId')}</dt>
                <dd className="mono">{entity.entity_id}</dd>
              </div>
              <div>
                <dt>{t('entity.type')}</dt>
                <dd>{entity.entity_type}</dd>
              </div>
              <div>
                <dt>{t('entity.displayName')}</dt>
                <dd>{entity.display_name || '—'}</dd>
              </div>
              <div>
                <dt>{t('entity.source')}</dt>
                <dd className="mono">{entity.source_id || '—'}</dd>
              </div>
              <div>
                <dt>{t('entity.firstSeen')}</dt>
                <dd>{formatTimestamp(entity.first_seen)}</dd>
              </div>
              <div>
                <dt>{t('entity.lastSeen')}</dt>
                <dd>{formatTimestamp(entity.last_seen)}</dd>
              </div>
            </dl>
          </section>

          <section className="detail-block">
            <h3 className="detail-block__title">{t('entity.aliases')}</h3>
            {entity.aliases.length === 0 ? (
              <p className="muted">{t('entity.noAliases')}</p>
            ) : (
              <table className="data-table data-table--compact">
                <thead>
                  <tr>
                    <th scope="col">{t('common.type')}</th>
                    <th scope="col">{t('common.value')}</th>
                    <th scope="col" className="col-numeric">
                      Confidence
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {entity.aliases.map((alias) => (
                    <tr key={`${alias.alias_type}:${alias.alias_value}`}>
                      <td>{alias.alias_type}</td>
                      <td className="mono">{alias.alias_value}</td>
                      <td className="col-numeric">{alias.confidence.toFixed(2)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>

          <section className="detail-block">
            <h3 className="detail-block__title">{t('entity.attributes')}</h3>
            {Object.keys(entity.attributes).length === 0 ? (
              <p className="muted">{t('entity.noAttributes')}</p>
            ) : (
              <dl className="detail-grid">
                {Object.entries(entity.attributes).map(([key, value]) => (
                  <div key={key}>
                    <dt>{key}</dt>
                    <dd>{typeof value === 'object' ? JSON.stringify(value) : String(value)}</dd>
                  </div>
                ))}
              </dl>
            )}
          </section>

          <section className="detail-block">
            <h3 className="detail-block__title">{t('entity.relations')}</h3>
            {neighborsQuery.isPending ? (
              <LoadingState label={t('common.loading')} />
            ) : neighborsQuery.isError ? (
              <ErrorState
                message="{t('entity.relationsError')}"
                onRetry={() => void neighborsQuery.refetch()}
              />
            ) : neighbors.length === 0 ? (
              <p className="muted">{t('entity.noRelations')}</p>
            ) : (
              <table className="data-table data-table--compact" data-testid="neighbor-table">
                <thead>
                  <tr>
                    <th scope="col">{t('entity.relation')}</th>
                    <th scope="col">{t('entity.direction')}</th>
                    <th scope="col" className="col-numeric">
                      Confidence
                    </th>
                    <th scope="col">{t('entity.lastSeen')}</th>
                    <th scope="col">{t('entity.entity')}</th>
                  </tr>
                </thead>
                <tbody>
                  {neighbors.map((neighbor) => (
                    <tr key={`${neighbor.relation}:${neighbor.entity.entity_id}:${neighbor.direction}`}>
                      <td>{neighbor.relation}</td>
                      <td>
                        <span className="chip chip--direction">
                          {neighbor.direction === 'inbound' ? '← inbound' : 'outbound →'}
                        </span>
                      </td>
                      <td className="col-numeric">{neighbor.confidence.toFixed(2)}</td>
                      <td>{formatTimestamp(neighbor.last_seen)}</td>
                      <td>
                        <button
                          type="button"
                          className="link-button"
                          onClick={() => onOpenEntity(neighbor.entity.entity_id)}
                        >
                          {neighbor.entity.display_name || neighbor.entity.entity_id}
                        </button>
                        <span className="mono muted"> {neighbor.entity.entity_id}</span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>

          <section className="detail-block">
            <h3 className="detail-block__title">{t('entity.relatedCases')}</h3>
            {casesQuery.isPending ? (
              <LoadingState label={t('common.loading')} />
            ) : casesQuery.isError ? (
              <ErrorState
                message="{t('entity.casesError')}"
                onRetry={() => void casesQuery.refetch()}
              />
            ) : relatedCases.length === 0 ? (
              <EmptyState
                title={t('entity.noCasesTitle')}
                description={t('entity.noCasesDescription')}
              />
            ) : (
              <ul className="link-list">
                {relatedCases.map((item) => (
                  <li key={item.case_id}>
                    <Link to={`/cases/${encodeURIComponent(item.case_id)}`} onClick={onClose}>
                      {item.title}
                    </Link>
                    <span className="mono muted"> {item.case_id}</span>
                  </li>
                ))}
              </ul>
            )}
          </section>

          <div className="drawer__actions">
            <button
              type="button"
              className="button button--secondary"
              onClick={() => onOpenInHunt(entity.entity_id)}
              disabled={!entityId}
            >
              <Crosshair size={14} aria-hidden="true" />
              {t('entity.openInHunt')}
            </button>
            <a
              className="button button--ghost"
              href={`/api/v1/entities/${encodeURIComponent(entity.entity_id)}`}
              target="_blank"
              rel="noreferrer"
            >
              <ExternalLink size={14} aria-hidden="true" />
              {t('entity.rawRecord')}
            </a>
          </div>
        </div>
      )}
    </Drawer>
  );
}
