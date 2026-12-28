import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { BookmarkPlus, Filter, RotateCcw, Search } from 'lucide-react';
import { fetchCases, fetchCaseOwners } from '../../api/workbench';
import { CaseStatusBadge, SeverityBadge } from '../../components/Badges';
import { Pagination } from '../../components/Pagination';
import { EmptyState, ErrorState, LoadingState } from '../../components/StateBlocks';
import { useTranslation } from '../../i18n/useTranslation';
import { useSession } from '../../state/useSession';
import type { CaseStatus, Severity } from '../../api/types';

const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'informational'];
const STATUSES: CaseStatus[] = ['open', 'triage', 'contained', 'closed', 'false_positive'];

const SAVED_VIEWS_KEY = 'highwall.workbench.savedViews';

interface SavedView {
  name: string;
  filters: Record<string, string>;
}

function readSavedViews(): SavedView[] {
  try {
    const raw = window.localStorage.getItem(SAVED_VIEWS_KEY);
    if (!raw) {
      return [];
    }
    const parsed = JSON.parse(raw) as SavedView[];
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function writeSavedViews(views: SavedView[]): void {
  try {
    window.localStorage.setItem(SAVED_VIEWS_KEY, JSON.stringify(views));
  } catch {
    // Storage is optional; saved views are a convenience only.
  }
}

export function CasesPage() {
  const [params, setParams] = useSearchParams();
  const navigate = useNavigate();
  const { formatTimestamp } = useSession();
  const { t } = useTranslation();

  const [savedViews, setSavedViews] = useState<SavedView[]>(() => readSavedViews());
  const [viewName, setViewName] = useState('');
  const [searchDraft, setSearchDraft] = useState(params.get('q') ?? '');

  const severity = params.get('severity') ?? '';
  const status = params.get('status') ?? '';
  const owner = params.get('owner') ?? '';
  const query = params.get('q') ?? '';
  const start = params.get('start') ?? '';
  const end = params.get('end') ?? '';
  const page = Number(params.get('page') ?? '1');
  const pageSize = Number(params.get('page_size') ?? '25');

  const filters = useMemo(
    () => ({ severity, status, owner, q: query, start, end, page, page_size: pageSize }),
    [end, owner, page, pageSize, query, severity, start, status],
  );

  const casesQuery = useQuery({
    queryKey: ['cases', filters],
    queryFn: () => fetchCases(filters),
  });

  const ownersQuery = useQuery({
    queryKey: ['case-owners'],
    queryFn: fetchCaseOwners,
  });
  const owners = ownersQuery.data?.data.owners ?? [];

  const updateFilter = (key: string, value: string) => {
    const next = new URLSearchParams(params);
    if (value) {
      next.set(key, value);
    } else {
      next.delete(key);
    }
    if (key !== 'page') {
      next.delete('page');
    }
    setParams(next, { replace: false });
  };

  const resetFilters = () => {
    setSearchDraft('');
    setParams(new URLSearchParams(), { replace: false });
  };

  const saveView = () => {
    const name = viewName.trim();
    if (!name) {
      return;
    }
    const current: Record<string, string> = {};
    params.forEach((value, key) => {
      current[key] = value;
    });
    const next = [...savedViews.filter((view) => view.name !== name), { name, filters: current }];
    setSavedViews(next);
    writeSavedViews(next);
    setViewName('');
  };

  const applyView = (view: SavedView) => {
    const next = new URLSearchParams();
    Object.entries(view.filters).forEach(([key, value]) => {
      if (key !== 'page') {
        next.set(key, value);
      }
    });
    setSearchDraft(view.filters.q ?? '');
    setParams(next, { replace: false });
  };

  const cases = casesQuery.data?.items ?? [];
  const total = casesQuery.data?.meta.total ?? 0;

  return (
    <section className="page" aria-labelledby="cases-heading">
      <div className="page__header">
        <div>
          <h1 className="page__title" id="cases-heading">
            {t('cases.title')}
          </h1>
          <p className="page__subtitle">
            {t('cases.subtitle')}
          </p>
        </div>
      </div>

      <form className="filter-bar" onSubmit={(event) => event.preventDefault()} aria-label="Case filters">
        <div className="filter-bar__field filter-bar__field--search">
          <label htmlFor="case-search">{t('cases.search')}</label>
          <div className="filter-bar__input-with-icon">
            <Search size={14} aria-hidden="true" />
            <input
              id="case-search"
              type="search"
              value={searchDraft}
              placeholder={t('cases.searchPlaceholder')}
              onChange={(event) => setSearchDraft(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === 'Enter') {
                  event.preventDefault();
                  updateFilter('q', searchDraft.trim());
                }
              }}
            />
          </div>
        </div>
        <div className="filter-bar__field">
          <label htmlFor="case-severity">{t('cases.severity')}</label>
          <select id="case-severity" value={severity} onChange={(event) => updateFilter('severity', event.target.value)}>
            <option value="">{t('common.allSeverities')}</option>
            {SEVERITIES.map((item) => (
              <option key={item} value={item}>
                {item}
              </option>
            ))}
          </select>
        </div>
        <div className="filter-bar__field">
          <label htmlFor="case-status">{t('cases.status')}</label>
          <select id="case-status" value={status} onChange={(event) => updateFilter('status', event.target.value)}>
            <option value="">{t('common.allStatuses')}</option>
            {STATUSES.map((item) => (
              <option key={item} value={item}>
                {item.replace('_', ' ')}
              </option>
            ))}
          </select>
        </div>
        <div className="filter-bar__field">
          <label htmlFor="case-owner">{t('cases.owner')}</label>
          <select
            id="case-owner"
            value={owner}
            onChange={(event) => updateFilter('owner', event.target.value)}
            data-testid="case-owner-select"
          >
            <option value="">{t('cases.allOwners')}</option>
            <option value="me">{t('cases.onlyMine')}</option>
            {owners.map((item) => (
              <option key={item} value={item}>
                {item}
              </option>
            ))}
          </select>
        </div>
        <div className="filter-bar__field">
          <label htmlFor="case-start">{t('cases.updatedAfter')}</label>
          <input
            id="case-start"
            type="date"
            value={start}
            onChange={(event) => updateFilter('start', event.target.value)}
          />
        </div>
        <div className="filter-bar__field">
          <label htmlFor="case-end">{t('cases.updatedBefore')}</label>
          <input
            id="case-end"
            type="date"
            value={end}
            onChange={(event) => updateFilter('end', event.target.value)}
          />
        </div>
        <div className="filter-bar__actions">
          <button
            type="button"
            className="button button--secondary"
            onClick={() => {
              updateFilter('q', searchDraft.trim());
            }}
          >
            <Filter size={14} aria-hidden="true" />
            {t('cases.applySearch')}
          </button>
          <button type="button" className="button button--ghost" onClick={resetFilters}>
            <RotateCcw size={14} aria-hidden="true" />
            {t('common.reset')}
          </button>
        </div>
      </form>

      <div className="saved-views">
        <label className="saved-views__name">
          <span>{t('cases.saveCurrentView')}</span>
          <input
            type="text"
            value={viewName}
            placeholder={t('cases.viewName')}
            onChange={(event) => setViewName(event.target.value)}
            aria-label={t('cases.viewNameLabel')}
          />
        </label>
        <button type="button" className="button button--secondary" onClick={saveView}>
          <BookmarkPlus size={14} aria-hidden="true" />
          {t('cases.saveView')}
        </button>
        {savedViews.length > 0 ? (
          <div className="saved-views__list">
            <span className="saved-views__label">{t('cases.savedViews')}</span>
            {savedViews.map((view) => (
              <button
                key={view.name}
                type="button"
                className="chip-button"
                onClick={() => applyView(view)}
              >
                {view.name}
              </button>
            ))}
          </div>
        ) : null}
      </div>

      <div className="panel">
        {casesQuery.isPending ? (
          <LoadingState label={t('cases.loading')} />
        ) : casesQuery.isError ? (
          <ErrorState
            message={
              casesQuery.error instanceof Error
                ? casesQuery.error.message
                : 'The case queue could not be loaded.'
            }
            onRetry={() => void casesQuery.refetch()}
          />
        ) : cases.length === 0 ? (
          <EmptyState
            title={t('cases.emptyTitle')}
            description={t('cases.emptyDescription')}
            action={
              <button type="button" className="button button--secondary" onClick={resetFilters}>
                {t('cases.resetFilters')}
              </button>
            }
          />
        ) : (
          <div className="table-wrapper">
            <table className="data-table" data-testid="case-table">
              <thead>
                <tr>
                  <th scope="col" className="col-severity">
                    {t('cases.colSeverity')}
                  </th>
                  <th scope="col">{t('cases.colCase')}</th>
                  <th scope="col" className="col-status">
                    {t('cases.colStatus')}
                  </th>
                  <th scope="col" className="col-owner">
                    {t('cases.colOwner')}
                  </th>
                  <th scope="col" className="col-numeric">
                    {t('cases.colEntities')}
                  </th>
                  <th scope="col" className="col-numeric">
                    {t('cases.colEvidence')}
                  </th>
                  <th scope="col" className="col-updated">
                    {t('cases.colUpdated')}
                  </th>
                </tr>
              </thead>
              <tbody>
                {cases.map((item) => (
                  <tr
                    key={item.case_id}
                    className="data-table__row"
                    data-testid="case-row"
                    onClick={() => navigate(`/cases/${encodeURIComponent(item.case_id)}`)}
                  >
                    <td>
                      <SeverityBadge severity={item.severity} />
                    </td>
                    <td className="col-case">
                      <Link
                        to={`/cases/${encodeURIComponent(item.case_id)}`}
                        className="case-link"
                        onClick={(event) => event.stopPropagation()}
                      >
                        {item.title}
                      </Link>
                      <span className="mono muted">{item.case_id}</span>
                    </td>
                    <td>
                      <CaseStatusBadge status={item.status} />
                    </td>
                    <td>{item.owner}</td>
                    <td className="col-numeric">{item.affected_entity_ids.length}</td>
                    <td className="col-numeric">{item.evidence_count}</td>
                    <td className="col-updated">{formatTimestamp(item.updated_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {cases.length > 0 ? (
        <Pagination
          page={page}
          pageSize={pageSize}
          total={total}
          onPageChange={(nextPage) => updateFilter('page', String(nextPage))}
          onPageSizeChange={(nextSize) => {
            const next = new URLSearchParams(params);
            next.set('page_size', String(nextSize));
            next.delete('page');
            setParams(next, { replace: false });
          }}
          label={t('cases.unit')}
        />
      ) : null}
    </section>
  );
}
