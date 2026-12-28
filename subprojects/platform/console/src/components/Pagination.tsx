import { ChevronLeft, ChevronRight } from 'lucide-react';
import { useTranslation } from '../i18n/useTranslation';

interface PaginationProps {
  page: number;
  pageSize: number;
  total: number;
  onPageChange: (page: number) => void;
  onPageSizeChange?: (pageSize: number) => void;
  label?: string;
}

export function Pagination({
  page,
  pageSize,
  total,
  onPageChange,
  onPageSizeChange,
  label,
}: PaginationProps) {
  const { t } = useTranslation();
  const pageCount = Math.max(1, Math.ceil(total / Math.max(1, pageSize)));
  const first = total === 0 ? 0 : (page - 1) * pageSize + 1;
  const last = total === 0 ? 0 : Math.min(total, page * pageSize);

  return (
    <div className="pagination" data-testid="pagination">
      <p className="pagination__summary" aria-live="polite">
        {first}–{last} of {total} {label ?? ''}
      </p>
      {onPageSizeChange ? (
        <label className="pagination__size">
          <span>{t('common.rows')}</span>
          <select
            value={pageSize}
            onChange={(event) => onPageSizeChange(Number(event.target.value))}
            aria-label={t('common.rows')}
          >
            {[10, 25, 50, 100].map((size) => (
              <option key={size} value={size}>
                {size}
              </option>
            ))}
          </select>
        </label>
      ) : null}
      <div className="pagination__controls">
        <button
          type="button"
          className="button button--ghost"
          onClick={() => onPageChange(Math.max(1, page - 1))}
          disabled={page <= 1}
          aria-label={t('common.prev')}
        >
          <ChevronLeft size={14} aria-hidden="true" />
          {t('common.prev')}
        </button>
        <span className="pagination__page">{t('common.pageOf', { page, total: pageCount })}</span>
        <button
          type="button"
          className="button button--ghost"
          onClick={() => onPageChange(Math.min(pageCount, page + 1))}
          disabled={page >= pageCount}
          aria-label={t('common.next')}
        >
          {t('common.next')}
          <ChevronRight size={14} aria-hidden="true" />
        </button>
      </div>
    </div>
  );
}
