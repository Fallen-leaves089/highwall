import type { ReactNode } from 'react';
import { AlertTriangle, Inbox, Loader2, RefreshCw } from 'lucide-react';
import { useTranslation } from '../i18n/useTranslation';

export function LoadingState({ label }: { label?: string }) {
  const { t } = useTranslation();
  return (
    <div className="state-block" role="status" aria-live="polite" data-testid="loading-state">
      <Loader2 className="state-block__icon" aria-hidden="true" />
      <p className="state-block__title">{label ?? t('common.loading')}</p>
      <p className="state-block__hint">{t('common.loadingHint')}</p>
    </div>
  );
}

export function EmptyState({
  title,
  description,
  action,
}: {
  title: string;
  description: string;
  action?: ReactNode;
}) {
  return (
    <div className="state-block" role="status" aria-live="polite" data-testid="empty-state">
      <Inbox className="state-block__icon" aria-hidden="true" />
      <p className="state-block__title">{title}</p>
      <p className="state-block__hint">{description}</p>
      {action ? <div className="state-block__action">{action}</div> : null}
    </div>
  );
}

export function ErrorState({
  title,
  message,
  onRetry,
  retryLabel,
}: {
  title?: string;
  message: string;
  onRetry?: () => void;
  retryLabel?: string;
}) {
  const { t } = useTranslation();
  return (
    <div className="state-block state-block--error" role="alert" data-testid="error-state">
      <AlertTriangle className="state-block__icon" aria-hidden="true" />
      <p className="state-block__title">{title ?? t('common.errorTitle')}</p>
      <p className="state-block__hint">{message}</p>
      {onRetry ? (
        <div className="state-block__action">
          <button type="button" className="button button--secondary" onClick={onRetry}>
            <RefreshCw size={14} aria-hidden="true" />
            {retryLabel ?? t('common.retry')}
          </button>
        </div>
      ) : null}
    </div>
  );
}
