import { AlertTriangle, CheckCircle2, CircleSlash } from 'lucide-react';
import type { ApprovalPolicy, PolicyViolation } from '../../api/types';
import { useTranslation } from '../../i18n/useTranslation';
import { violationMessage } from '../../i18n/responseTerms';

export type PolicyViewState =
  | { kind: 'loading' }
  | { kind: 'unavailable'; message: string }
  | { kind: 'ready'; policy: ApprovalPolicy };

interface ApprovalPolicyPanelProps {
  state: PolicyViewState;
  onRetry: () => void;
}

/**
 * The policy conclusion of the selected response plan.
 *
 * A failed policy request never renders a valid state: the panel shows
 * `Policy unavailable` and asks for a retry.
 */
export function ApprovalPolicyPanel({ state, onRetry }: ApprovalPolicyPanelProps) {
  const { t } = useTranslation();

  if (state.kind === 'loading') {
    return (
      <section className="detail-block" data-testid="policy-panel" data-policy-state="loading">
        <h3 className="detail-block__title">{t('approvals.policyTitle')}</h3>
        <p className="muted small" data-testid="policy-loading">
          {t('approvals.policyLoading')}
        </p>
      </section>
    );
  }

  if (state.kind === 'unavailable') {
    return (
      <section className="detail-block" data-testid="policy-panel" data-policy-state="unavailable">
        <h3 className="detail-block__title">{t('approvals.policyTitle')}</h3>
        <p className="badge badge--medium" data-testid="policy-unavailable">
          <AlertTriangle size={12} aria-hidden="true" />
          {t('approvals.policyUnavailable')}
        </p>
        <p className="muted small">{state.message}</p>
        <div className="detail-block__actions">
          <button type="button" className="button button--secondary" onClick={onRetry} data-testid="policy-retry">
            {t('approvals.policyRetry')}
          </button>
        </div>
      </section>
    );
  }

  const { policy } = state;
  const valid = policy.valid;

  return (
    <section className="detail-block" data-testid="policy-panel" data-policy-state={valid ? 'valid' : 'violation'}>
      <h3 className="detail-block__title">{t('approvals.policyTitle')}</h3>
      <p
        className={`badge ${valid ? 'badge--positive' : 'badge--critical'}`}
        data-testid={valid ? 'policy-valid' : 'policy-violation'}
      >
        {valid ? <CheckCircle2 size={12} aria-hidden="true" /> : <CircleSlash size={12} aria-hidden="true" />}
        {valid ? t('approvals.policyValid') : t('approvals.policyViolation')}
      </p>
      <dl className="detail-grid">
        <div>
          <dt>{t('approvals.policyVersion')}</dt>
          <dd className="mono">{policy.policy_version}</dd>
        </div>
        <div>
          <dt>{t('approvals.catalogActionType')}</dt>
          <dd className="mono">{policy.action_type}</dd>
        </div>
      </dl>
      {valid ? null : (
        <>
          <h4 className="detail-block__subtitle">{t('approvals.policyViolations')}</h4>
          <ul className="violation-list" data-testid="policy-violations">
            {policy.violations.map((violation: PolicyViolation) => (
              <li key={`${violation.code}-${violation.field}`} className="violation-list__item">
                <span className="mono violation-list__code" data-testid="violation-code">
                  {violation.code}
                </span>
                <span className="muted small violation-list__field">{violation.field}</span>
                <span className="violation-list__message">{violationMessage(t, violation)}</span>
              </li>
            ))}
          </ul>
        </>
      )}
    </section>
  );
}
