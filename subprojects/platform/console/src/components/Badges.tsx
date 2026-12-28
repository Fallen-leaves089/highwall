import { AlertOctagon, AlertTriangle, Ban, CheckCircle2, CircleDot, Clock, Info, ShieldAlert, ShieldCheck } from 'lucide-react';
import { useTranslation } from '../i18n/useTranslation';
import type { TranslationKey } from '../i18n/translations';
import type {
  AgentDecision,
  ApprovalStatus,
  CaseStatus,
  CompatibilityMode,
  Decision,
  HealthStatus,
  RiskLevel,
  Severity,
} from '../api/types';

type BadgeTone = 'critical' | 'high' | 'medium' | 'low' | 'info' | 'neutral' | 'positive';

const SEVERITY_TONE: Record<Severity, BadgeTone> = {
  critical: 'critical',
  high: 'high',
  medium: 'medium',
  low: 'low',
  informational: 'info',
};

const SEVERITY_ICON = {
  critical: AlertOctagon,
  high: AlertTriangle,
  medium: ShieldAlert,
  low: CircleDot,
  informational: Info,
} as const;

export function SeverityBadge({ severity }: { severity: Severity }) {
  const { t } = useTranslation();
  const Icon = SEVERITY_ICON[severity] ?? Info;
  return (
    <span className={`badge badge--${SEVERITY_TONE[severity]}`} data-testid={`severity-${severity}`}>
      <Icon size={12} aria-hidden="true" />
      {t(`badge.severity.${severity}`)}
    </span>
  );
}

const STATUS_KEY: Record<CaseStatus, TranslationKey> = {
  open: 'badge.case.open',
  triage: 'badge.case.triage',
  contained: 'badge.case.contained',
  closed: 'badge.case.closed',
  false_positive: 'badge.case.false_positive',
};

export function CaseStatusBadge({ status }: { status: CaseStatus }) {
  const { t } = useTranslation();
  return (
    <span className={`badge badge--status-${status}`} data-testid={`status-${status}`}>
      {t(STATUS_KEY[status])}
    </span>
  );
}

const DECISION_KEY: Record<Decision, TranslationKey> = {
  blocked: 'badge.decision.blocked',
  allowed: 'badge.decision.allowed',
  detected: 'badge.decision.detected',
  responded: 'badge.decision.responded',
  observed: 'badge.decision.observed',
  escalated: 'badge.decision.escalated',
  contained: 'badge.decision.contained',
  dropped: 'badge.decision.dropped',
};

const DECISION_TONE: Record<Decision, BadgeTone> = {
  blocked: 'critical',
  allowed: 'positive',
  detected: 'high',
  responded: 'medium',
  observed: 'info',
  escalated: 'critical',
  contained: 'medium',
  dropped: 'neutral',
};

export function DecisionBadge({ decision }: { decision: Decision }) {
  const { t } = useTranslation();
  return (
    <span className={`badge badge--${DECISION_TONE[decision]}`} data-testid={`decision-${decision}`}>
      {t(DECISION_KEY[decision])}
    </span>
  );
}

export function RiskBadge({ risk }: { risk: RiskLevel }) {
  const { t } = useTranslation();
  const tone: BadgeTone = risk === 'R0' ? 'info' : risk === 'R1' ? 'medium' : risk === 'R2' ? 'high' : 'critical';
  return (
    <span className={`badge badge--${tone}`} data-testid={`risk-${risk}`}>
      {t(`badge.risk.${risk}`)}
    </span>
  );
}

const APPROVAL_KEY: Record<ApprovalStatus, TranslationKey> = {
  pending: 'badge.approval.pending',
  approved: 'badge.approval.approved',
  rejected: 'badge.approval.rejected',
  expired: 'badge.approval.expired',
};

export function ApprovalStatusBadge({ status }: { status: ApprovalStatus }) {
  const { t } = useTranslation();
  const tone: BadgeTone =
    status === 'approved' ? 'positive' : status === 'rejected' ? 'high' : status === 'expired' ? 'neutral' : 'medium';
  return (
    <span className={`badge badge--${tone}`} data-testid={`approval-${status}`}>
      {t(APPROVAL_KEY[status])}
    </span>
  );
}

const HEALTH_ICON = {
  healthy: CheckCircle2,
  degraded: AlertTriangle,
  stale: Clock,
  broken: Ban,
  disabled: Info,
} as const;

export function HealthBadge({ status }: { status: HealthStatus }) {
  const { t } = useTranslation();
  const Icon = HEALTH_ICON[status] ?? Info;
  const tone: BadgeTone =
    status === 'healthy'
      ? 'positive'
      : status === 'degraded'
        ? 'medium'
        : status === 'stale'
          ? 'low'
          : status === 'broken'
            ? 'critical'
            : 'neutral';
  return (
    <span className={`badge badge--${tone}`} data-testid={`health-${status}`}>
      <Icon size={12} aria-hidden="true" />
      {t(`badge.health.${status}`)}
    </span>
  );
}

/**
 * The compatibility mode an event was recorded under.
 *
 * `strict` is the normal mode. `business_compatible` is the loud one: the
 * source kept a legacy behaviour and the operator has to see it.
 */
export function CompatibilityModeBadge({ mode }: { mode: CompatibilityMode }) {
  const { t } = useTranslation();
  const tone: BadgeTone = mode === 'strict' ? 'positive' : 'critical';
  return (
    <span className={`badge badge--${tone}`} data-testid={`compatibility-${mode}`}>
      {mode === 'business_compatible' ? <AlertTriangle size={12} aria-hidden="true" /> : <ShieldCheck size={12} aria-hidden="true" />}
      {t(`badge.compatibility.${mode}`)}
    </span>
  );
}

/**
 * The verdict of the Agent Gateway for one agent action.
 *
 * This is not the decision of the event itself: the event decision says what
 * the platform observed, the agent decision says what the gateway allowed.
 */
export function AgentDecisionBadge({ decision }: { decision: AgentDecision }) {
  const { t } = useTranslation();
  const tone: BadgeTone =
    decision === 'allow' ? 'positive' : decision === 'deny' ? 'critical' : 'high';
  return (
    <span className={`badge badge--${tone}`} data-testid={`agent-decision-${decision}`}>
      {t(`badge.agent.${decision}`)}
    </span>
  );
}
