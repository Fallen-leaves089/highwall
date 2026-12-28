/**
 * Server driven response terms with a translated display.
 *
 * The backend owns the catalog and the policy conclusion. The console only
 * translates the stable identifiers it knows; an unknown action type or an
 * unknown violation code falls back to the server text instead of being
 * dropped.
 */

import type { TranslationKey } from './translations';
import type { ActionCatalogEntry, PolicyViolation } from '../api/types';

export const ACTION_TITLE_KEYS: Record<string, TranslationKey> = {
  quarantine_endpoint: 'action.quarantine_endpoint.title',
  rotate_service_credential: 'action.rotate_service_credential.title',
  revoke_active_session: 'action.revoke_active_session.title',
};

export const ACTION_DESCRIPTION_KEYS: Record<string, TranslationKey> = {
  quarantine_endpoint: 'action.quarantine_endpoint.description',
  rotate_service_credential: 'action.rotate_service_credential.description',
  revoke_active_session: 'action.revoke_active_session.description',
};

export const VIOLATION_KEYS: Record<string, TranslationKey> = {
  unknown_action: 'violation.unknown_action',
  risk_level_below_minimum: 'violation.risk_level_below_minimum',
  missing_targets: 'violation.missing_targets',
  too_many_targets: 'violation.too_many_targets',
  target_type_mismatch: 'violation.target_type_mismatch',
  invalid_ttl: 'violation.invalid_ttl',
  ttl_exceeds_limit: 'violation.ttl_exceeds_limit',
  missing_irreversible_risk: 'violation.missing_irreversible_risk',
  impact_scope_too_large: 'violation.impact_scope_too_large',
  response_policy_violation: 'violation.response_policy_violation',
  response_action_unsupported: 'violation.response_action_unsupported',
  idempotency_key_reused: 'violation.idempotency_key_reused',
};

export function actionTitle(
  t: (key: TranslationKey) => string,
  actionType: string,
  fallback: string,
): string {
  const key = ACTION_TITLE_KEYS[actionType];
  return key ? t(key) : fallback;
}

export function actionDescription(
  t: (key: TranslationKey) => string,
  actionType: string,
  fallback: string,
): string {
  const key = ACTION_DESCRIPTION_KEYS[actionType];
  return key ? t(key) : fallback;
}

export function violationMessage(
  t: (key: TranslationKey) => string,
  violation: PolicyViolation,
): string {
  const key = VIOLATION_KEYS[violation.code];
  return key ? t(key) : violation.message;
}

export function findAction(
  actions: ActionCatalogEntry[],
  actionType: string,
): ActionCatalogEntry | undefined {
  return actions.find((action) => action.action_type === actionType);
}
