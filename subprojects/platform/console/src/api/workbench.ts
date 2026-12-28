/** Typed endpoint helpers for the workbench API. */

import {
  getEnvelope,
  getList,
  patchEnvelope,
  postEnvelope,
} from './client';
import type {
  ActionCatalog,
  ApprovalDecisionBody,
  ApprovalPolicy,
  ApprovalRecord,
  AuditEntry,
  CaseRecord,
  CaseDraft,
  CasePromotion,
  CaseUpdateBody,
  DetectionFinding,
  EntityRecord,
  ExportPayload,
  HealthPayload,
  NeighborRecord,
  QueryPayload,
  QueryRequestBody,
  ReplayPreview,
  ResponseExecutionBody,
  ResponsePlanCreateResult,
  ResponsePlanPreview,
  ResponsePlanRequestBody,
  SavedQuery,
  SessionPayload,
  TimelineEvent,
} from './types';

export interface CaseListFilters {
  severity?: string;
  status?: string;
  owner?: string;
  q?: string;
  start?: string;
  end?: string;
  page?: number;
  page_size?: number;
}

export function buildQueryString(params: Record<string, string | number | undefined>): string {
  const search = new URLSearchParams();
  Object.entries(params).forEach(([key, value]) => {
    if (value === undefined || value === null || value === '') {
      return;
    }
    search.set(key, String(value));
  });
  const text = search.toString();
  return text ? `?${text}` : '';
}

export function fetchSession() {
  return getEnvelope<SessionPayload>('/session');
}

export function fetchHealth() {
  return getEnvelope<HealthPayload>('/health');
}

export function fetchCases(filters: CaseListFilters) {
  return getList<CaseRecord>(`/cases${buildQueryString({ ...filters })}`);
}

export function fetchCaseOwners() {
  return getEnvelope<{ owners: string[] }>('/cases/owners');
}

export function fetchCase(caseId: string) {
  return getEnvelope<CaseRecord>(`/cases/${encodeURIComponent(caseId)}`);
}

export function updateCase(caseId: string, body: CaseUpdateBody) {
  return patchEnvelope<CaseRecord>(`/cases/${encodeURIComponent(caseId)}`, body);
}

export function fetchTimeline(
  caseId: string,
  filters: {
    event_type?: string;
    source_id?: string;
    source_type?: string;
    page?: number;
    page_size?: number;
  },
) {
  return getList<TimelineEvent>(`/cases/${encodeURIComponent(caseId)}/timeline${buildQueryString({ ...filters })}`);
}

export function fetchEntity(entityId: string) {
  return getEnvelope<EntityRecord>(`/entities/${encodeURIComponent(entityId)}`);
}

export function fetchNeighbors(entityId: string, relation?: string) {
  return getList<NeighborRecord>(
    `/entities/${encodeURIComponent(entityId)}/neighbors${buildQueryString({ relation })}`,
  );
}

export function fetchEntityCases(entityId: string) {
  return getList<CaseRecord>(`/entities/${encodeURIComponent(entityId)}/cases`);
}

export function runQuery(body: QueryRequestBody) {
  return postEnvelope<QueryPayload>('/query', body);
}

export function exportQuery(body: QueryRequestBody & { max_rows: number }) {
  return postEnvelope<ExportPayload>('/query/export', body);
}

export function fetchSavedQueries() {
  return getList<SavedQuery>('/queries');
}

export function saveQuery(name: string, parameters: Record<string, unknown>) {
  return postEnvelope<SavedQuery>('/queries', { name, parameters });
}

export function previewReplay(body: QueryRequestBody) {
  return postEnvelope<ReplayPreview>('/replays/preview', { ...body, dry_run: true });
}

export function submitReplay(body: QueryRequestBody & { confirmation: string }) {
  return postEnvelope<ReplayPreview>('/replays', { ...body, dry_run: false, confirmation: body.confirmation });
}

export function previewResponsePlan(payload: ResponsePlanRequestBody) {
  return postEnvelope<ResponsePlanPreview>('/approvals/plans/preview', payload);
}

export function createResponsePlan(payload: ResponsePlanRequestBody, requestId: string) {
  return postEnvelope<ResponsePlanCreateResult>('/approvals', payload, { 'x-request-id': requestId });
}

export function fetchActionCatalog() {
  return getEnvelope<ActionCatalog>('/action-catalog');
}

export function fetchApprovalPolicy(approvalId: string) {
  return getEnvelope<ApprovalPolicy>(`/approvals/${encodeURIComponent(approvalId)}/policy`);
}

export function fetchApprovals(status?: string) {
  return getList<ApprovalRecord>(`/approvals${buildQueryString({ status })}`);
}

export function fetchApproval(approvalId: string) {
  return getEnvelope<ApprovalRecord>(`/approvals/${encodeURIComponent(approvalId)}`);
}

export function decideApproval(approvalId: string, body: ApprovalDecisionBody) {
  return postEnvelope<ApprovalRecord>(`/approvals/${encodeURIComponent(approvalId)}/decision`, body);
}

export function executeApproval(approvalId: string, body: ResponseExecutionBody) {
  return postEnvelope<ApprovalRecord>(`/approvals/${encodeURIComponent(approvalId)}/execute`, body);
}

export function fetchFindings(limit = 100, status = '') {
  return getList<DetectionFinding>(`/findings${buildQueryString({ status, limit })}`);
}

export function fetchCaseDrafts(limit = 100, status = '') {
  return getList<CaseDraft>(`/case-drafts${buildQueryString({ status, limit })}`);
}

export function promoteCaseDraft(draftId: string) {
  return postEnvelope<CasePromotion>(`/case-drafts/${encodeURIComponent(draftId)}/promote`, {});
}

export function fetchAudit(scope?: string, objectId?: string) {
  return getList<AuditEntry>(`/audit${buildQueryString({ scope: scope, object_id: objectId })}`);
}
