export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'informational';

export type CaseStatus = 'open' | 'triage' | 'contained' | 'closed' | 'false_positive';

export type TimelineEventType =
  | 'agent'
  | 'detection'
  | 'identity'
  | 'network'
  | 'endpoint'
  | 'response'
  | 'access'
  | 'policy';

/** The compatibility mode an event was recorded under. */
export type CompatibilityMode = 'strict' | 'business_compatible';

/** The verdict of the Agent Gateway for one agent action. */
export type AgentDecision = 'allow' | 'deny' | 'require_approval';

export type AgentRisk = 'low' | 'medium' | 'high' | 'critical';

/**
 * The trusted projection of one Agent Gateway decision.
 *
 * The fields mirror the console API contract. `matched_rule_id` and
 * `approval_id` are empty when the gateway did not report them.
 */
export interface AgentEventContext {
  action_id: string;
  policy_id: string;
  policy_sha256: string;
  agent_id: string;
  agent_version: string;
  session_id: string;
  principal_id: string;
  tool_id: string;
  operation: string;
  resource_sha256: string;
  destination: string;
  data_classification: string;
  risk: AgentRisk;
  decision: AgentDecision;
  reason_code: string;
  matched_rule_id: string;
  approval_id: string;
  audit_sequence: number;
  previous_hash: string;
  record_hash: string;
}

export type Decision =
  | 'blocked'
  | 'allowed'
  | 'detected'
  | 'responded'
  | 'observed'
  | 'escalated'
  | 'contained'
  | 'dropped';

export type RiskLevel = 'R0' | 'R1' | 'R2' | 'R3';

export type ApprovalStatus = 'pending' | 'approved' | 'rejected' | 'expired';

export type ExecutionStatus = 'not_started' | 'blocked' | 'queued' | 'succeeded' | 'failed' | 'unknown';

export type HealthStatus = 'healthy' | 'degraded' | 'stale' | 'broken' | 'disabled';

export type Role = 'viewer' | 'analyst' | 'responder' | 'admin';

export interface Meta {
  request_id: string;
  generated_at: string;
  page?: number;
  page_size?: number;
  total?: number;
}

export interface Envelope<T> {
  data: T;
  meta: Meta;
}

export interface ListResult<T> {
  items: T[];
  meta: Meta;
}

export interface CaseRecord {
  case_id: string;
  tenant_id: string;
  title: string;
  summary: string;
  advisory: string;
  severity: Severity;
  status: CaseStatus;
  owner: string;
  affected_entity_ids: string[];
  evidence_count: number;
  created_at: string;
  updated_at: string;
  version: number;
  affected_entities?: EntityRecord[];
}

export interface EntityAlias {
  alias_type: string;
  alias_value: string;
  confidence: number;
}

export interface EntityRecord {
  tenant_id: string;
  entity_id: string;
  entity_type: string;
  display_name: string;
  aliases: EntityAlias[];
  attributes: Record<string, unknown>;
  first_seen: string;
  last_seen: string;
  source_id: string;
  neighbor_count?: number;
  has_neighbors?: boolean;
}

export interface TimelineEvent {
  timeline_id: string;
  case_id: string;
  event_id: string;
  tenant_id: string;
  observed_at: string;
  event_type: TimelineEventType;
  event_class: string;
  title: string;
  description: string;
  source_id: string;
  source_type: string;
  compatibility_mode: CompatibilityMode | null;
  /** The Agent Gateway context. It is not the event decision. */
  agent: AgentEventContext | null;
  rule_ids: string[];
  entity_ids: string[];
  decision: Decision;
  severity: Severity;
  evidence_digest: string;
  redaction_note: string;
  technique_candidates: string[];
  normalized: Record<string, unknown>;
}

export interface NeighborRecord {
  relation: string;
  direction: 'inbound' | 'outbound';
  confidence: number;
  last_seen: string;
  entity: EntityRecord;
}

export interface ApprovalRecord {
  approval_id: string;
  tenant_id: string;
  action_type: string;
  risk_level: RiskLevel;
  target_ids: string[];
  target_values: string[];
  reason: string;
  requested_by: string;
  plan_sha256: string;
  status: ApprovalStatus;
  created_at: string;
  expires_at: string;
  decided_at: string | null;
  decided_by: string | null;
  decision_comment: string | null;
  execution_status: ExecutionStatus;
  executor_enabled: boolean;
  impact_scope: string[];
  irreversible_risks: string[];
  execution?: ResponseExecutionRecord | null;
}

export interface ActionCatalogEntry {
  action_type: string;
  title: string;
  description: string;
  risk_level: RiskLevel;
  target_prefixes: string[];
  target_type: string;
  max_targets: number;
  max_ttl_seconds: number;
  reversible: boolean;
  rollback_action: string | null;
  approval_roles: Role[];
  execution_roles: Role[];
}

export interface ActionCatalog {
  schema_version: string;
  actions: ActionCatalogEntry[];
}

export interface PolicyViolation {
  code: string;
  field: string;
  message: string;
}

export interface ApprovalPolicy {
  approval_id: string;
  action_type: string;
  valid: boolean;
  policy_version: string;
  definition: ActionCatalogEntry | null;
  violations: PolicyViolation[];
}

export interface ResponsePlanRequestBody {
  tenant_id: string;
  action_type: string;
  target_ids: string[];
  target_values: string[];
  reason: string;
  ttl_seconds: number;
  impact_scope: string[];
  irreversible_risks: string[];
}

export interface ResponsePlanPreview {
  candidate: ApprovalRecord;
  policy: ApprovalPolicy;
  valid: boolean;
  final_plan_requires_submission: boolean;
}

export interface ResponsePlanCreateResult {
  approval: ApprovalRecord;
  created: boolean;
}

export interface CaseUpdateBody {
  status?: CaseStatus;
  owner?: string;
  version?: number;
}

export interface ApprovalDecisionBody {
  decision: 'approve' | 'reject';
  comment: string;
  plan_sha256: string;
}

export interface ResponseExecutionBody {
  plan_sha256: string;
  confirmation: string;
  acknowledge_irreversible?: boolean;
}

export interface ResponseExecutionRecord {
  execution_id: string;
  tenant_id: string;
  approval_id: string;
  action_type: string;
  plan_sha256: string;
  status: ExecutionStatus;
  attempt: number;
  requested_by: string;
  started_at: string;
  updated_at: string;
  completed_at: string | null;
  result_summary: string;
  error_code: string;
}

export interface HealthComponent {
  component_id: string;
  name: string;
  kind: string;
  status: HealthStatus;
  last_success_at: string | null;
  latency_ms: number | null;
  error_count: number;
  backlog: number;
  backlog_state: string;
  message: string;
  config_summary: Record<string, unknown>;
}

export interface HealthPayload {
  api: {
    status: string;
    version: string;
    mode: string;
    demo: boolean;
    checked_at: string | null;
    query_capacity: QueryCapacity;
  };
  components: HealthComponent[];
  summary: Record<string, number>;
}

export interface SavedQuery {
  query_id: string;
  tenant_id: string;
  name: string;
  created_by: string;
  created_at: string;
  updated_at: string;
  parameters: Record<string, unknown>;
}

export interface DetectionEvidence {
  event_id: string;
  observed_at: string;
  source_id: string;
  event_class: string;
}

export interface DetectionFinding {
  finding_id: string;
  tenant_id: string;
  rule_id: string;
  rule_version: number;
  title: string;
  description: string;
  priority: 'P0' | 'P1' | 'P2';
  tactics: string[];
  techniques: string[];
  data_sources: string[];
  entity_ids: string[];
  event_ids: string[];
  evidence: DetectionEvidence[];
  group_key: string[];
  window_start: string;
  window_end: string;
  score: number;
  confidence: number;
  status: string;
  created_at: string;
}

export interface CaseDraft {
  case_draft_id: string;
  tenant_id: string;
  title: string;
  summary: string;
  severity: Severity;
  finding_ids: string[];
  entity_ids: string[];
  window_start: string;
  window_end: string;
  status: string;
  created_at: string;
}

export interface CasePromotion {
  case: CaseRecord;
  case_draft_id: string;
  created: boolean;
}

export interface QueryCapacity {
  limit: number;
  available: number;
}

export interface SessionPayload {
  mode: string;
  demo: boolean;
  role: Role;
  subject: string;
  tenants: string[];
  roles: Role[];
  replay_enabled: boolean;
  replay_executor_available: boolean;
  response_executor_available?: boolean;
  query_capacity: QueryCapacity;
  limits: {
    default_page_size: number;
    max_page_size: number;
    default_query_limit: number;
    max_query_limit: number;
    max_query_window_days: number;
    max_timeline_page_size: number;
  };
}

export interface QueryRequestBody {
  tenant_id: string;
  source_id?: string;
  event_class?: string;
  event_type?: string;
  entity_id?: string;
  compatibility_mode?: CompatibilityMode | null;
  agent_id?: string;
  tool_id?: string;
  agent_decision?: AgentDecision | null;
  keyword?: string;
  start_time?: string;
  end_time?: string;
  limit?: number;
  confirm_wide_window?: boolean;
}

export interface QueryPayload {
  events: TimelineEvent[];
  summary: {
    matched: number;
    limit: number;
    truncated: boolean;
    scanned: number;
    elapsed_ms: number;
    window_start: string;
    window_end: string;
    sources: string[];
  };
}

export interface ReplayPreview {
  dry_run: boolean;
  matched: number;
  replayed: number;
  duplicates: number;
  limit: number;
  window_start: string;
  window_end: string;
  targets: string[];
  sources: string[];
  plan_sha256: string;
  generated_at: string;
}

export interface ExportPayload {
  row_count: number;
  max_rows: number;
  content_type: string;
  content: string;
}

export interface AuditEntry {
  audit_id: string;
  request_id: string;
  actor: string;
  role: string;
  action: string;
  scope: string;
  object_id: string;
  old_summary: string;
  new_summary: string;
  result: string;
  created_at: string;
}
