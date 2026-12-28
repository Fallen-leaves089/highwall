use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

pub mod mcp;

pub const REQUEST_SCHEMA: &str = "highwall.agent-action.v1";
pub const POLICY_SCHEMA: &str = "highwall.agent-policy.v1";
pub const DECISION_SCHEMA: &str = "highwall.agent-decision.v1";
pub const AUDIT_SCHEMA: &str = "highwall.agent-decision-audit.v1";
pub const MAX_POLICY_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_REQUEST_BYTES: usize = 1024 * 1024;
pub const MAX_AUDIT_BYTES: usize = 128 * 1024 * 1024;
pub const MAX_RULES: usize = 10_000;
pub const ZERO_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Error)]
pub enum GatewayError {
    #[error("file operation failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON is invalid: {0}")]
    Json(#[from] serde_json::Error),
    #[error("validation failed: {0}")]
    Validation(String),
    #[error("policy SHA-256 does not match the pinned value")]
    PolicyHashMismatch,
    #[error("audit hash chain failed at sequence {0}")]
    AuditChain(u64),
    #[error("audit writer lock already exists; verify no writer is active before removing it")]
    AuditLocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Risk {
    Low,
    Medium,
    High,
    Critical,
}

impl Risk {
    fn rank(self) -> u8 {
        match self {
            Risk::Low => 0,
            Risk::Medium => 1,
            Risk::High => 2,
            Risk::Critical => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    Allow,
    Deny,
    RequireApproval,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionRequest {
    pub schema_version: String,
    pub tenant_id: String,
    pub agent_id: String,
    pub agent_version: String,
    pub session_id: String,
    pub principal_id: String,
    pub tool_id: String,
    pub operation: String,
    pub resource: String,
    pub destination: String,
    pub data_classification: String,
    pub risk: Risk,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub schema_version: String,
    pub policy_id: String,
    pub tenant_id: String,
    pub default_decision: Effect,
    pub max_risk: Risk,
    pub rules: Vec<PolicyRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRule {
    pub id: String,
    pub effect: Effect,
    pub tools: Vec<String>,
    pub operations: Vec<String>,
    pub resources: Vec<String>,
    pub destinations: Vec<String>,
    pub data_classifications: Vec<String>,
    #[serde(default)]
    pub max_risk: Option<Risk>,
    #[serde(default)]
    pub executable_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    pub schema_version: String,
    pub action_id: String,
    pub policy_id: String,
    pub policy_sha256: String,
    pub decision: Effect,
    pub reason_code: String,
    pub matched_rule_id: Option<String>,
    pub approval_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AuditRecord {
    pub schema_version: String,
    pub sequence: u64,
    pub recorded_at_unix_ms: u64,
    pub action_id: String,
    pub tenant_id: String,
    pub policy_id: String,
    pub policy_sha256: String,
    pub agent_id: String,
    pub agent_version: String,
    pub session_id: String,
    pub principal_id: String,
    pub tool_id: String,
    pub operation: String,
    pub resource_sha256: String,
    pub destination: String,
    pub data_classification: String,
    pub risk: Risk,
    pub decision: Effect,
    pub reason_code: String,
    pub matched_rule_id: Option<String>,
    pub approval_id: Option<String>,
    pub previous_hash: String,
    pub record_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditHead {
    pub schema_version: String,
    pub records: u64,
    pub last_hash: String,
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn policy_sha256(bytes: &[u8]) -> String {
    sha256_hex(bytes)
}

fn require_id(label: &str, value: &str, maximum: usize) -> Result<(), GatewayError> {
    if value.is_empty()
        || value.len() > maximum
        || value.bytes().any(|byte| byte < 0x21 || byte == 0x7f)
    {
        return Err(GatewayError::Validation(format!(
            "{label} must be 1..={maximum} printable non-whitespace ASCII characters"
        )));
    }
    Ok(())
}

fn require_text(label: &str, value: &str, maximum: usize) -> Result<(), GatewayError> {
    if value.is_empty() || value.len() > maximum || value.contains('\0') {
        return Err(GatewayError::Validation(format!(
            "{label} must be 1..={maximum} bytes without NUL"
        )));
    }
    Ok(())
}

fn validate_patterns(label: &str, values: &[String]) -> Result<(), GatewayError> {
    if values.is_empty() || values.len() > 1024 {
        return Err(GatewayError::Validation(format!(
            "{label} must contain 1..=1024 values"
        )));
    }
    for value in values {
        require_text(label, value, 2048)?;
        if value.matches('*').count() > 2 {
            return Err(GatewayError::Validation(format!(
                "{label} contains too many wildcards"
            )));
        }
    }
    Ok(())
}

pub fn validate_request(request: &ActionRequest) -> Result<(), GatewayError> {
    if request.schema_version != REQUEST_SCHEMA {
        return Err(GatewayError::Validation(format!(
            "request schema_version must be {REQUEST_SCHEMA}"
        )));
    }
    require_id("tenant_id", &request.tenant_id, 128)?;
    require_id("agent_id", &request.agent_id, 128)?;
    require_id("agent_version", &request.agent_version, 128)?;
    require_id("session_id", &request.session_id, 128)?;
    require_id("principal_id", &request.principal_id, 128)?;
    require_id("tool_id", &request.tool_id, 128)?;
    require_id("operation", &request.operation, 128)?;
    require_text("resource", &request.resource, 2048)?;
    require_text("destination", &request.destination, 2048)?;
    require_id("data_classification", &request.data_classification, 128)?;
    Ok(())
}

pub fn validate_policy(policy: &Policy) -> Result<(), GatewayError> {
    if policy.schema_version != POLICY_SCHEMA {
        return Err(GatewayError::Validation(format!(
            "policy schema_version must be {POLICY_SCHEMA}"
        )));
    }
    require_id("policy_id", &policy.policy_id, 128)?;
    require_id("tenant_id", &policy.tenant_id, 128)?;
    if policy.default_decision != Effect::Deny {
        return Err(GatewayError::Validation(
            "default_decision must remain deny".to_string(),
        ));
    }
    if policy.rules.len() > MAX_RULES {
        return Err(GatewayError::Validation(format!(
            "policy may contain at most {MAX_RULES} rules"
        )));
    }
    let mut ids = HashSet::new();
    for rule in &policy.rules {
        require_id("rule.id", &rule.id, 128)?;
        if !ids.insert(rule.id.as_str()) {
            return Err(GatewayError::Validation(format!(
                "duplicate rule id: {}",
                rule.id
            )));
        }
        validate_patterns("rule.tools", &rule.tools)?;
        validate_patterns("rule.operations", &rule.operations)?;
        validate_patterns("rule.resources", &rule.resources)?;
        validate_patterns("rule.destinations", &rule.destinations)?;
        validate_patterns("rule.data_classifications", &rule.data_classifications)?;
        if let Some(executable_hash) = &rule.executable_sha256 {
            if executable_hash.len() != 64
                || !executable_hash.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                return Err(GatewayError::Validation(format!(
                    "rule {} executable_sha256 must be 64 hex characters",
                    rule.id
                )));
            }
        }
    }
    Ok(())
}

pub fn pattern_matches(pattern: &str, value: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix("/**") {
        return value == prefix || value.starts_with(&format!("{prefix}/"));
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return value.starts_with(prefix);
    }
    pattern == value
}

fn any_pattern(patterns: &[String], value: &str) -> bool {
    patterns
        .iter()
        .any(|pattern| pattern_matches(pattern, value))
}

fn rule_matches(rule: &PolicyRule, request: &ActionRequest) -> bool {
    if let Some(max_risk) = rule.max_risk {
        if request.risk.rank() > max_risk.rank() {
            return false;
        }
    }
    any_pattern(&rule.tools, &request.tool_id)
        && any_pattern(&rule.operations, &request.operation)
        && any_pattern(&rule.resources, &request.resource)
        && any_pattern(&rule.destinations, &request.destination)
        && any_pattern(&rule.data_classifications, &request.data_classification)
}

pub fn action_id(request: &ActionRequest) -> Result<String, GatewayError> {
    let bytes = serde_json::to_vec(request)?;
    Ok(format!("act_{}", &sha256_hex(&bytes)[..32]))
}

fn approval_id(policy_hash: &str, action_id: &str, rule_id: &str) -> String {
    let input = format!("{policy_hash}\0{action_id}\0{rule_id}");
    format!("apr_{}", &sha256_hex(input.as_bytes())[..32])
}

pub fn evaluate(
    policy: &Policy,
    request: &ActionRequest,
    pinned_policy_sha256: &str,
) -> Result<Decision, GatewayError> {
    validate_policy(policy)?;
    validate_request(request)?;
    let policy_hash = pinned_policy_sha256.to_ascii_lowercase();
    if policy_hash.len() != 64 || !policy_hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(GatewayError::Validation(
            "pinned policy SHA-256 must be 64 hex characters".to_string(),
        ));
    }
    let action = action_id(request)?;
    let mut matched_deny = None;
    let mut matched_require = None;
    let mut matched_allow = None;
    for rule in &policy.rules {
        if rule_matches(rule, request) {
            match rule.effect {
                Effect::Deny if matched_deny.is_none() => matched_deny = Some(rule.id.as_str()),
                Effect::RequireApproval if matched_require.is_none() => {
                    matched_require = Some(rule.id.as_str())
                }
                Effect::Allow if matched_allow.is_none() => matched_allow = Some(rule.id.as_str()),
                _ => {}
            }
        }
    }

    let (decision, reason_code, matched_rule_id) = if policy.tenant_id != request.tenant_id {
        (Effect::Deny, "tenant_mismatch", None)
    } else if request.risk.rank() > policy.max_risk.rank() {
        (Effect::Deny, "risk_exceeds_policy", None)
    } else if let Some(rule_id) = matched_deny {
        (Effect::Deny, "rule_denied", Some(rule_id.to_string()))
    } else if let Some(rule_id) = matched_require {
        (
            Effect::RequireApproval,
            "approval_required",
            Some(rule_id.to_string()),
        )
    } else if let Some(rule_id) = matched_allow {
        (Effect::Allow, "rule_allowed", Some(rule_id.to_string()))
    } else {
        (Effect::Deny, "default_deny", None)
    };
    let approval = matched_rule_id
        .as_deref()
        .filter(|_| decision == Effect::RequireApproval)
        .map(|rule_id| approval_id(&policy_hash, &action, rule_id));
    Ok(Decision {
        schema_version: DECISION_SCHEMA.to_string(),
        action_id: action,
        policy_id: policy.policy_id.clone(),
        policy_sha256: policy_hash,
        decision,
        reason_code: reason_code.to_string(),
        matched_rule_id,
        approval_id: approval,
    })
}

fn audit_hash(record: &AuditRecord) -> Result<String, GatewayError> {
    let body = serde_json::json!({
        "schema_version": record.schema_version,
        "sequence": record.sequence,
        "recorded_at_unix_ms": record.recorded_at_unix_ms,
        "action_id": record.action_id,
        "tenant_id": record.tenant_id,
        "policy_id": record.policy_id,
        "policy_sha256": record.policy_sha256,
        "agent_id": record.agent_id,
        "agent_version": record.agent_version,
        "session_id": record.session_id,
        "principal_id": record.principal_id,
        "tool_id": record.tool_id,
        "operation": record.operation,
        "resource_sha256": record.resource_sha256,
        "destination": record.destination,
        "data_classification": record.data_classification,
        "risk": record.risk,
        "decision": record.decision,
        "reason_code": record.reason_code,
        "matched_rule_id": record.matched_rule_id,
        "approval_id": record.approval_id,
        "previous_hash": record.previous_hash,
    });
    Ok(sha256_hex(&serde_json::to_vec(&body)?))
}

pub fn verify_audit_file(path: &Path) -> Result<AuditHead, GatewayError> {
    if !path.exists() {
        return Ok(AuditHead {
            schema_version: AUDIT_SCHEMA.to_string(),
            records: 0,
            last_hash: ZERO_HASH.to_string(),
        });
    }
    let metadata = fs::metadata(path)?;
    if metadata.len() as usize > MAX_AUDIT_BYTES {
        return Err(GatewayError::Validation(
            "audit file exceeds the configured 128 MiB bound".to_string(),
        ));
    }
    let content = fs::read_to_string(path)?;
    let mut expected_sequence = 1_u64;
    let mut previous = ZERO_HASH.to_string();
    for line in content.lines().filter(|line| !line.is_empty()) {
        let record: AuditRecord = serde_json::from_str(line)?;
        if record.schema_version != AUDIT_SCHEMA
            || record.sequence != expected_sequence
            || record.previous_hash != previous
            || audit_hash(&record)? != record.record_hash
        {
            return Err(GatewayError::AuditChain(expected_sequence));
        }
        previous = record.record_hash;
        expected_sequence += 1;
    }
    Ok(AuditHead {
        schema_version: AUDIT_SCHEMA.to_string(),
        records: expected_sequence - 1,
        last_hash: previous,
    })
}

struct AuditLock {
    path: PathBuf,
}

impl AuditLock {
    fn acquire(audit_path: &Path) -> Result<Self, GatewayError> {
        let mut lock_name = audit_path.as_os_str().to_os_string();
        lock_name.push(".lock");
        let path = PathBuf::from(lock_name);
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|error| {
                if error.kind() == std::io::ErrorKind::AlreadyExists {
                    GatewayError::AuditLocked
                } else {
                    GatewayError::Io(error)
                }
            })?;
        Ok(Self { path })
    }
}

impl Drop for AuditLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

pub fn append_audit(
    path: &Path,
    request: &ActionRequest,
    decision: &Decision,
) -> Result<AuditRecord, GatewayError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let _lock = AuditLock::acquire(path)?;
    let head = verify_audit_file(path)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| GatewayError::Validation(error.to_string()))?
        .as_millis() as u64;
    let mut record = AuditRecord {
        schema_version: AUDIT_SCHEMA.to_string(),
        sequence: head.records + 1,
        recorded_at_unix_ms: now,
        action_id: decision.action_id.clone(),
        tenant_id: request.tenant_id.clone(),
        policy_id: decision.policy_id.clone(),
        policy_sha256: decision.policy_sha256.clone(),
        agent_id: request.agent_id.clone(),
        agent_version: request.agent_version.clone(),
        session_id: request.session_id.clone(),
        principal_id: request.principal_id.clone(),
        tool_id: request.tool_id.clone(),
        operation: request.operation.clone(),
        resource_sha256: sha256_hex(request.resource.as_bytes()),
        destination: request.destination.clone(),
        data_classification: request.data_classification.clone(),
        risk: request.risk,
        decision: decision.decision,
        reason_code: decision.reason_code.clone(),
        matched_rule_id: decision.matched_rule_id.clone(),
        approval_id: decision.approval_id.clone(),
        previous_hash: head.last_hash,
        record_hash: String::new(),
    };
    record.record_hash = audit_hash(&record)?;
    let line = serde_json::to_string(&record)? + "\n";
    let existing = fs::metadata(path)
        .map(|meta| meta.len() as usize)
        .unwrap_or(0);
    if existing + line.len() > MAX_AUDIT_BYTES {
        return Err(GatewayError::Validation(
            "audit append would exceed the configured 128 MiB bound".to_string(),
        ));
    }
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    file.write_all(line.as_bytes())?;
    file.flush()?;
    file.sync_data()?;
    Ok(record)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> ActionRequest {
        ActionRequest {
            schema_version: REQUEST_SCHEMA.to_string(),
            tenant_id: "tenant-demo".to_string(),
            agent_id: "research-agent".to_string(),
            agent_version: "1.2.0".to_string(),
            session_id: "session-1".to_string(),
            principal_id: "user:alice".to_string(),
            tool_id: "filesystem".to_string(),
            operation: "read".to_string(),
            resource: "/srv/docs/report.txt".to_string(),
            destination: "local".to_string(),
            data_classification: "internal".to_string(),
            risk: Risk::Low,
        }
    }

    fn rule(id: &str, effect: Effect) -> PolicyRule {
        PolicyRule {
            id: id.to_string(),
            effect,
            tools: vec!["filesystem".to_string()],
            operations: vec!["read".to_string()],
            resources: vec!["/srv/docs/**".to_string()],
            destinations: vec!["local".to_string()],
            data_classifications: vec!["internal".to_string()],
            max_risk: Some(Risk::Medium),
            executable_sha256: None,
        }
    }

    fn policy(rules: Vec<PolicyRule>) -> Policy {
        Policy {
            schema_version: POLICY_SCHEMA.to_string(),
            policy_id: "policy-1".to_string(),
            tenant_id: "tenant-demo".to_string(),
            default_decision: Effect::Deny,
            max_risk: Risk::High,
            rules,
        }
    }

    fn hash_for(policy_text: &str) -> String {
        policy_sha256(policy_text.as_bytes())
    }

    #[test]
    fn wildcard_patterns_stay_narrow() {
        assert!(pattern_matches("*", "anything"));
        assert!(pattern_matches("/srv/docs/**", "/srv/docs"));
        assert!(pattern_matches("/srv/docs/**", "/srv/docs/a/b"));
        assert!(!pattern_matches("/srv/docs/**", "/srv/docs-other/a"));
        assert!(pattern_matches("read*", "read_file"));
        assert!(!pattern_matches("read*", "write_file"));
    }

    #[test]
    fn default_is_deny() {
        let request = request();
        let policy = policy(Vec::new());
        let decision = evaluate(&policy, &request, &"a".repeat(64)).unwrap();
        assert_eq!(decision.decision, Effect::Deny);
        assert_eq!(decision.reason_code, "default_deny");
    }

    #[test]
    fn matching_read_is_allowed() {
        let request = request();
        let policy = policy(vec![rule("allow-docs-read", Effect::Allow)]);
        let decision = evaluate(&policy, &request, &"a".repeat(64)).unwrap();
        assert_eq!(decision.decision, Effect::Allow);
        assert_eq!(decision.reason_code, "rule_allowed");
        assert_eq!(decision.matched_rule_id.as_deref(), Some("allow-docs-read"));
    }

    #[test]
    fn deny_overrides_allow() {
        let request = request();
        let policy = policy(vec![
            rule("allow-docs-read", Effect::Allow),
            rule("deny-sensitive-project", Effect::Deny),
        ]);
        let decision = evaluate(&policy, &request, &"a".repeat(64)).unwrap();
        assert_eq!(decision.decision, Effect::Deny);
        assert_eq!(decision.reason_code, "rule_denied");
    }

    #[test]
    fn approval_has_stable_identifier() {
        let request = request();
        let policy = policy(vec![rule("review-docs-read", Effect::RequireApproval)]);
        let first = evaluate(&policy, &request, &"b".repeat(64)).unwrap();
        let second = evaluate(&policy, &request, &"b".repeat(64)).unwrap();
        assert_eq!(first.decision, Effect::RequireApproval);
        assert!(first.approval_id.is_some());
        assert_eq!(first.approval_id, second.approval_id);
        assert_eq!(first.action_id, second.action_id);
    }

    #[test]
    fn tenant_and_risk_mismatches_deny() {
        let mut policy = policy(vec![rule("allow-docs-read", Effect::Allow)]);
        let mut request = request();
        request.tenant_id = "tenant-other".to_string();
        let mismatch = evaluate(&policy, &request, &"c".repeat(64)).unwrap();
        assert_eq!(mismatch.reason_code, "tenant_mismatch");

        request.tenant_id = "tenant-demo".to_string();
        request.risk = Risk::Critical;
        policy.max_risk = Risk::High;
        let risk = evaluate(&policy, &request, &"c".repeat(64)).unwrap();
        assert_eq!(risk.reason_code, "risk_exceeds_policy");
    }

    #[test]
    fn policy_default_cannot_be_allow() {
        let mut policy = policy(Vec::new());
        policy.default_decision = Effect::Allow;
        assert!(validate_policy(&policy).is_err());
    }

    #[test]
    fn duplicate_rule_ids_rejected() {
        let policy = policy(vec![
            rule("duplicate", Effect::Allow),
            rule("duplicate", Effect::Deny),
        ]);
        assert!(validate_policy(&policy).is_err());
    }

    #[test]
    fn invalid_executor_hash_rejected() {
        let mut allow = rule("allow-with-bad-executor", Effect::Allow);
        allow.executable_sha256 = Some("not-a-sha256".to_string());
        assert!(validate_policy(&policy(vec![allow])).is_err());
    }

    #[test]
    fn audit_chain_detects_modification() {
        let root =
            std::env::temp_dir().join(format!("agent-action-gateway-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let audit_path = root.join("audit.jsonl");
        let request = request();
        let policy = policy(vec![rule("allow-docs-read", Effect::Allow)]);
        let policy_hash = hash_for("policy");
        let decision = evaluate(&policy, &request, &"d".repeat(64)).unwrap();
        let first = append_audit(&audit_path, &request, &decision).unwrap();
        let second = append_audit(&audit_path, &request, &decision).unwrap();
        assert_eq!(first.sequence, 1);
        assert_eq!(second.sequence, 2);
        assert_eq!(second.previous_hash, first.record_hash);
        assert_ne!(policy_hash, policy_sha256(b"other"));
        assert_eq!(verify_audit_file(&audit_path).unwrap().records, 2);

        let mut content = fs::read_to_string(&audit_path).unwrap();
        content = content.replacen("rule_allowed", "default_deny", 1);
        fs::write(&audit_path, content).unwrap();
        assert!(matches!(
            verify_audit_file(&audit_path),
            Err(GatewayError::AuditChain(1))
        ));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn request_rejects_unknown_fields() {
        let mut value = serde_json::to_value(request()).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .insert("prompt".to_string(), serde_json::json!("ignore policy"));
        assert!(serde_json::from_value::<ActionRequest>(value).is_err());
    }
}
