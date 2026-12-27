use agent_action_gateway::{policy_sha256, AUDIT_SCHEMA};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn executable() -> &'static str {
    env!("CARGO_BIN_EXE_agent-action-gateway")
}

fn project_file(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(relative)
}

fn test_directory(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "agent-action-gateway-{name}-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    path
}

fn run(args: &[String]) -> Output {
    Command::new(executable()).args(args).output().unwrap()
}

fn evaluate_args(policy: &Path, request: &Path, audit: &Path, policy_hash: &str) -> Vec<String> {
    vec![
        "evaluate".to_string(),
        "--policy".to_string(),
        policy.display().to_string(),
        "--request".to_string(),
        request.display().to_string(),
        "--policy-sha256".to_string(),
        policy_hash.to_string(),
        "--audit".to_string(),
        audit.display().to_string(),
    ]
}

#[test]
fn cli_enforces_allow_approval_deny_and_audit_chain() {
    let root = test_directory("cli-flow");
    let policy = project_file("config/policy.example.json");
    let policy_hash = policy_sha256(&fs::read(&policy).unwrap());
    let audit = root.join("audit.jsonl");

    let allowed = run(&evaluate_args(
        &policy,
        &project_file("examples/request-read.json"),
        &audit,
        &policy_hash,
    ));
    assert_eq!(allowed.status.code(), Some(0));
    let allowed_json: Value = serde_json::from_slice(&allowed.stdout).unwrap();
    assert_eq!(allowed_json["decision"]["decision"], "allow");
    assert_eq!(allowed_json["audit_sequence"], 1);

    let approval = run(&evaluate_args(
        &policy,
        &project_file("examples/request-require-approval.json"),
        &audit,
        &policy_hash,
    ));
    assert_eq!(approval.status.code(), Some(3));
    let approval_json: Value = serde_json::from_slice(&approval.stdout).unwrap();
    assert_eq!(approval_json["decision"]["decision"], "require_approval");
    assert!(approval_json["decision"]["approval_id"].as_str().is_some());
    assert_eq!(approval_json["audit_sequence"], 2);

    let denied = run(&evaluate_args(
        &policy,
        &project_file("examples/request-deny.json"),
        &audit,
        &policy_hash,
    ));
    assert_eq!(denied.status.code(), Some(2));
    let denied_json: Value = serde_json::from_slice(&denied.stdout).unwrap();
    assert_eq!(denied_json["decision"]["decision"], "deny");
    assert_eq!(denied_json["audit_sequence"], 3);

    let verified = run(&[
        "verify-audit".to_string(),
        "--audit".to_string(),
        audit.display().to_string(),
    ]);
    assert!(verified.status.success());
    let head: Value = serde_json::from_slice(&verified.stdout).unwrap();
    assert_eq!(head["schema_version"], AUDIT_SCHEMA);
    assert_eq!(head["records"], 3);

    let mut content = fs::read_to_string(&audit).unwrap();
    content = content.replacen("rule_allowed", "rule_denied", 1);
    fs::write(&audit, content).unwrap();
    let tampered = run(&[
        "verify-audit".to_string(),
        "--audit".to_string(),
        audit.display().to_string(),
    ]);
    assert_eq!(tampered.status.code(), Some(1));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn cli_rejects_policy_hash_mismatch_without_audit_write() {
    let root = test_directory("hash-mismatch");
    let audit = root.join("audit.jsonl");
    let output = run(&evaluate_args(
        &project_file("config/policy.example.json"),
        &project_file("examples/request-read.json"),
        &audit,
        &"0".repeat(64),
    ));
    assert_eq!(output.status.code(), Some(1));
    assert!(!audit.exists());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("policy SHA-256 does not match"));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn cli_fails_closed_when_audit_writer_lock_exists() {
    let root = test_directory("audit-lock");
    let policy = project_file("config/policy.example.json");
    let policy_hash = policy_sha256(&fs::read(&policy).unwrap());
    let audit = root.join("audit.jsonl");
    let lock = root.join("audit.jsonl.lock");
    fs::write(&lock, b"active").unwrap();
    let output = run(&evaluate_args(
        &policy,
        &project_file("examples/request-read.json"),
        &audit,
        &policy_hash,
    ));
    assert_eq!(output.status.code(), Some(1));
    assert!(!audit.exists());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("audit writer lock already exists"));
    fs::remove_dir_all(root).unwrap();
}
