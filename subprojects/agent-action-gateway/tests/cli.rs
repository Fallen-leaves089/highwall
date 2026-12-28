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

fn execute_args(
    policy: &Path,
    request: &Path,
    audit: &Path,
    policy_hash: &str,
    command: &[String],
) -> Vec<String> {
    let mut args = vec![
        "execute".to_string(),
        "--policy".to_string(),
        policy.display().to_string(),
        "--request".to_string(),
        request.display().to_string(),
        "--policy-sha256".to_string(),
        policy_hash.to_string(),
        "--audit".to_string(),
        audit.display().to_string(),
        "--".to_string(),
    ];
    args.extend(command.iter().cloned());
    args
}

fn marker_command(marker: &Path) -> Vec<String> {
    #[cfg(windows)]
    {
        let command = PathBuf::from(
            std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string()),
        )
        .join("System32")
        .join("cmd.exe");
        vec![
            command.display().to_string(),
            "/d".to_string(),
            "/c".to_string(),
            format!("echo executed>{}", marker.display()),
        ]
    }
    #[cfg(unix)]
    {
        vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            format!("printf executed > '{}'", marker.display()),
        ]
    }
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

#[test]
fn execute_only_spawns_tools_after_allow() {
    let root = test_directory("execute");
    let policy = project_file("config/policy.example.json");
    let policy_hash = policy_sha256(&fs::read(&policy).unwrap());
    let audit = root.join("audit.jsonl");

    let denied_marker = root.join("denied.txt");
    let denied = run(&execute_args(
        &policy,
        &project_file("examples/request-deny.json"),
        &audit,
        &policy_hash,
        &marker_command(&denied_marker),
    ));
    assert_eq!(denied.status.code(), Some(2));
    assert!(!denied_marker.exists());

    let approval_marker = root.join("approval.txt");
    let approval = run(&execute_args(
        &policy,
        &project_file("examples/request-require-approval.json"),
        &audit,
        &policy_hash,
        &marker_command(&approval_marker),
    ));
    assert_eq!(approval.status.code(), Some(3));
    assert!(!approval_marker.exists());

    let unbound_marker = root.join("unbound.txt");
    let unbound = run(&execute_args(
        &policy,
        &project_file("examples/request-read.json"),
        &audit,
        &policy_hash,
        &marker_command(&unbound_marker),
    ));
    assert_eq!(unbound.status.code(), Some(1));
    assert!(!unbound_marker.exists());
    let stderr = String::from_utf8_lossy(&unbound.stderr);
    assert!(stderr.contains("pin executable_sha256"));

    let executable_path = fs::canonicalize(executable()).unwrap();
    let executable_hash = policy_sha256(&fs::read(&executable_path).unwrap());
    let mut executable_policy_value: Value =
        serde_json::from_slice(&fs::read(&policy).unwrap()).unwrap();
    executable_policy_value["rules"][0]["executable_sha256"] = Value::String(executable_hash);
    let executable_policy = root.join("execute-policy.json");
    fs::write(
        &executable_policy,
        serde_json::to_vec_pretty(&executable_policy_value).unwrap(),
    )
    .unwrap();
    let executable_policy_hash = policy_sha256(&fs::read(&executable_policy).unwrap());
    let mismatch_marker = root.join("mismatch.txt");
    let mismatch = run(&execute_args(
        &executable_policy,
        &project_file("examples/request-read.json"),
        &audit,
        &executable_policy_hash,
        &marker_command(&mismatch_marker),
    ));
    assert_eq!(mismatch.status.code(), Some(1));
    assert!(!mismatch_marker.exists());
    let stderr = String::from_utf8_lossy(&mismatch.stderr);
    assert!(stderr.contains("executable SHA-256 does not match"));
    let child_command = vec![
        executable_path.display().to_string(),
        "hash-policy".to_string(),
        "--policy".to_string(),
        executable_policy.display().to_string(),
    ];
    let allowed = run(&execute_args(
        &executable_policy,
        &project_file("examples/request-read.json"),
        &audit,
        &executable_policy_hash,
        &child_command,
    ));
    assert_eq!(allowed.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&allowed.stdout).trim(),
        executable_policy_hash
    );

    let verified = run(&[
        "verify-audit".to_string(),
        "--audit".to_string(),
        audit.display().to_string(),
    ]);
    assert!(verified.status.success());
    let head: Value = serde_json::from_slice(&verified.stdout).unwrap();
    assert_eq!(head["records"], 3);
    fs::remove_dir_all(root).unwrap();
}
