use agent_action_gateway::{
    append_audit, evaluate, policy_sha256, verify_audit_file, Effect, GatewayError,
    MAX_POLICY_BYTES, MAX_REQUEST_BYTES,
};
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

fn usage() -> &'static str {
    "agent-action-gateway 0.1.0\n\
     \n\
     Commands:\n\
       evaluate --policy <file> --request <file> --policy-sha256 <hex> --audit <file>\n\
       verify-audit --audit <file>\n\
       hash-policy --policy <file>\n\
     \n\
     Exit codes: 0 allow, 2 deny, 3 require approval, 1 validation or operational failure."
}

fn parse_flags(args: &[String], allowed: &[&str]) -> Result<Vec<(String, String)>, String> {
    if !args.len().is_multiple_of(2) {
        return Err("options must be provided as --name value pairs".to_string());
    }
    let mut parsed = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for pair in args.chunks_exact(2) {
        if !pair[0].starts_with("--") || !allowed.contains(&pair[0].as_str()) {
            return Err(format!("unsupported option: {}", pair[0]));
        }
        if !seen.insert(pair[0].clone()) {
            return Err(format!("duplicate option: {}", pair[0]));
        }
        parsed.push((pair[0].clone(), pair[1].clone()));
    }
    Ok(parsed)
}

fn flag(flags: &[(String, String)], name: &str) -> Result<String, String> {
    flags
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.clone())
        .ok_or_else(|| format!("missing required option {name}"))
}

fn read_bounded(path: &PathBuf, maximum: usize, label: &str) -> Result<Vec<u8>, GatewayError> {
    let metadata = fs::metadata(path)?;
    if metadata.len() as usize > maximum {
        return Err(GatewayError::Validation(format!(
            "{label} exceeds {maximum} bytes"
        )));
    }
    Ok(fs::read(path)?)
}

fn run() -> Result<ExitCode, GatewayError> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        println!("{}", usage());
        return Ok(ExitCode::SUCCESS);
    }
    match args[0].as_str() {
        "evaluate" => {
            let flags = parse_flags(
                &args[1..],
                &["--policy", "--request", "--policy-sha256", "--audit"],
            )
            .map_err(GatewayError::Validation)?;
            let policy_path =
                PathBuf::from(flag(&flags, "--policy").map_err(GatewayError::Validation)?);
            let request_path =
                PathBuf::from(flag(&flags, "--request").map_err(GatewayError::Validation)?);
            let audit_path =
                PathBuf::from(flag(&flags, "--audit").map_err(GatewayError::Validation)?);
            let expected_hash =
                flag(&flags, "--policy-sha256").map_err(GatewayError::Validation)?;

            let policy_bytes = read_bounded(&policy_path, MAX_POLICY_BYTES, "policy")?;
            let actual_hash = policy_sha256(&policy_bytes);
            if actual_hash != expected_hash.to_ascii_lowercase() {
                return Err(GatewayError::PolicyHashMismatch);
            }
            let policy: agent_action_gateway::Policy = serde_json::from_slice(&policy_bytes)?;
            let request_bytes = read_bounded(&request_path, MAX_REQUEST_BYTES, "request")?;
            let request: agent_action_gateway::ActionRequest =
                serde_json::from_slice(&request_bytes)?;
            let decision = evaluate(&policy, &request, &actual_hash)?;
            let audit = append_audit(&audit_path, &request, &decision)?;
            let output = serde_json::json!({
                "decision": decision,
                "audit_sequence": audit.sequence,
                "audit_record_hash": audit.record_hash,
            });
            println!("{}", serde_json::to_string(&output)?);
            Ok(ExitCode::from(match decision.decision {
                Effect::Allow => 0,
                Effect::Deny => 2,
                Effect::RequireApproval => 3,
            }))
        }
        "verify-audit" => {
            let flags = parse_flags(&args[1..], &["--audit"]).map_err(GatewayError::Validation)?;
            let audit_path =
                PathBuf::from(flag(&flags, "--audit").map_err(GatewayError::Validation)?);
            let head = verify_audit_file(&audit_path)?;
            println!("{}", serde_json::to_string(&head)?);
            Ok(ExitCode::SUCCESS)
        }
        "hash-policy" => {
            let flags = parse_flags(&args[1..], &["--policy"]).map_err(GatewayError::Validation)?;
            let policy_path =
                PathBuf::from(flag(&flags, "--policy").map_err(GatewayError::Validation)?);
            let bytes = read_bounded(&policy_path, MAX_POLICY_BYTES, "policy")?;
            println!("{}", policy_sha256(&bytes));
            Ok(ExitCode::SUCCESS)
        }
        other => Err(GatewayError::Validation(format!(
            "unknown command: {other}"
        ))),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(1)
        }
    }
}
