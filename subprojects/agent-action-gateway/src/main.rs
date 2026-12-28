use agent_action_gateway::mcp::{
    run_stdio_proxy, McpToolMap, ProxyContext, ProxyIdentity, MAX_MCP_LINE_BYTES,
};
use agent_action_gateway::{
    append_audit, evaluate, policy_sha256, verify_audit_file, Effect, GatewayError,
    MAX_POLICY_BYTES, MAX_REQUEST_BYTES,
};
use std::env;
use std::fs;
use std::io::{self, BufReader};
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};
use std::sync::{Arc, Mutex};

fn usage() -> &'static str {
    "agent-action-gateway 0.1.0\n\
     \n\
     Commands:\n\
       evaluate --policy <file> --request <file> --policy-sha256 <hex> --audit <file>\n\
       execute --policy <file> --request <file> --policy-sha256 <hex> --audit <file> -- <program> [args...]\n\
       mcp-proxy --policy <file> --policy-sha256 <hex> --audit <file> --tool-map <file> --tenant-id <id> --agent-id <id> --agent-version <version> --session-id <id> --principal-id <id> -- <mcp-server> [args...]\n\
       verify-audit --audit <file>\n\
       hash-policy --policy <file>\n\
     \n\
     Exit codes: 0 allow, 2 deny, 3 require approval, 1 validation or operational failure."
}

type ParsedFlags = Vec<(String, String)>;

fn parse_flags(args: &[String], allowed: &[&str]) -> Result<ParsedFlags, String> {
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

fn split_execute_args(args: &[String]) -> Result<(ParsedFlags, Vec<String>), String> {
    let separator = args
        .iter()
        .position(|value| value == "--")
        .ok_or_else(|| "execute requires -- followed by the tool program".to_string())?;
    let flags = parse_flags(
        &args[..separator],
        &["--policy", "--request", "--policy-sha256", "--audit"],
    )?;
    let command = args[separator + 1..].to_vec();
    if command.is_empty() {
        return Err("execute requires a tool program after --".to_string());
    }
    Ok((flags, command))
}

fn split_proxy_args(args: &[String]) -> Result<(ParsedFlags, Vec<String>), String> {
    let separator = args
        .iter()
        .position(|value| value == "--")
        .ok_or_else(|| "mcp-proxy requires -- followed by the MCP server".to_string())?;
    let flags = parse_flags(
        &args[..separator],
        &[
            "--policy",
            "--policy-sha256",
            "--audit",
            "--tool-map",
            "--tenant-id",
            "--agent-id",
            "--agent-version",
            "--session-id",
            "--principal-id",
        ],
    )?;
    let command = args[separator + 1..].to_vec();
    if command.is_empty() {
        return Err("mcp-proxy requires an MCP server after --".to_string());
    }
    Ok((flags, command))
}

fn decision_exit_code(effect: Effect) -> ExitCode {
    ExitCode::from(match effect {
        Effect::Allow => 0,
        Effect::Deny => 2,
        Effect::RequireApproval => 3,
    })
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
            Ok(decision_exit_code(decision.decision))
        }
        "execute" => {
            let (flags, command) =
                split_execute_args(&args[1..]).map_err(GatewayError::Validation)?;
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
            if decision.decision == Effect::Allow {
                let matched_rule_id = decision.matched_rule_id.as_deref().ok_or_else(|| {
                    GatewayError::Validation(
                        "allow decision has no matched rule for executor binding".to_string(),
                    )
                })?;
                let executor_hash = policy
                    .rules
                    .iter()
                    .find(|rule| rule.id == matched_rule_id)
                    .and_then(|rule| rule.executable_sha256.as_deref())
                    .ok_or_else(|| {
                        GatewayError::Validation(
                            "execute requires the matched allow rule to pin executable_sha256"
                                .to_string(),
                        )
                    })?;
                let program = PathBuf::from(&command[0]);
                if !program.is_absolute() {
                    return Err(GatewayError::Validation(
                        "execute program must be an absolute path".to_string(),
                    ));
                }
                let program_hash =
                    policy_sha256(&read_bounded(&program, usize::MAX, "executable")?);
                if program_hash != executor_hash.to_ascii_lowercase() {
                    return Err(GatewayError::Validation(
                        "executable SHA-256 does not match the matched policy rule".to_string(),
                    ));
                }
            }
            let audit = append_audit(&audit_path, &request, &decision)?;
            eprintln!(
                "highwall_gateway_decision={}",
                serde_json::to_string(&serde_json::json!({
                    "decision": decision,
                    "audit_sequence": audit.sequence,
                    "audit_record_hash": audit.record_hash,
                }))?
            );
            if decision.decision != Effect::Allow {
                return Ok(decision_exit_code(decision.decision));
            }
            let status = Command::new(&command[0]).args(&command[1..]).status()?;
            let code = status.code().unwrap_or(1);
            Ok(ExitCode::from((code & 0xff) as u8))
        }
        "mcp-proxy" => {
            let (flags, command) =
                split_proxy_args(&args[1..]).map_err(GatewayError::Validation)?;
            let policy_path =
                PathBuf::from(flag(&flags, "--policy").map_err(GatewayError::Validation)?);
            let audit_path =
                PathBuf::from(flag(&flags, "--audit").map_err(GatewayError::Validation)?);
            let tool_map_path =
                PathBuf::from(flag(&flags, "--tool-map").map_err(GatewayError::Validation)?);
            let expected_hash =
                flag(&flags, "--policy-sha256").map_err(GatewayError::Validation)?;

            let policy_bytes = read_bounded(&policy_path, MAX_POLICY_BYTES, "policy")?;
            let actual_hash = policy_sha256(&policy_bytes);
            if actual_hash != expected_hash.to_ascii_lowercase() {
                return Err(GatewayError::PolicyHashMismatch);
            }
            let policy: agent_action_gateway::Policy = serde_json::from_slice(&policy_bytes)?;
            let map_bytes = read_bounded(&tool_map_path, MAX_REQUEST_BYTES, "tool map")?;
            let tool_map: McpToolMap = serde_json::from_slice(&map_bytes)?;
            tool_map.validate()?;
            let identity = ProxyIdentity {
                tenant_id: flag(&flags, "--tenant-id").map_err(GatewayError::Validation)?,
                agent_id: flag(&flags, "--agent-id").map_err(GatewayError::Validation)?,
                agent_version: flag(&flags, "--agent-version").map_err(GatewayError::Validation)?,
                session_id: flag(&flags, "--session-id").map_err(GatewayError::Validation)?,
                principal_id: flag(&flags, "--principal-id").map_err(GatewayError::Validation)?,
            };
            identity.validate()?;

            let mut child = Command::new(&command[0])
                .args(&command[1..])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()?;
            let server_input = child.stdin.take().ok_or_else(|| {
                GatewayError::Validation("MCP server stdin unavailable".to_string())
            })?;
            let server_output = child.stdout.take().ok_or_else(|| {
                GatewayError::Validation("MCP server stdout unavailable".to_string())
            })?;
            let client_output: Arc<Mutex<Box<dyn io::Write + Send>>> =
                Arc::new(Mutex::new(Box::new(io::stdout())));
            let proxy_result = run_stdio_proxy(
                BufReader::new(io::stdin()),
                server_input,
                BufReader::with_capacity(MAX_MCP_LINE_BYTES.min(64 * 1024), server_output),
                client_output,
                ProxyContext {
                    policy: &policy,
                    tool_map: &tool_map,
                    identity: &identity,
                    policy_sha256: &actual_hash,
                    audit_path: &audit_path,
                },
            );
            if proxy_result.is_err() {
                let _ = child.kill();
            }
            let status = child.wait()?;
            proxy_result?;
            let code = status.code().unwrap_or(1);
            Ok(ExitCode::from((code & 0xff) as u8))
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
