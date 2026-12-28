use agent_action_gateway::policy_sha256;
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn test_directory(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "agent-action-gateway-{name}-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    path
}

#[cfg(windows)]
fn mock_server_command(script: &Path) -> Vec<String> {
    vec![
        "powershell.exe".to_string(),
        "-NoProfile".to_string(),
        "-ExecutionPolicy".to_string(),
        "Bypass".to_string(),
        "-File".to_string(),
        script.display().to_string(),
    ]
}

#[cfg(unix)]
fn mock_server_command(script: &Path) -> Vec<String> {
    vec!["/bin/sh".to_string(), script.display().to_string()]
}

fn write_mock_server(root: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let path = root.join("mock-mcp-server.ps1");
        fs::write(
            &path,
            r#"
$text = [Console]::In.ReadToEnd()
foreach ($line in ($text -split "`r?`n")) {
    if (-not $line) { continue }
    $request = $line | ConvertFrom-Json
    if ($request.method -eq "initialize") {
        [Console]::Out.WriteLine('{"jsonrpc":"2.0","id":' + $request.id + ',"result":{"serverInfo":{"name":"mock"}}}')
    } elseif ($request.method -eq "tools/call") {
        [Console]::Out.WriteLine('{"jsonrpc":"2.0","id":' + $request.id + ',"result":{"echoTool":"' + $request.params.name + '"}}')
    }
}
"#,
        )
        .unwrap();
        path
    }
    #[cfg(unix)]
    {
        let path = root.join("mock-mcp-server.sh");
        fs::write(
            &path,
            r#"while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"serverInfo":{"name":"mock"}}}\n' "$id"
      ;;
    *'"method":"tools/call"'*)
      name=$(printf '%s' "$line" | sed -n 's/.*"name":"\([^"]*\)".*/\1/p')
      printf '{"jsonrpc":"2.0","id":%s,"result":{"echoTool":"%s"}}\n' "$id" "$name"
      ;;
  esac
done
"#,
        )
        .unwrap();
        path
    }
}

#[test]
fn mcp_proxy_forwards_only_allowed_tool_calls_and_audits_all_attempts() {
    let root = test_directory("mcp-proxy");
    let policy_value = json!({
        "schema_version": "highwall.agent-policy.v1",
        "policy_id": "mcp-proxy-policy",
        "tenant_id": "tenant-demo",
        "default_decision": "deny",
        "max_risk": "high",
        "rules": [
            {
                "id": "allow-docs-read",
                "effect": "allow",
                "tools": ["docs_read"],
                "operations": ["read"],
                "resources": ["/srv/docs/**"],
                "destinations": ["local"],
                "data_classifications": ["internal"],
                "max_risk": "low"
            },
            {
                "id": "approval-for-http-send",
                "effect": "require_approval",
                "tools": ["http_send"],
                "operations": ["post"],
                "resources": ["*"],
                "destinations": ["external"],
                "data_classifications": ["confidential"],
                "max_risk": "high"
            },
            {
                "id": "deny-shell-action",
                "effect": "deny",
                "tools": ["shell_exec"],
                "operations": ["disable_security"],
                "resources": ["*"],
                "destinations": ["local"],
                "data_classifications": ["*"]
            }
        ]
    });
    let policy_path = root.join("policy.json");
    fs::write(
        &policy_path,
        serde_json::to_vec_pretty(&policy_value).unwrap(),
    )
    .unwrap();
    let policy_hash = policy_sha256(&fs::read(&policy_path).unwrap());

    let tool_map = json!({
        "schema_version": "highwall.mcp-action-map.v1",
        "tools": {
            "docs_read": {
                "operation": "read",
                "risk": "low",
                "destination": "local",
                "data_classification": "internal",
                "resource_argument": "path"
            },
            "http_send": {
                "operation": "post",
                "risk": "high",
                "destination": "external",
                "data_classification": "confidential",
                "resource_argument": "url"
            },
            "shell_exec": {
                "operation": "disable_security",
                "risk": "high",
                "destination": "local",
                "data_classification": "internal",
                "fixed_resource": "host-local"
            }
        }
    });
    let map_path = root.join("tool-map.json");
    fs::write(&map_path, serde_json::to_vec_pretty(&tool_map).unwrap()).unwrap();
    let server_script = write_mock_server(&root);
    let audit = root.join("audit.jsonl");

    let mut command = Command::new(env!("CARGO_BIN_EXE_agent-action-gateway"));
    command.args([
        "mcp-proxy",
        "--policy",
        &policy_path.display().to_string(),
        "--policy-sha256",
        &policy_hash,
        "--audit",
        &audit.display().to_string(),
        "--tool-map",
        &map_path.display().to_string(),
        "--tenant-id",
        "tenant-demo",
        "--agent-id",
        "research-agent",
        "--agent-version",
        "1.0.0",
        "--session-id",
        "session-1",
        "--principal-id",
        "user:alice",
        "--",
    ]);
    command.args(mock_server_command(&server_script));
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let requests = [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"docs_read","arguments":{"path":"/srv/docs/report.txt"}}}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"shell_exec","arguments":{}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"http_send","arguments":{"url":"https://outside.invalid/export"}}}),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"unknown_tool","arguments":{}}}),
    ];
    for request in &requests {
        writeln!(stdin, "{}", serde_json::to_string(request).unwrap()).unwrap();
    }
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let responses: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let response = |id: i64| {
        responses
            .iter()
            .find(|value| value["id"] == id)
            .unwrap_or_else(|| panic!("missing response id {id}"))
    };

    assert_eq!(response(1)["result"]["serverInfo"]["name"], "mock");
    assert_eq!(response(2)["result"]["echoTool"], "docs_read");
    assert_eq!(response(3)["error"]["code"], -32002);
    assert_eq!(response(3)["error"]["data"]["reason_code"], "rule_denied");
    assert_eq!(response(4)["error"]["code"], -32003);
    assert!(response(4)["error"]["data"]["approval_id"]
        .as_str()
        .unwrap()
        .starts_with("apr_"));
    assert_eq!(response(5)["error"]["code"], -32602);
    assert_eq!(response(5)["error"]["data"]["reason_code"], "unmapped_tool");

    let audit_text = fs::read_to_string(&audit).unwrap();
    let audit_records: Vec<Value> = audit_text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(audit_records.len(), 4);
    assert_eq!(audit_records[0]["decision"], "allow");
    assert_eq!(audit_records[1]["decision"], "deny");
    assert_eq!(audit_records[2]["decision"], "require_approval");
    assert_eq!(audit_records[3]["decision"], "deny");
    assert!(!audit_text.contains("/srv/docs/report.txt"));
    assert!(!audit_text.contains("outside.invalid"));

    let verified = Command::new(env!("CARGO_BIN_EXE_agent-action-gateway"))
        .args(["verify-audit", "--audit", &audit.display().to_string()])
        .output()
        .unwrap();
    assert!(verified.status.success());
    fs::remove_dir_all(root).unwrap();
}
