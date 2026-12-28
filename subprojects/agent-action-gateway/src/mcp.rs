use crate::{
    action_id, append_audit, evaluate, ActionRequest, Decision, Effect, GatewayError, Policy, Risk,
    DECISION_SCHEMA,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;

pub const MCP_MAP_SCHEMA: &str = "highwall.mcp-action-map.v1";
pub const MAX_MCP_LINE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_MCP_TOOLS: usize = 1024;

#[derive(Debug, Clone)]
pub struct ProxyIdentity {
    pub tenant_id: String,
    pub agent_id: String,
    pub agent_version: String,
    pub session_id: String,
    pub principal_id: String,
}

impl ProxyIdentity {
    pub fn validate(&self) -> Result<(), GatewayError> {
        for (label, value) in [
            ("tenant_id", &self.tenant_id),
            ("agent_id", &self.agent_id),
            ("agent_version", &self.agent_version),
            ("session_id", &self.session_id),
            ("principal_id", &self.principal_id),
        ] {
            if value.is_empty()
                || value.len() > 128
                || value.bytes().any(|byte| byte < 0x21 || byte == 0x7f)
            {
                return Err(GatewayError::Validation(format!(
                    "{label} must be 1..=128 printable non-whitespace ASCII characters"
                )));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpToolMap {
    pub schema_version: String,
    pub tools: BTreeMap<String, McpToolAction>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpToolAction {
    pub operation: String,
    pub risk: Risk,
    pub destination: String,
    pub data_classification: String,
    #[serde(default)]
    pub resource_argument: Option<String>,
    #[serde(default)]
    pub fixed_resource: Option<String>,
    #[serde(default)]
    pub destination_argument: Option<String>,
}

impl McpToolMap {
    pub fn validate(&self) -> Result<(), GatewayError> {
        if self.schema_version != MCP_MAP_SCHEMA {
            return Err(GatewayError::Validation(format!(
                "tool map schema_version must be {MCP_MAP_SCHEMA}"
            )));
        }
        if self.tools.is_empty() || self.tools.len() > MAX_MCP_TOOLS {
            return Err(GatewayError::Validation(format!(
                "tool map must contain 1..={MAX_MCP_TOOLS} tools"
            )));
        }
        for (name, action) in &self.tools {
            require_map_text("tool name", name, 128)?;
            require_map_text("operation", &action.operation, 128)?;
            require_map_text("destination", &action.destination, 2048)?;
            require_map_text("data_classification", &action.data_classification, 128)?;
            if action.resource_argument.is_some() == action.fixed_resource.is_some() {
                return Err(GatewayError::Validation(format!(
                    "tool {name} must set exactly one of resource_argument or fixed_resource"
                )));
            }
            for (label, value) in [
                ("resource_argument", &action.resource_argument),
                ("fixed_resource", &action.fixed_resource),
                ("destination_argument", &action.destination_argument),
            ] {
                if let Some(text) = value {
                    require_map_text(label, text, 128)?;
                }
            }
        }
        Ok(())
    }

    pub fn build_request(
        &self,
        identity: &ProxyIdentity,
        tool_name: &str,
        arguments: &Map<String, Value>,
    ) -> Result<ActionRequest, MappingError> {
        let action = self
            .tools
            .get(tool_name)
            .ok_or(MappingError::UnmappedTool)?;
        let resource = match (&action.resource_argument, &action.fixed_resource) {
            (Some(argument), None) => argument_string(arguments, argument)?,
            (None, Some(fixed)) => fixed.clone(),
            _ => return Err(MappingError::InvalidMap),
        };
        let destination = match &action.destination_argument {
            Some(argument) => argument_string(arguments, argument)?,
            None => action.destination.clone(),
        };
        Ok(ActionRequest {
            schema_version: crate::REQUEST_SCHEMA.to_string(),
            tenant_id: identity.tenant_id.clone(),
            agent_id: identity.agent_id.clone(),
            agent_version: identity.agent_version.clone(),
            session_id: identity.session_id.clone(),
            principal_id: identity.principal_id.clone(),
            tool_id: tool_name.to_string(),
            operation: action.operation.clone(),
            resource,
            destination,
            data_classification: action.data_classification.clone(),
            risk: action.risk,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MappingError {
    UnmappedTool,
    MissingArgument(String),
    InvalidMap,
}

impl MappingError {
    pub fn reason_code(&self) -> &'static str {
        match self {
            MappingError::UnmappedTool => "unmapped_tool",
            MappingError::MissingArgument(_) => "invalid_tool_arguments",
            MappingError::InvalidMap => "invalid_tool_map",
        }
    }
}

fn argument_string(arguments: &Map<String, Value>, name: &str) -> Result<String, MappingError> {
    match arguments.get(name).and_then(Value::as_str) {
        Some(value) if !value.is_empty() && value.len() <= 2048 && !value.contains('\0') => {
            Ok(value.to_string())
        }
        _ => Err(MappingError::MissingArgument(name.to_string())),
    }
}

fn require_map_text(label: &str, value: &str, maximum: usize) -> Result<(), GatewayError> {
    if value.is_empty() || value.len() > maximum || value.contains('\0') {
        return Err(GatewayError::Validation(format!(
            "{label} must be 1..={maximum} bytes without NUL"
        )));
    }
    Ok(())
}

fn safe_tool_id(value: &str) -> String {
    let safe: String = value
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '.' | ':') {
                character
            } else {
                '_'
            }
        })
        .take(128)
        .collect();
    if safe.is_empty() {
        "unknown".to_string()
    } else {
        safe
    }
}

pub fn denied_request(identity: &ProxyIdentity, tool_name: &str, reason: &str) -> ActionRequest {
    ActionRequest {
        schema_version: crate::REQUEST_SCHEMA.to_string(),
        tenant_id: sanitize_identity(&identity.tenant_id),
        agent_id: sanitize_identity(&identity.agent_id),
        agent_version: sanitize_identity(&identity.agent_version),
        session_id: sanitize_identity(&identity.session_id),
        principal_id: sanitize_identity(&identity.principal_id),
        tool_id: safe_tool_id(tool_name),
        operation: "invalid_tool_call".to_string(),
        resource: format!("unmapped:{reason}"),
        destination: "unmapped".to_string(),
        data_classification: "unknown".to_string(),
        risk: Risk::Critical,
    }
}

fn sanitize_identity(value: &str) -> String {
    let safe: String = value
        .chars()
        .filter(|character| character.is_ascii_graphic())
        .take(128)
        .collect();
    if safe.is_empty() {
        "invalid".to_string()
    } else {
        safe
    }
}

pub fn denied_decision(
    request: &ActionRequest,
    policy: &Policy,
    policy_sha256: &str,
    reason_code: &str,
) -> Result<Decision, GatewayError> {
    Ok(Decision {
        schema_version: DECISION_SCHEMA.to_string(),
        action_id: action_id(request)?,
        policy_id: policy.policy_id.clone(),
        policy_sha256: policy_sha256.to_string(),
        decision: Effect::Deny,
        reason_code: reason_code.to_string(),
        matched_rule_id: None,
        approval_id: None,
    })
}

#[derive(Debug, Deserialize)]
struct RpcRequest {
    id: Option<Value>,
    #[serde(default)]
    params: Option<Value>,
}

enum Action {
    Forward(Vec<u8>),
    Reply(Vec<u8>),
}

pub fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    maximum: usize,
) -> io::Result<Option<Vec<u8>>> {
    let mut output = Vec::new();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return if output.is_empty() {
                Ok(None)
            } else {
                Ok(Some(output))
            };
        }
        if let Some(position) = available.iter().position(|byte| *byte == b'\n') {
            if output.len() + position + 1 > maximum {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "MCP message exceeds the configured line limit",
                ));
            }
            output.extend_from_slice(&available[..=position]);
            reader.consume(position + 1);
            return Ok(Some(output));
        }
        let length = available.len();
        if output.len() + length > maximum {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "MCP message exceeds the configured line limit",
            ));
        }
        output.extend_from_slice(available);
        reader.consume(length);
    }
}

fn rpc_error(id: Value, code: i64, message: &str, data: Value) -> Vec<u8> {
    let payload = json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
            "data": data,
        }
    });
    let mut bytes = serde_json::to_vec(&payload).unwrap_or_else(|_| {
        br#"{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"gateway serialization failure"}}"#
            .to_vec()
    });
    bytes.push(b'\n');
    bytes
}

fn handle_client_line(
    line: &[u8],
    policy: &Policy,
    tool_map: &McpToolMap,
    identity: &ProxyIdentity,
    policy_sha256: &str,
    audit_path: &Path,
) -> Result<Action, GatewayError> {
    let value: Value = match serde_json::from_slice(line) {
        Ok(value) => value,
        Err(_) => {
            return Ok(Action::Reply(rpc_error(
                Value::Null,
                -32700,
                "Invalid JSON-RPC message",
                json!({"reason_code": "invalid_json"}),
            )))
        }
    };
    let Some(method) = value.get("method").and_then(Value::as_str) else {
        return Ok(Action::Forward(line.to_vec()));
    };
    if method != "tools/call" {
        return Ok(Action::Forward(line.to_vec()));
    }

    let rpc: RpcRequest = match serde_json::from_value(value) {
        Ok(rpc) => rpc,
        Err(_) => {
            return Ok(Action::Reply(rpc_error(
                Value::Null,
                -32600,
                "Invalid MCP tools/call request",
                json!({"reason_code": "invalid_request"}),
            )))
        }
    };
    let id = rpc.id.unwrap_or(Value::Null);
    let params = rpc.params.unwrap_or(Value::Null);
    let tool_name = params
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let arguments = params
        .get("arguments")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();

    match tool_map.build_request(identity, tool_name, &arguments) {
        Ok(request) => {
            let decision = evaluate(policy, &request, policy_sha256)?;
            let audit = append_audit(audit_path, &request, &decision)?;
            match decision.decision {
                Effect::Allow => Ok(Action::Forward(line.to_vec())),
                Effect::Deny => Ok(Action::Reply(rpc_error(
                    id,
                    -32002,
                    "HighWall policy denied the tool call",
                    json!({
                        "reason_code": decision.reason_code,
                        "action_id": decision.action_id,
                        "matched_rule_id": decision.matched_rule_id,
                        "audit_sequence": audit.sequence,
                    }),
                ))),
                Effect::RequireApproval => Ok(Action::Reply(rpc_error(
                    id,
                    -32003,
                    "HighWall policy requires approval before this tool call",
                    json!({
                        "reason_code": decision.reason_code,
                        "action_id": decision.action_id,
                        "approval_id": decision.approval_id,
                        "matched_rule_id": decision.matched_rule_id,
                        "audit_sequence": audit.sequence,
                    }),
                ))),
            }
        }
        Err(mapping_error) => {
            let request = denied_request(identity, tool_name, mapping_error.reason_code());
            let decision =
                denied_decision(&request, policy, policy_sha256, mapping_error.reason_code())?;
            let audit = append_audit(audit_path, &request, &decision)?;
            Ok(Action::Reply(rpc_error(
                id,
                -32602,
                "MCP tool call does not match the trusted action map",
                json!({
                    "reason_code": mapping_error.reason_code(),
                    "action_id": decision.action_id,
                    "audit_sequence": audit.sequence,
                }),
            )))
        }
    }
}

pub struct ProxyContext<'a> {
    pub policy: &'a Policy,
    pub tool_map: &'a McpToolMap,
    pub identity: &'a ProxyIdentity,
    pub policy_sha256: &'a str,
    pub audit_path: &'a Path,
}

pub fn run_stdio_proxy<R, S, T>(
    mut client_input: R,
    mut server_input: S,
    server_output: T,
    client_output: Arc<Mutex<Box<dyn Write + Send>>>,
    context: ProxyContext<'_>,
) -> Result<(), GatewayError>
where
    R: BufRead,
    S: Write,
    T: BufRead + Send + 'static,
{
    context.tool_map.validate()?;
    let writer = Arc::clone(&client_output);
    let reader = thread::spawn(move || -> io::Result<()> {
        let mut server_output = server_output;
        while let Some(line) = read_bounded_line(&mut server_output, MAX_MCP_LINE_BYTES)? {
            let mut output = writer
                .lock()
                .map_err(|_| io::Error::other("client output lock poisoned"))?;
            output.write_all(&line)?;
            output.flush()?;
        }
        Ok(())
    });

    loop {
        let line = match read_bounded_line(&mut client_input, MAX_MCP_LINE_BYTES) {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(error) => {
                drop(server_input);
                let _ = reader.join();
                return Err(GatewayError::Io(error));
            }
        };
        let action = handle_client_line(
            &line,
            context.policy,
            context.tool_map,
            context.identity,
            context.policy_sha256,
            context.audit_path,
        )?;
        match action {
            Action::Forward(line) => {
                server_input.write_all(&line)?;
                server_input.flush()?;
            }
            Action::Reply(line) => {
                let mut output = client_output.lock().map_err(|_| {
                    GatewayError::Validation("client output lock poisoned".to_string())
                })?;
                output.write_all(&line)?;
                output.flush()?;
            }
        }
    }
    drop(server_input);
    match reader.join() {
        Ok(result) => result.map_err(GatewayError::Io),
        Err(_) => Err(GatewayError::Validation(
            "MCP server reader thread panicked".to_string(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity() -> ProxyIdentity {
        ProxyIdentity {
            tenant_id: "tenant-demo".to_string(),
            agent_id: "research-agent".to_string(),
            agent_version: "1.0.0".to_string(),
            session_id: "session-1".to_string(),
            principal_id: "user:alice".to_string(),
        }
    }

    fn map() -> McpToolMap {
        McpToolMap {
            schema_version: MCP_MAP_SCHEMA.to_string(),
            tools: BTreeMap::from([(
                "docs_read".to_string(),
                McpToolAction {
                    operation: "read".to_string(),
                    risk: Risk::Low,
                    destination: "local".to_string(),
                    data_classification: "internal".to_string(),
                    resource_argument: Some("path".to_string()),
                    fixed_resource: None,
                    destination_argument: None,
                },
            )]),
        }
    }

    #[test]
    fn maps_trusted_tool_metadata_and_untrusted_arguments() {
        let arguments = Map::from_iter([(
            "path".to_string(),
            Value::String("/srv/docs/report.txt".to_string()),
        )]);
        let request = map()
            .build_request(&identity(), "docs_read", &arguments)
            .unwrap();
        assert_eq!(request.tool_id, "docs_read");
        assert_eq!(request.resource, "/srv/docs/report.txt");
        assert_eq!(request.operation, "read");
        assert_eq!(request.risk, Risk::Low);
    }

    #[test]
    fn unmapped_tool_and_missing_argument_are_rejected() {
        assert_eq!(
            map()
                .build_request(&identity(), "shell", &Map::new())
                .unwrap_err(),
            MappingError::UnmappedTool
        );
        assert_eq!(
            map()
                .build_request(&identity(), "docs_read", &Map::new())
                .unwrap_err(),
            MappingError::MissingArgument("path".to_string())
        );
    }

    #[test]
    fn bounded_line_reader_rejects_oversized_input() {
        let input = vec![b'a'; 33];
        let mut reader = io::BufReader::new(input.as_slice());
        let error = read_bounded_line(&mut reader, 32).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
}
