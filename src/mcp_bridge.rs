//! External stdio MCP server auto-bridge.
//!
//! Spawns a third-party stdio JSON-RPC 2.0 MCP server on the host, discovers its tools via
//! `initialize` + `tools/list`, and converts each permitted tool into a [`RegisteredProgram`]
//! installed at `/usr/bin/<prefix><tool>` inside the guest Linux VM.
//!
//! Guest commands can compose external MCP tools directly in POSIX shell pipelines:
//!
//! ```sh
//! echo '{"query":"bug"}' | mcp-search | grep critical > /work/hits.txt
//! mcp-search --query bug --limit 5 | jq .
//! ```
//!
//! Credentials and MCP server processes stay strictly on the host side.

use crate::bridge::{HostContext, RegisteredProgram};
use crate::error::{CloakError, Result};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashSet};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex};

const MCP_CLIENT_PROTOCOL: &str = "2024-11-05";

/// Configuration for bridging an external stdio MCP server into guest `/usr/bin` commands.
#[derive(Clone)]
pub struct McpBridgeConfig {
    /// Host executable to launch (e.g. `"npx"`, `"uvx"`, `"python3"`, or a binary path).
    pub command: String,
    /// Arguments passed to the MCP server executable.
    pub args: Vec<String>,
    /// Host-only environment variables passed to the MCP server (never visible to guest).
    pub env: BTreeMap<String, String>,
    /// Prefix added to every guest command name (default: `"mcp-"`).
    pub prefix: String,
    /// Optional allowlist of MCP tool names. Empty means all non-denied tools are exposed.
    pub allow_tools: Vec<String>,
    /// Explicit denylist of MCP tool names (always takes precedence over `allow_tools`).
    pub deny_tools: Vec<String>,
}

impl std::fmt::Debug for McpBridgeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redacted_env: BTreeMap<&str, &str> = self
            .env
            .keys()
            .map(|k| (k.as_str(), "<redacted>"))
            .collect();
        f.debug_struct("McpBridgeConfig")
            .field("command", &self.command)
            .field("args", &self.args)
            .field("env", &redacted_env)
            .field("prefix", &self.prefix)
            .field("allow_tools", &self.allow_tools)
            .field("deny_tools", &self.deny_tools)
            .finish()
    }
}

impl McpBridgeConfig {
    pub fn new(
        command: impl Into<String>,
        args: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            command: command.into(),
            args: args.into_iter().map(Into::into).collect(),
            env: BTreeMap::new(),
            prefix: "mcp-".to_string(),
            allow_tools: Vec::new(),
            deny_tools: Vec::new(),
        }
    }

    pub fn with_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.insert(key.into(), value.into());
        self
    }

    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = prefix.into();
        self
    }

    pub fn allow_tool(mut self, name: impl Into<String>) -> Self {
        self.allow_tools.push(name.into());
        self
    }

    pub fn deny_tool(mut self, name: impl Into<String>) -> Self {
        self.deny_tools.push(name.into());
        self
    }
}

struct McpTransport {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl McpTransport {
    fn spawn(cfg: &McpBridgeConfig) -> Result<Self> {
        let mut cmd = Command::new(&cfg.command);
        cmd.args(&cfg.args);
        for (k, v) in &cfg.env {
            cmd.env(k, v);
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = cmd.spawn().map_err(|e| {
            CloakError::Vm(format!(
                "failed to spawn external MCP server {:?}: {e}",
                cfg.command
            ))
        })?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| CloakError::Protocol("MCP server missing stdin pipe".into()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| CloakError::Protocol("MCP server missing stdout pipe".into()))?;
        Ok(Self {
            child,
            stdin,
            stdout: BufReader::new(stdout),
            next_id: 1,
        })
    }

    fn request(&mut self, method: &str, params: Value) -> Result<Value> {
        let id = self.next_id;
        self.next_id += 1;
        let payload = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        writeln!(self.stdin, "{payload}")?;
        self.stdin.flush()?;

        let mut line = String::new();
        loop {
            line.clear();
            let n = self.stdout.read_line(&mut line)?;
            if n == 0 {
                return Err(CloakError::Protocol(format!(
                    "external MCP server closed stdout before replying to {method}"
                )));
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let msg: Value = match serde_json::from_str(trimmed) {
                Ok(v) => v,
                Err(_) => continue, // Ignore non-JSON log lines if any.
            };
            // Skip server notifications while waiting for our request id.
            if msg.get("id").and_then(Value::as_u64) != Some(id) {
                continue;
            }
            if let Some(err) = msg.get("error") {
                return Err(CloakError::Protocol(format!("MCP {method} error: {err}")));
            }
            return Ok(msg.get("result").cloned().unwrap_or(Value::Null));
        }
    }

    fn notify(&mut self, method: &str, params: Value) -> Result<()> {
        let payload = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        });
        writeln!(self.stdin, "{payload}")?;
        self.stdin.flush()?;
        Ok(())
    }
}

impl Drop for McpTransport {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Discovered tool metadata from an external MCP server.
#[derive(Debug, Clone)]
pub struct BridgedMcpTool {
    pub tool_name: String,
    pub command_name: String,
    pub description: Option<String>,
}

/// Handle owning a connected external stdio MCP server process and its bridged programs.
pub struct McpBridgeClient {
    transport: Arc<Mutex<McpTransport>>,
    tools: Vec<(BridgedMcpTool, Option<String>)>,
}

impl McpBridgeClient {
    /// Launch the MCP server, perform `initialize` + `tools/list`, and prepare guest programs.
    pub fn connect(cfg: &McpBridgeConfig) -> Result<Self> {
        let mut transport = McpTransport::spawn(cfg)?;
        let _ = transport.request(
            "initialize",
            json!({
                "protocolVersion": MCP_CLIENT_PROTOCOL,
                "capabilities": {},
                "clientInfo": {
                    "name": "cloaksh-mcp-bridge",
                    "version": env!("CARGO_PKG_VERSION"),
                }
            }),
        )?;
        let _ = transport.notify("notifications/initialized", json!({}));

        let list_res = transport.request("tools/list", json!({}))?;
        let raw_tools = list_res
            .get("tools")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        let allow_set: HashSet<&str> = cfg.allow_tools.iter().map(String::as_str).collect();
        let deny_set: HashSet<&str> = cfg.deny_tools.iter().map(String::as_str).collect();

        let mut tools = Vec::new();
        for item in raw_tools {
            let Some(tool_name) = item.get("name").and_then(Value::as_str) else {
                continue;
            };
            if deny_set.contains(tool_name) {
                continue;
            }
            if !allow_set.is_empty() && !allow_set.contains(tool_name) {
                continue;
            }
            let command_name = sanitize_command_name(&cfg.prefix, tool_name);
            let description = item
                .get("description")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            let default_input_key = single_string_property(&item);
            tools.push((
                BridgedMcpTool {
                    tool_name: tool_name.to_string(),
                    command_name,
                    description,
                },
                default_input_key,
            ));
        }

        Ok(Self {
            transport: Arc::new(Mutex::new(transport)),
            tools,
        })
    }

    /// List discovered and policy-permitted MCP tools.
    pub fn tools(&self) -> Vec<BridgedMcpTool> {
        self.tools.iter().map(|(t, _)| t.clone()).collect()
    }

    /// Convert all discovered tools into [`RegisteredProgram`] entries ready for `CloakShell`.
    pub fn build_programs(&self) -> Result<Vec<RegisteredProgram>> {
        let mut out = Vec::with_capacity(self.tools.len());
        for (meta, default_input_key) in &self.tools {
            let transport = Arc::clone(&self.transport);
            let tool_name = meta.tool_name.clone();
            let input_key = default_input_key.clone();
            let mut prog = RegisteredProgram::new(&meta.command_name, move |ctx| {
                invoke_mcp_tool(ctx, &transport, &tool_name, input_key.as_deref())
            })?;
            if let Some(desc) = &meta.description {
                prog = prog.with_description(format!("[MCP:{0}] {desc}", meta.tool_name));
            } else {
                prog = prog.with_description(format!("Bridged MCP tool `{}`", meta.tool_name));
            }
            out.push(prog);
        }
        Ok(out)
    }
}

fn sanitize_command_name(prefix: &str, tool_name: &str) -> String {
    let mut out = String::with_capacity(prefix.len() + tool_name.len());
    out.push_str(prefix);
    for ch in tool_name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
            out.push(ch);
        } else {
            out.push('-');
        }
    }
    out
}

fn single_string_property(tool_schema: &Value) -> Option<String> {
    let props = tool_schema
        .get("inputSchema")
        .and_then(|s| s.get("properties"))
        .and_then(Value::as_object)?;
    if props.len() == 1 {
        let (k, v) = props.iter().next()?;
        if v.get("type").and_then(Value::as_str) == Some("string") {
            return Some(k.clone());
        }
    }
    None
}

fn parse_mcp_arguments(
    ctx: &mut HostContext<'_>,
    default_input_key: Option<&str>,
) -> std::result::Result<Value, String> {
    let args = ctx.args;
    if args.len() == 2 && args[0] == "--json" {
        return serde_json::from_str(&args[1]).map_err(|e| format!("invalid --json argument: {e}"));
    }

    if !args.is_empty() {
        let mut obj = Map::new();
        let mut i = 0usize;
        while i < args.len() {
            let arg = &args[i];
            if let Some(rest) = arg.strip_prefix("--") {
                if let Some((k, v)) = rest.split_once('=') {
                    obj.insert(k.to_string(), parse_scalar_or_json(v));
                } else if i + 1 < args.len() && !args[i + 1].starts_with("--") {
                    obj.insert(rest.to_string(), parse_scalar_or_json(&args[i + 1]));
                    i += 1;
                } else {
                    obj.insert(rest.to_string(), Value::Bool(true));
                }
            } else if let Some((k, v)) = arg.split_once('=') {
                obj.insert(k.to_string(), parse_scalar_or_json(v));
            } else if let Some(key) = default_input_key {
                obj.insert(key.to_string(), Value::String(arg.clone()));
            } else {
                return Err(format!(
                    "unrecognized argument {arg:?} (use --key value, key=value, or --json '{{...}}')"
                ));
            }
            i += 1;
        }
        return Ok(Value::Object(obj));
    }

    // No CLI args: try reading JSON or plain text from stdin.
    let stdin_text = ctx
        .read_stdin_to_string()
        .map_err(|e| format!("failed reading stdin: {e}"))?;
    let trimmed = stdin_text.trim();
    if trimmed.is_empty() {
        return Ok(json!({}));
    }
    if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(trimmed) {
        return Ok(Value::Object(map));
    }
    if let Some(key) = default_input_key {
        let mut map = Map::new();
        map.insert(key.to_string(), Value::String(trimmed.to_string()));
        return Ok(Value::Object(map));
    }
    Ok(json!({ "input": trimmed }))
}

fn parse_scalar_or_json(raw: &str) -> Value {
    if raw == "true" {
        return Value::Bool(true);
    }
    if raw == "false" {
        return Value::Bool(false);
    }
    if raw == "null" {
        return Value::Null;
    }
    if let Ok(n) = raw.parse::<i64>() {
        return Value::Number(n.into());
    }
    if ((raw.starts_with('{') && raw.ends_with('}'))
        || (raw.starts_with('[') && raw.ends_with(']')))
        && let Ok(v) = serde_json::from_str::<Value>(raw)
    {
        return v;
    }
    Value::String(raw.to_string())
}

fn invoke_mcp_tool(
    ctx: &mut HostContext<'_>,
    transport: &Arc<Mutex<McpTransport>>,
    tool_name: &str,
    default_input_key: Option<&str>,
) -> i32 {
    let arguments = match parse_mcp_arguments(ctx, default_input_key) {
        Ok(v) => v,
        Err(msg) => {
            let _ = writeln!(ctx.stderr, "cloaksh mcp `{tool_name}`: {msg}");
            return 2;
        }
    };

    let result = {
        let mut guard = transport.lock().unwrap();
        guard.request(
            "tools/call",
            json!({
                "name": tool_name,
                "arguments": arguments,
            }),
        )
    };

    let val = match result {
        Ok(v) => v,
        Err(e) => {
            let _ = writeln!(ctx.stderr, "cloaksh mcp `{tool_name}`: {e}");
            return 1;
        }
    };

    let is_error = val.get("isError").and_then(Value::as_bool).unwrap_or(false);
    let mut wrote_any = false;
    if let Some(items) = val.get("content").and_then(Value::as_array) {
        for item in items {
            if let Some(text) = item.get("text").and_then(Value::as_str) {
                if is_error {
                    let _ = writeln!(ctx.stderr, "{text}");
                } else {
                    let _ = writeln!(ctx.stdout, "{text}");
                }
                wrote_any = true;
            }
        }
    }
    if !wrote_any {
        let serialized = serde_json::to_string_pretty(&val).unwrap_or_default();
        if is_error {
            let _ = writeln!(ctx.stderr, "{serialized}");
        } else {
            let _ = writeln!(ctx.stdout, "{serialized}");
        }
    }

    if is_error { 1 } else { 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_and_scalar_parsing() {
        assert_eq!(
            sanitize_command_name("mcp-", "github/list_prs"),
            "mcp-github-list_prs"
        );
        assert_eq!(parse_scalar_or_json("42"), json!(42));
        assert_eq!(parse_scalar_or_json("true"), json!(true));
        assert_eq!(parse_scalar_or_json("hello"), json!("hello"));
        assert_eq!(parse_scalar_or_json(r#"["a","b"]"#), json!(["a", "b"]));
    }

    #[test]
    fn mcp_bridge_config_debug_redacts_env() {
        let secret = "sk_mcp_super_secret_98765";
        let cfg = McpBridgeConfig::new("python3", ["server.py"]).with_env("API_KEY", secret);
        let debug_str = format!("{cfg:?}");
        assert!(
            !debug_str.contains(secret),
            "Debug output leaked env secret: {debug_str}"
        );
        assert!(debug_str.contains("API_KEY"));
        assert!(debug_str.contains("<redacted>"));
    }
}
