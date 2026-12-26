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

use crate::bridge::{CancellationToken, HostContext, RegisteredProgram};
use crate::error::{CloakError, Result};
use crate::policy::{isolate_process_group, kill_child_process_group};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MCP_CLIENT_PROTOCOL: &str = "2024-11-05";
const DEFAULT_MCP_INIT_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_MCP_CALL_TIMEOUT: Duration = Duration::from_secs(60);
const CANCEL_POLL_INTERVAL: Duration = Duration::from_millis(50);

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

/// Requests awaiting a reply, or `None` once the server has closed its stdout.
type PendingMap = Option<HashMap<u64, SyncSender<Result<Value>>>>;

/// One line for the server. `id` is set for requests, which are skipped once nobody waits.
struct Outgoing {
    id: Option<u64>,
    message: Value,
}

struct McpTransport {
    child: Mutex<Child>,
    /// Queue of the writer thread, so that a server that stops reading blocks nobody else.
    outgoing: Sender<Outgoing>,
    pending: Arc<Mutex<PendingMap>>,
    next_id: AtomicU64,
    _reader_thread: std::thread::JoinHandle<()>,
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
        isolate_process_group(&mut cmd);
        let mut child = cmd.spawn().map_err(|e| {
            CloakError::Vm(format!(
                "failed to spawn external MCP server {:?}: {e}",
                cfg.command
            ))
        })?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| CloakError::Protocol("MCP server missing stdin pipe".into()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| CloakError::Protocol("MCP server missing stdout pipe".into()))?;

        let pending: Arc<Mutex<PendingMap>> = Arc::new(Mutex::new(Some(HashMap::new())));

        let (outgoing, queue) = mpsc::channel::<Outgoing>();
        let writer_pending = Arc::clone(&pending);
        std::thread::Builder::new()
            .name("cloaksh-mcp-writer".into())
            .spawn(move || {
                for Outgoing { id, message } in queue {
                    let waiting = |id| {
                        let pending = writer_pending.lock().unwrap();
                        pending.as_ref().is_some_and(|map| map.contains_key(&id))
                    };
                    if id.is_some_and(|id| !waiting(id)) {
                        continue;
                    }
                    let res = stdin
                        .write_all(format!("{message}\n").as_bytes())
                        .and_then(|()| stdin.flush());
                    if let (Err(e), Some(id)) = (res, id)
                        && let Some(map) = writer_pending.lock().unwrap().as_mut()
                        && let Some(tx) = map.remove(&id)
                    {
                        let _ = tx.send(Err(CloakError::Io(e)));
                    }
                }
            })
            .map_err(|e| CloakError::Vm(format!("failed to spawn MCP writer thread: {e}")))?;

        let reader_outgoing = outgoing.clone();
        let reader_pending = Arc::clone(&pending);
        let reader_thread = std::thread::Builder::new()
            .name("cloaksh-mcp-reader".into())
            .spawn(move || {
                let mut reader = BufReader::new(stdout);
                let mut line = Vec::new();
                loop {
                    line.clear();
                    let n = reader.read_until(b'\n', &mut line).unwrap_or_default();
                    if n == 0 {
                        // Dropping the senders wakes every waiting request.
                        reader_pending.lock().unwrap().take();
                        break;
                    }
                    let trimmed = line.trim_ascii();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let msg: Value = match serde_json::from_slice(trimmed) {
                        Ok(v) => v,
                        Err(_) => continue, // Ignore non-JSON log lines if any.
                    };

                    // Server-initiated request (has both `id` and `method`): reply -32601 so
                    // the server does not deadlock waiting on an unimplemented client method.
                    if msg.get("method").is_some() {
                        if let Some(req_id) = msg.get("id") {
                            let err_reply = json!({
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "error": {
                                    "code": -32601,
                                    "message": "method not supported by cloaksh-mcp-bridge",
                                }
                            });
                            let _ = reader_outgoing.send(Outgoing {
                                id: None,
                                message: err_reply,
                            });
                        }
                        continue;
                    }

                    if let Some(id) = msg.get("id").and_then(Value::as_u64) {
                        let tx = reader_pending
                            .lock()
                            .unwrap()
                            .as_mut()
                            .and_then(|map| map.remove(&id));
                        if let Some(tx) = tx {
                            let res = if let Some(err) = msg.get("error") {
                                Err(CloakError::Protocol(format!("MCP error: {err}")))
                            } else {
                                Ok(msg.get("result").cloned().unwrap_or(Value::Null))
                            };
                            let _ = tx.send(res);
                        }
                    }
                }
            })
            .map_err(|e| CloakError::Vm(format!("failed to spawn MCP reader thread: {e}")))?;

        Ok(Self {
            child: Mutex::new(child),
            outgoing,
            pending,
            next_id: AtomicU64::new(1),
            _reader_thread: reader_thread,
        })
    }

    fn request(
        &self,
        method: &str,
        params: Value,
        cancel: Option<&CancellationToken>,
        timeout: Duration,
    ) -> Result<Value> {
        let start = Instant::now();
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::sync_channel(1);
        match self.pending.lock().unwrap().as_mut() {
            Some(map) => map.insert(id, tx),
            None => return Err(server_closed(method)),
        };

        let payload = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        // The writer thread ends only when every sender is gone, so this cannot fail.
        let _ = self.outgoing.send(Outgoing {
            id: Some(id),
            message: payload,
        });

        loop {
            match rx.recv_timeout(CANCEL_POLL_INTERVAL) {
                Ok(res) => return res,
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(server_closed(method));
                }
                Err(RecvTimeoutError::Timeout) => {
                    if cancel.is_some_and(CancellationToken::is_cancelled) {
                        self.forget(id);
                        self.notify(
                            "notifications/cancelled",
                            json!({ "requestId": id, "reason": "cancelled" }),
                        );
                        return Err(CloakError::Protocol(format!("MCP {method} cancelled")));
                    }
                    if start.elapsed() >= timeout {
                        self.forget(id);
                        self.notify(
                            "notifications/cancelled",
                            json!({ "requestId": id, "reason": "timeout" }),
                        );
                        return Err(CloakError::Protocol(format!(
                            "MCP {method} timed out after {} ms",
                            timeout.as_millis()
                        )));
                    }
                }
            }
        }
    }

    fn forget(&self, id: u64) {
        if let Some(map) = self.pending.lock().unwrap().as_mut() {
            map.remove(&id);
        }
    }

    fn notify(&self, method: &str, params: Value) {
        let message = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        });
        let _ = self.outgoing.send(Outgoing { id: None, message });
    }
}

fn server_closed(method: &str) -> CloakError {
    CloakError::Protocol(format!(
        "external MCP server closed stdout before replying to {method}"
    ))
}

impl Drop for McpTransport {
    fn drop(&mut self) {
        if let Ok(mut child) = self.child.lock() {
            kill_child_process_group(&mut child);
            let _ = child.wait();
        }
    }
}

#[derive(Clone)]
struct ToolSchemaMeta {
    default_input_key: Option<String>,
    property_types: BTreeMap<String, String>,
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
    transport: Arc<McpTransport>,
    tools: Vec<(BridgedMcpTool, ToolSchemaMeta)>,
}

impl McpBridgeClient {
    /// Launch the MCP server, perform `initialize` + `tools/list`, and prepare guest programs.
    ///
    /// Fails if two permitted tools map to the same guest command name.
    pub fn connect(cfg: &McpBridgeConfig) -> Result<Self> {
        let transport = Arc::new(McpTransport::spawn(cfg)?);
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
            None,
            DEFAULT_MCP_INIT_TIMEOUT,
        )?;
        transport.notify("notifications/initialized", json!({}));

        let mut raw_tools = Vec::new();
        let mut cursor: Option<String> = None;
        let mut seen_cursors = HashSet::new();
        loop {
            let params = match &cursor {
                Some(c) => json!({ "cursor": c }),
                None => json!({}),
            };
            let list_res =
                transport.request("tools/list", params, None, DEFAULT_MCP_INIT_TIMEOUT)?;
            if let Some(arr) = list_res.get("tools").and_then(Value::as_array) {
                raw_tools.extend(arr.iter().cloned());
            }
            match list_res.get("nextCursor").and_then(Value::as_str) {
                Some(next) if !next.is_empty() && seen_cursors.insert(next.to_string()) => {
                    cursor = Some(next.to_string());
                }
                _ => break,
            }
        }

        let allow_set: HashSet<&str> = cfg.allow_tools.iter().map(String::as_str).collect();
        let deny_set: HashSet<&str> = cfg.deny_tools.iter().map(String::as_str).collect();

        let mut tools: Vec<(BridgedMcpTool, ToolSchemaMeta)> = Vec::new();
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
            if let Some((other, _)) = tools.iter().find(|(t, _)| t.command_name == command_name) {
                if other.tool_name == tool_name {
                    continue;
                }
                return Err(CloakError::InvalidProgram(format!(
                    "MCP tools {:?} and {tool_name:?} both map to guest command {command_name:?}; \
                     deny one of them",
                    other.tool_name
                )));
            }
            let description = item
                .get("description")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            let schema_meta = extract_tool_schema_meta(&item);
            tools.push((
                BridgedMcpTool {
                    tool_name: tool_name.to_string(),
                    command_name,
                    description,
                },
                schema_meta,
            ));
        }

        Ok(Self { transport, tools })
    }

    /// List discovered and policy-permitted MCP tools.
    pub fn tools(&self) -> Vec<BridgedMcpTool> {
        self.tools.iter().map(|(t, _)| t.clone()).collect()
    }

    /// Convert all discovered tools into [`RegisteredProgram`] entries ready for `CloakShell`.
    pub fn build_programs(&self) -> Result<Vec<RegisteredProgram>> {
        let mut out = Vec::with_capacity(self.tools.len());
        for (meta, schema_meta) in &self.tools {
            let transport = Arc::clone(&self.transport);
            let tool_name = meta.tool_name.clone();
            let schema = schema_meta.clone();
            let mut prog = RegisteredProgram::new(&meta.command_name, move |ctx| {
                invoke_mcp_tool(ctx, &transport, &tool_name, &schema)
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

fn extract_tool_schema_meta(tool_schema: &Value) -> ToolSchemaMeta {
    let mut property_types = BTreeMap::new();
    let mut property_count = 0;
    if let Some(props) = tool_schema
        .get("inputSchema")
        .and_then(|s| s.get("properties"))
        .and_then(Value::as_object)
    {
        property_count = props.len();
        for (k, v) in props {
            if let Some(t) = v.get("type").and_then(Value::as_str) {
                property_types.insert(k.clone(), t.to_string());
            }
        }
    }
    let default_input_key = property_types
        .iter()
        .find(|(_, t)| property_count == 1 && *t == "string")
        .map(|(k, _)| k.clone());
    ToolSchemaMeta {
        default_input_key,
        property_types,
    }
}

fn parse_cli_args_with_schema(
    args: &[String],
    schema: &ToolSchemaMeta,
) -> std::result::Result<Value, String> {
    if args.len() == 2 && args[0] == "--json" {
        return serde_json::from_str(&args[1])
            .map(Value::Object)
            .map_err(|e| format!("invalid --json argument: {e}"));
    }

    let mut obj = Map::new();
    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        if let Some(rest) = arg.strip_prefix("--") {
            if let Some((k, v)) = rest.split_once('=') {
                let st = schema.property_types.get(k).map(String::as_str);
                obj.insert(k.to_string(), parse_arg_for_schema(v, st));
            } else if i + 1 < args.len()
                && !args[i + 1].starts_with("--")
                && (schema.property_types.get(rest).map(String::as_str) != Some("boolean")
                    || matches!(args[i + 1].as_str(), "true" | "false"))
            {
                let st = schema.property_types.get(rest).map(String::as_str);
                obj.insert(rest.to_string(), parse_arg_for_schema(&args[i + 1], st));
                i += 1;
            } else {
                obj.insert(rest.to_string(), Value::Bool(true));
            }
        } else if let Some((k, v)) = arg.split_once('=')
            && (schema.default_input_key.is_none() || schema.property_types.contains_key(k))
        {
            let st = schema.property_types.get(k).map(String::as_str);
            obj.insert(k.to_string(), parse_arg_for_schema(v, st));
        } else if let Some(key) = schema.default_input_key.as_deref() {
            if obj.contains_key(key) {
                return Err(format!(
                    "unexpected extra argument {arg:?}; quote text with spaces"
                ));
            }
            obj.insert(key.to_string(), Value::String(arg.clone()));
        } else {
            return Err(format!(
                "unrecognized argument {arg:?} (use --key value, key=value, or --json '{{...}}')"
            ));
        }
        i += 1;
    }
    Ok(Value::Object(obj))
}

fn parse_mcp_arguments(
    ctx: &mut HostContext<'_>,
    schema: &ToolSchemaMeta,
) -> std::result::Result<Value, String> {
    if !ctx.args.is_empty() {
        return parse_cli_args_with_schema(ctx.args, schema);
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
    if let Some(key) = schema.default_input_key.as_deref() {
        let mut map = Map::new();
        map.insert(key.to_string(), Value::String(trimmed.to_string()));
        return Ok(Value::Object(map));
    }
    Ok(json!({ "input": trimmed }))
}

fn parse_arg_for_schema(raw: &str, schema_type: Option<&str>) -> Value {
    match schema_type {
        Some("string") => Value::String(raw.to_string()),
        Some("boolean") => match raw {
            "true" => Value::Bool(true),
            "false" => Value::Bool(false),
            _ => Value::String(raw.to_string()),
        },
        Some("integer") => raw
            .parse::<i64>()
            .map(|n| Value::Number(n.into()))
            .unwrap_or_else(|_| Value::String(raw.to_string())),
        Some("number") => {
            if let Ok(n) = raw.parse::<i64>() {
                Value::Number(n.into())
            } else if let Ok(f) = raw.parse::<f64>()
                && let Some(num) = serde_json::Number::from_f64(f)
            {
                Value::Number(num)
            } else {
                Value::String(raw.to_string())
            }
        }
        Some("object" | "array") => {
            serde_json::from_str(raw).unwrap_or_else(|_| Value::String(raw.to_string()))
        }
        _ => parse_scalar_or_json(raw),
    }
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
    transport: &Arc<McpTransport>,
    tool_name: &str,
    schema: &ToolSchemaMeta,
) -> i32 {
    let arguments = match parse_mcp_arguments(ctx, schema) {
        Ok(v) => v,
        Err(msg) => {
            let _ = writeln!(ctx.stderr, "cloaksh mcp `{tool_name}`: {msg}");
            return 2;
        }
    };

    let result = transport.request(
        "tools/call",
        json!({
            "name": tool_name,
            "arguments": arguments,
        }),
        Some(&ctx.cancel),
        DEFAULT_MCP_CALL_TIMEOUT,
    );

    let val = match result {
        Ok(v) => v,
        Err(e) => {
            let _ = writeln!(ctx.stderr, "cloaksh mcp `{tool_name}`: {e}");
            return if ctx.is_cancelled() {
                ctx.cancel.exit_code()
            } else {
                1
            };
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
    fn string_typed_arg_is_not_coerced_to_number() {
        let schema = extract_tool_schema_meta(&json!({
            "name": "ticket",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "string" },
                    "count": { "type": "integer" },
                    "flag": { "type": "string" }
                }
            }
        }));
        let args = vec![
            "--id".to_string(),
            "007".to_string(),
            "--count".to_string(),
            "42".to_string(),
            "--flag=true".to_string(),
        ];
        let parsed = parse_cli_args_with_schema(&args, &schema).unwrap();
        assert_eq!(parsed, json!({ "id": "007", "count": 42, "flag": "true" }));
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

    fn parse(args: &[&str], properties: Value) -> std::result::Result<Value, String> {
        let schema = extract_tool_schema_meta(&json!({
            "inputSchema": { "type": "object", "properties": properties }
        }));
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        parse_cli_args_with_schema(&args, &schema)
    }

    #[test]
    fn single_text_argument_is_never_split_or_dropped() {
        let text = || json!({ "text": { "type": "string" } });
        assert_eq!(parse(&["a=b"], text()), Ok(json!({ "text": "a=b" })));
        assert_eq!(parse(&["text=b"], text()), Ok(json!({ "text": "b" })));
        assert!(parse(&["hello", "world"], text()).is_err());
        assert!(parse(&["x"], json!({ "a": { "type": "string" }, "b": {} })).is_err());
    }

    #[test]
    fn boolean_options_consume_only_boolean_values() {
        let props = || json!({ "all": { "type": "boolean" }, "id": { "type": "integer" } });
        assert_eq!(
            parse(&["--all", "id=3"], props()),
            Ok(json!({ "all": true, "id": 3 }))
        );
        assert_eq!(
            parse(&["--all", "false"], props()),
            Ok(json!({ "all": false }))
        );
        assert!(parse(&["--json", "[1]"], props()).is_err());
    }

    /// Shell MCP server that answers `initialize` and `tools/list`, then runs `tail`.
    #[cfg(unix)]
    fn connect_fake(tools: Value, tail: &str) -> Result<McpBridgeClient> {
        let script = format!(
            r#"read -r _; printf '\377\n'; echo '{{"id":1,"result":{{}}}}'; read -r _; read -r _
echo '{}'; {tail}"#,
            json!({ "id": 2, "result": { "tools": tools } })
        );
        McpBridgeClient::connect(&McpBridgeConfig::new("sh", ["-c", &script]))
    }

    #[cfg(unix)]
    #[test]
    fn colliding_tool_names_are_rejected() {
        let named = |names: &[&str]| {
            json!(
                names
                    .iter()
                    .map(|n| json!({ "name": n }))
                    .collect::<Vec<_>>()
            )
        };
        let client = connect_fake(named(&["a", "b", "a"]), "cat").unwrap();
        assert_eq!(client.tools().len(), 2);
        assert!(matches!(
            connect_fake(named(&["a/b", "a-b"]), "cat"),
            Err(CloakError::InvalidProgram(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn calls_to_an_exited_server_fail_promptly() {
        let client = connect_fake(json!([]), "exit 0").unwrap();
        let start = Instant::now();
        for _ in 0..2 {
            let res = client
                .transport
                .request("ping", json!({}), None, DEFAULT_MCP_CALL_TIMEOUT);
            assert!(res.is_err());
        }
        assert!(start.elapsed() < Duration::from_secs(10));
    }

    #[cfg(unix)]
    #[test]
    fn requests_to_a_server_that_stops_reading_can_time_out_and_be_cancelled() {
        let client = connect_fake(json!([]), "exec sleep 20").unwrap();
        let request = |cancel: Option<&CancellationToken>, timeout| {
            let params = json!({ "text": "x".repeat(1 << 20) });
            client.transport.request("ping", params, cancel, timeout)
        };
        let start = Instant::now();
        let err = request(None, Duration::from_millis(200)).unwrap_err();
        assert!(err.to_string().contains("timed out"), "{err}");

        let cancel = CancellationToken::new();
        cancel.trigger(15);
        let err = request(Some(&cancel), DEFAULT_MCP_CALL_TIMEOUT).unwrap_err();
        assert!(err.to_string().contains("cancelled"), "{err}");
        assert!(start.elapsed() < Duration::from_secs(10));
    }

    #[cfg(unix)]
    #[test]
    fn failed_writes_are_reported_without_waiting_for_the_timeout() {
        let client = connect_fake(json!([]), "exec sleep 20 <&-").unwrap();
        let start = Instant::now();
        // Larger than the pipe, so the write cannot finish before the server closes it.
        let params = json!({ "text": "x".repeat(1 << 20) });
        let res = client
            .transport
            .request("ping", params, None, DEFAULT_MCP_CALL_TIMEOUT);
        assert!(matches!(res, Err(CloakError::Io(_))), "{res:?}");
        assert!(start.elapsed() < Duration::from_secs(10));
    }
}
