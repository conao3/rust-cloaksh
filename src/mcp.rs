//! Built-in Model Context Protocol (MCP) stdio server (JSON-RPC 2.0) for `cloaksh`.
//!
//! Exposes the hybrid Linux shell to AI agents (`Claude Code`, `Codex`, `Antigravity`,
//! `Cursor`, `OpenCode`) with:
//! - `cloak_exec`: execute shell pipelines composing guest commands + host-bridged tools
//! - `cloak_undo`: roll back `n` commands via snapshot history
//! - `cloak_snapshot`: create a named checkpoint
//! - `cloak_restore`: restore a named checkpoint
//! - `cloak_history`: inspect snapshot history
//! - `cloak_diff` / `cloak_commit` / `cloak_discard`: manage `:cow` workspace edits
//! - `cloak_programs`: list host-bridged commands available in `/usr/bin`

use crate::error::Result;
use crate::shell::{CloakConfig, CloakShell};
use serde_json::{Value, json};
use std::io::{self, BufRead, Write};

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

pub struct CloakMcpServer {
    config: CloakConfig,
    shell: Option<CloakShell>,
}

impl CloakMcpServer {
    pub fn new(config: CloakConfig) -> Self {
        Self {
            config,
            shell: None,
        }
    }

    /// Run the MCP server over `stdin`/`stdout`.
    pub fn run_stdio(&mut self) -> Result<()> {
        let stdin = io::stdin();
        let stdout = io::stdout();
        self.run_with_io(stdin.lock(), stdout.lock())
    }

    /// Run the MCP server over arbitrary buffered reader and writer (useful for tests).
    pub fn run_with_io<R: BufRead, W: Write>(&mut self, reader: R, writer: W) -> Result<()> {
        let result = self.serve(reader, writer);
        if let Some(mut sh) = self.shell.take() {
            sh.shutdown();
        }
        result
    }

    fn serve<R: BufRead, W: Write>(&mut self, mut reader: R, mut writer: W) -> Result<()> {
        let mut line = Vec::new();
        loop {
            line.clear();
            let n = reader.read_until(b'\n', &mut line)?;
            if n == 0 {
                break;
            }
            let trimmed = line.trim_ascii();
            if trimmed.is_empty() {
                continue;
            }
            let req: Value = match serde_json::from_slice(trimmed) {
                Ok(v) => v,
                Err(err) => {
                    let resp = json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": { "code": -32700, "message": format!("parse error: {err}") }
                    });
                    writeln!(writer, "{resp}")?;
                    writer.flush()?;
                    continue;
                }
            };
            if let Some(resp) = self.handle_request(&req) {
                writeln!(writer, "{resp}")?;
                writer.flush()?;
            }
        }
        Ok(())
    }

    fn ensure_shell(&mut self) -> Result<&mut CloakShell> {
        if self.shell.is_none() {
            let sh = CloakShell::boot(self.config.clone())?;
            self.shell = Some(sh);
        }
        Ok(self.shell.as_mut().unwrap())
    }

    fn handle_request(&mut self, req: &Value) -> Option<Value> {
        let Some(method) = req.get("method").and_then(Value::as_str) else {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": req.get("id").cloned().unwrap_or(Value::Null),
                "error": { "code": -32600, "message": "invalid request: expected an object with a method" }
            }));
        };
        // JSON-RPC notifications have no id and expect no reply.
        let id = req.get("id").cloned()?;

        let result = match method {
            "initialize" => Ok(json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": { "tools": {} },
                "serverInfo": {
                    "name": "cloaksh",
                    "version": env!("CARGO_PKG_VERSION")
                }
            })),
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({ "tools": tool_definitions() })),
            "tools/call" => {
                let params = req.get("params").cloned().unwrap_or(Value::Null);
                let name = params.get("name").and_then(Value::as_str).unwrap_or("");
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                match self.call_tool(name, &args) {
                    Ok(val) => Ok(json!({
                        "content": [{ "type": "text", "text": serde_json::to_string_pretty(&val).unwrap_or_default() }],
                        "isError": false
                    })),
                    Err(msg) => Ok(json!({
                        "content": [{ "type": "text", "text": msg }],
                        "isError": true
                    })),
                }
            }
            _ => Err((-32601, format!("method not found: {method}"))),
        };

        Some(match result {
            Ok(v) => json!({ "jsonrpc": "2.0", "id": id, "result": v }),
            Err((code, message)) => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": code, "message": message }
            }),
        })
    }

    fn call_tool(&mut self, name: &str, args: &Value) -> std::result::Result<Value, String> {
        let call = ToolCall::parse(name, args)?;
        let shell = self.ensure_shell().map_err(|e| e.to_string())?;
        match call {
            ToolCall::Exec(command) => {
                let out = shell.exec(command).map_err(|e| e.to_string())?;
                Ok(json!({
                    "stdout": out.stdout,
                    "stderr": out.stderr,
                    "exit_code": out.exit_code,
                    "signal": out.signal,
                    "pid": out.pid,
                    "duration_ms": out.duration_ms,
                    "snapshot_id": out.snapshot_id,
                    "snapshot_ms": out.snapshot_ms,
                }))
            }
            ToolCall::Undo(steps) => {
                let report = shell.undo_steps(steps).map_err(|e| e.to_string())?;
                serde_json::to_value(&report).map_err(|e| e.to_string())
            }
            ToolCall::Snapshot(label) => {
                let snap = shell.snapshot(label).map_err(|e| e.to_string())?;
                serde_json::to_value(snap.summary()).map_err(|e| e.to_string())
            }
            ToolCall::Restore(label) => {
                let snap = shell
                    .get_named_snapshot(label)
                    .cloned()
                    .ok_or_else(|| format!("unknown snapshot label {label:?}"))?;
                let report = shell.restore_snapshot(&snap).map_err(|e| e.to_string())?;
                serde_json::to_value(&report).map_err(|e| e.to_string())
            }
            ToolCall::History => serde_json::to_value(shell.history()).map_err(|e| e.to_string()),
            ToolCall::Diff(Some(path)) => {
                let diff = shell.workspace_diff(path).map_err(|e| e.to_string())?;
                serde_json::to_value(&diff).map_err(|e| e.to_string())
            }
            ToolCall::Diff(None) => {
                let diffs = shell.diff_all_workspaces().map_err(|e| e.to_string())?;
                serde_json::to_value(&diffs).map_err(|e| e.to_string())
            }
            ToolCall::Commit(path) => {
                let diff = shell.commit_workspace(path).map_err(|e| e.to_string())?;
                serde_json::to_value(&diff).map_err(|e| e.to_string())
            }
            ToolCall::Discard(path) => {
                shell.discard_workspace(path).map_err(|e| e.to_string())?;
                Ok(json!({ "discarded": path }))
            }
            ToolCall::Programs => {
                let progs: Vec<Value> = shell
                    .registered_programs()
                    .into_iter()
                    .map(|p| {
                        json!({
                            "name": p.name,
                            "guest_path": p.guest_path,
                            "description": p.description,
                        })
                    })
                    .collect();
                Ok(json!({ "programs": progs }))
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ToolCall<'a> {
    Exec(&'a str),
    Undo(usize),
    Snapshot(Option<&'a str>),
    Restore(&'a str),
    History,
    Diff(Option<&'a str>),
    Commit(&'a str),
    Discard(&'a str),
    Programs,
}

impl<'a> ToolCall<'a> {
    fn parse(name: &str, args: &'a Value) -> std::result::Result<Self, String> {
        let field = match name {
            "cloak_exec" => Some("command"),
            "cloak_undo" => Some("steps"),
            "cloak_snapshot" | "cloak_restore" => Some("label"),
            "cloak_diff" | "cloak_commit" | "cloak_discard" => Some("guest_path"),
            "cloak_history" | "cloak_programs" => None,
            _ => return Err("unknown tool; see tools/list".into()),
        };
        let args = args
            .as_object()
            .ok_or_else(|| "tool arguments must be an object".to_string())?;
        if args.keys().any(|key| Some(key.as_str()) != field) {
            return Err(match field {
                Some(field) => format!("unexpected argument; only '{field}' is accepted"),
                None => "this tool does not accept arguments".to_string(),
            });
        }
        let string_opt = |key| {
            args.get(key)
                .map(|value| {
                    value
                        .as_str()
                        .ok_or_else(|| format!("'{key}' must be a string"))
                })
                .transpose()
        };
        let string_req =
            |key| string_opt(key)?.ok_or_else(|| format!("missing required argument '{key}'"));
        Ok(match name {
            "cloak_exec" => Self::Exec(string_req("command")?),
            "cloak_undo" => {
                let steps = if let Some(value) = args.get("steps") {
                    value
                        .as_u64()
                        .and_then(|n| usize::try_from(n).ok())
                        .filter(|&n| n > 0)
                        .ok_or_else(|| "'steps' must be a positive integer in range".to_string())?
                } else {
                    1
                };
                Self::Undo(steps)
            }
            "cloak_snapshot" => Self::Snapshot(string_opt("label")?),
            "cloak_restore" => Self::Restore(string_req("label")?),
            "cloak_history" => Self::History,
            "cloak_diff" => Self::Diff(string_opt("guest_path")?),
            "cloak_commit" => Self::Commit(string_opt("guest_path")?.unwrap_or("/work")),
            "cloak_discard" => Self::Discard(string_opt("guest_path")?.unwrap_or("/work")),
            "cloak_programs" => Self::Programs,
            _ => unreachable!("tool name was checked above"),
        })
    }
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "cloak_exec",
            "description": "Execute a Linux shell command inside the sandboxed cloaksh VM. Host-bridged commands in /usr/bin execute on the host without exposing secrets to the guest, and compose with standard Linux pipes and redirects. Captures an automatic pre-command snapshot for cloak_undo.",
            "inputSchema": {
                "type": "object", "additionalProperties": false,
                "properties": {
                    "command": { "type": "string", "description": "Shell command passed to `sh -c`" }
                },
                "required": ["command"]
            }
        },
        {
            "name": "cloak_undo",
            "description": "Roll back the last N commands by restoring the snapshot captured prior to them.",
            "inputSchema": {
                "type": "object", "additionalProperties": false,
                "properties": {
                    "steps": { "type": "integer", "minimum": 1, "default": 1 }
                }
            }
        },
        {
            "name": "cloak_snapshot",
            "description": "Capture an explicit named snapshot of guest RAM and :cow workspaces.",
            "inputSchema": {
                "type": "object", "additionalProperties": false,
                "properties": {
                    "label": { "type": "string", "description": "Checkpoint name" }
                }
            }
        },
        {
            "name": "cloak_restore",
            "description": "Restore a previously captured named snapshot.",
            "inputSchema": {
                "type": "object", "additionalProperties": false,
                "properties": {
                    "label": { "type": "string" }
                },
                "required": ["label"]
            }
        },
        {
            "name": "cloak_history",
            "description": "List snapshots in the undo history stack.",
            "inputSchema": { "type": "object", "additionalProperties": false, "properties": {} }
        },
        {
            "name": "cloak_diff",
            "description": "Show pending created/modified/deleted files in :cow workspaces.",
            "inputSchema": {
                "type": "object", "additionalProperties": false,
                "properties": {
                    "guest_path": { "type": "string", "description": "Optional guest mount path (e.g. '/work')" }
                }
            }
        },
        {
            "name": "cloak_commit",
            "description": "Commit staged :cow edits back to the host directory.",
            "inputSchema": {
                "type": "object", "additionalProperties": false,
                "properties": {
                    "guest_path": { "type": "string", "default": "/work" }
                }
            }
        },
        {
            "name": "cloak_discard",
            "description": "Discard all staged :cow edits in a workspace mount.",
            "inputSchema": {
                "type": "object", "additionalProperties": false,
                "properties": {
                    "guest_path": { "type": "string", "default": "/work" }
                }
            }
        },
        {
            "name": "cloak_programs",
            "description": "List host-bridged commands available inside the guest.",
            "inputSchema": { "type": "object", "additionalProperties": false, "properties": {} }
        }
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_optional_arguments_keep_documented_defaults() {
        let empty = json!({});
        assert_eq!(ToolCall::parse("cloak_undo", &empty), Ok(ToolCall::Undo(1)));
        assert_eq!(
            ToolCall::parse("cloak_commit", &empty),
            Ok(ToolCall::Commit("/work"))
        );
        assert_eq!(
            ToolCall::parse("cloak_discard", &empty),
            Ok(ToolCall::Discard("/work"))
        );
        assert_eq!(
            ToolCall::parse("cloak_diff", &empty),
            Ok(ToolCall::Diff(None))
        );
        let args = json!({"guest_path": "/other work"});
        assert_eq!(
            ToolCall::parse("cloak_commit", &args),
            Ok(ToolCall::Commit("/other work"))
        );
    }

    #[test]
    fn invalid_tool_requests_return_errors_without_booting_the_vm() {
        let requests = [
            (
                "cloak_undo",
                json!({"steps": "5"}),
                "'steps' must be a positive integer",
            ),
            (
                "cloak_undo",
                json!({"steps": 0}),
                "'steps' must be a positive integer",
            ),
            (
                "cloak_undo",
                json!({"steps": -1}),
                "'steps' must be a positive integer",
            ),
            (
                "cloak_undo",
                json!({"steps": 1.5}),
                "'steps' must be a positive integer",
            ),
            ("cloak_undo", json!({"step": 2}), "unexpected argument"),
            (
                "cloak_commit",
                json!({"guest_path": null}),
                "'guest_path' must be a string",
            ),
            (
                "cloak_discard",
                json!({"guest_path": false}),
                "'guest_path' must be a string",
            ),
            (
                "cloak_discard",
                json!({"path": "/elsewhere"}),
                "unexpected argument",
            ),
            (
                "cloak_snapshot",
                json!(null),
                "tool arguments must be an object",
            ),
            (
                "cloak_exec",
                json!({}),
                "missing required argument 'command'",
            ),
            ("unknown", json!({}), "unknown tool"),
        ];
        let mut server = CloakMcpServer::new(CloakConfig::default().with_offline(true));
        for (name, args, expected) in requests {
            let req = json!({
                "jsonrpc": "2.0",
                "method": "tools/call",
                "id": 1,
                "params": { "name": name, "arguments": args }
            });
            let response = server.handle_request(&req).unwrap();
            assert_eq!(response["result"]["isError"], true);
            let message = response["result"]["content"][0]["text"].as_str().unwrap();
            assert!(message.starts_with(expected), "{name}: {message}");
            assert!(server.shell.is_none());
        }
    }

    #[test]
    fn malformed_input_and_notifications_do_not_stop_the_session() {
        let input = b"\xff\xfe\n[]\n{\"id\":1}\n{\"method\":\"tools/call\"}\n\
            {\"id\":2,\"method\":\"nope\"}\n{\"id\":3,\"method\":\"ping\"}\n";
        let mut output = Vec::new();
        let mut server = CloakMcpServer::new(CloakConfig::default().with_offline(true));
        server.run_with_io(&input[..], &mut output).unwrap();
        let replies: Vec<Value> = String::from_utf8(output)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let summary: Vec<_> = replies
            .iter()
            .map(|r| (r["id"].clone(), r["error"]["code"].as_i64()))
            .collect();
        assert_eq!(
            summary,
            [
                (Value::Null, Some(-32700)),
                (Value::Null, Some(-32600)),
                (json!(1), Some(-32600)),
                (json!(2), Some(-32601)),
                (json!(3), None),
            ]
        );
    }
}
