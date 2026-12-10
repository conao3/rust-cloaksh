//! Zero-dependency Model Context Protocol (MCP) stdio server (JSON-RPC 2.0) for `cloaksh`.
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
    pub fn run_with_io<R: BufRead, W: Write>(
        &mut self,
        mut reader: R,
        mut writer: W,
    ) -> Result<()> {
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let req: Value = match serde_json::from_str(trimmed) {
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
        if let Some(mut sh) = self.shell.take() {
            sh.shutdown();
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
        let id = req.get("id").cloned();
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");

        // JSON-RPC notifications have no id and expect no reply.
        if id.is_none() && method.starts_with("notifications/") {
            return None;
        }
        let id = id.unwrap_or(Value::Null);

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
        let shell = self.ensure_shell().map_err(|e| e.to_string())?;
        match name {
            "cloak_exec" => {
                let cmd = args
                    .get("command")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "missing required argument 'command'".to_string())?;
                let out = shell.exec(cmd).map_err(|e| e.to_string())?;
                Ok(json!({
                    "stdout": out.stdout,
                    "stderr": out.stderr,
                    "exit_code": out.exit_code,
                    "pid": out.pid,
                    "duration_ms": out.duration_ms,
                    "snapshot_id": out.snapshot_id,
                    "snapshot_ms": out.snapshot_ms,
                }))
            }
            "cloak_undo" => {
                let steps = args.get("steps").and_then(Value::as_u64).unwrap_or(1) as usize;
                let report = shell.undo_steps(steps).map_err(|e| e.to_string())?;
                serde_json::to_value(&report).map_err(|e| e.to_string())
            }
            "cloak_snapshot" => {
                let label = args.get("label").and_then(Value::as_str);
                let snap = shell.snapshot(label).map_err(|e| e.to_string())?;
                serde_json::to_value(snap.summary()).map_err(|e| e.to_string())
            }
            "cloak_restore" => {
                let label = args
                    .get("label")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "missing required argument 'label'".to_string())?;
                let snap = shell
                    .get_named_snapshot(label)
                    .cloned()
                    .ok_or_else(|| format!("unknown snapshot label {label:?}"))?;
                let report = shell.restore_snapshot(&snap).map_err(|e| e.to_string())?;
                serde_json::to_value(&report).map_err(|e| e.to_string())
            }
            "cloak_history" => {
                let history = shell.history();
                serde_json::to_value(&history).map_err(|e| e.to_string())
            }
            "cloak_diff" => {
                if let Some(path) = args.get("guest_path").and_then(Value::as_str) {
                    let diff = shell.workspace_diff(path).map_err(|e| e.to_string())?;
                    serde_json::to_value(&diff).map_err(|e| e.to_string())
                } else {
                    let diffs = shell.diff_all_workspaces().map_err(|e| e.to_string())?;
                    serde_json::to_value(&diffs).map_err(|e| e.to_string())
                }
            }
            "cloak_commit" => {
                let path = args
                    .get("guest_path")
                    .and_then(Value::as_str)
                    .unwrap_or("/work");
                let diff = shell.commit_workspace(path).map_err(|e| e.to_string())?;
                serde_json::to_value(&diff).map_err(|e| e.to_string())
            }
            "cloak_discard" => {
                let path = args
                    .get("guest_path")
                    .and_then(Value::as_str)
                    .unwrap_or("/work");
                shell.discard_workspace(path).map_err(|e| e.to_string())?;
                Ok(json!({ "discarded": path }))
            }
            "cloak_programs" => {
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
            _ => Err(format!("unknown tool {name:?}")),
        }
    }
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "cloak_exec",
            "description": "Execute a Linux shell command inside the sandboxed cloaksh VM. Host-bridged commands in /usr/bin execute on the host without exposing secrets to the guest, and compose with standard Linux pipes and redirects. Captures an automatic pre-command snapshot for cloak_undo.",
            "inputSchema": {
                "type": "object",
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
                "type": "object",
                "properties": {
                    "steps": { "type": "integer", "minimum": 1, "default": 1 }
                }
            }
        },
        {
            "name": "cloak_snapshot",
            "description": "Capture an explicit named snapshot of guest RAM and :cow workspaces.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "label": { "type": "string", "description": "Checkpoint name" }
                }
            }
        },
        {
            "name": "cloak_restore",
            "description": "Restore a previously captured named snapshot.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "label": { "type": "string" }
                },
                "required": ["label"]
            }
        },
        {
            "name": "cloak_history",
            "description": "List snapshots in the undo history stack.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "cloak_diff",
            "description": "Show pending created/modified/deleted files in :cow workspaces.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "guest_path": { "type": "string", "description": "Optional guest mount path (e.g. '/work')" }
                }
            }
        },
        {
            "name": "cloak_commit",
            "description": "Commit staged :cow edits back to the host directory.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "guest_path": { "type": "string", "default": "/work" }
                }
            }
        },
        {
            "name": "cloak_discard",
            "description": "Discard all staged :cow edits in a workspace mount.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "guest_path": { "type": "string", "default": "/work" }
                }
            }
        },
        {
            "name": "cloak_programs",
            "description": "List host-bridged commands available inside the guest.",
            "inputSchema": { "type": "object", "properties": {} }
        }
    ])
}
