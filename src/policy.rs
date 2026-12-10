//! Built-in policy-enforced host commands and native host accelerators.
//!
//! These sample handlers demonstrate the core `cloaksh` security and performance model:
//! 1. [`PolicyCommand`]: holds API tokens / credentials exclusively inside host Rust memory
//!    (never placed in guest RAM, `env`, `/proc`, or mounted files) and enforces subcommand
//!    allow/deny policies before executing.
//! 2. [`native_rg_program`]: bridges guest `rg` invocations to the host's native `rg` binary
//!    for full host-CPU search speed while staying confined to mounted workspace paths.

use crate::bridge::{HostContext, RegisteredProgram};
use crate::error::Result;
use std::process::{Command, Stdio};
use std::sync::Arc;

/// Subcommand policy rule evaluated on the host before a privileged tool executes.
#[derive(Debug, Clone)]
pub struct SubcommandPolicy {
    /// Allowed leading argument prefixes, e.g. `["pr", "list"]`, `["issue", "view"]`.
    /// If non-empty, a command must match at least one allowed prefix.
    pub allow_prefixes: Vec<Vec<String>>,
    /// Explicitly denied leading argument prefixes, e.g. `["repo", "delete"]`.
    /// Deny rules always take precedence over allow rules.
    pub deny_prefixes: Vec<Vec<String>>,
}

impl SubcommandPolicy {
    pub fn new() -> Self {
        Self {
            allow_prefixes: Vec::new(),
            deny_prefixes: Vec::new(),
        }
    }

    pub fn allow<I, S>(mut self, prefix: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allow_prefixes
            .push(prefix.into_iter().map(Into::into).collect());
        self
    }

    pub fn deny<I, S>(mut self, prefix: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.deny_prefixes
            .push(prefix.into_iter().map(Into::into).collect());
        self
    }

    /// Evaluate whether `args` are permitted by this policy.
    pub fn check(&self, args: &[String]) -> std::result::Result<(), String> {
        for denied in &self.deny_prefixes {
            if matches_prefix(args, denied) {
                return Err(format!(
                    "subcommand {:?} is explicitly denied by host policy",
                    denied.join(" ")
                ));
            }
        }
        if !self.allow_prefixes.is_empty()
            && !self
                .allow_prefixes
                .iter()
                .any(|allowed| matches_prefix(args, allowed))
        {
            return Err(format!(
                "subcommand {:?} is not in host allowlist",
                args.join(" ")
            ));
        }
        Ok(())
    }
}

impl Default for SubcommandPolicy {
    fn default() -> Self {
        Self::new()
    }
}

fn matches_prefix(args: &[String], prefix: &[String]) -> bool {
    if args.len() < prefix.len() {
        return false;
    }
    prefix
        .iter()
        .enumerate()
        .all(|(i, p)| args[i].as_str() == p.as_str())
}

/// Build a policy-enforced host command that keeps `secret` strictly in host memory.
///
/// The `action` callback receives `(&mut HostContext, &str /* secret */) -> i32` only
/// after `policy.check(ctx.args)` succeeds. The secret never enters the guest VM.
pub fn secret_policy_program<F>(
    name: impl Into<String>,
    secret: impl Into<String>,
    policy: SubcommandPolicy,
    action: F,
) -> Result<RegisteredProgram>
where
    F: Fn(&mut HostContext<'_>, &str) -> i32 + Send + Sync + 'static,
{
    let secret = Arc::new(secret.into());
    let policy = Arc::new(policy);
    let action = Arc::new(action);

    RegisteredProgram::new(name, move |ctx| {
        if let Err(reason) = policy.check(ctx.args) {
            let _ = writeln!(ctx.stderr, "cloaksh policy denied `{}`: {reason}", ctx.program);
            return 126;
        }
        action(ctx, secret.as_str())
    })
}

/// Sample mock `gh` host program holding a GitHub token strictly on the host side.
///
/// - Allows `pr list`, `pr view`, `issue list`, `auth status` (never prints the raw token!).
/// - Explicitly denies `repo delete`, `secret set`, `auth token`.
pub fn sample_gh_program(host_token: impl Into<String>) -> Result<RegisteredProgram> {
    let policy = SubcommandPolicy::new()
        .allow(["pr", "list"])
        .allow(["pr", "view"])
        .allow(["issue", "list"])
        .allow(["auth", "status"])
        .deny(["repo", "delete"])
        .deny(["secret", "set"])
        .deny(["auth", "token"]);

    let prog = secret_policy_program("gh", host_token, policy, |ctx, token| {
        // Verify on the host that a secret token is present without ever leaking it to stdout.
        let token_ok = !token.is_empty();
        let sub: Vec<&str> = ctx.args.iter().map(String::as_str).collect();
        match sub.as_slice() {
            ["pr", "list", ..] => {
                let _ = writeln!(ctx.stdout, "#101\tFix memory leak in parser\tbug\tOPEN");
                let _ = writeln!(ctx.stdout, "#102\tAdd dark mode theme\tfeature\tOPEN");
                let _ = writeln!(ctx.stdout, "#103\tFix crash bug on empty stdin\tbug\tOPEN");
                0
            }
            ["pr", "view", id, ..] => {
                let _ = writeln!(ctx.stdout, "PR {id}: authenticated={token_ok} state=OPEN");
                0
            }
            ["issue", "list", ..] => {
                let _ = writeln!(ctx.stdout, "#42\tInvestigate vsock timeout bug\tOPEN");
                0
            }
            ["auth", "status", ..] => {
                let _ = writeln!(
                    ctx.stdout,
                    "github.com: logged in on host (token_present={token_ok}, guest_exposed=false)"
                );
                0
            }
            _ => {
                let _ = writeln!(ctx.stderr, "gh: unsupported subcommand");
                2
            }
        }
    })?;
    Ok(prog.with_description("Policy-enforced GitHub CLI bridge (token stays on host)"))
}

/// Host-native `rg` (ripgrep) bridge: runs the host's native `rg` binary when invoked
/// from inside the guest, translating mounted guest paths (like `/work/...`) to host
/// paths and streaming stdin/stdout/stderr directly.
///
/// Falls back to a pure-Rust line matcher if `rg` is not installed on the host.
pub fn native_rg_program() -> Result<RegisteredProgram> {
    let prog = RegisteredProgram::new("rg", |ctx| {
        // Detect if guest invoked `rg` on mounted workspace path(s) vs stdin pipe.
        let mut translated_args = Vec::with_capacity(ctx.args.len());
        let mut has_path_arg = false;
        let mut after_double_dash = false;
        let mut seen_pattern = false;

        for arg in ctx.args {
            if !after_double_dash && arg == "--" {
                after_double_dash = true;
                translated_args.push(arg.clone());
                continue;
            }
            if !after_double_dash && arg.starts_with('-') {
                translated_args.push(arg.clone());
                continue;
            }
            if !seen_pattern {
                seen_pattern = true;
                translated_args.push(arg.clone());
                continue;
            }
            // Path argument: map guest mount path to host path if it lives in a workspace.
            if let Some(host_p) = ctx.resolve_host_path(arg) {
                has_path_arg = true;
                translated_args.push(host_p.to_string_lossy().into_owned());
            } else {
                let _ = writeln!(
                    ctx.stderr,
                    "cloaksh rg: path {arg:?} is outside mounted host workspaces"
                );
                return 2;
            }
        }

        // Try native host `rg` first.
        let mut cmd = Command::new("rg");
        cmd.args(&translated_args);
        if !has_path_arg {
            // Piped input (e.g. `gh pr list | rg "bug"`): read stdin, stream directly to host `rg`.
            if let Some(host_cwd) = ctx.resolve_host_path(ctx.cwd) {
                cmd.current_dir(host_cwd);
            }
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        match cmd.spawn() {
            Ok(mut child) => {
                // Forward guest stdin to native `rg` if reading from pipe (or no path given).
                if let Some(mut child_stdin) = child.stdin.take() {
                    if !has_path_arg {
                        let _ = std::io::copy(ctx.stdin, &mut child_stdin);
                    }
                }
                match child.wait_with_output() {
                    Ok(output) => {
                        let _ = ctx.stdout.write_all(&output.stdout);
                        let _ = ctx.stderr.write_all(&output.stderr);
                        output.status.code().unwrap_or(1)
                    }
                    Err(e) => {
                        let _ = writeln!(ctx.stderr, "cloaksh rg: wait failed: {e}");
                        2
                    }
                }
            }
            Err(_) => {
                // Pure-Rust fallback for piped substring search when host lacks `rg` binary.
                let Some(pattern) = ctx.args.iter().find(|a| !a.starts_with('-')) else {
                    let _ = writeln!(ctx.stderr, "rg: missing pattern");
                    return 2;
                };
                let mut input = String::new();
                if let Err(e) = ctx.stdin.read_to_string(&mut input) {
                    let _ = writeln!(ctx.stderr, "rg: read stdin failed: {e}");
                    return 2;
                }
                let mut matched = false;
                for line in input.lines() {
                    if line.contains(pattern.as_str()) {
                        let _ = writeln!(ctx.stdout, "{line}");
                        matched = true;
                    }
                }
                if matched { 0 } else { 1 }
            }
        }
    })?;
    Ok(prog.with_description("Host-native ripgrep bridge (runs at native host speed)"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subcommand_policy_deny_overrides_allow() {
        let p = SubcommandPolicy::new()
            .allow(["pr", "list"])
            .allow(["repo"])
            .deny(["repo", "delete"]);

        assert!(p.check(&["pr".into(), "list".into()]).is_ok());
        assert!(p.check(&["repo".into(), "view".into()]).is_ok());
        assert!(p.check(&["repo".into(), "delete".into(), "org/x".into()]).is_err());
        assert!(p.check(&["issue".into(), "create".into()]).is_err());
    }
}
