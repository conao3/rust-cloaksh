//! Built-in policy-enforced host commands, real CLI wrappers, and `:cow`-aware native accelerators.
//!
//! - [`SubcommandPolicy`]: allow/deny prefix rules evaluated strictly on the host.
//! - [`secret_policy_program`]: Rust closure holding host-only credentials.
//! - [`HostCommandSpec`] / [`host_command_program`]: wraps any real host CLI binary (`gh`, `git`,
//!   `aws`, `kubectl`, etc.) with subcommand policy checks, sanitized environment + host-only
//!   secret injection, full-duplex streaming I/O, and guest signal cancellation (`SIGINT`/`SIGTERM`).
//! - [`native_rg_program`]: bridges guest `rg` to the host's native `rg` binary with full
//!   `:cow` workspace overlay awareness (created, modified, and deleted staged files).

use crate::bridge::{HostContext, RegisteredProgram, ResolvedMountPath};
use crate::error::Result;
use std::collections::{BTreeMap, HashSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

/// Safe baseline host environment variables forwarded to wrapped host CLIs by default.
const DEFAULT_PASSTHROUGH_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LANG",
    "LC_ALL",
    "TERM",
    "SSL_CERT_FILE",
    "NIX_SSL_CERT_FILE",
];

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

/// Specification for wrapping a real host CLI executable with policy enforcement and
/// host-only secret environment injection.
#[derive(Clone)]
pub struct HostCommandSpec {
    /// Host binary name on `PATH` or absolute path (e.g. `"gh"`, `"/usr/bin/curl"`).
    pub binary: PathBuf,
    /// Fixed leading arguments prepended before guest arguments.
    pub fixed_args: Vec<String>,
    /// Subcommand allow/deny policy evaluated on the guest-supplied arguments.
    pub policy: SubcommandPolicy,
    /// Secret environment variables injected exclusively into the host child process.
    pub secret_env: BTreeMap<String, String>,
    /// Host environment variables copied from the current host process (after `env_clear()`).
    pub passthrough_env: Vec<String>,
    /// Translate guest `cwd` onto the backing host mount directory when applicable.
    pub translate_cwd: bool,
    /// Optional human-readable description shown in `cloak_programs` / `:programs`.
    pub description: Option<String>,
}

impl std::fmt::Debug for HostCommandSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redacted_env: BTreeMap<&str, &str> = self
            .secret_env
            .keys()
            .map(|k| (k.as_str(), "<redacted>"))
            .collect();
        f.debug_struct("HostCommandSpec")
            .field("binary", &self.binary)
            .field("fixed_args", &self.fixed_args)
            .field("policy", &self.policy)
            .field("secret_env", &redacted_env)
            .field("passthrough_env", &self.passthrough_env)
            .field("translate_cwd", &self.translate_cwd)
            .field("description", &self.description)
            .finish()
    }
}

impl HostCommandSpec {
    pub fn new(binary: impl Into<PathBuf>) -> Self {
        Self {
            binary: binary.into(),
            fixed_args: Vec::new(),
            policy: SubcommandPolicy::new(),
            secret_env: BTreeMap::new(),
            passthrough_env: DEFAULT_PASSTHROUGH_ENV
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            translate_cwd: true,
            description: None,
        }
    }

    pub fn with_policy(mut self, policy: SubcommandPolicy) -> Self {
        self.policy = policy;
        self
    }

    pub fn with_fixed_arg(mut self, arg: impl Into<String>) -> Self {
        self.fixed_args.push(arg.into());
        self
    }

    /// Inject a host-only secret environment variable into the spawned host command.
    /// This value never enters guest memory, `env`, or `/proc`.
    pub fn with_secret_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.secret_env.insert(key.into(), value.into());
        self
    }

    pub fn with_passthrough_env<I, S>(mut self, keys: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.passthrough_env = keys.into_iter().map(Into::into).collect();
        self
    }

    pub fn with_translate_cwd(mut self, enabled: bool) -> Self {
        self.translate_cwd = enabled;
        self
    }

    pub fn with_description(mut self, desc: impl Into<String>) -> Self {
        self.description = Some(desc.into());
        self
    }
}

/// Wrap a real host executable as a policy-enforced guest command (`/usr/bin/<name>`).
///
/// Supports full-duplex streaming `stdin`/`stdout`/`stderr`, host-only `secret_env`
/// injection, and automatic termination of the host child process if the guest process
/// receives `SIGINT`, `SIGTERM`, `SIGHUP`, or `SIGKILL`.
pub fn host_command_program(
    name: impl Into<String>,
    spec: HostCommandSpec,
) -> Result<RegisteredProgram> {
    let desc = spec.description.clone().unwrap_or_else(|| {
        format!(
            "Policy-enforced host command wrapper ({})",
            spec.binary.display()
        )
    });
    let spec = Arc::new(spec);
    let prog = RegisteredProgram::new(name, move |ctx| {
        if let Err(reason) = spec.policy.check(ctx.args) {
            let _ = writeln!(
                ctx.stderr,
                "cloaksh policy denied `{}`: {reason}",
                ctx.program
            );
            return 126;
        }

        let mut cmd = Command::new(&spec.binary);
        cmd.env_clear();
        for key in &spec.passthrough_env {
            if let Ok(val) = std::env::var(key) {
                cmd.env(key, val);
            }
        }
        for (k, v) in &spec.secret_env {
            cmd.env(k, v);
        }
        cmd.args(&spec.fixed_args);
        cmd.args(ctx.args);
        if spec.translate_cwd
            && let Some(host_cwd) = ctx.resolve_host_path(ctx.cwd)
            && host_cwd.is_dir()
        {
            cmd.current_dir(host_cwd);
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            // Place the wrapped host command in its own process group so guest SIGINT/SIGTERM
            // cancellation terminates the entire process tree (e.g., sh -> sleep).
            cmd.process_group(0);
        }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                let _ = writeln!(
                    ctx.stderr,
                    "cloaksh: failed to spawn host binary {:?}: {e}",
                    spec.binary
                );
                return 127;
            }
        };

        let child_stdin = child.stdin.take();
        let child_stdout = child.stdout.take();
        let child_stderr = child.stderr.take();
        let cancel = ctx.cancellation();

        let HostContext {
            stdin,
            stdout,
            stderr,
            ..
        } = ctx;

        std::thread::scope(|scope| {
            if let Some(mut c_in) = child_stdin {
                scope.spawn(move || {
                    let _ = std::io::copy(stdin, &mut c_in);
                });
            }
            if let Some(mut c_out) = child_stdout {
                scope.spawn(move || {
                    let mut buf = [0u8; 16 * 1024];
                    loop {
                        match c_out.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                if stdout.write_all(&buf[..n]).is_err() {
                                    break;
                                }
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                            Err(_) => break,
                        }
                    }
                });
            }
            if let Some(mut c_err) = child_stderr {
                scope.spawn(move || {
                    let mut buf = [0u8; 16 * 1024];
                    loop {
                        match c_err.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                if stderr.write_all(&buf[..n]).is_err() {
                                    break;
                                }
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                            Err(_) => break,
                        }
                    }
                });
            }

            loop {
                if cancel.is_cancelled() {
                    kill_child_process_group(&mut child);
                    let _ = child.wait();
                    return cancel.exit_code();
                }
                match child.try_wait() {
                    Ok(Some(status)) => return status.code().unwrap_or(1),
                    Ok(None) => std::thread::sleep(Duration::from_millis(10)),
                    Err(_) => return 1,
                }
            }
        })
    })?;
    Ok(prog.with_description(desc))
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
            let _ = writeln!(
                ctx.stderr,
                "cloaksh policy denied `{}`: {reason}",
                ctx.program
            );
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

/// Host-native `rg` (ripgrep) bridge with full `:cow` workspace overlay awareness.
///
/// - For piped input (`gh pr list | rg "bug"`), streams directly through native host `rg`.
/// - For unmodified host directories/files, scans directly at native host speed.
/// - When a `:cow` workspace has staged creations, edits, or deletions, excludes deleted/modified
///   host files via `--glob !<path>` and overlays the staged files via a temporary mirror so
///   search results always reflect the exact guest view of `/work`.
pub fn native_rg_program() -> Result<RegisteredProgram> {
    let prog = RegisteredProgram::new("rg", run_cow_aware_rg)?;
    Ok(prog.with_description("Host-native ripgrep bridge with :cow overlay awareness"))
}

fn rg_flag_takes_value(flag: &str) -> bool {
    matches!(
        flag,
        "-e" | "--regexp"
            | "-f"
            | "--file"
            | "-g"
            | "--glob"
            | "--iglob"
            | "-t"
            | "--type"
            | "-T"
            | "--type-not"
            | "-A"
            | "--after-context"
            | "-B"
            | "--before-context"
            | "-C"
            | "--context"
            | "-m"
            | "--max-count"
            | "-d"
            | "--max-depth"
            | "-M"
            | "--max-columns"
            | "--color"
            | "--colors"
            | "--encoding"
            | "--engine"
            | "--replace"
            | "-r"
            | "--sort"
            | "--sortr"
    )
}

fn split_rg_args(args: &[String]) -> (Vec<String>, Vec<String>) {
    let mut base_args = Vec::new();
    let mut path_args = Vec::new();
    let mut after_double_dash = false;
    let mut has_explicit_pattern = false;
    let mut seen_positional_pattern = false;
    let mut expect_flag_value = false;

    for arg in args {
        if expect_flag_value {
            expect_flag_value = false;
            base_args.push(arg.clone());
            continue;
        }
        if !after_double_dash && arg == "--" {
            after_double_dash = true;
            base_args.push(arg.clone());
            continue;
        }
        if !after_double_dash && arg.starts_with('-') {
            if matches!(arg.as_str(), "-e" | "--regexp" | "-f" | "--file")
                || arg.starts_with("--regexp=")
                || arg.starts_with("--file=")
            {
                has_explicit_pattern = true;
            }
            if !arg.contains('=') && rg_flag_takes_value(arg) {
                expect_flag_value = true;
            }
            base_args.push(arg.clone());
            continue;
        }
        if !has_explicit_pattern && !seen_positional_pattern {
            seen_positional_pattern = true;
            base_args.push(arg.clone());
            continue;
        }
        path_args.push(arg.clone());
    }
    (base_args, path_args)
}

fn run_cow_aware_rg(ctx: &mut HostContext<'_>) -> i32 {
    let (base_args, mut path_args) = split_rg_args(ctx.args);

    // Case 1: Pathless invocation. If stdin carries data (e.g. `gh pr list | rg "bug"`)
    // or cwd is outside mounted workspaces, run piped `rg`. Otherwise treat cwd as the
    // search target so `cd /work && rg PATTERN` searches the `:cow` workspace.
    if path_args.is_empty() {
        let mut stdin_bytes = Vec::new();
        if let Err(e) = ctx.stdin.read_to_end(&mut stdin_bytes) {
            let _ = writeln!(ctx.stderr, "cloaksh rg: read stdin failed: {e}");
            return 2;
        }
        if !stdin_bytes.is_empty() || ctx.resolve_mount_path(ctx.cwd).is_none() {
            return run_piped_rg(ctx, &base_args, &stdin_bytes);
        }
        path_args.push(ctx.cwd.to_string());
    }

    // Resolve all path arguments against mounted host workspaces.
    let mut resolved_targets: Vec<(String, ResolvedMountPath)> =
        Vec::with_capacity(path_args.len());
    for raw in &path_args {
        match ctx.resolve_mount_path(raw) {
            Some(r) => resolved_targets.push((raw.clone(), r)),
            None => {
                let _ = writeln!(
                    ctx.stderr,
                    "cloaksh rg: path {raw:?} is outside mounted host workspaces"
                );
                return 2;
            }
        }
    }

    let mut any_match = false;
    let mut had_error = false;
    let multiple_targets = resolved_targets.len() > 1;

    for (raw_arg, target) in &resolved_targets {
        let diff = if target.copy_on_write {
            ctx.workspace_diff(&target.guest_mount)
        } else {
            None
        };

        let Some(diff) = diff.filter(|d| !d.is_empty()) else {
            // Fast path: unmodified host path or non-cow mount -> run native `rg` directly.
            let mut args = base_args.clone();
            if multiple_targets {
                args.push("--with-filename".to_string());
            }
            args.push(target.host_path.to_string_lossy().into_owned());
            match run_rg_capture(&args, None) {
                Ok((code, out, err)) => {
                    let rewritten = rewrite_prefix(
                        &out,
                        &target.host_root.to_string_lossy(),
                        target.guest_mount.trim_end_matches('/'),
                    );
                    let _ = ctx.stdout.write_all(&rewritten);
                    let _ = ctx.stderr.write_all(&err);
                    if code == 0 {
                        any_match = true;
                    } else if code != 1 {
                        had_error = true;
                    }
                }
                Err(_) => return fallback_rg_error(ctx),
            }
            continue;
        };

        let deleted_set: HashSet<&str> = diff.deleted.iter().map(String::as_str).collect();
        let staged_set: HashSet<&str> = diff
            .created
            .iter()
            .chain(diff.modified.iter())
            .map(String::as_str)
            .collect();

        // Check if the target itself is a deleted path.
        if !target.rel_path.is_empty() && deleted_set.contains(target.rel_path.as_str()) {
            let _ = writeln!(ctx.stderr, "rg: {raw_arg}: No such file or directory");
            had_error = true;
            continue;
        }

        // Check if the target is a single staged file (created or modified).
        if !target.rel_path.is_empty()
            && staged_set.contains(target.rel_path.as_str())
            && let Some(bytes) = ctx.read_workspace_file(&target.guest_mount, &target.rel_path)
        {
            let Ok(tmp) = tempfile::tempdir() else {
                had_error = true;
                continue;
            };
            let dst = tmp.path().join(&target.rel_path);
            if let Some(parent) = dst.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if std::fs::write(&dst, &bytes).is_err() {
                had_error = true;
                continue;
            }
            let mut args = base_args.clone();
            if multiple_targets {
                args.push("--with-filename".to_string());
            }
            args.push(dst.to_string_lossy().into_owned());
            match run_rg_capture(&args, None) {
                Ok((code, out, err)) => {
                    let rewritten = rewrite_prefix(
                        &out,
                        &tmp.path().to_string_lossy(),
                        target.guest_mount.trim_end_matches('/'),
                    );
                    let _ = ctx.stdout.write_all(&rewritten);
                    let _ = ctx.stderr.write_all(&err);
                    if code == 0 {
                        any_match = true;
                    } else if code != 1 {
                        had_error = true;
                    }
                }
                Err(_) => return fallback_rg_error(ctx),
            }
            continue;
        }

        // Check if the target is an unmodified single host file (neither dir nor staged).
        if target.host_path.is_file() {
            let mut args = base_args.clone();
            if multiple_targets {
                args.push("--with-filename".to_string());
            }
            args.push(target.host_path.to_string_lossy().into_owned());
            match run_rg_capture(&args, None) {
                Ok((code, out, err)) => {
                    let rewritten = rewrite_prefix(
                        &out,
                        &target.host_root.to_string_lossy(),
                        target.guest_mount.trim_end_matches('/'),
                    );
                    let _ = ctx.stdout.write_all(&rewritten);
                    let _ = ctx.stderr.write_all(&err);
                    if code == 0 {
                        any_match = true;
                    } else if code != 1 {
                        had_error = true;
                    }
                }
                Err(_) => return fallback_rg_error(ctx),
            }
            continue;
        }

        // Directory target (host dir + staged :cow overlay):
        // 1) Scan host directory with cwd = target.host_path so `!/<sub_rel>` globs anchor cleanly.
        let target_prefix = if target.rel_path.is_empty() {
            String::new()
        } else {
            format!("{}/", target.rel_path.trim_end_matches('/'))
        };
        let target_guest_dir = if target.rel_path.is_empty() {
            target.guest_mount.trim_end_matches('/').to_string()
        } else {
            format!(
                "{}/{}",
                target.guest_mount.trim_end_matches('/'),
                target.rel_path.trim_end_matches('/')
            )
        };

        if target.host_path.is_dir() {
            let mut exclude_args = Vec::new();
            for p in diff
                .deleted
                .iter()
                .chain(diff.modified.iter())
                .chain(diff.created.iter())
            {
                if let Some(sub) = strip_target_prefix(p, &target_prefix) {
                    let esc = escape_rg_glob(sub);
                    exclude_args.push("--glob".to_string());
                    exclude_args.push(format!("!/{esc}"));
                    exclude_args.push("--glob".to_string());
                    exclude_args.push(format!("!/{esc}/**"));
                }
            }
            let mut host_args = Vec::with_capacity(base_args.len() + exclude_args.len() + 2);
            host_args.push("--with-filename".to_string());
            if let Some(dd_idx) = base_args.iter().position(|a| a == "--") {
                host_args.extend(base_args[..dd_idx].iter().cloned());
                host_args.extend(exclude_args);
                host_args.extend(base_args[dd_idx..].iter().cloned());
            } else {
                host_args.extend(base_args.iter().cloned());
                host_args.extend(exclude_args);
            }
            host_args.push(".".to_string());
            match run_rg_capture(&host_args, Some(&target.host_path)) {
                Ok((code, out, err)) => {
                    let rewritten = rewrite_dot_prefix(&out, &target_guest_dir);
                    let _ = ctx.stdout.write_all(&rewritten);
                    let _ = ctx.stderr.write_all(&err);
                    if code == 0 {
                        any_match = true;
                    } else if code != 1 {
                        had_error = true;
                    }
                }
                Err(_) => return fallback_rg_error(ctx),
            }
        }

        // 2) Materialize only dirty/created staged files under `target` into a tiny tempdir and scan once.
        let Ok(overlay_tmp) = tempfile::tempdir() else {
            had_error = true;
            continue;
        };
        let mut staged_count = 0usize;
        for rel in diff.created.iter().chain(diff.modified.iter()) {
            if strip_target_prefix(rel, &target_prefix).is_none() {
                continue;
            }
            if let Some(bytes) = ctx.read_workspace_file(&target.guest_mount, rel) {
                let dst = overlay_tmp.path().join(rel);
                if let Some(parent) = dst.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                if std::fs::write(&dst, &bytes).is_ok() {
                    staged_count += 1;
                }
            }
        }
        if staged_count > 0 {
            let scan_root = if target.rel_path.is_empty() {
                overlay_tmp.path().to_path_buf()
            } else {
                overlay_tmp.path().join(&target.rel_path)
            };
            let mut overlay_args = Vec::with_capacity(base_args.len() + 2);
            overlay_args.push("--with-filename".to_string());
            overlay_args.extend(base_args.iter().cloned());
            overlay_args.push(scan_root.to_string_lossy().into_owned());
            match run_rg_capture(&overlay_args, None) {
                Ok((code, out, err)) => {
                    let rewritten = rewrite_prefix(
                        &out,
                        &overlay_tmp.path().to_string_lossy(),
                        target.guest_mount.trim_end_matches('/'),
                    );
                    let _ = ctx.stdout.write_all(&rewritten);
                    let _ = ctx.stderr.write_all(&err);
                    if code == 0 {
                        any_match = true;
                    } else if code != 1 {
                        had_error = true;
                    }
                }
                Err(_) => return fallback_rg_error(ctx),
            }
        }
    }

    if had_error {
        2
    } else if any_match {
        0
    } else {
        1
    }
}

fn escape_rg_glob(path: &str) -> String {
    let mut escaped = String::with_capacity(path.len());
    for ch in path.chars() {
        if matches!(ch, '[' | ']' | '{' | '}' | '*' | '?' | '\\' | '!') {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped
}

fn strip_target_prefix<'a>(rel: &'a str, target_prefix: &str) -> Option<&'a str> {
    if target_prefix.is_empty() {
        Some(rel)
    } else {
        rel.strip_prefix(target_prefix)
    }
}

fn kill_child_process_group(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        let pgid = child.id();
        let _ = Command::new("kill")
            .args(["-KILL", &format!("-{pgid}")])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = child.kill();
}

fn rewrite_dot_prefix(bytes: &[u8], guest_dir: &str) -> Vec<u8> {
    let text = String::from_utf8_lossy(bytes);
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        if let Some(rest) = line.strip_prefix("./") {
            out.push_str(guest_dir);
            out.push('/');
            out.push_str(rest);
        } else {
            out.push_str(line);
        }
    }
    out.into_bytes()
}

fn rewrite_prefix(bytes: &[u8], from_prefix: &str, to_prefix: &str) -> Vec<u8> {
    let text = String::from_utf8_lossy(bytes);
    if !text.contains(from_prefix) {
        return bytes.to_vec();
    }
    text.replace(from_prefix, to_prefix).into_bytes()
}

fn run_rg_capture(args: &[String], cwd: Option<&Path>) -> std::io::Result<(i32, Vec<u8>, Vec<u8>)> {
    let mut cmd = Command::new("rg");
    cmd.args(args);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let out = cmd.output()?;
    Ok((out.status.code().unwrap_or(2), out.stdout, out.stderr))
}

fn run_piped_rg(ctx: &mut HostContext<'_>, base_args: &[String], stdin_bytes: &[u8]) -> i32 {
    let mut cmd = Command::new("rg");
    cmd.args(base_args);
    if let Some(host_cwd) = ctx.resolve_host_path(ctx.cwd)
        && host_cwd.is_dir()
    {
        cmd.current_dir(host_cwd);
    }
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    match cmd.spawn() {
        Ok(mut child) => {
            if let Some(mut child_stdin) = child.stdin.take() {
                let _ = child_stdin.write_all(stdin_bytes);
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
            // Pure-Rust fallback for piped substring search when host lacks `rg`.
            let Some(pattern) = ctx.args.iter().find(|a| !a.starts_with('-')) else {
                let _ = writeln!(ctx.stderr, "rg: missing pattern");
                return 2;
            };
            let input = String::from_utf8_lossy(stdin_bytes);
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
}

fn fallback_rg_error(ctx: &mut HostContext<'_>) -> i32 {
    let _ = writeln!(ctx.stderr, "cloaksh rg: host `rg` binary not found in PATH");
    127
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
        assert!(
            p.check(&["repo".into(), "delete".into(), "org/x".into()])
                .is_err()
        );
        assert!(p.check(&["issue".into(), "create".into()]).is_err());
    }

    #[test]
    fn split_rg_args_handles_flags_and_paths() {
        let args: Vec<String> = ["-i", "-C", "2", "bug", "/work/a.txt", "/work/b.txt"]
            .into_iter()
            .map(String::from)
            .collect();
        let (base, paths) = split_rg_args(&args);
        assert_eq!(base, vec!["-i", "-C", "2", "bug"]);
        assert_eq!(paths, vec!["/work/a.txt", "/work/b.txt"]);

        let args_e: Vec<String> = ["-e", "foo", "/work"]
            .into_iter()
            .map(String::from)
            .collect();
        let (base_e, paths_e) = split_rg_args(&args_e);
        assert_eq!(base_e, vec!["-e", "foo"]);
        assert_eq!(paths_e, vec!["/work"]);
    }

    #[test]
    fn host_command_spec_debug_redacts_secrets() {
        let secret = "ghp_super_secret_token_value_12345";
        let spec = HostCommandSpec::new("gh").with_secret_env("GH_TOKEN", secret);
        let debug_str = format!("{spec:?}");
        assert!(
            !debug_str.contains(secret),
            "Debug output leaked secret: {debug_str}"
        );
        assert!(debug_str.contains("GH_TOKEN"));
        assert!(debug_str.contains("<redacted>"));
    }

    #[test]
    fn escape_rg_glob_escapes_metacharacters() {
        assert_eq!(escape_rg_glob("b[1].txt"), r"b\[1\].txt");
        assert_eq!(escape_rg_glob("dir/{a,b}*?!\\c"), r"dir/\{a,b\}\*\?\!\\c");
        assert_eq!(escape_rg_glob("plain/file.rs"), "plain/file.rs");
    }
}
