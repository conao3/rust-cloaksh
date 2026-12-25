//! Built-in policy-enforced host commands, real CLI wrappers, and `:cow`-aware native accelerators.
//!
//! - [`SubcommandPolicy`]: allow/deny prefix rules evaluated strictly on the host.
//! - [`secret_policy_program`]: Rust closure holding host-only credentials.
//! - [`HostCommandSpec`] / [`host_command_program`]: wraps any real host CLI binary (`gh`, `git`,
//!   `aws`, `kubectl`, etc.) with subcommand policy checks, sanitized environment + host-only
//!   secret injection, full-duplex streaming I/O, and guest signal cancellation (`SIGINT`/`SIGTERM`).
//! - [`native_rg_program`]: bridges guest `rg` to the host's native `rg` binary with full
//!   `:cow` workspace overlay awareness (created, modified, and deleted staged files).

use crate::bridge::{CancellationToken, HostContext, RegisteredProgram};
use crate::error::Result;
use crate::rg::run_cow_aware_rg;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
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
///
/// Prefer allow rules: they accept only arguments that start with a listed prefix. A policy
/// with deny rules alone permits every other subcommand, including aliases of a denied one.
#[derive(Debug, Clone)]
pub struct SubcommandPolicy {
    /// Allowed leading argument prefixes, e.g. `["pr", "list"]`, `["issue", "view"]`.
    /// If non-empty, a command must match at least one allowed prefix.
    pub allow_prefixes: Vec<Vec<String>>,
    /// Explicitly denied leading argument prefixes, e.g. `["repo", "delete"]`.
    /// Deny rules always take precedence over allow rules, and also match when options
    /// precede or separate the words, e.g. `--repo org/x repo delete`.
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
            if matches_denied(args, denied) {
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

/// Match `denied` at the start of `args`, skipping options and, because their arity is unknown,
/// optionally one value after each option.
fn matches_denied(args: &[String], denied: &[String]) -> bool {
    // reachable[i]: the words matched so far can end just before args[i].
    let mut reachable = vec![false; args.len() + 1];
    reachable[0] = true;
    for word in denied {
        for i in 0..args.len() {
            if reachable[i] && args[i].starts_with('-') {
                reachable[i + 1] = true;
                if !args[i].contains('=') && i + 2 <= args.len() {
                    reachable[i + 2] = true;
                }
            }
        }
        let mut next = vec![false; args.len() + 1];
        for i in 0..args.len() {
            next[i + 1] = reachable[i] && args[i] == *word;
        }
        reachable = next;
    }
    reachable.contains(&true)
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

        match stream_child(ctx, cmd, &[]) {
            Ok(code) => code,
            Err(e) => {
                let _ = writeln!(
                    ctx.stderr,
                    "cloaksh: failed to spawn host binary {:?}: {e}",
                    spec.binary
                );
                127
            }
        }
    })?;
    Ok(prog.with_description(desc))
}

/// Start `cmd` and connect it to the guest process until it exits or the guest cancels.
///
/// `first` is written to the child's stdin ahead of the remaining guest stdin. Returns an
/// error only if the child cannot be started.
pub(crate) fn stream_child(
    ctx: &mut HostContext<'_>,
    mut cmd: Command,
    first: &[u8],
) -> std::io::Result<i32> {
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    isolate_process_group(&mut cmd);
    let mut child = cmd.spawn()?;

    let child_stdin = child.stdin.take();
    let child_stdout = child.stdout.take();
    let child_stderr = child.stderr.take();
    let cancel = ctx.cancellation();
    let stdin_closer = ctx.stdin_closer.clone();
    let stdin_error = Mutex::new(None);
    let open_outputs = &AtomicUsize::new(2);

    let HostContext {
        stdin,
        stdout,
        stderr,
        ..
    } = ctx;

    let code = std::thread::scope(|scope| {
        if let Some(mut c_in) = child_stdin {
            let stdin_error = &stdin_error;
            scope.spawn(move || {
                if c_in.write_all(first).is_err() {
                    return;
                }
                let mut buf = [0u8; 16 * 1024];
                loop {
                    match stdin.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) if c_in.write_all(&buf[..n]).is_ok() => {}
                        Ok(_) => break,
                        Err(e) => {
                            *stdin_error.lock().unwrap() = Some(e);
                            // Keep the pipe open until the child is killed, so that it does
                            // not mistake the truncated input for a complete one.
                            while open_outputs_remain(open_outputs) {
                                std::thread::sleep(POLL_INTERVAL);
                            }
                            break;
                        }
                    }
                }
            });
        }
        scope.spawn(move || {
            copy_output(child_stdout, stdout);
            open_outputs.fetch_sub(1, Ordering::AcqRel);
        });
        scope.spawn(move || {
            copy_output(child_stderr, stderr);
            open_outputs.fetch_sub(1, Ordering::AcqRel);
        });

        // A background process can hold the output pipes open after the child has exited, so
        // stay cancellable until both are closed.
        let mut code = None;
        loop {
            if cancel.is_cancelled() || stdin_error.lock().unwrap().is_some() {
                kill_child_process_group(&mut child);
                let _ = child.wait();
                break cancel.exit_code();
            }
            if code.is_none() {
                code = match child.try_wait() {
                    Ok(status) => status.map(exit_status_code),
                    Err(_) => Some(1),
                };
                if code.is_some()
                    && let Some(closer) = &stdin_closer
                {
                    closer.close();
                }
            }
            match code {
                Some(code) if !open_outputs_remain(open_outputs) => break code,
                _ => std::thread::sleep(POLL_INTERVAL),
            }
        }
    });

    if let Some(err) = stdin_error.into_inner().unwrap() {
        let _ = writeln!(ctx.stderr, "cloaksh: reading stdin failed: {err}");
        return Ok(1);
    }
    Ok(code)
}

const POLL_INTERVAL: Duration = Duration::from_millis(5);

fn open_outputs_remain(open: &AtomicUsize) -> bool {
    open.load(Ordering::Acquire) > 0
}

fn copy_output(pipe: Option<impl Read>, out: &mut (dyn Write + Send)) {
    let Some(mut pipe) = pipe else { return };
    let mut buf = [0u8; 16 * 1024];
    loop {
        match pipe.read(&mut buf) {
            Ok(0) => break,
            Ok(n) if out.write_all(&buf[..n]).is_ok() => {}
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            _ => break,
        }
    }
}

/// Wait for `child`, killing its process group and returning `None` if the guest cancels.
pub(crate) fn wait_or_cancel(
    child: &mut Child,
    cancel: &CancellationToken,
) -> std::io::Result<Option<ExitStatus>> {
    loop {
        if cancel.is_cancelled() {
            kill_child_process_group(child);
            child.wait()?;
            return Ok(None);
        }
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// POSIX shell style exit code: `128 + signal` for processes terminated by a signal.
pub(crate) fn exit_status_code(status: ExitStatus) -> i32 {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return 128 + signal;
        }
    }
    status.code().unwrap_or(1)
}

/// Place the command in its own process group so that termination reaches its descendants.
pub(crate) fn isolate_process_group(cmd: &mut Command) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    #[cfg(not(unix))]
    let _ = cmd;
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
/// - Search paths must resolve inside a mount. Options that name host programs or files, or
///   that follow symlinks (`--pre`, `--hostname-bin`, `--search-zip`, `--file`, `--ignore-file`,
///   `--follow`), `--debug`, `--trace`, and unknown options are rejected with exit code 2.
pub fn native_rg_program() -> Result<RegisteredProgram> {
    let prog = RegisteredProgram::new("rg", run_cow_aware_rg)?;
    Ok(prog.with_description("Host-native ripgrep bridge with :cow overlay awareness"))
}

pub(crate) fn kill_child_process_group(child: &mut Child) {
    #[cfg(unix)]
    {
        let pgid = child.id();
        let _ = Command::new("kill")
            // Without `--`, procps-ng `kill` can ignore a negative process ID and still succeed.
            .args(["-KILL", "--", &format!("-{pgid}")])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = child.kill();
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

    fn denies(policy: &SubcommandPolicy, line: &str) -> bool {
        let args: Vec<String> = line.split(' ').map(String::from).collect();
        policy.check(&args).is_err()
    }

    #[test]
    fn deny_rules_see_through_interleaved_options() {
        let p = SubcommandPolicy::new().deny(["repo", "delete"]);
        for line in [
            "repo delete x",
            "-R org/x repo delete",
            "--repo=org/x repo delete",
            "repo --yes delete",
            "repo -R org/x --yes delete x",
        ] {
            assert!(denies(&p, line), "{line}");
        }
        for line in ["repo view", "pr list --search repo delete", "repo", "-R"] {
            assert!(!denies(&p, line), "{line}");
        }
    }

    #[cfg(unix)]
    mod streaming {
        use super::super::*;
        use std::sync::Weak;
        use std::time::Instant;

        fn run(
            script: &str,
            stdin: &mut (dyn Read + Send),
            cancel_ms: Option<u64>,
        ) -> (i32, String) {
            let cancel = CancellationToken::new();
            if let Some(ms) = cancel_ms {
                let cancel = cancel.clone();
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(ms));
                    cancel.trigger(15);
                });
            }
            let mut stdout = Vec::new();
            let mut ctx = HostContext {
                program: "sh",
                args: &[],
                cwd: "/",
                guest_env: &BTreeMap::new(),
                pid: 1,
                ppid: 1,
                uid: 0,
                gid: 0,
                stdin,
                stdout: &mut stdout,
                stderr: &mut std::io::sink(),
                workspaces: &[],
                vm: Weak::new(),
                cancel,
                stdin_closer: None,
            };
            let mut cmd = Command::new("sh");
            cmd.args(["-c", script]);
            let code = stream_child(&mut ctx, cmd, b"first ").unwrap();
            (code, String::from_utf8(stdout).unwrap())
        }

        #[test]
        fn child_receives_all_input_and_reports_its_status() {
            let (code, out) = run("cat; exit 7", &mut &b"second"[..], None);
            assert_eq!((code, out.as_str()), (7, "first second"));
            assert_eq!(run("kill -9 $$", &mut std::io::empty(), None).0, 137);
        }

        #[test]
        fn failed_stdin_does_not_look_like_success() {
            struct Broken;
            impl Read for Broken {
                fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                    Err(std::io::Error::from(std::io::ErrorKind::StorageFull))
                }
            }
            let (code, out) = run("cat >/dev/null; echo done", &mut Broken, None);
            assert_eq!((code, out.as_str()), (1, ""));
        }

        #[test]
        fn background_output_holders_stay_cancellable() {
            let start = Instant::now();
            let (code, _) = run("sleep 20 & exit 0", &mut std::io::empty(), Some(100));
            assert_eq!(code, 143);
            assert!(start.elapsed() < Duration::from_secs(10));
        }
    }
}
