//! Host-native `rg` bridge: argument vetting, `:cow` overlay search, and path rewriting.
//!
//! Guest arguments are untrusted. They are parsed against the known ripgrep options and
//! rebuilt into a new command line in which every search path has been resolved to a mount,
//! so the guest cannot make the host `rg` read other files or start programs.

use crate::bridge::{CancellationToken, HostContext, ResolvedMountPath, normalize_posix_path};
use crate::policy::{exit_status_code, isolate_process_group, stream_child, wait_or_cancel};
use std::collections::HashSet;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const VALUE_LONG: &[&str] = &[
    "after-context",
    "before-context",
    "color",
    "colors",
    "context",
    "context-separator",
    "dfa-size-limit",
    "encoding",
    "engine",
    "field-context-separator",
    "field-match-separator",
    "glob",
    "iglob",
    "max-columns",
    "max-count",
    "max-depth",
    "max-filesize",
    "maxdepth",
    "regex-size-limit",
    "replace",
    "sort",
    "sortr",
    "threads",
    "type",
    "type-add",
    "type-clear",
    "type-not",
];
const VALUE_SHORT: &str = "ABCEMTdgjmrt";

const SWITCH_LONG: &[&str] = &[
    "auto-hybrid-regex",
    "binary",
    "block-buffered",
    "byte-offset",
    "case-sensitive",
    "column",
    "count",
    "count-matches",
    "crlf",
    "files-with-matches",
    "files-without-match",
    "fixed-strings",
    "glob-case-insensitive",
    "heading",
    "hidden",
    "ignore",
    "ignore-case",
    "ignore-dot",
    "ignore-exclude",
    "ignore-file-case-insensitive",
    "ignore-files",
    "ignore-global",
    "ignore-messages",
    "ignore-parent",
    "ignore-vcs",
    "include-zero",
    "invert-match",
    "json",
    "line-buffered",
    "line-number",
    "line-regexp",
    "max-columns-preview",
    "messages",
    "mmap",
    "multiline",
    "multiline-dotall",
    "no-auto-hybrid-regex",
    "no-binary",
    "no-block-buffered",
    "no-byte-offset",
    "no-column",
    "no-config",
    "no-context-separator",
    "no-crlf",
    "no-encoding",
    "no-filename",
    "no-fixed-strings",
    "no-follow",
    "no-glob-case-insensitive",
    "no-heading",
    "no-hidden",
    "no-ignore",
    "no-ignore-dot",
    "no-ignore-exclude",
    "no-ignore-file-case-insensitive",
    "no-ignore-files",
    "no-ignore-global",
    "no-ignore-messages",
    "no-ignore-parent",
    "no-ignore-vcs",
    "no-include-zero",
    "no-invert-match",
    "no-json",
    "no-line-buffered",
    "no-line-number",
    "no-max-columns-preview",
    "no-messages",
    "no-mmap",
    "no-multiline",
    "no-multiline-dotall",
    "no-one-file-system",
    "no-pcre2",
    "no-pcre2-unicode",
    "no-pre",
    "no-require-git",
    "no-search-zip",
    "no-sort-files",
    "no-stats",
    "no-text",
    "no-trim",
    "no-unicode",
    "null",
    "null-data",
    "one-file-system",
    "only-matching",
    "passthrough",
    "passthru",
    "pcre2",
    "pcre2-unicode",
    "pretty",
    "quiet",
    "require-git",
    "smart-case",
    "sort-files",
    "stats",
    "stop-on-nonmatch",
    "text",
    "trim",
    "unicode",
    "unrestricted",
    "vimgrep",
    "with-filename",
    "word-regexp",
];
const SWITCH_SHORT: &str = ".0FHINPSUabchilnopqsuvwx";

/// Informational switches that search nothing.
const INFO: &[&str] = &["--help", "--pcre2-version", "--type-list", "--version"];

#[derive(Debug, PartialEq, Eq)]
enum Mode {
    Search,
    ListFiles,
    Info,
}

/// Vetted ripgrep invocation.
#[derive(Debug, PartialEq, Eq)]
struct RgPlan {
    mode: Mode,
    options: Vec<String>,
    patterns: Vec<String>,
    paths: Vec<String>,
}

impl RgPlan {
    fn parse(args: &[String]) -> Result<Self, String> {
        let mut plan = Self {
            mode: Mode::Search,
            options: Vec::new(),
            patterns: Vec::new(),
            paths: Vec::new(),
        };
        let mut positionals = Vec::new();
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            if arg == "--" {
                positionals.extend(args.by_ref().cloned());
            } else if let Some(long) = arg.strip_prefix("--") {
                let (name, inline) = match long.split_once('=') {
                    Some((name, value)) => (name, Some(value.to_string())),
                    None => (long, None),
                };
                let flag = format!("--{name}");
                if name == "regexp" || VALUE_LONG.contains(&name) {
                    let value = inline
                        .or_else(|| args.next().cloned())
                        .ok_or_else(|| format!("missing value for {flag}"))?;
                    plan.push_value(flag, value);
                } else if inline.is_some() {
                    return Err(unsupported(&flag));
                } else {
                    plan.push_switch(flag, SWITCH_LONG.contains(&name))?;
                }
            } else if arg.len() > 1 && arg.starts_with('-') {
                let cluster = &arg[1..];
                for (idx, ch) in cluster.char_indices() {
                    let flag = format!("-{ch}");
                    if ch != 'e' && !VALUE_SHORT.contains(ch) {
                        plan.push_switch(flag, SWITCH_SHORT.contains(ch))?;
                        continue;
                    }
                    let attached = &cluster[idx + ch.len_utf8()..];
                    let value = if attached.is_empty() {
                        args.next()
                            .cloned()
                            .ok_or_else(|| format!("missing value for {flag}"))?
                    } else {
                        attached.strip_prefix('=').unwrap_or(attached).to_string()
                    };
                    plan.push_value(flag, value);
                    break;
                }
            } else {
                positionals.push(arg.clone());
            }
        }
        if plan.mode == Mode::Search && plan.patterns.is_empty() {
            if positionals.is_empty() {
                return Err("missing search pattern".into());
            }
            plan.patterns.push(positionals.remove(0));
        }
        plan.paths = positionals;
        Ok(plan)
    }

    fn push_value(&mut self, flag: String, value: String) {
        if flag == "-e" || flag == "--regexp" {
            self.patterns.push(value);
        } else if flag.starts_with("--") {
            self.options.push(format!("{flag}={value}"));
        } else {
            self.options.extend([flag, value]);
        }
    }

    fn push_switch(&mut self, flag: String, known: bool) -> Result<(), String> {
        if INFO.contains(&flag.as_str()) || flag == "-V" || flag == "-h" {
            self.mode = Mode::Info;
            self.options.push(flag);
        } else if flag == "--files" {
            if self.mode == Mode::Search {
                self.mode = Mode::ListFiles;
            }
        } else if known {
            self.options.push(flag);
        } else {
            return Err(unsupported(&flag));
        }
        Ok(())
    }

    /// Build the host command line. `path` is the only operand `rg` receives.
    fn command_line(&self, with_filename: bool, excludes: &[String], path: &str) -> Vec<String> {
        let mut out = vec!["--no-config".to_string()];
        if with_filename {
            out.push("--with-filename".into());
        }
        out.extend(self.options.iter().cloned());
        for glob in excludes {
            out.push(format!("--glob={glob}"));
        }
        match self.mode {
            Mode::Info => return out,
            Mode::ListFiles => out.push("--files".into()),
            Mode::Search => {
                for pattern in &self.patterns {
                    out.push(format!("--regexp={pattern}"));
                }
            }
        }
        out.extend(["--".into(), path.into()]);
        out
    }

    /// The pattern, if plain substring matching gives the same result as ripgrep.
    fn literal_pattern(&self) -> Option<&str> {
        match self.patterns.as_slice() {
            [p] if self.mode == Mode::Search
                && self.options.is_empty()
                && !p.contains(|c: char| r"\.+*?()|[]{}^$".contains(c)) =>
            {
                Some(p)
            }
            _ => None,
        }
    }
}

fn unsupported(flag: &str) -> String {
    format!("option {flag} is not supported by the host bridge")
}

/// Accumulated result of the individual `rg` runs.
#[derive(Default)]
struct Outcome {
    matched: bool,
    failed: bool,
}

pub(crate) fn run_cow_aware_rg(ctx: &mut HostContext<'_>) -> i32 {
    let mut plan = match RgPlan::parse(ctx.args) {
        Ok(plan) => plan,
        Err(msg) => {
            let _ = writeln!(ctx.stderr, "cloaksh rg: {msg}");
            return 2;
        }
    };

    if plan.mode == Mode::Info {
        return match run_captured(&plan.command_line(false, &[], ""), None, &ctx.cancel) {
            Ok((code, out, err)) => {
                let _ = ctx.stdout.write_all(&out);
                let _ = ctx.stderr.write_all(&err);
                code
            }
            Err(e) => spawn_error(ctx, &e),
        };
    }

    // Without a path, search stdin if it carries data (`gh pr list | rg "bug"`), otherwise
    // the guest working directory.
    let explicit_stdin = plan.mode == Mode::Search && plan.paths == ["-"];
    if plan.paths.is_empty() || explicit_stdin {
        if plan.mode == Mode::Search {
            let mut first = vec![0u8; 16 * 1024];
            let n = match ctx.stdin.read(&mut first) {
                Ok(n) => n,
                Err(e) => {
                    let _ = writeln!(ctx.stderr, "cloaksh rg: read stdin failed: {e}");
                    return 2;
                }
            };
            if ctx.is_cancelled() {
                return ctx.cancel.exit_code();
            }
            if n > 0 || explicit_stdin || ctx.resolve_mount_path(ctx.cwd).is_none() {
                return run_piped(ctx, &plan, &first[..n]);
            }
        }
        plan.paths = vec![ctx.cwd.to_string()];
    }

    let mut targets = Vec::with_capacity(plan.paths.len());
    for raw in &plan.paths {
        let Some(target) = ctx.resolve_mount_path(raw) else {
            let _ = writeln!(
                ctx.stderr,
                "cloaksh rg: path {raw:?} is outside mounted host workspaces"
            );
            return 2;
        };
        targets.push((raw.clone(), target));
    }

    let mut outcome = Outcome::default();
    let with_filename = targets.len() > 1;
    for (raw, target) in &targets {
        if let Err(e) = search_target(ctx, &plan, raw, target, with_filename, &mut outcome) {
            return spawn_error(ctx, &e);
        }
        if ctx.is_cancelled() {
            return ctx.cancel.exit_code();
        }
    }

    if outcome.failed {
        2
    } else if outcome.matched {
        0
    } else {
        1
    }
}

/// Search one resolved target, returning an error only if `rg` cannot be started.
fn search_target(
    ctx: &mut HostContext<'_>,
    plan: &RgPlan,
    raw: &str,
    target: &ResolvedMountPath,
    with_filename: bool,
    outcome: &mut Outcome,
) -> io::Result<()> {
    let guest_mount = normalize_posix_path(&target.guest_mount);
    let Ok(host_root) = target.host_root.canonicalize() else {
        return missing_target(ctx, raw, outcome);
    };
    let diff = if target.copy_on_write {
        ctx.workspace_diff(&target.guest_mount)
            .filter(|d| !d.is_empty())
    } else {
        None
    };
    let Some(diff) = diff else {
        if !target.host_path.exists() {
            return missing_target(ctx, raw, outcome);
        }
        let path = join_rel(&host_root, &target.rel_path);
        let args = plan.command_line(with_filename, &[], &path.to_string_lossy());
        return run_scan(ctx, &args, &host_root, &guest_mount, outcome);
    };

    let staged: Vec<&str> = diff
        .created
        .iter()
        .chain(&diff.modified)
        .map(String::as_str)
        .collect();
    let deleted: HashSet<&str> = diff.deleted.iter().map(String::as_str).collect();
    if deleted.contains(target.rel_path.as_str()) {
        return missing_target(ctx, raw, outcome);
    }

    // Diff paths name real locations, so follow symlinks that stay inside the mount.
    let staged_target = staged.contains(&target.rel_path.as_str());
    let rel = if staged_target {
        target.rel_path.clone()
    } else {
        real_rel_path(&host_root, &target.rel_path)
    };
    if deleted.contains(rel.as_str()) {
        return missing_target(ctx, raw, outcome);
    }

    let host_path = join_rel(&host_root, &rel);
    let is_file = if staged.contains(&rel.as_str()) {
        ctx.read_workspace_file(&target.guest_mount, &rel).is_some()
    } else {
        host_path.is_file()
    };
    let with_filename = with_filename || !is_file;
    let prefix = if rel.is_empty() {
        String::new()
    } else {
        format!("{rel}/")
    };

    // Scan the host tree without the paths that the overlay replaces or removes.
    let mut found = false;
    if host_path.exists() && !staged.contains(&rel.as_str()) {
        found = true;
        let excludes: Vec<String> = staged
            .iter()
            .chain(&deleted)
            .filter(|p| p.starts_with(&prefix))
            .flat_map(|p| {
                let glob = escape_glob(p);
                [format!("!/{glob}"), format!("!/{glob}/**")]
            })
            .collect();
        let args = plan.command_line(with_filename, &excludes, &host_path.to_string_lossy());
        run_scan(ctx, &args, &host_root, &guest_mount, outcome)?;
    }

    // Scan a mirror holding only the staged files below the target.
    let mirror = tempfile::tempdir()?;
    let mirror_root = mirror.path().canonicalize()?;
    let mut mirrored = false;
    for path in staged
        .iter()
        .filter(|p| **p == rel || p.starts_with(&prefix))
    {
        found = true;
        let Some(bytes) = ctx.read_workspace_file(&target.guest_mount, path) else {
            continue;
        };
        let dst = join_rel(&mirror_root, path);
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&dst, &bytes)?;
        mirrored = true;
    }
    if mirrored {
        let path = join_rel(&mirror_root, &rel);
        let args = plan.command_line(with_filename, &[], &path.to_string_lossy());
        run_scan(ctx, &args, &mirror_root, &guest_mount, outcome)?;
    }
    if !found {
        return missing_target(ctx, raw, outcome);
    }
    Ok(())
}

fn missing_target(ctx: &mut HostContext<'_>, raw: &str, outcome: &mut Outcome) -> io::Result<()> {
    let _ = writeln!(ctx.stderr, "rg: {raw}: No such file or directory");
    outcome.failed = true;
    Ok(())
}

/// Run `rg` with `root` as working directory, so that globs are anchored at the mount root,
/// and show paths below `root` as guest paths.
fn run_scan(
    ctx: &mut HostContext<'_>,
    args: &[String],
    root: &Path,
    guest_mount: &str,
    outcome: &mut Outcome,
) -> io::Result<()> {
    let (code, out, err) = run_captured(args, Some(root), &ctx.cancel)?;
    let root = root.to_string_lossy();
    let _ = ctx
        .stdout
        .write_all(&replace_bytes(&out, &root, guest_mount));
    let _ = ctx
        .stderr
        .write_all(&replace_bytes(&err, &root, guest_mount));
    match code {
        0 => outcome.matched = true,
        1 => {}
        _ => outcome.failed = true,
    }
    Ok(())
}

fn join_rel(root: &Path, rel: &str) -> PathBuf {
    if rel.is_empty() {
        root.to_path_buf()
    } else {
        root.join(rel)
    }
}

/// Resolve symlinks in the part of `rel` that exists on the host.
fn real_rel_path(host_root: &Path, rel: &str) -> String {
    let full = join_rel(host_root, rel);
    full.ancestors()
        .find_map(|dir| {
            let real = dir.canonicalize().ok()?;
            let path = join_rel(&real, full.strip_prefix(dir).ok()?.to_str()?);
            Some(path.strip_prefix(host_root).ok()?.to_str()?.to_string())
        })
        .unwrap_or_else(|| rel.to_string())
}

fn escape_glob(path: &str) -> String {
    let mut escaped = String::with_capacity(path.len());
    for ch in path.chars() {
        if matches!(ch, '[' | ']' | '{' | '}' | '*' | '?' | '\\' | '!') {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped
}

/// Replace every occurrence of `from` without altering other, possibly non-UTF-8, bytes.
fn replace_bytes(bytes: &[u8], from: &str, to: &str) -> Vec<u8> {
    let from = from.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut rest = bytes;
    while let Some(&first) = rest.first() {
        if !from.is_empty() && rest.starts_with(from) {
            out.extend_from_slice(to.as_bytes());
            rest = &rest[from.len()..];
        } else {
            out.push(first);
            rest = &rest[1..];
        }
    }
    out
}

fn run_captured(
    args: &[String],
    cwd: Option<&Path>,
    cancel: &CancellationToken,
) -> io::Result<(i32, Vec<u8>, Vec<u8>)> {
    let mut cmd = Command::new("rg");
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    isolate_process_group(&mut cmd);
    let mut child = cmd.spawn()?;
    let (stdout, stderr) = (child.stdout.take(), child.stderr.take());
    std::thread::scope(|scope| {
        let out = scope.spawn(move || read_all(stdout));
        let err = scope.spawn(move || read_all(stderr));
        let status = wait_or_cancel(&mut child, cancel)?;
        Ok((
            status.map_or_else(|| cancel.exit_code(), exit_status_code),
            out.join().unwrap_or_default(),
            err.join().unwrap_or_default(),
        ))
    })
}

fn read_all(pipe: Option<impl Read>) -> Vec<u8> {
    let mut buf = Vec::new();
    if let Some(mut pipe) = pipe {
        let _ = pipe.read_to_end(&mut buf);
    }
    buf
}

fn run_piped(ctx: &mut HostContext<'_>, plan: &RgPlan, first: &[u8]) -> i32 {
    let mut cmd = Command::new("rg");
    cmd.args(plan.command_line(false, &[], "-"));
    match stream_child(ctx, cmd, first) {
        Ok(code) => code,
        Err(e) => match plan.literal_pattern() {
            Some(pattern) if e.kind() == io::ErrorKind::NotFound => {
                search_literal(ctx, pattern, first)
            }
            _ => spawn_error(ctx, &e),
        },
    }
}

/// Substring search over stdin for hosts without `rg`.
fn search_literal(ctx: &mut HostContext<'_>, pattern: &str, first: &[u8]) -> i32 {
    let mut input = first.to_vec();
    if let Err(e) = ctx.stdin.read_to_end(&mut input) {
        let _ = writeln!(ctx.stderr, "cloaksh rg: read stdin failed: {e}");
        return 2;
    }
    let mut matched = false;
    for line in String::from_utf8_lossy(&input).lines() {
        if line.contains(pattern) {
            let _ = writeln!(ctx.stdout, "{line}");
            matched = true;
        }
    }
    if matched { 0 } else { 1 }
}

fn spawn_error(ctx: &mut HostContext<'_>, err: &io::Error) -> i32 {
    if err.kind() == io::ErrorKind::NotFound {
        let _ = writeln!(ctx.stderr, "cloaksh rg: host `rg` binary not found in PATH");
        127
    } else {
        let _ = writeln!(ctx.stderr, "cloaksh rg: host search failed: {err}");
        2
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<RgPlan, String> {
        RgPlan::parse(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn patterns_and_paths_are_separated_like_ripgrep() {
        for (args, options, patterns, paths) in [
            (
                &["-i", "-C", "2", "bug", "/work/a", "b"][..],
                &["-i", "-C", "2"][..],
                &["bug"][..],
                &["/work/a", "b"][..],
            ),
            (&["-e.", "/etc/passwd"], &[], &["."], &["/etc/passwd"]),
            (&["-ie", "x", "/w"], &["-i"], &["x"], &["/w"]),
            (&["/w", "--regexp=x"], &[], &["x"], &["/w"]),
            (&["-inC2", "x"], &["-i", "-n", "-C", "2"], &["x"], &[]),
            (&["-g=*.rs", "x"], &["-g", "*.rs"], &["x"], &[]),
            (&["--glob", "-x", "x"], &["--glob=-x"], &["x"], &[]),
            (&["--", "--pre", "/w"], &[], &["--pre"], &["/w"]),
            (&["x", "-"], &[], &["x"], &["-"]),
        ] {
            let plan = parse(args).unwrap();
            assert_eq!(plan.options, options, "{args:?}");
            assert_eq!(plan.patterns, patterns, "{args:?}");
            assert_eq!(plan.paths, paths, "{args:?}");
        }
    }

    #[test]
    fn files_mode_treats_every_operand_as_a_path() {
        let plan = parse(&["--files", "/etc"]).unwrap();
        assert_eq!(plan.mode, Mode::ListFiles);
        assert_eq!(plan.paths, ["/etc"]);
        assert_eq!(parse(&["--version"]).unwrap().mode, Mode::Info);
    }

    #[test]
    fn options_reaching_host_programs_or_files_are_rejected() {
        for args in [
            &["--pre", "sh", "x"][..],
            &["--pre=sh", "x"],
            &["--hostname-bin=sh", "x"],
            &["-f/etc/passwd"],
            &["-if", "/etc/passwd"],
            &["--file=/etc/passwd"],
            &["--ignore-file=/etc/passwd", "x"],
            &["-L", "x"],
            &["-iL", "x"],
            &["--follow", "x"],
            &["-z", "x"],
            &["--search-zip", "x"],
            &["--debug", "x"],
            &["--unknown", "x"],
            &["--hidden=1", "x"],
            &["-C"],
            &[],
        ] {
            assert!(parse(args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn command_line_has_a_single_trusted_operand() {
        let plan = parse(&["-e--pre=sh", "-n", "/work"]).unwrap();
        assert_eq!(
            plan.command_line(true, &["!/a".into()], "/host"),
            [
                "--no-config",
                "--with-filename",
                "-n",
                "--glob=!/a",
                "--regexp=--pre=sh",
                "--",
                "/host"
            ]
        );
    }

    #[test]
    fn literal_fallback_requires_a_plain_pattern() {
        assert_eq!(parse(&["bug"]).unwrap().literal_pattern(), Some("bug"));
        assert_eq!(parse(&["-v", "bug"]).unwrap().literal_pattern(), None);
        assert_eq!(parse(&["b.g"]).unwrap().literal_pattern(), None);
    }

    #[test]
    fn path_rewriting_preserves_non_utf8_bytes() {
        assert_eq!(
            replace_bytes(b"/h/r/a:\xff /h/r\n", "/h/r", "/work"),
            b"/work/a:\xff /work\n"
        );
    }

    #[test]
    fn escape_glob_escapes_metacharacters() {
        assert_eq!(escape_glob("b[1].txt"), r"b\[1\].txt");
        assert_eq!(escape_glob("dir/{a,b}*?!\\c"), r"dir/\{a,b\}\*\?\!\\c");
        assert_eq!(escape_glob("plain/file.rs"), "plain/file.rs");
    }
}
