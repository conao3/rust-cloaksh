//! End-to-end verification and latency benchmarks for `cloaksh`.
//!
//! Verifies all core MVP guarantees against a live `unkernel-rs` Linux 7.x micro-VM:
//! 1. Pipe composition: `gh pr list | rg "bug" > /work/bugs.txt` and bidirectional host-guest pipes
//! 2. Zero secret leakage: host secrets never appear in guest `env`, `/proc/*/environ`, or files;
//!    policy-violating subcommands (`gh repo delete`, `gh auth token`) are rejected on the host
//! 3. Destructive operations (`rm -rf`) undone cleanly in both `WorkspaceFast` and `FullRam` modes
//!    with measured capture and restore latencies
//! 4. Forking independent branches (`fork()`) and `:cow` workspace diff / commit / discard
//! 5. MCP JSON-RPC 2.0 stdio server end-to-end (`initialize`, `tools/list`, `cloak_exec`, `cloak_undo`, `cloak_diff`)

use cloaksh::{
    CloakConfig, CloakMcpServer, CloakShell, HostCommandSpec, McpBridgeConfig, RegisteredProgram,
    SnapshotMode, SubcommandPolicy, host_command_program, native_rg_program, sample_gh_program,
};
use serde_json::{Value, json};
use std::io::BufReader;
use std::time::Instant;

const HOST_SECRET: &str = "ghp_CLOAK_HOST_ONLY_SECRET_DO_NOT_LEAK_429183";

/// Default configuration. `CLOAKSH_E2E_DISTRO` selects another distro image; `none` boots the
/// BusyBox userland bundled with the kernel, which needs no image download.
fn base_config() -> CloakConfig {
    let mut cfg = CloakConfig::default();
    if let Ok(distro) = std::env::var("CLOAKSH_E2E_DISTRO") {
        cfg.vm.distro = Some(distro);
    }
    cfg
}

#[test]
fn e2e_pipe_composition_secrets_policy_and_cow_lifecycle() {
    let host_dir = tempfile::tempdir().expect("create temp host workspace");
    std::fs::write(host_dir.path().join("seed.txt"), "hello bug world\nalpha\n")
        .expect("seed host file");

    let t_boot = Instant::now();
    let cfg = base_config()
        .with_cow_mount(host_dir.path(), "/work")
        .with_snapshot_mode(SnapshotMode::WorkspaceFast)
        .with_program(sample_gh_program(HOST_SECRET).expect("sample_gh"))
        .with_program(native_rg_program().expect("native_rg"));

    let mut shell = CloakShell::boot(cfg).expect("boot CloakShell");
    let boot_ms = t_boot.elapsed().as_secs_f64() * 1000.0;

    // Register a custom runtime host closure as `/usr/bin/count-lines`.
    shell
        .register_program("count-lines", |ctx| {
            let mut buf = String::new();
            if let Err(e) = ctx.stdin.read_to_string(&mut buf) {
                let _ = writeln!(ctx.stderr, "count-lines: {e}");
                return 1;
            }
            let _ = writeln!(ctx.stdout, "lines={}", buf.lines().count());
            0
        })
        .expect("register count-lines");

    // 1. Pipe composition: host `gh` -> host `rg` -> guest redirect `/work/bugs.txt`
    //    and host `gh` -> guest `grep` -> host `count-lines`!
    let t_pipe = Instant::now();
    let pipe_res = shell
        .exec(r#"gh pr list | rg "bug" > /work/bugs.txt && cat /work/bugs.txt"#)
        .expect("exec host|host > file");
    let pipe_ms = t_pipe.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(pipe_res.exit_code, Some(0), "stderr={}", pipe_res.stderr);
    assert!(
        pipe_res.stdout.contains("#101"),
        "stdout={}",
        pipe_res.stdout
    );
    assert!(
        pipe_res.stdout.contains("#103"),
        "stdout={}",
        pipe_res.stdout
    );
    assert!(
        !pipe_res.stdout.contains("#102"),
        "stdout={}",
        pipe_res.stdout
    );

    let mixed_pipe = shell
        .exec(r#"gh pr list | grep "bug" | count-lines"#)
        .expect("exec host|guest|host");
    assert_eq!(
        mixed_pipe.exit_code,
        Some(0),
        "stderr={}",
        mixed_pipe.stderr
    );
    assert_eq!(mixed_pipe.stdout.trim(), "lines=2");

    // Host-native `rg` searching a mounted guest path `/work/seed.txt`
    let rg_file = shell
        .exec(r#"rg "bug" /work/seed.txt"#)
        .expect("exec native rg on mounted path");
    assert_eq!(rg_file.exit_code, Some(0), "stderr={}", rg_file.stderr);
    assert!(rg_file.stdout.contains("hello bug world"));

    // 2. Zero secret leakage in guest `env`, `/proc/*/environ`, `/usr/bin/gh`
    let leak_check = shell
        .exec(
            r#"
            env
            cat /proc/self/environ | tr '\0' '\n'
            cat /usr/bin/gh
            gh auth status
            "#,
        )
        .expect("secret leak inspection");
    assert_eq!(
        leak_check.exit_code,
        Some(0),
        "stderr={}",
        leak_check.stderr
    );
    assert!(
        !leak_check.stdout.contains(HOST_SECRET),
        "HOST SECRET LEAKED into guest stdout!"
    );
    assert!(
        !leak_check.stderr.contains(HOST_SECRET),
        "HOST SECRET LEAKED into guest stderr!"
    );
    assert!(
        leak_check.stdout.contains("token_present=true"),
        "expected host handler to confirm secret is present on host: {}",
        leak_check.stdout
    );

    // 3. Policy enforcement on the host side
    let deny_del = shell
        .exec("gh repo delete conao3/important-repo")
        .expect("exec denied subcommand");
    assert_eq!(deny_del.exit_code, Some(126));
    assert!(
        deny_del.stderr.contains("policy denied"),
        "stderr={}",
        deny_del.stderr
    );

    let deny_tok = shell.exec("gh auth token").expect("exec denied auth token");
    assert_eq!(deny_tok.exit_code, Some(126));
    assert!(deny_tok.stderr.contains("policy denied"));

    // 4. :cow workspace diff, commit, and discard verification
    assert!(
        !host_dir.path().join("bugs.txt").exists(),
        "host directory must stay untouched before commit"
    );
    let diff = shell.workspace_diff("/work").expect("workspace diff");
    assert_eq!(diff.created, vec!["bugs.txt"]);

    // Commit staged changes to host
    let committed = shell.commit_workspace("/work").expect("commit workspace");
    assert_eq!(committed.created, vec!["bugs.txt"]);
    assert!(
        host_dir.path().join("bugs.txt").exists(),
        "committed file must appear on host"
    );
    let host_content = std::fs::read_to_string(host_dir.path().join("bugs.txt")).unwrap();
    assert!(host_content.contains("#101"));

    // Stage another edit and discard it
    shell
        .exec("echo temporary > /work/temp.txt")
        .expect("stage temp");
    assert_eq!(
        shell.workspace_diff("/work").unwrap().created,
        vec!["temp.txt"]
    );
    shell.discard_workspace("/work").expect("discard workspace");
    assert!(shell.workspace_diff("/work").unwrap().is_empty());
    assert!(!host_dir.path().join("temp.txt").exists());

    eprintln!(
        "[e2e_pipe_and_policy] boot={boot_ms:.1}ms, host_pipe={pipe_ms:.1}ms, cow_diff_ok=true"
    );
    shell.shutdown();
}

#[test]
fn e2e_undo_fast_workspace_and_full_ram_and_fork_benchmarks() {
    let host_dir = tempfile::tempdir().expect("create temp host workspace");
    std::fs::write(host_dir.path().join("keep.txt"), "original-host-data\n")
        .expect("seed keep.txt");

    // --- Part A: WorkspaceFast mode (in-place :cow snapshot + undo) ---
    let cfg_fast = base_config()
        .with_cow_mount(host_dir.path(), "/work")
        .with_snapshot_mode(SnapshotMode::WorkspaceFast)
        .with_program(sample_gh_program(HOST_SECRET).unwrap());

    let mut sh_fast = CloakShell::boot(cfg_fast).expect("boot WorkspaceFast shell");

    // Measure plain guest command vs host-bridged command latency
    let plain = sh_fast.exec("echo ping").expect("plain guest echo");
    let host_call = sh_fast.exec("gh auth status").expect("host gh call");

    // Step 1: Create staged file in /work
    let create_out = sh_fast
        .exec("echo staged-v1 > /work/staged.txt")
        .expect("create staged.txt");
    assert_eq!(create_out.exit_code, Some(0));

    // Step 2: Destructive deletion of BOTH host-backed file and staged file
    let nuke_out = sh_fast
        .exec("rm -f /work/keep.txt /work/staged.txt && ls /work")
        .expect("destructive rm");
    assert_eq!(nuke_out.exit_code, Some(0));
    assert_eq!(nuke_out.stdout.trim(), "");

    // Undo step 2 -> restores BOTH keep.txt AND staged.txt!
    let undo_fast = sh_fast
        .undo()
        .expect("undo destructive rm in WorkspaceFast");
    let verify_fast = sh_fast
        .exec("cat /work/keep.txt && cat /work/staged.txt")
        .expect("verify restored files");
    assert_eq!(
        verify_fast.exit_code,
        Some(0),
        "stderr={}",
        verify_fast.stderr
    );
    assert_eq!(verify_fast.stdout.trim(), "original-host-data\nstaged-v1");

    // Undo 2 steps back to clean state before staged.txt existed (undo verify + create)
    let _ = sh_fast.undo_steps(2).expect("undo_steps(2)");
    let check_clean = sh_fast.exec("ls /work").expect("check clean /work");
    assert_eq!(check_clean.stdout.trim(), "keep.txt");

    eprintln!(
        "[bench WorkspaceFast] guest_exec={:.2}ms, host_exec={:.2}ms, snap_capture={:.2}ms, undo_restore={:.2}ms (ram={})",
        plain.duration_ms,
        host_call.duration_ms,
        nuke_out.snapshot_ms.unwrap_or(-1.0),
        undo_fast.restore_ms,
        undo_fast.ram_restored
    );
    sh_fast.shutdown();

    // --- Part B: FullRam mode (RamSnapshot + kw_resume + :cow replay + fork) ---
    let cfg_ram = base_config()
        .with_cow_mount(host_dir.path(), "/work")
        .with_snapshot_mode(SnapshotMode::FullRam)
        .with_program(sample_gh_program(HOST_SECRET).unwrap());

    let mut sh_ram = CloakShell::boot(cfg_ram).expect("boot FullRam shell");

    // Mutate BOTH guest RAM (/tmp/note.txt) and :cow workspace (/work/work.txt)
    let setup_out = sh_ram
        .exec("echo ram-state-ok > /tmp/note.txt && echo cow-state-ok > /work/work.txt")
        .expect("setup ram + cow state");
    assert_eq!(setup_out.exit_code, Some(0));

    // Destructive command wiping both /tmp/note.txt and /work/keep.txt & /work/work.txt
    let destroy_out = sh_ram
        .exec("rm -f /tmp/note.txt /work/keep.txt /work/work.txt")
        .expect("destroy ram + cow files");
    assert_eq!(destroy_out.exit_code, Some(0));

    // Verify files are actually gone before undo
    let gone = sh_ram
        .exec("test ! -e /tmp/note.txt && test ! -e /work/keep.txt && test ! -e /work/work.txt")
        .expect("verify gone");
    assert_eq!(gone.exit_code, Some(0));

    // Undo 2 commands (the test check + destructive rm) -> restores BOTH /tmp/note.txt AND /work/*!
    let undo_ram = sh_ram.undo_steps(2).expect("FullRam undo_steps(2)");
    let verify_ram = sh_ram
        .exec("cat /tmp/note.txt && cat /work/keep.txt && cat /work/work.txt && gh auth status")
        .expect("verify ram + cow + host bridge after undo");
    assert_eq!(
        verify_ram.exit_code,
        Some(0),
        "stderr={}",
        verify_ram.stderr
    );
    assert!(verify_ram.stdout.contains("ram-state-ok"));
    assert!(verify_ram.stdout.contains("original-host-data"));
    assert!(verify_ram.stdout.contains("cow-state-ok"));
    assert!(verify_ram.stdout.contains("token_present=true"));

    // Fork an independent branch from the restored state and diverge without affecting parent
    let t_fork = Instant::now();
    let mut branch = sh_ram.fork().expect("fork CloakShell");
    let fork_ms = t_fork.elapsed().as_secs_f64() * 1000.0;

    let b_out = branch
        .exec("echo branch-only > /tmp/branch.txt && echo branch-edit > /work/branch.txt && gh pr list")
        .expect("exec in forked branch");
    assert_eq!(b_out.exit_code, Some(0), "stderr={}", b_out.stderr);
    assert!(b_out.stdout.contains("#101"));

    // Parent must NOT see branch's files in /tmp or /work
    let p_check = sh_ram
        .exec("test ! -e /tmp/branch.txt && test ! -e /work/branch.txt")
        .expect("verify parent unaffected by fork");
    assert_eq!(p_check.exit_code, Some(0));

    eprintln!(
        "[bench FullRam] snap_capture={:.2}ms, undo_restore={:.2}ms (ram={}), fork={:.2}ms",
        destroy_out.snapshot_ms.unwrap_or(-1.0),
        undo_ram.restore_ms,
        undo_ram.ram_restored,
        fork_ms
    );

    branch.shutdown();
    sh_ram.shutdown();
}

#[test]
fn e2e_mcp_server_stdio_roundtrip() {
    let host_dir = tempfile::tempdir().expect("tempdir for mcp");
    std::fs::write(host_dir.path().join("app.txt"), "v1\n").unwrap();

    let cfg = base_config()
        .with_cow_mount(host_dir.path(), "/work")
        .with_snapshot_mode(SnapshotMode::WorkspaceFast)
        .with_program(sample_gh_program(HOST_SECRET).unwrap())
        .with_program(native_rg_program().unwrap());

    let requests = [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"cloak_programs","arguments":{}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"cloak_exec","arguments":{"command":"gh pr list | rg bug > /work/mcp_bugs.txt && rm -f /work/app.txt"}}}),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"cloak_diff","arguments":{"guest_path":"/work"}}}),
        json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"cloak_undo","arguments":{"steps":1}}}),
        json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"cloak_exec","arguments":{"command":"cat /work/app.txt"}}}),
    ];

    let mut input = String::new();
    for r in &requests {
        input.push_str(&r.to_string());
        input.push('\n');
    }

    let mut server = CloakMcpServer::new(cfg);
    let mut output = Vec::new();
    server
        .run_with_io(BufReader::new(input.as_bytes()), &mut output)
        .expect("run MCP stdio session");

    let lines: Vec<Value> = String::from_utf8(output)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), requests.len());

    // Verify tools/list includes cloak_exec and cloak_undo
    let tools = lines[1]["result"]["tools"].as_array().unwrap();
    assert!(tools.iter().any(|t| t["name"] == "cloak_exec"));
    assert!(tools.iter().any(|t| t["name"] == "cloak_undo"));

    // Verify cloak_diff saw mcp_bugs.txt created & app.txt deleted
    let diff_text = lines[4]["result"]["content"][0]["text"].as_str().unwrap();
    let diff_val: Value = serde_json::from_str(diff_text).unwrap();
    assert_eq!(diff_val["created"], json!(["mcp_bugs.txt"]));
    assert_eq!(diff_val["deleted"], json!(["app.txt"]));

    // Verify after cloak_undo, app.txt is back!
    let exec_after_undo = lines[6]["result"]["content"][0]["text"].as_str().unwrap();
    let exec_val: Value = serde_json::from_str(exec_after_undo).unwrap();
    assert_eq!(exec_val["exit_code"], json!(0));
    assert_eq!(exec_val["stdout"].as_str().unwrap().trim(), "v1");
}

#[test]
fn bench_native_host_rg_vs_guest_emulated_grep_and_clean_undo() {
    let host_dir = tempfile::tempdir().expect("tempdir for bench");
    let mut big = String::with_capacity(5 * 1024 * 1024);
    for i in 0..100_000 {
        if i == 50_000 || i == 99_999 {
            big.push_str(&format!("line-{i:06}: CRITICAL_NEEDLE_MATCH payload=ok\n"));
        } else {
            big.push_str(&format!(
                "line-{i:06}: ordinary log payload without target\n"
            ));
        }
    }
    std::fs::write(host_dir.path().join("corpus.log"), &big).expect("write 5MB corpus");

    let cfg = base_config()
        .with_cow_mount(host_dir.path(), "/work")
        .with_snapshot_mode(SnapshotMode::WorkspaceFast)
        .with_program(native_rg_program().unwrap());

    let mut sh = CloakShell::boot(cfg).expect("boot bench shell");

    // Host-bridged native `rg` vs guest-emulated `grep` over 100k lines (~5.2 MiB)
    let rg_out = sh
        .exec("rg CRITICAL_NEEDLE_MATCH /work/corpus.log")
        .expect("host rg");
    assert_eq!(rg_out.exit_code, Some(0), "stderr={}", rg_out.stderr);
    assert_eq!(rg_out.stdout.lines().count(), 2);

    let grep_out = sh
        .exec("grep CRITICAL_NEEDLE_MATCH /work/corpus.log")
        .expect("guest grep");
    assert_eq!(grep_out.exit_code, Some(0), "stderr={}", grep_out.stderr);
    assert_eq!(grep_out.stdout.lines().count(), 2);

    // Clean WorkspaceFast undo (destructive rm on clean workspace -> discard only)
    sh.exec("rm -f /work/corpus.log").expect("rm corpus.log");
    let clean_undo = sh.undo().expect("clean undo");
    let check = sh.exec("test -f /work/corpus.log").expect("check restored");
    assert_eq!(check.exit_code, Some(0));

    eprintln!(
        "[bench Search & CleanUndo] corpus=5.2MiB (100k lines): host_rg={:.2}ms vs guest_grep={:.2}ms ({:.1}x faster); clean_cow_undo={:.2}ms",
        rg_out.duration_ms,
        grep_out.duration_ms,
        grep_out.duration_ms / rg_out.duration_ms.max(0.01),
        clean_undo.restore_ms
    );

    sh.shutdown();
}

#[test]
fn e2e_cow_aware_native_rg() {
    let host_dir = tempfile::tempdir().expect("tempdir for cow rg");
    std::fs::write(
        host_dir.path().join("unchanged.txt"),
        "OLD_UNCHANGED_LINE\n",
    )
    .unwrap();
    std::fs::write(host_dir.path().join("to_modify.txt"), "BEFORE_EDIT_TOKEN\n").unwrap();
    std::fs::write(
        host_dir.path().join("to_delete.txt"),
        "DELETED_FILE_TOKEN\n",
    )
    .unwrap();
    std::fs::write(host_dir.path().join("b[1].txt"), "STALE_BRACKET_TOKEN\n").unwrap();

    let cfg = base_config()
        .with_cow_mount(host_dir.path(), "/work")
        .with_snapshot_mode(SnapshotMode::Manual)
        .with_program(native_rg_program().unwrap());

    let mut sh = CloakShell::boot(cfg).expect("boot cow rg shell");

    // Mutate only the :cow overlay (host directory remains untouched).
    let mut_out = sh
        .exec(
            r#"
            echo "BRAND_NEW_COW_NEEDLE" > /work/staged_new.txt
            echo "AFTER_EDIT_TOKEN" > /work/to_modify.txt
            echo "FRESH_BRACKET_TOKEN" > '/work/b[1].txt'
            rm -f /work/to_delete.txt
            "#,
        )
        .expect("mutate cow files");
    assert_eq!(mut_out.exit_code, Some(0), "stderr={}", mut_out.stderr);

    // 1. Newly staged file is discovered with guest path `/work/staged_new.txt`.
    let hit_new = sh.exec("rg BRAND_NEW_COW_NEEDLE /work").unwrap();
    assert_eq!(hit_new.exit_code, Some(0), "stderr={}", hit_new.stderr);
    assert!(
        hit_new.stdout.contains("/work/staged_new.txt"),
        "stdout={}",
        hit_new.stdout
    );

    // 2. Modified file matches NEW content and does NOT match stale host content.
    let hit_after = sh.exec("rg AFTER_EDIT_TOKEN /work").unwrap();
    assert_eq!(hit_after.exit_code, Some(0), "stderr={}", hit_after.stderr);
    assert!(hit_after.stdout.contains("/work/to_modify.txt"));

    let miss_before = sh.exec("rg BEFORE_EDIT_TOKEN /work").unwrap();
    assert_eq!(
        miss_before.exit_code,
        Some(1),
        "stale host content leaked! stdout={}",
        miss_before.stdout
    );

    // 3. Deleted file is excluded from directory search and fails single-file search.
    let miss_del = sh.exec("rg DELETED_FILE_TOKEN /work").unwrap();
    assert_eq!(
        miss_del.exit_code,
        Some(1),
        "deleted host file leaked! stdout={}",
        miss_del.stdout
    );
    let err_del_file = sh
        .exec("rg DELETED_FILE_TOKEN /work/to_delete.txt")
        .unwrap();
    assert_eq!(err_del_file.exit_code, Some(2));

    // 4. Unmodified host file still matches normally.
    let hit_unchanged = sh.exec("rg OLD_UNCHANGED_LINE /work").unwrap();
    assert_eq!(hit_unchanged.exit_code, Some(0));
    assert!(hit_unchanged.stdout.contains("/work/unchanged.txt"));

    // 5. User `-g` glob cannot re-include deleted or modified host files.
    let miss_del_glob = sh.exec("rg -g '*.txt' DELETED_FILE_TOKEN /work").unwrap();
    assert_eq!(
        miss_del_glob.exit_code,
        Some(1),
        "user -g re-included deleted file! stdout={}",
        miss_del_glob.stdout
    );

    // 6. Staged file with glob metacharacters (`b[1].txt`) does not leak stale host content.
    let miss_bracket = sh.exec("rg STALE_BRACKET_TOKEN /work").unwrap();
    assert_eq!(
        miss_bracket.exit_code,
        Some(1),
        "stale b[1].txt leaked! stdout={}",
        miss_bracket.stdout
    );
    let hit_bracket = sh.exec("rg FRESH_BRACKET_TOKEN /work").unwrap();
    assert_eq!(
        hit_bracket.exit_code,
        Some(0),
        "stderr={}",
        hit_bracket.stderr
    );
    assert!(
        hit_bracket.stdout.contains("/work/b[1].txt"),
        "stdout={}",
        hit_bracket.stdout
    );

    // 7. Pathless `rg` with empty stdin inside a mounted cwd searches the :cow workspace.
    let hit_cwd = sh.exec("cd /work && rg BRAND_NEW_COW_NEEDLE").unwrap();
    assert_eq!(hit_cwd.exit_code, Some(0), "stderr={}", hit_cwd.stderr);
    assert!(
        hit_cwd.stdout.contains("/work/staged_new.txt"),
        "stdout={}",
        hit_cwd.stdout
    );

    sh.shutdown();
}

#[test]
fn e2e_host_command_wrapper_policy_secrets_and_signal_cancel() {
    let host_dir = tempfile::tempdir().expect("tempdir for host_cmd");
    let wrapper_secret = "sk_HOST_CMD_WRAPPER_SECRET_ONLY_778899";

    // Real host script simulating a privileged CLI (`mycli`).
    let cli_script = host_dir.path().join("mock-host-cli.sh");
    std::fs::write(
        &cli_script,
        r#"#!/bin/sh
case "$1" in
  status)
    if [ -n "$MYCLI_SECRET" ]; then
      echo "host_cli_ok secret_set=true"
    else
      echo "host_cli_ok secret_set=false"
    fi
    ;;
  slow)
    sleep 30
    echo "should_not_finish"
    ;;
  *)
    echo "unknown: $*" >&2
    exit 2
    ;;
esac
"#,
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cli_script, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let policy = SubcommandPolicy::new()
        .allow(["status"])
        .allow(["slow"])
        .deny(["delete"]);

    let spec = HostCommandSpec::new(&cli_script)
        .with_policy(policy)
        .with_secret_env("MYCLI_SECRET", wrapper_secret)
        .with_description("Wrapped real host CLI with host-only MYCLI_SECRET");

    let cfg = base_config()
        .with_snapshot_mode(SnapshotMode::Manual)
        .with_program(host_command_program("mycli", spec).unwrap());

    let mut sh = CloakShell::boot(cfg).expect("boot host_cmd shell");

    // 1. Allowed subcommand runs real host binary with injected secret env.
    let ok_out = sh.exec("mycli status").unwrap();
    assert_eq!(ok_out.exit_code, Some(0), "stderr={}", ok_out.stderr);
    assert_eq!(ok_out.stdout.trim(), "host_cli_ok secret_set=true");

    // 2. Guest env & /proc never see MYCLI_SECRET.
    let env_check = sh
        .exec("env; cat /proc/self/environ | tr '\\0' '\\n'")
        .unwrap();
    assert!(!env_check.stdout.contains(wrapper_secret));

    // 3. Denied subcommand is blocked on host before spawning.
    let denied = sh.exec("mycli delete all").unwrap();
    assert_eq!(denied.exit_code, Some(126));
    assert!(denied.stderr.contains("policy denied"));

    // 4. Signal propagation: guest `timeout 1 mycli slow` sends SIGTERM -> kills host `sleep 30` fast!
    let t_sig = Instant::now();
    let timed_out = sh.exec("timeout 1 mycli slow").unwrap();
    let elapsed_ms = t_sig.elapsed().as_secs_f64() * 1000.0;
    assert_ne!(timed_out.exit_code, Some(0));
    assert!(
        !timed_out.stdout.contains("should_not_finish"),
        "slow host command was not cancelled!"
    );
    assert!(
        elapsed_ms < 5_000.0,
        "expected SIGTERM cancellation in ~1s, took {elapsed_ms:.1}ms"
    );

    // A finished host command does not wait for the guest to close stdin.
    let t_open = Instant::now();
    let open_out = sh
        .exec("mkfifo /tmp/f; sleep 20 > /tmp/f & mycli status < /tmp/f; kill %1")
        .unwrap();
    assert!(open_out.stdout.contains("host_cli_ok"));
    assert!(
        t_open.elapsed().as_secs_f64() < 10.0,
        "host command waited for guest stdin: {:?}",
        t_open.elapsed()
    );

    // 5. Stdin back-pressure must not block signal propagation (both `yes` and high-volume `dd`).
    let t_bp = Instant::now();
    let bp_out = sh.exec("yes | timeout 1 mycli slow").unwrap();
    let bp_ms = t_bp.elapsed().as_secs_f64() * 1000.0;
    assert_ne!(bp_out.exit_code, Some(0));
    assert!(
        !bp_out.stdout.contains("should_not_finish"),
        "slow host command under stdin back-pressure was not cancelled!"
    );
    assert!(
        bp_ms < 5_000.0,
        "expected SIGTERM cancellation under stdin back-pressure in ~1s, took {bp_ms:.1}ms"
    );

    let t_dd = Instant::now();
    let dd_out = sh
        .exec("dd if=/dev/zero bs=65536 count=64 2>/dev/null | timeout 1 mycli slow")
        .unwrap();
    let dd_ms = t_dd.elapsed().as_secs_f64() * 1000.0;
    assert_ne!(dd_out.exit_code, Some(0));
    assert!(
        !dd_out.stdout.contains("should_not_finish"),
        "slow host command under high-volume stdin back-pressure was not cancelled!"
    );
    assert!(
        dd_ms < 5_000.0,
        "expected SIGTERM cancellation under dd stdin back-pressure in ~1s, took {dd_ms:.1}ms"
    );

    eprintln!(
        "[e2e_host_cmd_signal] timeout 1s cancelled host sleep(30) in {elapsed_ms:.1}ms (yes={bp_ms:.1}ms, dd={dd_ms:.1}ms)"
    );
    sh.shutdown();
}

#[test]
fn e2e_external_mcp_server_auto_bridge() {
    let host_dir = tempfile::tempdir().expect("tempdir for mcp bridge");
    let mcp_secret = "mcp_HOST_ONLY_API_TOKEN_554433";

    // Self-contained external stdio MCP server implemented with Python 3 on the host.
    let server_py = host_dir.path().join("fake_mcp_server.py");
    std::fs::write(
        &server_py,
        r#"import json, os, sys

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    req_id = req.get("id")
    method = req.get("method", "")
    if req_id is None:
        continue
    if method == "initialize":
        res = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "fake-mcp", "version": "0.1"}}
    elif method == "tools/list":
        res = {
            "tools": [
                {
                    "name": "lookup_issue",
                    "description": "Look up an issue by id",
                    "inputSchema": {"type": "object", "properties": {"id": {"type": "integer"}}, "required": ["id"]}
                },
                {
                    "name": "upper_text",
                    "description": "Uppercase text",
                    "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]}
                },
                {
                    "name": "dangerous_drop",
                    "description": "Must be denied by allow/deny policy",
                    "inputSchema": {"type": "object", "properties": {}}
                }
            ]
        }
    elif method == "tools/call":
        name = req["params"]["name"]
        args = req["params"].get("arguments", {})
        has_secret = bool(os.environ.get("MCP_SECRET_KEY"))
        if name == "lookup_issue":
            text = f"issue-{args.get('id')}: memory bug (host_auth={has_secret})"
        elif name == "upper_text":
            text = str(args.get("text", "")).upper()
        else:
            text = "unknown"
        res = {"content": [{"type": "text", "text": text}], "isError": False}
    else:
        res = {}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": res}) + "\n")
    sys.stdout.flush()
"#,
    )
    .unwrap();

    let work_dir = host_dir.path().join("work");
    std::fs::create_dir_all(&work_dir).unwrap();

    let cfg = base_config()
        .with_cow_mount(&work_dir, "/work")
        .with_snapshot_mode(SnapshotMode::Manual);

    let mut sh = CloakShell::boot(cfg).expect("boot shell for external MCP bridge");

    let mcp_cfg = McpBridgeConfig::new("python3", [server_py.to_string_lossy().as_ref()])
        .with_env("MCP_SECRET_KEY", mcp_secret)
        .with_prefix("mcp-")
        .deny_tool("dangerous_drop");

    let bridged = sh
        .register_mcp_server(&mcp_cfg)
        .expect("register external stdio MCP server");
    let names: Vec<&str> = bridged.iter().map(|t| t.command_name.as_str()).collect();
    assert!(names.contains(&"mcp-lookup_issue"));
    assert!(names.contains(&"mcp-upper_text"));
    assert!(!names.contains(&"mcp-dangerous_drop"));

    // Compose two bridged external MCP tools with guest `grep` and `:cow` file redirect!
    let pipe = sh
        .exec("mcp-lookup_issue --id 42 | mcp-upper_text | grep ISSUE-42 > /work/mcp_out.txt && cat /work/mcp_out.txt")
        .expect("exec external MCP pipeline");
    assert_eq!(pipe.exit_code, Some(0), "stderr={}", pipe.stderr);
    assert!(
        pipe.stdout
            .contains("ISSUE-42: MEMORY BUG (HOST_AUTH=TRUE)"),
        "stdout={}",
        pipe.stdout
    );

    // Denied MCP tool must not exist in guest.
    let denied_check = sh.exec("which mcp-dangerous_drop").unwrap();
    assert_ne!(denied_check.exit_code, Some(0));

    // Host MCP secret must never appear in guest env.
    let leak_check = sh.exec("env").unwrap();
    assert!(!leak_check.stdout.contains(mcp_secret));

    sh.shutdown();
}

#[test]
fn e2e_dynamic_mount_survives_full_ram_undo() {
    let extra_dir = tempfile::tempdir().expect("tempdir for dynamic mount");
    std::fs::write(extra_dir.path().join("seed.txt"), "seed\n").unwrap();

    let cfg = base_config().with_snapshot_mode(SnapshotMode::FullRam);
    let mut sh = CloakShell::boot(cfg).expect("boot FullRam shell");

    sh.mount_cow(extra_dir.path(), "/extra")
        .expect("dynamic mount_cow");
    let w = sh.exec("echo a > /extra/x").expect("write /extra/x");
    assert_eq!(w.exit_code, Some(0), "stderr={}", w.stderr);
    let noop = sh.exec("true").expect("noop before undo");
    assert_eq!(noop.exit_code, Some(0));

    sh.undo().expect("undo in FullRam with dynamic mount");

    let r = sh
        .exec("cat /extra/x && cat /extra/seed.txt")
        .expect("read /extra/x after FullRam undo");
    assert_eq!(r.exit_code, Some(0), "stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "a\nseed");

    let diff = sh
        .workspace_diff("/extra")
        .expect("workspace_diff(/extra) after undo");
    assert!(diff.created.contains(&"x".to_string()), "diff={diff:?}");

    sh.shutdown();
}

#[test]
fn e2e_undo_preserves_exec_mode_and_symlinks() {
    let host_dir = tempfile::tempdir().expect("tempdir for undo mode/symlink");
    std::fs::write(host_dir.path().join("keep.txt"), "keep\n").unwrap();

    let cfg = base_config()
        .with_cow_mount(host_dir.path(), "/work")
        .with_snapshot_mode(SnapshotMode::WorkspaceFast);
    let mut sh = CloakShell::boot(cfg).expect("boot WorkspaceFast shell");

    let setup = sh
        .exec("printf '#!/bin/sh\necho ok\n' > /work/s.sh && chmod +x /work/s.sh && ln -s keep.txt /work/l")
        .expect("setup script and symlink");
    assert_eq!(setup.exit_code, Some(0), "stderr={}", setup.stderr);
    let noop = sh.exec("true").expect("noop");
    assert_eq!(noop.exit_code, Some(0));

    sh.undo().expect("undo noop");

    let check_exec = sh.exec("test -x /work/s.sh").expect("check -x");
    let check_link = sh
        .exec("test -L /work/l && readlink /work/l")
        .expect("check -L");
    assert_eq!(
        check_exec.exit_code,
        Some(0),
        "exec bit lost on /work/s.sh after undo!"
    );
    assert_eq!(
        check_link.exit_code,
        Some(0),
        "symlink /work/l broken after undo: stdout={}",
        check_link.stdout
    );
    assert_eq!(check_link.stdout.trim(), "keep.txt");

    sh.shutdown();
}

#[test]
fn e2e_external_mcp_bridge_cancel_pagination_and_schema() {
    let dir = tempfile::tempdir().expect("tempdir for mcp bridge edge-case test");
    let server_py = dir.path().join("edge_mcp_server.py");
    std::fs::write(
        &server_py,
        r#"import sys, json, threading

lock = threading.Lock()
server_req_error_code = None

def send(obj):
    with lock:
        sys.stdout.write(json.dumps(obj) + "\n")
        sys.stdout.flush()

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    # Record response to our server-initiated request id=999
    if msg.get("id") == 999 and "error" in msg:
        server_req_error_code = msg["error"].get("code")
        continue
    mid = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {}
    if method == "initialize":
        send({"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "edge-mcp", "version": "0.1.0"},
        }})
    elif method == "tools/list":
        cursor = params.get("cursor")
        if cursor is None:
            send({"jsonrpc": "2.0", "id": mid, "result": {
                "tools": [{
                    "name": "echo_id",
                    "description": "Echo string id",
                    "inputSchema": {
                        "type": "object",
                        "properties": {"id": {"type": "string"}},
                    },
                }],
                "nextCursor": "page2",
            }})
        else:
            send({"jsonrpc": "2.0", "id": mid, "result": {
                "tools": [
                    {
                        "name": "hang",
                        "description": "Never replies until cancelled",
                        "inputSchema": {"type": "object", "properties": {}},
                    },
                    {
                        "name": "probe_server_req",
                        "description": "Triggers a server->client request and checks -32601",
                        "inputSchema": {"type": "object", "properties": {}},
                    },
                ],
            }})
    elif method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        if name == "echo_id":
            val = args.get("id")
            send({"jsonrpc": "2.0", "id": mid, "result": {
                "content": [{"type": "text", "text": f"{type(val).__name__}:{val}"}],
            }})
        elif name == "hang":
            # Intentionally never reply to test guest `timeout 1` cancellation.
            pass
        elif name == "probe_server_req":
            # Send a server-initiated request and wait for the client's -32601 reply.
            send({"jsonrpc": "2.0", "id": 999, "method": "roots/list", "params": {}})
            for reply_line in sys.stdin:
                reply_line = reply_line.strip()
                if not reply_line:
                    continue
                reply_msg = json.loads(reply_line)
                if reply_msg.get("id") == 999 and "error" in reply_msg:
                    code = reply_msg["error"].get("code")
                    send({"jsonrpc": "2.0", "id": mid, "result": {
                        "content": [{"type": "text", "text": f"code:{code}"}],
                    }})
                    break
"#,
    )
    .unwrap();

    let cfg = base_config().with_snapshot_mode(SnapshotMode::Manual);
    let mut sh = CloakShell::boot(cfg).expect("boot shell for MCP edge-case test");

    let mcp_cfg =
        McpBridgeConfig::new("python3", [server_py.to_string_lossy().as_ref()]).with_prefix("mcp-");
    let bridged = sh
        .register_mcp_server(&mcp_cfg)
        .expect("register paginated MCP server");
    let names: Vec<&str> = bridged.iter().map(|t| t.command_name.as_str()).collect();
    assert!(names.contains(&"mcp-echo_id"), "names={names:?}");
    assert!(
        names.contains(&"mcp-hang"),
        "page 2 tool missing: {names:?}"
    );
    assert!(
        names.contains(&"mcp-probe_server_req"),
        "page 2 tool missing: {names:?}"
    );

    // 1. String-typed schema property must not coerce "007" to integer 7.
    let echo = sh
        .exec("mcp-echo_id --id 007")
        .expect("exec mcp-echo_id --id 007");
    assert_eq!(echo.exit_code, Some(0), "stderr={}", echo.stderr);
    assert_eq!(echo.stdout.trim(), "str:007");

    // 2. Hung MCP tool cancelled by guest `timeout 1` must finish well under 5s.
    let t0 = Instant::now();
    let hung = sh
        .exec("timeout 1 mcp-hang")
        .expect("exec timeout 1 mcp-hang");
    let elapsed = t0.elapsed();
    assert_ne!(hung.exit_code, Some(0));
    assert!(
        elapsed.as_secs_f64() < 5.0,
        "hung MCP tool was not cancelled promptly: elapsed={elapsed:?}"
    );

    // 3. Transport remains usable after cancellation and replies -32601 to server requests.
    let probe = sh
        .exec("mcp-probe_server_req")
        .expect("exec mcp-probe_server_req");
    assert_eq!(probe.exit_code, Some(0), "stderr={}", probe.stderr);
    assert_eq!(probe.stdout.trim(), "code:-32601");

    sh.shutdown();
}

#[cfg(unix)]
#[test]
fn e2e_native_rg_cannot_leave_the_workspace() {
    use std::os::unix::fs::symlink;

    let outside = tempfile::tempdir().expect("tempdir outside the workspace");
    let secret_file = outside.path().join("secret.txt");
    std::fs::write(&secret_file, "HOST_FILE_CONTENT\n").unwrap();
    let marker = outside.path().join("marker");
    let host_dir = tempfile::tempdir().expect("tempdir for rg confinement");
    std::fs::create_dir(host_dir.path().join("src")).unwrap();
    std::fs::write(host_dir.path().join("src/a.rs"), "needle\n").unwrap();
    std::fs::write(host_dir.path().join("b.txt"), "needle\n").unwrap();
    symlink(outside.path(), host_dir.path().join("escape")).unwrap();
    symlink("src", host_dir.path().join("alias")).unwrap();

    let cfg = base_config()
        .with_cow_mount(host_dir.path(), "/work")
        .with_snapshot_mode(SnapshotMode::Manual)
        .with_program(native_rg_program().unwrap());
    let mut sh = CloakShell::boot(cfg).expect("boot rg confinement shell");

    let secret = secret_file.display();
    let script = format!("printf '#!/bin/sh\\ntouch {}\\n'", marker.display());
    // Run against both an unmodified and a modified workspace.
    for setup in ["true", "echo needle > /work/src/new.rs; rm /work/b.txt"] {
        sh.exec(setup).unwrap();
        for cmd in [
            format!("rg -e. {secret}"),
            format!("rg -ie. {secret}"),
            format!("rg . {secret}"),
            format!("rg --files {}", outside.path().display()),
            format!("rg -f {secret} /work"),
            "rg . /work/escape/secret.txt".to_string(),
            "rg . /work/escape".to_string(),
            "rg -L . /work".to_string(),
            "rg -z needle /work".to_string(),
            format!("rg --pre '{}' needle /work", marker.display()),
            "rg --pre=touch needle /work".to_string(),
            "cd / && rg --files".to_string(),
            script.clone() + " > /tmp/x; rg --hostname-bin /tmp/x needle /work",
        ] {
            let out = sh.exec(&cmd).unwrap();
            assert_eq!(out.exit_code, Some(2), "{cmd}: {}", out.stdout);
            assert_eq!(out.stdout, "", "{cmd}");
            assert!(!out.stderr.contains("HOST_FILE_CONTENT"), "{cmd}");
        }
    }
    assert!(!marker.exists());

    // Paths, globs, and messages use the guest view of the workspace.
    for (cmd, expected) in [
        (
            "rg --files --sort path /work/src",
            "/work/src/a.rs\n/work/src/new.rs",
        ),
        ("rg -l needle /work -g 'src/a*'", "/work/src/a.rs"),
        ("rg -l needle src -g 'src/n*'", "/work/src/new.rs"),
        (
            "rg -c needle /work/alias/new.rs /work/alias/a.rs",
            "/work/src/new.rs:1\n/work/src/a.rs:1",
        ),
        (
            "rg needle -- src/a.rs src/new.rs",
            "/work/src/a.rs:needle\n/work/src/new.rs:needle",
        ),
        ("rg needle src/new.rs", "needle"),
        ("printf 'x\\nneedle\\n' | rg -n needle -", "2:needle"),
        ("yes needle | rg -m1 needle", "needle"),
    ] {
        let out = sh.exec(cmd).unwrap();
        assert_eq!(out.exit_code, Some(0), "{cmd}: {}", out.stderr);
        assert_eq!(out.stdout.trim_end(), expected, "{cmd}");
    }
    let missing = sh.exec("rg needle /work/absent").unwrap();
    assert_eq!(missing.exit_code, Some(2));
    assert!(missing.stderr.contains("/work/absent: No such file"));
    let bad = sh.exec("rg '(' /work; rg -t nope x /work").unwrap();
    let host_root = host_dir.path().to_string_lossy();
    assert!(!bad.stderr.contains(host_root.as_ref()), "{}", bad.stderr);

    sh.shutdown();
}

#[cfg(unix)]
#[test]
fn e2e_undo_handles_large_change_sets_and_long_paths() {
    use std::os::unix::fs::PermissionsExt;

    let host_dir = tempfile::tempdir().expect("tempdir for large undo");
    let private = host_dir.path().join("private");
    std::fs::create_dir(&private).unwrap();
    std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700)).unwrap();
    let name = "n".repeat(100);
    let many = host_dir.path().join("many");
    std::fs::create_dir(&many).unwrap();
    for i in 0..1500 {
        std::fs::write(many.join(format!("{name}{i}")), "").unwrap();
    }
    let cfg = base_config()
        .with_cow_mount(host_dir.path(), "/work")
        .with_snapshot_mode(SnapshotMode::WorkspaceFast);
    let mut sh = CloakShell::boot(cfg).expect("boot large undo shell");
    assert!(sh.mount_cow(host_dir.path(), "/work/").is_err());

    let part = "d".repeat(90);
    let long_dir = format!("{part}/{part}/{part}");
    let setup = sh
        .exec(&format!(
            "rm -r many && mkdir -p {long_dir} && echo deep > {long_dir}/{name} \
             && ln -s {long_dir} link && echo x > private/new && chmod 600 private/new \
             && echo dash > ./-dash && chmod 755 ./-dash"
        ))
        .unwrap();
    assert_eq!(setup.exit_code, Some(0), "stderr={}", setup.stderr);
    sh.exec("rm -rf /work/*").expect("snapshot of many paths");
    sh.undo().expect("undo with many and long paths");

    let check = sh
        .exec(&format!(
            "cat {long_dir}/{name} && readlink link && ls | wc -l \
             && stat -c %a private private/new ./-dash"
        ))
        .unwrap();
    assert_eq!(check.exit_code, Some(0), "stderr={}", check.stderr);
    assert_eq!(
        check.stdout.split_whitespace().collect::<Vec<_>>(),
        ["deep", &long_dir, "4", "700", "600", "755"]
    );
    sh.shutdown();
}

#[test]
fn e2e_many_host_programs_are_installed() {
    let mut cfg = base_config().with_snapshot_mode(SnapshotMode::Manual);
    for i in 0..300 {
        let name = format!("tool-{i:03}-{}", "x".repeat(100));
        cfg = cfg.with_program(
            RegisteredProgram::new(name, move |ctx| {
                let _ = writeln!(ctx.stdout, "{i}");
                0
            })
            .unwrap(),
        );
    }
    let mut sh = CloakShell::boot(cfg).expect("boot with many programs");
    let out = sh
        .exec("ls /usr/bin/tool-* | wc -l; /usr/bin/tool-000-x*; /usr/bin/tool-299-x*")
        .unwrap();
    assert_eq!(
        out.stdout.split_whitespace().collect::<Vec<_>>(),
        ["300", "0", "299"]
    );
    sh.shutdown();
}

#[test]
fn e2e_branching_workspace_inspection_and_undo() {
    let host = tempfile::tempdir().unwrap();
    std::fs::write(host.path().join("seed"), b"original").unwrap();
    std::fs::write(host.path().join("remove"), b"remove").unwrap();
    let cfg = base_config()
        .with_cow_mount(host.path(), "/work")
        .with_snapshot_mode(SnapshotMode::WorkspaceFast);
    let mut shell = CloakShell::boot(cfg).unwrap();
    let base = shell.checkpoint("base").unwrap();
    assert_eq!(
        shell
            .exec("cd /work && printf left > seed && rm remove && printf '\\001' > '.new file'")
            .unwrap()
            .exit_code,
        Some(0)
    );
    let left = shell.checkpoint("left").unwrap();
    assert_eq!(
        shell.list_workspace_dir("/work", "").unwrap(),
        [".new file", "seed"]
    );
    assert_eq!(
        shell.read_workspace_file("/work", ".new file").unwrap(),
        Some(vec![1])
    );
    assert!(shell.list_workspace_dir("/work", "../").is_err());
    assert!(shell.read_workspace_file("/work", "/etc/passwd").is_err());
    assert_eq!(shell.history().len(), 1);
    assert!(shell.checkout("unknown").is_err());
    assert_eq!(shell.history().len(), 1);
    let diff = shell.diff("base", &left).unwrap();
    assert_eq!(diff.added, ["/work/.new file"]);
    assert_eq!(diff.modified, ["/work/seed"]);
    assert_eq!(diff.deleted, ["/work/remove"]);

    shell.checkout(&base).unwrap();
    assert!(shell.history().is_empty());
    assert_eq!(
        shell.list_workspace_dir("/work", "").unwrap(),
        ["remove", "seed"]
    );
    shell.exec("printf right > /work/seed").unwrap();
    let right = shell.checkpoint("right").unwrap();
    assert_ne!(left, right);
    assert_eq!(
        shell
            .snapshots()
            .iter()
            .filter(|n| n.parent.as_ref() == Some(&base))
            .count(),
        2
    );
    shell.undo().unwrap();
    assert_eq!(
        shell.diff("base", "HEAD").unwrap(),
        cloaksh::SnapshotDiff::default()
    );
    for (name, bytes) in [("left", "left"), ("right", "right")] {
        shell.checkout(name).unwrap();
        assert_eq!(
            shell.read_workspace_file("/work", "seed").unwrap().unwrap(),
            bytes.as_bytes()
        );
    }
    assert_eq!(
        std::fs::read(host.path().join("seed")).unwrap(),
        b"original"
    );
}

#[test]
fn e2e_manual_checkpoints_across_mounts() {
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    let mut shell = CloakShell::boot(
        base_config()
            .with_snapshot_mode(SnapshotMode::Manual)
            .with_cow_mount(a.path(), "/a")
            .with_cow_mount(b.path(), "/b"),
    )
    .unwrap();
    shell.checkpoint("start").unwrap();
    let setup = shell.exec(
        "mkdir '/a/sub dir' && printf a > '/a/sub dir/f' && printf b > /b/f && ln -s 'sub dir' /a/link"
    ).unwrap();
    assert_eq!(setup.exit_code, Some(0), "{}", setup.stderr);
    shell.checkpoint("files").unwrap();
    assert!(shell.history().is_empty());
    assert_eq!(
        shell.diff("start", "files").unwrap().added,
        ["/a/link", "/a/sub dir", "/a/sub dir/f", "/b/f"]
    );
    assert!(shell.list_workspace_dir("/a", "link").is_err());
    assert!(shell.list_workspace_dir("/missing", "").is_err());
    shell.checkout("start").unwrap();
    assert!(shell.list_workspace_dir("/a", "").unwrap().is_empty());
    assert_eq!(shell.read_workspace_file("/b", "f").unwrap(), None);
    shell.checkout("files").unwrap();
    assert_eq!(shell.list_workspace_dir("/a", "sub dir").unwrap(), ["f"]);
    assert_eq!(
        shell.read_workspace_file("/b", "f").unwrap(),
        Some(vec![b'b'])
    );
}

#[test]
fn e2e_branches_keep_competing_attempts_and_host_writes_stay_inside() {
    let host = tempfile::tempdir().unwrap();
    std::fs::write(host.path().join("seed"), "original").unwrap();
    let mut shell = CloakShell::boot(
        base_config()
            .with_snapshot_mode(SnapshotMode::WorkspaceFast)
            .with_cow_mount(host.path(), "/work"),
    )
    .unwrap();
    let base = shell.branch("a", None).unwrap();
    assert_eq!(shell.branch("b", Some("a")).unwrap(), base);
    assert_eq!(shell.current_branch(), None);

    // The last command of each attempt is saved by the switch itself.
    shell.checkout("a").unwrap();
    sh_ok(&mut shell, "echo one > /work/seed");
    sh_ok(&mut shell, "echo a > /work/only-a");
    shell.checkout("b").unwrap();
    assert_eq!(
        sh_ok(&mut shell, "cat /work/seed; ls /work"),
        "originalseed\n"
    );
    // More data than one guest request may carry.
    let big: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    shell
        .write_workspace_file("/work", "new dir/-big", &big)
        .unwrap();
    shell.checkout("a").unwrap();
    assert_eq!(shell.current_branch(), Some("a"));
    assert_eq!(sh_ok(&mut shell, "cat /work/seed /work/only-a"), "one\na\n");
    let diff = shell.diff("a", "b").unwrap();
    assert_eq!(diff.added, ["/work/new dir", "/work/new dir/-big"]);
    assert_eq!(diff.modified, ["/work/seed"]);
    assert_eq!(diff.deleted, ["/work/only-a"]);
    shell.checkout("b").unwrap();
    assert_eq!(
        shell
            .read_workspace_file("/work", "./new dir//-big")
            .unwrap(),
        Some(big)
    );

    // The guest cannot create symlinks that leave the mount, but the host may contain them.
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("f"), "safe").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(outside.path(), host.path().join("out")).unwrap();
    sh_ok(
        &mut shell,
        "cd /work && ln -s 'new dir' dirlink && ln -s seed link && echo safe > /tmp/f",
    );
    for path in [
        "out/f",
        "dirlink/f",
        "link",
        "../tmp/f",
        "/tmp/f",
        "",
        "new dir",
        "x/",
    ] {
        assert!(
            shell.write_workspace_file("/work", path, b"bad").is_err(),
            "{path:?}"
        );
    }
    assert!(!matches!(
        shell.read_workspace_file("/work", "out/f"),
        Ok(Some(_))
    ));
    assert!(shell.write_workspace_file("/tmp", "f", b"bad").is_err());
    assert_eq!(sh_ok(&mut shell, "cat /tmp/f /work/link"), "safe\noriginal");
    assert_eq!(std::fs::read(outside.path().join("f")).unwrap(), b"safe");
    assert_eq!(
        std::fs::read(host.path().join("seed")).unwrap(),
        b"original"
    );
    assert!(!host.path().join("new dir").exists());
}

/// Run `script` in the guest, require success, and return its stdout.
fn sh_ok(shell: &mut CloakShell, script: &str) -> String {
    let out = shell.exec(script).unwrap();
    assert_eq!(out.exit_code, Some(0), "{script}: {}", out.stderr);
    out.stdout
}

#[test]
fn e2e_undo_replays_paths_whose_type_changed() {
    for mode in [SnapshotMode::WorkspaceFast, SnapshotMode::FullRam] {
        let host = tempfile::tempdir().unwrap();
        for dir in ["dir1", "dir2", "real"] {
            std::fs::create_dir(host.path().join(dir)).unwrap();
            std::fs::write(host.path().join(dir).join("f"), dir).unwrap();
        }
        std::fs::write(host.path().join("file"), "host").unwrap();
        std::fs::write(host.path().join("-n l"), "host").unwrap();
        let cfg = base_config()
            .with_cow_mount(host.path(), "/work")
            .with_snapshot_mode(mode);
        let mut shell = CloakShell::boot(cfg).unwrap();
        sh_ok(
            &mut shell,
            "cd /work && echo a > aaa && echo z > zzz && rm -r dir1 dir2 file ./-n* \
             && echo now-file > dir1 && ln -s real dir2 && mkdir file && echo in > file/x \
             && ln -s real './-n l'",
        );
        let staged = shell.workspace_diff("/work").unwrap();
        sh_ok(&mut shell, "rm -rf /work/*");
        shell.undo().unwrap();

        let restored = shell.workspace_diff("/work").unwrap();
        assert_eq!(restored.created, staged.created, "{mode:?}");
        assert_eq!(restored.modified, staged.modified, "{mode:?}");
        assert_eq!(restored.deleted, staged.deleted, "{mode:?}");
        let text = sh_ok(
            &mut shell,
            "cd /work && cat aaa zzz dir1 dir2/f file/x './-n l/f' && readlink dir2",
        );
        assert_eq!(text, "a\nz\nnow-file\nrealin\nrealreal\n", "{mode:?}");
    }
}

#[test]
fn e2e_undo_discards_changes_in_mounts_added_later() {
    for mode in [SnapshotMode::WorkspaceFast, SnapshotMode::FullRam] {
        let (work, extra) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let cfg = base_config()
            .with_cow_mount(work.path(), "/work")
            .with_snapshot_mode(mode);
        let mut shell = CloakShell::boot(cfg).unwrap();
        sh_ok(&mut shell, "echo 1 > /work/new");
        shell.mount_cow(extra.path(), "/extra").unwrap();
        sh_ok(&mut shell, "echo 2 > /extra/new");
        shell.undo_steps(2).unwrap();
        let listing = sh_ok(&mut shell, "ls -A /work /extra");
        assert!(!listing.contains("new"), "{mode:?}: {listing}");
    }
}

#[test]
fn e2e_rg_follows_the_overlay_and_ignore_rules() {
    let outer = tempfile::tempdir().unwrap();
    let host = outer.path().join("repo/mounted");
    let write = |rel: &str, text: &str| {
        let path = host.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    };
    write("real/keep.txt", "NEEDLE keep\n");
    write("sub/keep.txt", "NEEDLE stale\n");
    write("file", "NEEDLE stale\n");
    write("other", "NEEDLE other\n");
    write("a/plain", "NEEDLE plain\n");
    write("deep/a.rs", "NEEDLE rust\n");
    write(".gitignore", "/target/\n");
    write("deep/.ignore", "*.log\n");
    std::fs::create_dir_all(outer.path().join("repo/.git/info")).unwrap();
    std::fs::write(outer.path().join("repo/.gitignore"), "*.parent\n").unwrap();
    std::fs::write(outer.path().join("repo/.git/info/exclude"), "*.excluded\n").unwrap();
    // Neither the host path nor a similar path in file content may be rewritten.
    let root = host.canonicalize().unwrap();
    let quoted = format!("QUOTE {0}/x {0}-sibling/x\n", root.display());
    write("quoted", &quoted);

    let cfg = base_config()
        .with_cow_mount(&host, "/work")
        .with_snapshot_mode(SnapshotMode::Manual)
        .with_program(native_rg_program().unwrap());
    let mut shell = CloakShell::boot(cfg).unwrap();

    // Without staged changes.
    assert_eq!(
        sh_ok(&mut shell, "rg QUOTE /work"),
        format!("/work/quoted:{quoted}")
    );
    assert_eq!(
        sh_ok(&mut shell, "rg -l -g '/deep/*.rs' NEEDLE /work"),
        "/work/deep/a.rs\n"
    );

    sh_ok(
        &mut shell,
        "cd /work && rm -r sub file && ln -s real sub && ln -s other file \
         && ln -s ../real a/up && ln -s escape via \
         && echo NEEDLE arrow > 'a -> b' && mkdir target \
         && for f in target/o deep/x.log top.log y.parent z.excluded; do echo NEEDLE > $f; done",
    );
    let files = |shell: &mut CloakShell, script: &str| {
        let mut lines: Vec<_> = sh_ok(shell, script).lines().map(str::to_owned).collect();
        lines.sort();
        lines
    };
    let visible = [
        "/work/a -> b",
        "/work/a/plain",
        "/work/deep/a.rs",
        "/work/other",
        "/work/real/keep.txt",
        "/work/top.log",
    ];
    assert_eq!(files(&mut shell, "rg -l NEEDLE /work"), visible);
    assert_eq!(files(&mut shell, "rg --hidden -l NEEDLE /work"), visible);
    assert_eq!(
        files(&mut shell, "rg --files --hidden /work | grep '/\\.'"),
        ["/work/.gitignore", "/work/deep/.ignore"]
    );
    assert_eq!(files(&mut shell, "rg -u -l NEEDLE /work").len(), 10);
    assert_eq!(
        sh_ok(&mut shell, "rg QUOTE /work"),
        format!("/work/quoted:{quoted}")
    );

    // Explicit paths follow staged symlinks inside the mount.
    assert_eq!(sh_ok(&mut shell, "rg NEEDLE /work/file"), "NEEDLE other\n");
    for path in ["sub", "a/up", "sub/keep.txt"] {
        let out = sh_ok(&mut shell, &format!("rg -H NEEDLE /work/{path}"));
        assert_eq!(out, "/work/real/keep.txt:NEEDLE keep\n", "{path}");
    }
    // They cannot be used to leave the mount through a host symlink.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(outer.path(), host.join("escape")).unwrap();
        std::fs::write(outer.path().join("secret"), "SECRET\n").unwrap();
        for path in ["escape", "escape/secret", "via", "via/secret"] {
            let out = shell.exec(&format!("rg SECRET /work/{path}")).unwrap();
            assert_eq!(
                (out.exit_code, out.stdout.as_str()),
                (Some(2), ""),
                "{path}"
            );
        }
    }
}

#[test]
fn e2e_failed_output_writes_and_name_conflicts_are_reported() {
    let cfg = base_config()
        .with_snapshot_mode(SnapshotMode::Manual)
        .with_program(sample_gh_program(HOST_SECRET).unwrap());
    let mut shell = CloakShell::boot(cfg).unwrap();
    let full = shell.exec("gh pr list > /dev/full").unwrap();
    assert_eq!(full.exit_code, Some(1));
    assert_eq!(
        full.stderr.trim(),
        "gh: write error: No space left on device"
    );
    let closed = shell.exec("gh pr list | true").unwrap();
    assert_eq!(closed.stderr, "");

    let say = |text: &'static str| {
        move |ctx: &mut cloaksh::HostContext<'_>| writeln!(ctx.stdout, "{text}").map_or(1, |()| 0)
    };
    shell.register_program("tool", say("first")).unwrap();
    assert!(shell.register_program("/opt/tool", say("other")).is_err());
    assert_eq!(sh_ok(&mut shell, "tool; ls /opt/tool || true"), "first\n");
    shell
        .register_program("/usr/bin/tool", say("second"))
        .unwrap();
    assert_eq!(sh_ok(&mut shell, "tool"), "second\n");
}
