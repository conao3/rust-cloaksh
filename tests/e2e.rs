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

use serde_json::{Value, json};
use std::io::BufReader;
use std::time::Instant;
use cloaksh::{
    SnapshotMode, CloakConfig, CloakMcpServer, CloakShell, native_rg_program, sample_gh_program,
};

const HOST_SECRET: &str = "ghp_CLOAK_HOST_ONLY_SECRET_DO_NOT_LEAK_429183";

#[test]
fn e2e_pipe_composition_secrets_policy_and_cow_lifecycle() {
    let host_dir = tempfile::tempdir().expect("create temp host workspace");
    std::fs::write(host_dir.path().join("seed.txt"), "hello bug world\nalpha\n")
        .expect("seed host file");

    let t_boot = Instant::now();
    let cfg = CloakConfig::default()
        .with_offline(true)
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
    assert!(pipe_res.stdout.contains("#101"), "stdout={}", pipe_res.stdout);
    assert!(pipe_res.stdout.contains("#103"), "stdout={}", pipe_res.stdout);
    assert!(!pipe_res.stdout.contains("#102"), "stdout={}", pipe_res.stdout);

    let mixed_pipe = shell
        .exec(r#"gh pr list | grep "bug" | count-lines"#)
        .expect("exec host|guest|host");
    assert_eq!(mixed_pipe.exit_code, Some(0), "stderr={}", mixed_pipe.stderr);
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
    assert_eq!(leak_check.exit_code, Some(0), "stderr={}", leak_check.stderr);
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

    let deny_tok = shell
        .exec("gh auth token")
        .expect("exec denied auth token");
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
    shell.exec("echo temporary > /work/temp.txt").expect("stage temp");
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
    let cfg_fast = CloakConfig::default()
        .with_offline(true)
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
    let undo_fast = sh_fast.undo().expect("undo destructive rm in WorkspaceFast");
    let verify_fast = sh_fast
        .exec("cat /work/keep.txt && cat /work/staged.txt")
        .expect("verify restored files");
    assert_eq!(verify_fast.exit_code, Some(0), "stderr={}", verify_fast.stderr);
    assert_eq!(
        verify_fast.stdout.trim(),
        "original-host-data\nstaged-v1"
    );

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
    let cfg_ram = CloakConfig::default()
        .with_offline(true)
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
    assert_eq!(verify_ram.exit_code, Some(0), "stderr={}", verify_ram.stderr);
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

    let cfg = CloakConfig::default()
        .with_offline(true)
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
            big.push_str(&format!("line-{i:06}: ordinary log payload without target\n"));
        }
    }
    std::fs::write(host_dir.path().join("corpus.log"), &big).expect("write 5MB corpus");

    let cfg = CloakConfig::default()
        .with_offline(true)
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
