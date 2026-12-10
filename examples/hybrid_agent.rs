//! Example demonstrating `cloaksh` as an embedded Rust library:
//! - Mount a temporary workspace in `:cow` mode
//! - Register host-side policy-enforced (`gh`) and native-speed (`rg`) commands
//! - Compose host tools with Linux shell pipes & redirects (`gh pr list | rg bug > /work/bugs.txt`)
//! - Verify host secrets never leak into guest `env` / `/proc` and denied subcommands fail
//! - Perform a destructive deletion and restore with `undo()`

use cloaksh::{CloakConfig, CloakShell, SnapshotMode, native_rg_program, sample_gh_program};

fn main() -> cloaksh::Result<()> {
    let dir = tempfile::tempdir()?;
    std::fs::write(dir.path().join("important.txt"), "production config v1\n")?;

    let cfg = CloakConfig::default()
        .with_offline(true)
        .with_cow_mount(dir.path(), "/work")
        .with_snapshot_mode(SnapshotMode::FullRam)
        .with_program(sample_gh_program(
            "ghp_SUPER_SECRET_HOST_ONLY_TOKEN_987654",
        )?)
        .with_program(native_rg_program()?);

    let mut shell = CloakShell::boot(cfg)?;

    // Register a custom dynamic Rust closure at runtime as `/usr/bin/upper`.
    shell.register_program("upper", |ctx| match ctx.read_stdin_to_string() {
        Ok(text) => {
            let _ = write!(ctx.stdout, "{}", text.to_uppercase());
            0
        }
        Err(e) => {
            let _ = writeln!(ctx.stderr, "upper: {e}");
            1
        }
    })?;

    // 1. Compose two host tools + Linux redirect in a real shell pipeline.
    let pipe =
        shell.exec(r#"gh pr list | rg "bug" | upper > /work/bugs.txt && cat /work/bugs.txt"#)?;
    println!(
        "=== Pipeline output (exit {:?}, {:.1} ms) ===\n{}",
        pipe.exit_code, pipe.duration_ms, pipe.stdout
    );

    // 2. Policy violation rejected on the host side.
    let denied = shell.exec("gh repo delete org/prod")?;
    println!(
        "=== Policy check (exit {:?}) ===\n{}",
        denied.exit_code,
        denied.stderr.trim()
    );

    // 3. Destructive command inside the VM, followed by undo().
    shell.exec("rm -f /work/important.txt && ls /work")?;
    let report = shell.undo()?;
    let restored = shell.exec("cat /work/important.txt")?;
    println!(
        "=== Undo restored snapshot #{} in {:.2} ms ===\n/work/important.txt => {}",
        report.snapshot_id,
        report.restore_ms,
        restored.stdout.trim()
    );

    // 4. Inspect :cow workspace diff (host directory is still untouched until commit).
    let diff = shell.workspace_diff("/work")?;
    println!("=== Staged :cow diff ===\n{diff:?}");
    println!(
        "Host directory untouched before commit: {}",
        !dir.path().join("bugs.txt").exists()
    );

    shell.shutdown();
    Ok(())
}
