use clap::{Parser, Subcommand, ValueEnum};
use cloaksh::{
    CloakConfig, CloakMcpServer, CloakShell, SnapshotMode, native_rg_program, sample_gh_program,
};
use std::io::{self, BufRead, Write};

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliSnapshotMode {
    FullRam,
    WorkspaceFast,
    Manual,
}

impl From<CliSnapshotMode> for SnapshotMode {
    fn from(v: CliSnapshotMode) -> Self {
        match v {
            CliSnapshotMode::FullRam => SnapshotMode::FullRam,
            CliSnapshotMode::WorkspaceFast => SnapshotMode::WorkspaceFast,
            CliSnapshotMode::Manual => SnapshotMode::Manual,
        }
    }
}

#[derive(Parser)]
#[command(
    name = "cloaksh",
    version,
    about = "Hybrid Linux shell for AI agents on unkernel-rs (host-bridged commands + :cow + snapshot undo)"
)]
struct Cli {
    /// Mount host directories (`host:guest[:ro|:rw|:cow]`), repeatable.
    #[arg(short = 'm', long = "mount", global = true)]
    mounts: Vec<String>,

    /// Snapshot strategy before each command.
    #[arg(long = "snapshot-mode", value_enum, default_value_t = CliSnapshotMode::FullRam, global = true)]
    snapshot_mode: CliSnapshotMode,

    /// Use cached unkernel artifacts only (no network downloads).
    #[arg(long, global = true)]
    offline: bool,

    /// Enable built-in sample host commands (`gh` with host-only token and native `rg`).
    #[arg(long = "sample-tools", default_value_t = true, global = true)]
    sample_tools: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Execute a single shell command inside cloaksh and print stdout/stderr.
    Exec {
        /// Print staged :cow workspace diff after execution.
        #[arg(long)]
        show_diff: bool,

        /// Shell command string executed via `sh -c`.
        #[arg(required = true)]
        cmd: Vec<String>,
    },
    /// Interactive hybrid shell REPL with built-in `:undo`, `:diff`, `:commit`, `:discard`, `:history`, `:programs`.
    Repl,
    /// Run the JSON-RPC 2.0 MCP server over stdio for AI agents.
    Mcp,
}

fn build_config(cli: &Cli) -> cloaksh::Result<CloakConfig> {
    let mut cfg = CloakConfig::default()
        .with_snapshot_mode(cli.snapshot_mode.into())
        .with_offline(cli.offline);
    for spec in &cli.mounts {
        cfg = cfg.with_mount_spec(spec)?;
    }
    if cli.sample_tools {
        let host_token = std::env::var("CLOAK_GH_TOKEN")
            .unwrap_or_else(|_| "ghp_host_only_demo_secret_token".to_string());
        cfg = cfg
            .with_program(sample_gh_program(host_token)?)
            .with_program(native_rg_program()?);
    }
    Ok(cfg)
}

fn main() {
    let cli = Cli::parse();
    if let Err(err) = run(cli) {
        eprintln!("cloaksh error: {err}");
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> cloaksh::Result<()> {
    let cfg = build_config(&cli)?;
    match cli.command {
        Commands::Exec { show_diff, cmd } => {
            let cmd_str = cmd.join(" ");
            let mut shell = CloakShell::boot(cfg)?;
            let out = shell.exec(&cmd_str)?;
            io::stdout().write_all(&out.stdout_bytes)?;
            io::stderr().write_all(&out.stderr_bytes)?;
            if show_diff {
                let diffs = shell.diff_all_workspaces()?;
                eprintln!("{}", serde_json::to_string_pretty(&diffs)?);
            }
            let code = out.exit_code.unwrap_or(1);
            shell.shutdown();
            if code != 0 {
                std::process::exit(code);
            }
            Ok(())
        }
        Commands::Repl => run_repl(cfg),
        Commands::Mcp => {
            let mut server = CloakMcpServer::new(cfg);
            server.run_stdio()
        }
    }
}

fn run_repl(cfg: CloakConfig) -> cloaksh::Result<()> {
    let mut shell = CloakShell::boot(cfg)?;
    eprintln!(
        "cloaksh ready. Commands: :undo [n], :diff, :commit [path], :discard [path], :history, :programs, :quit"
    );
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line_res in stdin.lock().lines() {
        print!("cloaksh> ");
        stdout.flush()?;
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == ":quit" || trimmed == ":exit" {
            break;
        } else if let Some(rest) = trimmed.strip_prefix(":undo") {
            let steps: usize = rest.trim().parse().unwrap_or(1);
            match shell.undo_steps(steps) {
                Ok(rep) => println!(
                    "[undo] restored snapshot #{} in {:.2} ms (ram={})",
                    rep.snapshot_id, rep.restore_ms, rep.ram_restored
                ),
                Err(e) => eprintln!("[undo error] {e}"),
            }
        } else if trimmed == ":diff" {
            let diffs = shell.diff_all_workspaces()?;
            println!("{}", serde_json::to_string_pretty(&diffs)?);
        } else if let Some(rest) = trimmed.strip_prefix(":commit") {
            let path = if rest.trim().is_empty() {
                "/work"
            } else {
                rest.trim()
            };
            match shell.commit_workspace(path) {
                Ok(diff) => println!("{}", serde_json::to_string_pretty(&diff)?),
                Err(e) => eprintln!("[commit error] {e}"),
            }
        } else if let Some(rest) = trimmed.strip_prefix(":discard") {
            let path = if rest.trim().is_empty() {
                "/work"
            } else {
                rest.trim()
            };
            match shell.discard_workspace(path) {
                Ok(()) => println!("[discard] reverted {path}"),
                Err(e) => eprintln!("[discard error] {e}"),
            }
        } else if trimmed == ":history" {
            println!("{}", serde_json::to_string_pretty(&shell.history())?);
        } else if trimmed == ":programs" {
            for p in shell.registered_programs() {
                println!(
                    "{}\t{}\t{}",
                    p.name,
                    p.guest_path,
                    p.description.unwrap_or_default()
                );
            }
        } else {
            match shell.exec(trimmed) {
                Ok(out) => {
                    stdout.write_all(&out.stdout_bytes)?;
                    io::stderr().write_all(&out.stderr_bytes)?;
                    if let Some(code) = out.exit_code
                        && code != 0
                    {
                        eprintln!("[exit {code}]");
                    }
                }
                Err(e) => eprintln!("[exec error] {e}"),
            }
        }
    }
    shell.shutdown();
    Ok(())
}
