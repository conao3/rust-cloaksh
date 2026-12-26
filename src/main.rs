use clap::{Parser, Subcommand, ValueEnum};
use cloaksh::{
    CloakConfig, CloakMcpServer, CloakShell, SnapshotMode, native_rg_program, sample_gh_program,
};
use std::io::{self, BufRead, IsTerminal, Write};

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

    /// Provide the sample host commands: a mock `gh` and the native `rg` bridge
    /// (disable with `--sample-tools=false`).
    #[arg(
        long = "sample-tools",
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        require_equals = true,
        default_value_t = true,
        default_missing_value = "true",
        global = true
    )]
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
    /// Interactive hybrid shell REPL with workspace checkpoints and undo. See `:help`.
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
    let code = match run(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("cloaksh error: {err}");
            1
        }
    };
    if code != 0 {
        std::process::exit(code);
    }
}

fn run(cli: Cli) -> cloaksh::Result<i32> {
    let cfg = build_config(&cli)?;
    match cli.command {
        Commands::Exec { show_diff, cmd } => {
            let cmd_str = cmd.join(" ");
            let mut shell = CloakShell::boot(cfg)?;
            let out = shell.exec(&cmd_str)?;
            let mut stdout = io::stdout().lock();
            stdout.write_all(&out.stdout_bytes)?;
            stdout.flush()?;
            io::stderr().write_all(&out.stderr_bytes)?;
            if show_diff {
                let diffs = shell.diff_all_workspaces()?;
                eprintln!("{}", serde_json::to_string_pretty(&diffs)?);
            }
            Ok(process_exit_code(out.exit_code, out.signal))
        }
        Commands::Repl => run_repl(cfg).map(|()| 0),
        Commands::Mcp => {
            let mut server = CloakMcpServer::new(cfg);
            server.run_stdio().map(|()| 0)
        }
    }
}

fn process_exit_code(exit_code: Option<i32>, signal: Option<i32>) -> i32 {
    signal
        .filter(|sig| (1..=127).contains(sig))
        .map(|sig| 128 + sig)
        .or(exit_code)
        .unwrap_or(1)
}

const REPL_HELP: &str = "\
:help                  Show this help
:undo [n]              Restore the state before the last n commands (default: 1)
:checkpoint <name>     Name the current :cow state
:branch <name> [ref]   Create a branch at the current :cow state or at ref
:checkout <ref>        Restore a branch, checkpoint, full ID or HEAD and reset undo history
:snapshots             List workspace nodes, parents, checkpoints and branches
:diff <from> <to>      Compare two workspace snapshots
:diff                  List staged :cow changes
:commit [path]         Apply staged changes to the host (default: /work)
:discard [path]        Discard staged changes (default: /work)
:history               List undo snapshots
:programs              List registered host programs
:quit, :exit           Exit the REPL";

#[derive(Debug, PartialEq, Eq)]
enum ReplInput<'a> {
    Empty,
    Help,
    Undo(usize),
    Checkpoint(&'a str),
    Branch(&'a str, Option<&'a str>),
    Checkout(&'a str),
    Snapshots,
    Compare(&'a str, &'a str),
    Diff,
    Commit(&'a str),
    Discard(&'a str),
    History,
    Programs,
    Quit,
    Exec(&'a str),
}

fn parse_repl_input(line: &str) -> Result<ReplInput<'_>, &'static str> {
    let input = line.trim();
    if input.is_empty() {
        return Ok(ReplInput::Empty);
    }

    let (command, args) = input
        .split_once(char::is_whitespace)
        .map_or((input, ""), |(command, args)| (command, args.trim()));
    let path = if args.is_empty() { "/work" } else { args };

    match command {
        ":undo" => {
            let steps = if args.is_empty() {
                1
            } else {
                args.parse()
                    .map_err(|_| "usage: :undo [positive integer]")?
            };
            if steps == 0 {
                return Err("usage: :undo [positive integer]");
            }
            Ok(ReplInput::Undo(steps))
        }
        ":commit" => Ok(ReplInput::Commit(path)),
        ":discard" => Ok(ReplInput::Discard(path)),
        ":help" if args.is_empty() => Ok(ReplInput::Help),
        ":checkpoint" | ":checkout" => match args.split_whitespace().collect::<Vec<_>>().as_slice()
        {
            [name] if command == ":checkpoint" => Ok(ReplInput::Checkpoint(name)),
            [reference] => Ok(ReplInput::Checkout(reference)),
            _ => Err("usage: :checkpoint <name> or :checkout <ref>"),
        },
        ":branch" => match args.split_whitespace().collect::<Vec<_>>().as_slice() {
            [name] => Ok(ReplInput::Branch(name, None)),
            [name, reference] => Ok(ReplInput::Branch(name, Some(reference))),
            _ => Err("usage: :branch <name> [ref]"),
        },
        ":snapshots" if args.is_empty() => Ok(ReplInput::Snapshots),
        ":diff" => match args.split_whitespace().collect::<Vec<_>>().as_slice() {
            [] => Ok(ReplInput::Diff),
            [from, to] => Ok(ReplInput::Compare(from, to)),
            _ => Err("usage: :diff [<from> <to>]"),
        },
        ":history" if args.is_empty() => Ok(ReplInput::History),
        ":programs" if args.is_empty() => Ok(ReplInput::Programs),
        ":quit" | ":exit" if args.is_empty() => Ok(ReplInput::Quit),
        ":help" | ":snapshots" | ":history" | ":programs" | ":quit" | ":exit" => {
            Err("this REPL command does not accept arguments; see :help")
        }
        // The guest shell owns shell syntax. Preserve its input verbatim.
        _ => Ok(ReplInput::Exec(line)),
    }
}

/// Read one line without its line ending. The inner error reports a line that is not UTF-8.
fn read_repl_line(
    input: &mut impl BufRead,
) -> io::Result<Option<Result<String, std::string::FromUtf8Error>>> {
    let mut line = Vec::new();
    if input.read_until(b'\n', &mut line)? == 0 {
        return Ok(None);
    }
    if line.last() == Some(&b'\n') {
        line.pop();
        if line.last() == Some(&b'\r') {
            line.pop();
        }
    }
    Ok(Some(String::from_utf8(line)))
}

fn run_repl(cfg: CloakConfig) -> cloaksh::Result<()> {
    let mut shell = CloakShell::boot(cfg)?;
    let stdin = io::stdin();
    let stdout = io::stdout();
    let interactive = stdin.is_terminal() && stdout.is_terminal();
    let mut stdin = stdin.lock();
    let mut stdout = stdout.lock();
    if interactive {
        eprintln!("cloaksh ready. Type :help for built-in commands.");
    }
    loop {
        if interactive {
            write!(stdout, "cloaksh> ")?;
            stdout.flush()?;
        }
        let line = match read_repl_line(&mut stdin)? {
            Some(Ok(line)) => line,
            Some(Err(err)) => {
                eprintln!("[repl error] {err}");
                continue;
            }
            None => break,
        };
        let input = match parse_repl_input(&line) {
            Ok(input) => input,
            Err(err) => {
                eprintln!("[repl error] {err}");
                continue;
            }
        };
        match input {
            ReplInput::Empty => {}
            ReplInput::Help => writeln!(stdout, "{REPL_HELP}")?,
            ReplInput::Undo(steps) => match shell.undo_steps(steps) {
                Ok(rep) => writeln!(
                    stdout,
                    "[undo] restored snapshot #{} in {:.2} ms (ram={})",
                    rep.snapshot_id, rep.restore_ms, rep.ram_restored
                )?,
                Err(e) => eprintln!("[undo error] {e}"),
            },
            ReplInput::Checkpoint(name) => match shell.checkpoint(name) {
                Ok(id) => writeln!(stdout, "{id}")?,
                Err(e) => eprintln!("[checkpoint error] {e}"),
            },
            ReplInput::Branch(name, from) => match shell.branch(name, from) {
                Ok(id) => writeln!(stdout, "{id}")?,
                Err(e) => eprintln!("[branch error] {e}"),
            },
            ReplInput::Checkout(reference) => match shell.checkout(reference) {
                Ok(id) => writeln!(stdout, "{id}")?,
                Err(e) => eprintln!("[checkout error] {e}"),
            },
            ReplInput::Snapshots => writeln!(
                stdout,
                "{}",
                serde_json::to_string_pretty(&shell.snapshots())?
            )?,
            ReplInput::Compare(from, to) => match shell.diff(from, to) {
                Ok(diff) => writeln!(stdout, "{}", serde_json::to_string_pretty(&diff)?)?,
                Err(e) => eprintln!("[diff error] {e}"),
            },
            ReplInput::Diff => match shell.diff_all_workspaces() {
                Ok(diffs) => writeln!(stdout, "{}", serde_json::to_string_pretty(&diffs)?)?,
                Err(e) => eprintln!("[diff error] {e}"),
            },
            ReplInput::Commit(path) => match shell.commit_workspace(path) {
                Ok(diff) => writeln!(stdout, "{}", serde_json::to_string_pretty(&diff)?)?,
                Err(e) => eprintln!("[commit error] {e}"),
            },
            ReplInput::Discard(path) => match shell.discard_workspace(path) {
                Ok(()) => writeln!(stdout, "[discard] reverted {path}")?,
                Err(e) => eprintln!("[discard error] {e}"),
            },
            ReplInput::History => {
                writeln!(
                    stdout,
                    "{}",
                    serde_json::to_string_pretty(&shell.history())?
                )?;
            }
            ReplInput::Programs => {
                for p in shell.registered_programs() {
                    writeln!(
                        stdout,
                        "{}\t{}\t{}",
                        p.name,
                        p.guest_path,
                        p.description.unwrap_or_default()
                    )?;
                }
            }
            ReplInput::Quit => break,
            ReplInput::Exec(command) => match shell.exec(command) {
                Ok(out) => {
                    stdout.write_all(&out.stdout_bytes)?;
                    io::stderr().write_all(&out.stderr_bytes)?;
                    if let Some(signal) = out.signal {
                        eprintln!("[signal {signal}]");
                    } else if let Some(code) = out.exit_code
                        && code != 0
                    {
                        eprintln!("[exit {code}]");
                    }
                }
                Err(e) => eprintln!("[exec error] {e}"),
            },
        }
        stdout.flush()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_tools_can_be_disabled() {
        for (args, expected) in [
            (&["cloaksh", "repl"][..], true),
            (&["cloaksh", "--sample-tools", "repl"], true),
            (&["cloaksh", "--sample-tools=false", "repl"], false),
            (&["cloaksh", "exec", "--sample-tools=false", "ls"], false),
        ] {
            let cli = Cli::try_parse_from(args).unwrap();
            assert_eq!(cli.sample_tools, expected, "{args:?}");
            assert_eq!(build_config(&cli).unwrap().programs.is_empty(), !expected);
        }
    }

    #[test]
    fn repl_parses_exact_builtins_without_touching_shell_input() {
        assert_eq!(
            parse_repl_input(":checkpoint base"),
            Ok(ReplInput::Checkpoint("base"))
        );
        assert_eq!(
            parse_repl_input(":checkout base"),
            Ok(ReplInput::Checkout("base"))
        );
        assert_eq!(
            parse_repl_input(":branch try"),
            Ok(ReplInput::Branch("try", None))
        );
        assert_eq!(
            parse_repl_input(":branch  try base "),
            Ok(ReplInput::Branch("try", Some("base")))
        );
        assert_eq!(parse_repl_input(":snapshots"), Ok(ReplInput::Snapshots));
        assert_eq!(
            parse_repl_input(":diff base HEAD"),
            Ok(ReplInput::Compare("base", "HEAD"))
        );
        assert_eq!(parse_repl_input(":diff"), Ok(ReplInput::Diff));
        assert_eq!(parse_repl_input("  :help  "), Ok(ReplInput::Help));
        assert_eq!(parse_repl_input("\t:undo\t2\t"), Ok(ReplInput::Undo(2)));
        assert_eq!(parse_repl_input(":undo"), Ok(ReplInput::Undo(1)));
        assert_eq!(parse_repl_input(":commit"), Ok(ReplInput::Commit("/work")));
        assert_eq!(
            parse_repl_input(":discard /my work"),
            Ok(ReplInput::Discard("/my work"))
        );
        for line in [":undo2", ":commitment", ":discarded", " :; printf 'a b'  "] {
            assert_eq!(parse_repl_input(line), Ok(ReplInput::Exec(line)));
        }
    }

    #[test]
    fn repl_lines_that_are_not_utf8_do_not_end_the_input() {
        let mut input = &b"one\r\n\xff\n\ntwo"[..];
        let mut next = || read_repl_line(&mut input).unwrap();
        assert_eq!(next(), Some(Ok("one".into())));
        assert!(matches!(next(), Some(Err(_))));
        assert_eq!(next(), Some(Ok(String::new())));
        assert_eq!(next(), Some(Ok("two".into())));
        assert_eq!(next(), None);
    }

    #[test]
    fn malformed_builtins_are_not_executed() {
        for line in [
            ":undo 0",
            ":undo -1",
            ":undo bad",
            ":undo 1 2",
            ":undo 18446744073709551616",
            ":diff /work",
            ":checkpoint",
            ":branch",
            ":branch a b c",
            ":checkout a b",
            ":snapshots a",
            ":diff a b c",
            ":quit extra",
        ] {
            assert!(parse_repl_input(line).is_err(), "{line}");
        }
    }

    #[test]
    fn process_exit_status_distinguishes_nonzero_exits_and_signals() {
        assert_eq!(process_exit_code(Some(0), None), 0);
        assert_eq!(process_exit_code(Some(7), None), 7);
        assert_eq!(process_exit_code(None, Some(15)), 143);
        assert_eq!(process_exit_code(None, None), 1);
    }
}
