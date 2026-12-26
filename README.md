<p align="center">
  <img src="docs/assets/banner.png" alt="cloaksh: Hybrid Linux shell for AI agents with host-side secrets and fast undo" width="880">
</p>

<p align="center"><strong>Hybrid Linux shell for AI agents with host-side secrets and fast undo</strong></p>

<p align="center">
  <a href="https://crates.io/crates/cloaksh"><img src="https://img.shields.io/crates/v/cloaksh" alt="crates.io"></a>
  <a href="https://docs.rs/cloaksh"><img src="https://img.shields.io/docsrs/cloaksh" alt="docs.rs"></a>
  <a href="https://github.com/conao3/rust-cloaksh/releases"><img src="https://img.shields.io/github/v/release/conao3/rust-cloaksh" alt="GitHub Release"></a>
  <a href="https://github.com/conao3/rust-cloaksh/actions/workflows/ci.yml"><img src="https://github.com/conao3/rust-cloaksh/actions/workflows/ci.yml/badge.svg?branch=master" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/conao3/rust-cloaksh" alt="License: Apache-2.0"></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/Rust-1.95%2B-orange" alt="Rust 1.95+"></a>
  <a href="https://github.com/conao3/rust-cloaksh/stargazers"><img src="https://img.shields.io/github/stars/conao3/rust-cloaksh?style=flat" alt="GitHub stars"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick Start</a> |
  <a href="#overview">Overview</a> |
  <a href="#architecture">Architecture</a> |
  <a href="#library-usage">Library Usage</a> |
  <a href="#cli--mcp-interface">CLI &amp; MCP</a> |
  <a href="#development--verification">Development</a> |
  <a href="#license">License</a>
</p>

Running AI agent shell commands directly on your host exposes credentials and lets destructive commands touch real files, while isolating agents inside a container or micro-VM forces you to pass API tokens into guest environment variables and slows down heavy search commands under emulation.

`cloaksh` solves both problems on top of [`unkernel-rs`](https://github.com/NJannasch/unkernel-rs) (`wasmtime` + Linux `aarch64` micro-VM, with no Docker, no KVM, and no root). Agents get a real POSIX Linux shell with pipes, redirects, Copy-on-Write (`:cow`) workspaces, and snapshot-backed `undo` / `fork`, while selected commands (`/usr/bin/gh`, `/usr/bin/rg`, `/usr/bin/mcp-*`) bridge over `AF_VSOCK` to host-side Rust handlers, policy-wrapped CLIs, or external stdio MCP servers.

The name `cloaksh` combines `cloak` (keeping API tokens and secrets hidden on the host outside guest RAM, `env`, and `/proc`) and `sh` (a standard POSIX Linux shell).

## Quick Start

```bash
# Install prebuilt binary (Linux x86_64/aarch64, macOS aarch64, Windows x86_64)
cargo binstall cloaksh

# Or build from source (requires Rust 1.95+)
cargo install cloaksh

# Run a pipeline against an isolated :cow workspace without modifying ./repo
cloaksh -m ./repo:/work:cow exec --show-diff -- 'rg "TODO" /work > /work/todos.txt'
```

Run the bundled example (`cargo run --release --example hybrid_agent`) to see a 3-stage guest pipe (`gh | rg | upper`), host subcommand policy denial, `:cow` diff inspection, and `undo` rollback after `rm -rf /work/*`:

```text
=== Pipeline output (exit Some(0), 27.2 ms) ===
#101	FIX MEMORY LEAK IN PARSER	BUG	OPEN
#103	FIX CRASH BUG ON EMPTY STDIN	BUG	OPEN

=== Policy check (exit Some(126)) ===
cloaksh policy denied `gh`: subcommand "repo delete" is explicitly denied by host policy
=== Undo restored snapshot #3 in 74.30 ms ===
/work/important.txt => production config v1
=== Staged :cow diff ===
WorkspaceDiff { guest_path: "/work", created: ["bugs.txt"], modified: [], deleted: [] }
Host directory untouched before commit: true
```

## Overview

- **Native host speed with `:cow` overlay awareness**: Heavy tools (`rg`) run natively on the host CPU (~93-330x faster than guest-emulated `grep` on a 5.2 MiB corpus) while reflecting staged `:cow` creations, edits, and deletions accurately.
- **Zero guest secrets**: API tokens and credentials stay in host Rust memory or host-side child processes (`HostCommandSpec::with_secret_env` / `McpBridgeConfig::with_env`) and never enter guest RAM, `env`, `/proc`, or mounted filesystems. Subcommand policies (`allow` / `deny`) run on the host before execution.
- **Real shell and MCP pipeline composition**: Host CLIs and external stdio MCP tools (`register_mcp_server`) compose with standard Linux pipes and redirects (`mcp-lookup_issue --id 42 | mcp-upper_text | grep ISSUE-42 > /work/out.txt`).
- **Signal propagation**: Guest `SIGINT` / `SIGTERM` / `SIGHUP` (such as `timeout 1 ...`) propagates to the host `CancellationToken` and terminates wrapped host child process groups immediately.
- **Fast rollback and branching**: Per-command snapshots support `undo(n)` and `fork()` across both `:cow` workspaces (`WorkspaceFast`, ~5-45 ms) and full guest RAM + `:cow` (`FullRam`, ~74-194 ms).

### Security boundaries

- Prefer `allow` rules in a `SubcommandPolicy`. Deny rules see through leading and interleaved options, but a deny-only policy permits every other subcommand.
- The `rg` bridge searches only inside mounts. It rejects unknown options and options that name host programs or files or follow symlinks: `--pre`, `--hostname-bin`, `-z`/`--search-zip`, `-f`/`--file`, `--ignore-file`, and `-L`/`--follow`. `--debug` and `--trace` are rejected because they reveal host paths.
- Guest paths that leave a mount through a host symlink do not resolve to a host path.
- A wrapped host command sees the host directory, not staged `:cow` edits, and can write to it.

## Architecture

```text
+----------------------------------------------------------------------+
| Guest Linux (unkernel-rs / Wasmtime, air-gapped by default)          |
|                                                                      |
|   sh -c 'gh pr list | rg "bug" > /work/bugs.txt'                     |
|           |            |            |                                |
|     /usr/bin/gh   /usr/bin/rg   9P2000.L :cow overlay                |
|           \            /                                             |
|     #!/usr/lib/cloaksh/cloak-bridge (65 KiB static aarch64-musl ELF) |
+------------|----------|----------------------------------------------+
             | AF_VSOCK (CID 2, port 4242, framed stream + signals)
+------------v----------v----------------------------------------------+
| Host Rust Runtime (cloaksh)                                          |
|   - VsockBridgeServer (concurrent thread per guest invocation)       |
|   - ProgramRegistry (Rust closures / HostCommandSpec / MCP bridge)   |
|   - SnapshotHistory (WorkspaceFast :cow / FullRam kw_resume + USTAR) |
|   - CLI (`exec` / `repl`) & stdio JSON-RPC 2.0 MCP server (`mcp`)    |
+----------------------------------------------------------------------+
```

## Library Usage

```rust
use cloaksh::{
    CloakConfig, CloakShell, HostCommandSpec, McpBridgeConfig, SnapshotMode, SubcommandPolicy,
    host_command_program, native_rg_program,
};

// Wrap a real host CLI with policy enforcement and host-only token injection
let gh_spec = HostCommandSpec::new("gh")
    .with_policy(
        SubcommandPolicy::new()
            .allow(["pr", "list"])
            .allow(["issue", "list"])
            .deny(["repo", "delete"]),
    )
    .with_secret_env("GH_TOKEN", "ghp_host_only_secret");

let cfg = CloakConfig::default()
    .with_cow_mount("./repo", "/work")
    .with_snapshot_mode(SnapshotMode::FullRam)
    .with_program(host_command_program("gh", gh_spec)?)
    .with_program(native_rg_program()?);

let mut shell = CloakShell::boot(cfg)?;

// Auto-bridge an external stdio MCP server into `/usr/bin/mcp-<tool>`
let mcp_cfg = McpBridgeConfig::new("npx", ["-y", "@modelcontextprotocol/server-everything"])
    .with_prefix("mcp-")
    .deny_tool("dangerous_tool");
shell.register_mcp_server(&mcp_cfg)?;

// Compose host tools, MCP tools, and Linux redirects
let out = shell.exec(r#"gh pr list | rg "bug" > /work/bugs.txt"#)?;
let diff = shell.workspace_diff("/work")?;

// Roll back destructive commands
shell.exec("rm -rf /work/*")?;
let report = shell.undo()?;

// Fork an independent branch
let mut branch = shell.fork()?;
```

## CLI & MCP Interface

```bash
# Single command execution with :cow workspace
cloaksh -m ./repo:/work:cow exec --show-diff -- 'gh pr list | rg "bug" > /work/bugs.txt'

# Interactive REPL (type :help for commands)
cloaksh -m ./repo:/work:cow repl

# JSON-RPC 2.0 MCP server over stdio
cloaksh -m ./repo:/work:cow mcp
```

The REPL shows its prompt only when both stdin and stdout are terminals.
Built-in commands use exact names; `:undo` defaults to one step, but rejects
zero or malformed counts rather than undoing anything. Use `:diff` to review
staged changes before `:commit` writes them back to the host.

`undo` restores the staged state of a `:cow` workspace. It does not revert files
that `:commit` has already written to the host.

### Workspace checkpoints

Use the REPL to keep several alternatives in one shell session.

```text
:branch first
:branch second
:checkout first
printf 'first' > /work/result
:checkout second
printf 'second' > /work/result
:checkpoint done
:diff first second
:snapshots
:checkout first
```

A reference is a branch, a checkpoint name, a full SHA-256 node ID, or `HEAD`
(the last captured or restored node). Names are single words.

- `:checkpoint <name>` names the current staged state. Reusing the name moves it.
- `:branch <name> [ref]` creates a branch at the current staged state or at
  `ref`, without switching. The name must not be in use.
- `:checkout <ref>` replaces the staged changes on the captured mounts and
  clears the command undo stack on success. Checking out a branch makes it
  current: it then follows every capture, `:undo` and restore. Leaving a branch
  first saves its staged state on it. Any other checkout leaves no branch
  current, except `HEAD`, which drops uncaptured changes and keeps the branch.
  Without a current branch, save pending work with `:checkpoint` first.
- `:diff <from> <to>` compares two captured nodes. To include changes made since
  the last capture, use `:checkpoint` first.

File contents are stored once per SHA-256 hash. Each node hashes its parent and
a tree of all staged `:cow` entries, modes, symlink targets and deletions.
Unchanged captures reuse the current node. The graph stays in memory for the
session, including automatic pre-command captures beyond the undo limit.
Use manual snapshot mode to record only explicit captures.

Guest RAM and files outside those mounts stay live. Snapshots depend on the
host base remaining stable across comparisons and restores.

In Rust, `CloakShell::checkpoint`, `branch` and `checkout` return the node ID.
`snapshots()` lists IDs, parent IDs, checkpoints, branches and the current head,
and `current_branch()` names the current branch. `diff(from, to)` returns sorted
absolute guest paths in `added`, `modified` and `deleted`.

For live inspection of a `:cow` mount, use `read_workspace_file("/work", "result")`
for bytes, `write_workspace_file("/work", "dir/result", data)` to stage a file,
`list_workspace_dir("/work", "")` for sorted immediate names including dotfiles,
and `workspace_diff("/work")` for staged changes against the host.
Paths are relative to the mount. Absolute paths and `..` are rejected, and
listing and writing do not follow symlinks. These operations consume no undo steps.

The sample host commands are the native `rg` bridge and a mock `gh` that returns
fixed data; the mock reads its token from `CLOAK_GH_TOKEN`. Use
`--sample-tools=false` to start without them, and the library API to wrap real CLIs.

`exec` forwards the guest's exit status. If the command was terminated by a
signal, it returns 128 plus the signal number.

### MCP Tools

Tool calls validate arguments before starting the VM. Omitted optional
arguments use their documented defaults; unexpected argument names and
values of the wrong type are rejected rather than treated as defaults.

- `cloak_exec`: Run a shell command with automatic pre-command snapshot capture
- `cloak_undo`: Roll back `steps` commands
- `cloak_snapshot` / `cloak_restore` / `cloak_history`: Named checkpoints and history inspection
- `cloak_diff` / `cloak_commit` / `cloak_discard`: `:cow` workspace review, apply, and discard
- `cloak_checkpoint` / `cloak_branch` / `cloak_checkout` / `cloak_compare` / `cloak_nodes`: Branch `:cow` workspaces and compare the results
- `cloak_programs`: List host-bridged commands available inside the guest

## Development & Verification

```bash
nix develop       # provides rustc, cargo, clippy, rustfmt, ripgrep, and CROSS_CC
make check        # cargo fmt --check + clippy -D warnings + unit tests + cargo package --list
make test-e2e     # live VM E2E verification and benchmarks
make guest        # rebuild guest/cloak-bridge.aarch64 from guest/cloak-bridge.c
```

## Release

```bash
gh workflow run release.yml --repo conao3/rust-cloaksh --ref master -f version_bump=patch
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
