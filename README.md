# cloaksh

Hybrid Linux shell for AI agents built on [`unkernel-rs`](https://github.com/NJannasch/unkernel-rs) (`wasmtime` + Linux 7.x `aarch64` micro-VM, zero Docker, zero KVM, zero root).

## Overview

`cloaksh` presents a real Linux shell to AI agents (with standard POSIX pipes, redirects, Copy-on-Write (`:cow`) workspaces, and snapshot-backed `undo` / `fork`) while bridging selected guest commands (`/usr/bin/<cmd>`) over `AF_VSOCK` directly to host-side Rust closures, policy-wrapped host CLIs, or external stdio MCP servers:

- **Native host speed with `:cow` overlay awareness**: Heavy tools (`rg`) execute natively on the host CPU (~200–330× faster than guest-emulated `grep` on a 5.2 MiB corpus) while reflecting staged `:cow` creations, edits, and deletions accurately.
- **Zero guest secrets**: API tokens and credentials stay strictly in host Rust memory or host-side child processes (`HostCommandSpec::with_secret_env` / `McpBridgeConfig::with_env`) and never enter guest RAM, `env`, `/proc`, or mounted filesystems. Subcommand policies (`allow` / `deny`) are enforced on the host before execution.
- **Real shell & MCP pipeline composition**: Host CLIs and external stdio MCP tools (`register_mcp_server`) compose seamlessly with standard Linux pipes and redirects (`mcp-lookup_issue --id 42 | mcp-upper_text | grep ISSUE-42 > /work/out.txt`).
- **Signal propagation**: Guest `SIGINT` / `SIGTERM` / `SIGHUP` (e.g., `timeout 1 ...`) propagates to the host `CancellationToken` and terminates wrapped host child processes immediately.
- **Fast rollback and branching**: Per-command snapshots support `undo(n)` and `fork()` across both `:cow` workspaces (`WorkspaceFast` mode) and full guest RAM + `:cow` (`FullRam` mode).

## Architecture

```text
+----------------------------------------------------------------------+
| Guest Linux 7.x (unkernel-rs / Wasmtime, air-gapped by default)      |
|                                                                      |
|   sh -c 'gh pr list | rg "bug" > /work/bugs.txt'                     |
|           |            |            |                                |
|     /usr/bin/gh   /usr/bin/rg   9P2000.L :cow overlay                |
|           \            /                                             |
|     #!/usr/lib/cloaksh/cloak-bridge (66 KiB static aarch64-musl ELF) |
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

## Installation

```bash
# Prebuilt binary (Linux x86_64/aarch64, macOS aarch64, Windows x86_64)
cargo binstall cloaksh

# Or build from source (requires Rust 1.95+)
cargo install cloaksh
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

# Interactive REPL (:undo, :diff, :commit, :discard, :history, :programs)
cloaksh -m ./repo:/work:cow repl

# JSON-RPC 2.0 MCP server over stdio
cloaksh -m ./repo:/work:cow mcp
```

### MCP Tools

- `cloak_exec`: Run a shell command with automatic pre-command snapshot capture
- `cloak_undo`: Roll back `steps` commands
- `cloak_snapshot` / `cloak_restore` / `cloak_history`: Named checkpoints and history inspection
- `cloak_diff` / `cloak_commit` / `cloak_discard`: `:cow` workspace review, apply, and discard
- `cloak_programs`: List host-bridged commands available inside the guest

## Development & Verification

```bash
nix develop       # provides rustc, cargo, clippy, rustfmt, ripgrep, aarch64-musl-gcc
make check        # cargo fmt --check + clippy -D warnings + unit tests + cargo package --list
make test-e2e     # live VM E2E verification & benchmarks
make guest        # rebuild guest/cloak-bridge.aarch64 from guest/cloak-bridge.c
```

## Release

```bash
gh workflow run release.yml --repo conao3/rust-cloaksh --ref master -f version_bump=patch
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
