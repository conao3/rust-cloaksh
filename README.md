# cloaksh

Hybrid Linux shell for AI agents built on [`unkernel-rs`](https://github.com/NJannasch/unkernel-rs) (`wasmtime` + Linux 7.x `aarch64` micro-VM, zero Docker, zero KVM, zero root).

## Overview

`cloaksh` presents a real Linux shell to AI agents—with standard POSIX pipes, redirects, Copy-on-Write (`:cow`) workspaces, and snapshot-backed `undo` / `fork`—while bridging selected guest commands (`/usr/bin/<cmd>`) over `AF_VSOCK` directly to host-side Rust closures:

- **Native host speed**: Heavy tools (`rg`, `git`, indexers) execute natively on the host CPU instead of under emulated `aarch64` (measured **330× faster** for `rg` vs guest `grep` on a 5.2 MiB corpus).
- **Zero guest secrets**: API tokens and credentials stay strictly in host Rust memory and never enter guest RAM, `env`, `/proc`, or mounted filesystems. Subcommand policies (`allow` / `deny`) are enforced on the host before execution.
- **Real shell composition**: Host-bridged commands compose seamlessly with standard Linux pipes and redirects (`gh pr list | rg "bug" > /work/bugs.txt`).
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
|     #!/usr/lib/cloaksh/cloak-bridge (66 KiB static aarch64-musl ELF)  |
+------------|----------|----------------------------------------------+
             | AF_VSOCK (CID 2, port 4242, framed full-duplex stream)
+------------v----------v----------------------------------------------+
| Host Rust Runtime (cloaksh)                                          |
|   - VsockBridgeServer (concurrent thread per guest invocation)       |
|   - ProgramRegistry (host closures + SubcommandPolicy + host secrets)|
|   - SnapshotHistory (WorkspaceFast :cow / FullRam kw_resume + USTAR) |
|   - CLI (`exec` / `repl`) & stdio JSON-RPC 2.0 MCP server (`mcp`)    |
+----------------------------------------------------------------------+
```

## Library Usage

```rust
use cloaksh::{
    SnapshotMode, CloakConfig, CloakShell, native_rg_program, sample_gh_program,
};

let cfg = CloakConfig::default()
    .with_cow_mount("./repo", "/work")
    .with_snapshot_mode(SnapshotMode::FullRam)
    .with_program(sample_gh_program("ghp_host_only_secret")?)
    .with_program(native_rg_program()?);

let mut shell = CloakShell::boot(cfg)?;

shell.register_program("hello", |ctx| {
    let _ = writeln!(ctx.stdout, "hello from host, args={:?}", ctx.args);
    0
})?;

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

## Guest Bridge Binary

`guest/cloak-bridge.aarch64` is a statically linked `aarch64-linux-musl` binary built from `guest/cloak-bridge.c`:

```bash
make -C guest
```

## Testing

```bash
cargo test --release -- --nocapture --test-threads=1
cargo run --release --example hybrid_agent
```

## License

Dual-licensed under MIT or Apache-2.0.
