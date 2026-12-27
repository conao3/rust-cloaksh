# Reference: Security Boundaries, Checkpoints, REPL, and MCP

## Security Boundaries

- Prefer `allow` rules in `SubcommandPolicy`. Deny rules see through leading and interleaved options, while a deny-only policy permits every other subcommand.
- The native `rg` bridge searches only inside mounts. It rejects unknown options and options that name host programs or files or follow symlinks (`--pre`, `--hostname-bin`, `-z`/`--search-zip`, `-f`/`--file`, `--ignore-file`, `-L`/`--follow`), plus `--debug` and `--trace` because they reveal host paths.
- Guest paths that leave a mount through a host symlink do not resolve to a host path.
- A wrapped host command sees the host directory directly (not staged `:cow` edits) and can write to it.

## REPL and CLI Semantics

The REPL displays a prompt only when both stdin and stdout are terminals. Built-in commands use exact names. `:undo` defaults to one step and rejects zero or malformed counts. Use `:diff` to review staged changes before `:commit` writes them back to the host. `undo` restores the staged `:cow` state and does not revert files already committed to the host.

Sample host commands are the native `rg` bridge and a mock `gh` reading `CLOAK_GH_TOKEN`. Pass `--sample-tools=false` to start without them, and use the Rust library API to wrap real CLIs or bridge stdio MCP servers:

```rust
let mcp_cfg = McpBridgeConfig::new("npx", ["-y", "@modelcontextprotocol/server-everything"])
    .with_prefix("mcp-")
    .deny_tool("dangerous_tool");
shell.register_mcp_server(&mcp_cfg)?;
```

`exec` forwards the guest exit status (or `128 + signal` when terminated by a signal).

## Workspace Checkpoints and Branching

Use the REPL to maintain multiple workspace alternatives in one session:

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

A reference is a branch name, a checkpoint name, a full SHA-256 node ID, or `HEAD` (the last captured or restored node). Names are single words.

- `:checkpoint <name>`: names the current staged state; reusing a name moves it.
- `:branch <name> [ref]`: creates a branch at the current staged state or at `ref` without switching. The name must not already exist.
- `:checkout <ref>`: replaces staged changes on captured mounts and clears the command undo stack on success. Checking out a branch makes it current so it tracks subsequent captures, `:undo`, and restores. Leaving a branch saves its staged state first. Checking out `HEAD` drops uncaptured changes while keeping the current branch.
- `:diff <from> <to>`: compares two captured nodes (call `:checkpoint` first to include changes since the last capture).

File contents are deduplicated by SHA-256 hash. Each node hashes its parent and a tree of staged `:cow` entries, modes, symlink targets, and deletions. Unchanged captures reuse the current node. Guest RAM and files outside captured mounts remain live, and snapshots assume the host base directory remains stable across comparisons and restores.

### Rust Workspace Inspection API

- `CloakShell::checkpoint`, `branch`, `checkout` return the node ID.
- `snapshots()` lists IDs, parent IDs, checkpoints, branches, and current head; `current_branch()` returns the active branch.
- `diff(from, to)` returns sorted absolute guest paths in `added`, `modified`, and `deleted`.
- `read_workspace_file("/work", "result")`, `write_workspace_file("/work", "dir/result", data)`, `list_workspace_dir("/work", "")`, and `workspace_diff("/work")` inspect or stage mount-relative paths directly (rejecting absolute paths, `..`, and symlink traversal, without consuming undo steps).

## MCP Tools

MCP tool calls validate arguments before starting the VM. Omitted optional arguments use documented defaults; unexpected argument names or wrong types are rejected.

- `cloak_exec`: Run a shell command with automatic pre-command snapshot capture.
- `cloak_undo`: Roll back `steps` commands.
- `cloak_snapshot` / `cloak_restore` / `cloak_history`: Named checkpoints and history inspection.
- `cloak_diff` / `cloak_commit` / `cloak_discard`: `:cow` workspace review, apply, and discard.
- `cloak_checkpoint` / `cloak_branch` / `cloak_checkout` / `cloak_compare` / `cloak_nodes`: Branch `:cow` workspaces and compare nodes.
- `cloak_programs`: List host-bridged commands available inside the guest.

## Release

```bash
gh workflow run release.yml --repo conao3/rust-cloaksh --ref master -f version_bump=patch
```
