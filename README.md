<p align="center"><img src="docs/assets/banner.png" alt="cloaksh: Hybrid Linux shell for AI agents with host-side secrets and fast undo" width="880"></p>
<p align="center"><strong>Hybrid Linux shell for AI agents with host-side secrets and fast undo</strong></p>
<p align="center"><a href="https://crates.io/crates/cloaksh"><img src="https://img.shields.io/crates/v/cloaksh" alt="crates.io"></a> <a href="https://docs.rs/cloaksh"><img src="https://img.shields.io/docsrs/cloaksh" alt="docs.rs"></a> <a href="https://github.com/conao3/rust-cloaksh/releases"><img src="https://img.shields.io/github/v/release/conao3/rust-cloaksh" alt="GitHub Release"></a> <a href="https://github.com/conao3/rust-cloaksh/actions/workflows/ci.yml"><img src="https://github.com/conao3/rust-cloaksh/actions/workflows/ci.yml/badge.svg?branch=master" alt="CI"></a> <a href="LICENSE"><img src="https://img.shields.io/github/license/conao3/rust-cloaksh" alt="License: Apache-2.0"></a> <a href="https://github.com/conao3/rust-cloaksh/stargazers"><img src="https://img.shields.io/github/stars/conao3/rust-cloaksh?style=flat" alt="GitHub stars"></a></p>
<p align="center"><a href="#quick-start">Quick start</a> | <a href="#capabilities">Capabilities</a> | <a href="#documentation">Documentation</a> | <a href="#license">License</a></p>
<h1>cloaksh</h1>

AI coding agents need a real Linux shell to search files, run builds, and chain Unix pipes, yet granting raw host shell access exposes SSH keys, API tokens, and irreversible filesystem edits. `cloaksh` runs agent commands inside an `unkernel-rs` Linux guest backed by copy-on-write (`:cow`) workspaces and host-bridged commands. Secrets stay on the host, and every workspace state can be rolled back or forked in milliseconds.

## Quick start

Requires Rust 1.95 or newer when building from source.

```bash
# Prebuilt binary via cargo-binstall
cargo binstall cloaksh

# Build from crates.io
cargo install cloaksh

# Run directly with Nix
nix run github:conao3/rust-cloaksh
```

Start an interactive session against a copy-on-write mount of the current directory:

```bash
cloaksh --mount .:/work:cow
```

## Example session

Inside a `cloaksh` session, standard Linux pipelines execute in the guest while snapshots isolate risky edits and bridged commands execute authenticated actions on the host:

```text
cloaksh> ls /work/src | grep '\.rs$' | wc -l
14

cloaksh> :checkpoint before-refactor
checkpoint saved: before-refactor

cloaksh> sed -i 's/old_name/new_name/g' /work/src/*.rs
cloaksh> :rollback before-refactor
workspace restored to: before-refactor

cloaksh> env | grep -i token
(no output: host secrets stay outside the guest)
```

| Concern | Direct host shell | `cloaksh` |
| --- | --- | --- |
| Guest visibility of host tokens and SSH keys | Exposed to every subprocess | Zero secrets in guest environment |
| Undoing destructive file edits | Manual git reset or lost work | Instant `:cow` snapshot rollback and fork |
| Authenticated external commands | Runs with full shell access | Executed through explicit host-bridged commands |

## Capabilities

- **Real Linux pipelines**: Runs POSIX commands, pipes, and redirections inside an `unkernel-rs` guest.
- **Copy-on-write workspaces (`:cow`)**: Captures workspace snapshots for fast undo, checkpoint restore, and branching experiments.
- **Host-side secrets**: Bridges approved commands to the host so credentials remain outside the guest filesystem and environment.
- **Interactive REPL and MCP server**: Supports both human terminal sessions and automated agent tool calls over MCP.

## Documentation

- [docs/reference.md](docs/reference.md): Security boundaries, `:cow` checkpoints, REPL commands, host-bridged command configuration, and MCP tools.
- [crates.io/crates/cloaksh](https://crates.io/crates/cloaksh): Published crate releases (`0.2.0`).
- [docs.rs/cloaksh](https://docs.rs/cloaksh): Rust API documentation.

## License

Licensed under the [Apache License, Version 2.0](LICENSE). Copyright `conao3`.
