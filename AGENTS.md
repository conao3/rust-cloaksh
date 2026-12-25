# AGENTS.md

`cloaksh` (`conao3/rust-cloaksh`) is a hybrid Linux shell for AI agents built on `unkernel-rs`.

## Repository Layout

- `src/shell.rs`: VM lifecycle, `:cow` workspace mounting, command execution, and snapshot history integration (`CloakShell`).
- `src/bridge.rs` / `src/protocol.rs`: Host `AF_VSOCK` listener and framed full-duplex streaming protocol (`MSG_OPEN`, stdio, `MSG_SIGNAL`, `MSG_EXIT`).
- `src/policy.rs`: `SubcommandPolicy`, `HostCommandSpec`, `host_command_program` (with `process_group(0)` termination), and `native_rg_program`.
- `src/rg.rs`: Host `rg` bridge: guest argument vetting, `:cow` overlay search, and path rewriting. Add new ripgrep options to its option tables only if they cannot name a host program or file.
- `src/mcp.rs` / `src/mcp_bridge.rs`: Built-in stdio JSON-RPC 2.0 MCP server (`cloaksh mcp`) and external stdio MCP server auto-bridge (`CloakShell::register_mcp_server`).
- `src/snapshot.rs`: `WorkspaceFast` (`:cow` + USTAR tar replay) and `FullRam` (`ram_snapshot` + `kw_resume` + lazy unmount + 9P `:cow` remount).
- `guest/`: Static `aarch64-linux-musl` bridge binary (`cloak-bridge.c`, prebuilt `cloak-bridge.aarch64`, `Makefile`).
- `tests/e2e.rs` / `examples/hybrid_agent.rs`: Live VM end-to-end tests and runnable demo.

## Verification

Run checks inside the Nix devShell:

```bash
nix develop --command make check      # cargo fmt --check, clippy -D warnings, unit tests, cargo package --list
nix develop --command make test-e2e   # live VM E2E suite (fetches unkernel-rs artifacts on first run)
CLOAKSH_E2E_DISTRO=none nix develop --command make test-e2e   # same suite on the bundled BusyBox userland, without the distro image
nix build                             # builds cloaksh package and runs unit tests
nix run . -- --help                   # smoke-tests the packaged CLI binary
```

Rebuild the guest bridge binary after editing `guest/cloak-bridge.c`:

```bash
nix develop --command make guest
```

## Workflows & Release

- Default branch is `master`. License is `Apache-2.0`.
- Keep `.github/workflows/actions.lock` synchronized whenever workflow `uses:` lines change (`gh actions-lock --no-interactive` and `gh actions-lock --verify`).
- Publish new releases via GitHub Actions (`crates.io` Trusted Publishing OIDC + multi-platform GitHub Release binaries):

```bash
gh workflow run release.yml --repo conao3/rust-cloaksh --ref master -f version_bump=patch
```
