//! `cloaksh`: hybrid Linux shell for AI agents built on [`unkernel_rs`].
//!
//! Presents a real Linux 7.x micro-VM (standard POSIX shell, pipes, redirects,
//! Copy-on-Write `:cow` workspaces, per-command snapshots with `undo` / `fork`)
//! while bridging selected guest commands (`/usr/bin/<cmd>`) over `AF_VSOCK`
//! directly into host-side Rust closures, policy-wrapped host CLIs, or external
//! stdio MCP servers.
//!
//! Host secrets and policy checks stay exclusively on the host: they never appear
//! in guest RAM, `env`, `/proc`, or mounted filesystems.

pub mod bridge;
mod dag;
pub use dag::{SnapshotDiff, SnapshotNode};
pub mod error;
pub mod mcp;
pub mod mcp_bridge;
pub mod policy;
pub mod protocol;
mod rg;
pub mod shell;
pub mod snapshot;

pub use bridge::{
    CancellationToken, HostContext, HostHandler, RegisteredProgram, ResolvedMountPath,
    WorkspaceMapping,
};
pub use error::{CloakError, Result};
pub use mcp::CloakMcpServer;
pub use mcp_bridge::{BridgedMcpTool, McpBridgeClient, McpBridgeConfig};
pub use policy::{
    HostCommandSpec, SubcommandPolicy, host_command_program, native_rg_program, sample_gh_program,
    secret_policy_program,
};
pub use shell::{CloakConfig, CloakShell, ExecOutput};
pub use snapshot::{
    CapturedCowWorkspace, CloakSnapshot, CowEntrySnapshot, RestoreReport, SnapshotMode,
    SnapshotSummary,
};
pub use unkernel_rs::{ExecOptions, MountSpec, VmConfig, WorkspaceDiff};
