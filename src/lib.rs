//! `cloaksh`: hybrid Linux shell for AI agents built on [`unkernel_rs`].
//!
//! Presents a real Linux 7.x micro-VM (standard POSIX shell, pipes, redirects,
//! Copy-on-Write `:cow` workspaces, per-command snapshots with `undo` / `fork`)
//! while bridging selected guest commands (`/usr/bin/<cmd>`) over `AF_VSOCK`
//! directly into host-side Rust closures.
//!
//! Host secrets and policy checks stay exclusively on the host: they never appear
//! in guest RAM, `env`, `/proc`, or mounted filesystems.

pub mod bridge;
pub mod error;
pub mod mcp;
pub mod policy;
pub mod protocol;
pub mod shell;
pub mod snapshot;

pub use bridge::{HostContext, HostHandler, RegisteredProgram, WorkspaceMapping};
pub use error::{Result, CloakError};
pub use mcp::CloakMcpServer;
pub use policy::{SubcommandPolicy, native_rg_program, sample_gh_program, secret_policy_program};
pub use shell::{ExecOutput, CloakConfig, CloakShell};
pub use snapshot::{
    CapturedCowWorkspace, CowEntrySnapshot, RestoreReport, SnapshotMode, SnapshotSummary,
    CloakSnapshot,
};
pub use unkernel_rs::{ExecOptions, MountSpec, VmConfig, WorkspaceDiff};
