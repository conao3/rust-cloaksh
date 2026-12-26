//! Core [`CloakShell`] API: boots an `unkernel-rs` micro-VM, installs the `cloak-bridge`
//! guest stub, exposes host Rust closures as `/usr/bin/<cmd>`, records per-command
//! snapshots for `undo(n)` / `fork()`, and manages `:cow` workspace diffs/commits.

use crate::bridge::{
    CLOAK_BRIDGE_BINARY, GUEST_BRIDGE_PATH, HostContext, ProgramRegistry, RegisteredProgram,
    VsockBridgeServer, WorkspaceMapping, normalize_posix_path,
};
use crate::dag::{Dag, SnapshotDiff, SnapshotNode};
use crate::error::{CloakError, Result};
use crate::mcp_bridge::{BridgedMcpTool, McpBridgeClient, McpBridgeConfig};
use crate::snapshot::{
    CapturedCowWorkspace, CloakSnapshot, RestoreReport, SnapshotHistory, SnapshotMode,
    SnapshotSummary, capture_overlay, capture_tracked, replay_cow_workspace,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Instant;
use unkernel_rs::{ExecOptions, ExecResult, MountSpec, Vm, VmConfig, WorkspaceDiff};

/// Configuration for booting a [`CloakShell`] session.
#[derive(Clone)]
pub struct CloakConfig {
    /// Underlying `unkernel-rs` VM configuration (air-gapped by default).
    pub vm: VmConfig,
    /// Snapshot strategy used before each `exec()` call.
    pub snapshot_mode: SnapshotMode,
    /// Maximum number of pre-command snapshots kept in memory for `undo(n)`.
    pub max_history: usize,
    /// Default working directory for `exec()` commands (e.g. `Some("/work")`).
    pub default_cwd: Option<String>,
    /// Host programs pre-registered before boot (installed in one batched step).
    pub programs: Vec<RegisteredProgram>,
}

impl Default for CloakConfig {
    fn default() -> Self {
        let vm = VmConfig {
            offline: false,
            memory_mib: 128,
            cpus: 1,
            ..VmConfig::default()
        };
        Self {
            vm,
            snapshot_mode: SnapshotMode::FullRam,
            max_history: 32,
            default_cwd: None,
            programs: Vec::new(),
        }
    }
}

impl CloakConfig {
    /// Mount a host directory into the guest in Copy-on-Write (`:cow`) draft mode.
    pub fn with_cow_mount(
        mut self,
        host_path: impl Into<PathBuf>,
        guest_path: impl Into<String>,
    ) -> Self {
        let guest_path = guest_path.into();
        if self.default_cwd.is_none() {
            self.default_cwd = Some(guest_path.clone());
        }
        self.vm.mounts.push(MountSpec {
            host_path: host_path.into(),
            guest_path,
            read_only: false,
            copy_on_write: true,
        });
        self
    }

    /// Mount a host directory parsed from `"host:guest[:ro|:rw|:cow]"`.
    pub fn with_mount_spec(mut self, spec: &str) -> Result<Self> {
        let parsed = MountSpec::parse(spec).map_err(|e| CloakError::InvalidMount(e.to_string()))?;
        if self.default_cwd.is_none() {
            self.default_cwd = Some(parsed.guest_path.clone());
        }
        self.vm.mounts.push(parsed);
        Ok(self)
    }

    /// Set the automatic per-command snapshot mode.
    pub fn with_snapshot_mode(mut self, mode: SnapshotMode) -> Self {
        self.snapshot_mode = mode;
        self
    }

    /// Pre-register a host program before VM boot.
    pub fn with_program(mut self, program: RegisteredProgram) -> Self {
        self.programs.push(program);
        self
    }

    /// Use cached artifacts only (no network downloads during VM boot).
    pub fn with_offline(mut self, offline: bool) -> Self {
        self.vm.offline = offline;
        self
    }

    /// Enable Linux Landlock self-sandboxing on the VM worker threads.
    pub fn with_sandbox(mut self, sandbox: bool) -> Self {
        self.vm.sandbox = sandbox;
        self
    }
}

/// Result of executing a command inside [`CloakShell`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecOutput {
    pub stdout: String,
    pub stderr: String,
    pub stdout_bytes: Vec<u8>,
    pub stderr_bytes: Vec<u8>,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub pid: u32,
    pub duration_ms: f64,
    pub snapshot_id: Option<u64>,
    pub snapshot_ms: Option<f64>,
}

impl ExecOutput {
    pub fn success(&self) -> bool {
        self.exit_code == Some(0) && self.signal.is_none()
    }
}

/// Hybrid Linux shell running inside an `unkernel-rs` micro-VM with host-bridged
/// commands, per-command snapshots, `undo(n)` / `fork()`, and `:cow` workspaces.
pub struct CloakShell {
    config: CloakConfig,
    vm: Option<Arc<Vm>>,
    bridge: Option<VsockBridgeServer>,
    registry: ProgramRegistry,
    workspaces: Arc<RwLock<Vec<WorkspaceMapping>>>,
    history: SnapshotHistory,
    dag: Dag,
    named_snapshots: BTreeMap<String, CloakSnapshot>,
    mcp_clients: Vec<Arc<McpBridgeClient>>,
}

impl CloakShell {
    /// Boot a new `CloakShell` micro-VM, install `cloak-bridge`, and wire any pre-registered programs.
    ///
    /// Fails before starting the VM if two mounts share a guest path, or if two programs with
    /// the same name have different guest paths.
    pub fn boot(config: CloakConfig) -> Result<Self> {
        for (i, m) in config.vm.mounts.iter().enumerate() {
            let earlier = &config.vm.mounts[..i];
            reject_mounted_path(&m.guest_path, earlier.iter().map(|m| &m.guest_path))?;
        }
        let registry = ProgramRegistry::new();
        for prog in &config.programs {
            reject_name_conflict(&registry, prog)?;
            registry.insert(prog.clone());
        }
        let workspaces: Vec<WorkspaceMapping> = config
            .vm
            .mounts
            .iter()
            .map(|m| WorkspaceMapping {
                guest_path: m.guest_path.clone(),
                host_path: m.host_path.clone(),
                copy_on_write: m.copy_on_write,
            })
            .collect();

        // Boot with mounts detached from `VmConfig.mounts` (unless Landlock sandbox needs
        // pre-granted mount paths) and mount them dynamically via `vm.mount_cow` / `vm.mount`.
        // This allows `RamSnapshot::restore` (`kw_resume`) to succeed cleanly without failing
        // on stale 9P mounts, after which we lazily unmount and re-attach live 9P mounts.
        let mut boot_vm_cfg = config.vm.clone();
        let deferred_mounts = if !boot_vm_cfg.sandbox && !boot_vm_cfg.require_sandbox {
            std::mem::take(&mut boot_vm_cfg.mounts)
        } else {
            Vec::new()
        };

        let vm = Arc::new(
            Vm::boot(boot_vm_cfg).map_err(|e| CloakError::Vm(format!("Vm::boot failed: {e}")))?,
        );

        for m in &deferred_mounts {
            if m.copy_on_write {
                vm.mount_cow(&m.host_path, &m.guest_path)
                    .map_err(|e| CloakError::Vm(format!("mount_cow({}): {e}", m.guest_path)))?;
            } else {
                vm.mount(&m.host_path, &m.guest_path, m.read_only)
                    .map_err(|e| CloakError::Vm(format!("mount({}): {e}", m.guest_path)))?;
            }
        }

        let workspaces_arc = Arc::new(RwLock::new(workspaces));
        let bridge = VsockBridgeServer::start(&vm, registry.clone(), Arc::clone(&workspaces_arc))?;

        install_guest_bridge(&vm)?;
        let initial_progs = registry.list();
        if !initial_progs.is_empty() {
            install_program_stubs(&vm, &initial_progs)?;
        }

        let history = SnapshotHistory::new(config.max_history);
        Ok(Self {
            config,
            vm: Some(vm),
            bridge: Some(bridge),
            registry,
            workspaces: workspaces_arc,
            history,
            dag: Dag::default(),
            named_snapshots: BTreeMap::new(),
            mcp_clients: Vec::new(),
        })
    }

    fn vm(&self) -> Result<&Vm> {
        self.vm
            .as_deref()
            .ok_or_else(|| CloakError::Vm("VM has been shut down".into()))
    }

    /// Register a host Rust closure as a guest command (defaulting to `/usr/bin/<name>`).
    ///
    /// Host secrets captured by `handler` remain strictly in host memory and never enter
    /// the guest VM. Registering the same guest path again replaces the handler. Fails if another
    /// guest path already uses the name.
    pub fn register_program<F>(&mut self, name: impl Into<String>, handler: F) -> Result<()>
    where
        F: Fn(&mut HostContext<'_>) -> i32 + Send + Sync + 'static,
    {
        let prog = RegisteredProgram::new(name, handler)?;
        self.register_compiled_program(prog)
    }

    /// Register a pre-built [`RegisteredProgram`] (e.g. from [`crate::policy`]).
    pub fn register_compiled_program(&mut self, prog: RegisteredProgram) -> Result<()> {
        reject_name_conflict(&self.registry, &prog)?;
        install_program_stubs(self.vm()?, std::slice::from_ref(&prog))?;
        self.registry.insert(prog);
        Ok(())
    }

    /// Connect to an external stdio JSON-RPC 2.0 MCP server on the host, discover its tools,
    /// and mount each permitted tool as `/usr/bin/<prefix><tool>` inside the guest.
    pub fn register_mcp_server(&mut self, cfg: &McpBridgeConfig) -> Result<Vec<BridgedMcpTool>> {
        let client = Arc::new(McpBridgeClient::connect(cfg)?);
        let tools = client.tools();
        let progs = client.build_programs()?;
        if !progs.is_empty() {
            for prog in &progs {
                reject_name_conflict(&self.registry, prog)?;
            }
            install_program_stubs(self.vm()?, &progs)?;
            for p in progs {
                self.registry.insert(p);
            }
        }
        self.mcp_clients.push(client);
        Ok(tools)
    }

    /// List all currently registered host programs.
    pub fn registered_programs(&self) -> Vec<RegisteredProgram> {
        self.registry.list()
    }

    /// Execute a shell command string (`sh -c <cmd>`) inside the guest Linux VM.
    ///
    /// Automatically captures a pre-command snapshot according to `config.snapshot_mode`
    /// so [`Self::undo`] can revert this command.
    pub fn exec(&mut self, command: &str) -> Result<ExecOutput> {
        let mut opts = ExecOptions::shell(command);
        if let Some(cwd) = &self.config.default_cwd {
            opts.cwd = Some(cwd.clone());
        }
        self.exec_with_options(&opts, Some(command.to_string()))
    }

    /// Execute a command with full `unkernel_rs::ExecOptions` control.
    pub fn exec_with_options(
        &mut self,
        opts: &ExecOptions,
        command_label: Option<String>,
    ) -> Result<ExecOutput> {
        let (snapshot_id, snapshot_ms) = match self.config.snapshot_mode {
            SnapshotMode::Manual => (None, None),
            mode => {
                let snap = self.capture(mode, None, command_label)?;
                let id = snap.id;
                let ms = snap.capture_duration.as_secs_f64() * 1000.0;
                self.history.push(snap);
                (Some(id), Some(ms))
            }
        };

        let t0 = Instant::now();
        let res: ExecResult = self
            .vm()?
            .exec(opts)
            .map_err(|e| CloakError::Vm(format!("exec failed: {e}")))?;
        let duration_ms = t0.elapsed().as_secs_f64() * 1000.0;

        Ok(ExecOutput {
            stdout: res.stdout_lossy(),
            stderr: res.stderr_lossy(),
            stdout_bytes: res.stdout,
            stderr_bytes: res.stderr,
            exit_code: res.exit_code,
            signal: res.signal,
            pid: res.pid,
            duration_ms,
            snapshot_id,
            snapshot_ms,
        })
    }

    fn capture(
        &mut self,
        mode: SnapshotMode,
        label: Option<String>,
        command: Option<String>,
    ) -> Result<CloakSnapshot> {
        let id = self.history.alloc_id();
        let vm = self
            .vm
            .as_deref()
            .ok_or_else(|| CloakError::Vm("VM is shut down".into()))?;
        capture_tracked(
            vm,
            &self.workspaces.read().unwrap(),
            id,
            label,
            command,
            mode,
            mode == SnapshotMode::FullRam,
            self.registry.version(),
            Some(&mut self.dag),
        )
    }

    /// Name the current staged state without capturing RAM or consuming an undo step.
    pub fn checkpoint(&mut self, name: &str) -> Result<String> {
        self.dag.validate_name(name)?;
        let overlay = capture_overlay(self.vm()?, &self.workspaces.read().unwrap())?;
        Ok(self.dag.record(overlay, None, Some(name)))
    }

    /// Create a branch at `from`, or at the current staged state if `None`, without switching.
    ///
    /// After `checkout(name)` the branch follows every capture, undo and restore until another
    /// reference is checked out. Fails if a branch or checkpoint already uses the name.
    pub fn branch(&mut self, name: &str, from: Option<&str>) -> Result<String> {
        self.dag.validate_branch(name)?;
        if from.is_none() {
            let overlay = capture_overlay(self.vm()?, &self.workspaces.read().unwrap())?;
            self.dag.record(overlay, None, None);
        }
        self.dag.branch(name, from.unwrap_or("HEAD"))
    }

    /// The branch that follows new captures, or `None` when no branch is checked out.
    pub fn current_branch(&self) -> Option<&str> {
        self.dag.current_branch()
    }

    /// Restore a workspace node by branch, checkpoint, full ID or HEAD. Start a fresh command
    /// history.
    ///
    /// Leaving a branch first records its staged state on that branch. Without a current branch,
    /// or with `HEAD`, staged changes that were never captured are lost.
    pub fn checkout(&mut self, reference: &str) -> Result<String> {
        let vm = self
            .vm
            .as_deref()
            .ok_or_else(|| CloakError::Vm("VM is shut down".into()))?;
        let mappings = self.workspaces.read().unwrap();
        self.dag.resolve(reference)?;
        let overlay = capture_overlay(vm, &mappings)?;
        let backup = overlay.mounts.clone();
        if reference != "HEAD" && self.dag.current_branch().is_some() {
            self.dag.record(overlay, None, None);
        }
        let id = self.dag.checkout(reference, |mounts| {
            Self::replace_overlays(vm, mounts, Some(&backup))?;
            Ok(())
        })?;
        self.history.commit_pop_steps(self.history.len());
        Ok(id)
    }

    /// List retained workspace nodes including siblings outside the undo window.
    pub fn snapshots(&self) -> Vec<SnapshotNode> {
        self.dag.list()
    }

    /// Compare two captured states without executing a command or reading the host. Changes since
    /// the last capture are not included; call [`Self::checkpoint`] first to compare them.
    pub fn diff(&self, from: &str, to: &str) -> Result<SnapshotDiff> {
        self.dag.diff(from, to)
    }

    /// Capture an explicit full snapshot (guest RAM + `:cow` workspaces).
    pub fn snapshot(&mut self, label: Option<&str>) -> Result<CloakSnapshot> {
        let snap = self.capture(SnapshotMode::FullRam, label.map(str::to_owned), None)?;
        if let Some(name) = label {
            self.named_snapshots.insert(name.to_string(), snap.clone());
        }
        Ok(snap)
    }

    /// Retrieve a previously saved named snapshot.
    pub fn get_named_snapshot(&self, label: &str) -> Option<&CloakSnapshot> {
        self.named_snapshots.get(label)
    }

    /// Undo the last command (equivalent to `undo_steps(1)`).
    pub fn undo(&mut self) -> Result<RestoreReport> {
        self.undo_steps(1)
    }

    /// Undo the last `steps` commands by restoring the snapshot captured before the target command.
    /// History is only truncated after the restore succeeds.
    pub fn undo_steps(&mut self, steps: usize) -> Result<RestoreReport> {
        let target = self.history.peek_steps(steps)?;
        let report = self.restore_snapshot(&target)?;
        self.history.commit_pop_steps(steps);
        Ok(report)
    }

    fn current_mounts(&self) -> Vec<MountSpec> {
        let mut mounts = self.config.vm.mounts.clone();
        let ws_guard = self.workspaces.read().unwrap();
        for ws in ws_guard.iter() {
            if !mounts.iter().any(|m| m.guest_path == ws.guest_path) {
                mounts.push(MountSpec {
                    host_path: ws.host_path.clone(),
                    guest_path: ws.guest_path.clone(),
                    read_only: false,
                    copy_on_write: ws.copy_on_write,
                });
            }
        }
        mounts
    }

    /// Restore this shell to a specific [`CloakSnapshot`].
    pub fn restore_snapshot(&mut self, snap: &CloakSnapshot) -> Result<RestoreReport> {
        let t0 = Instant::now();
        let mut total_entries = 0usize;
        let mut total_deletions = 0usize;

        let report = if let Some(ram) = &snap.ram {
            // Resume new VM from live RAM checkpoint FIRST, then retire old VM asynchronously
            // so teardown latency never blocks the undo() critical path.
            let restored_vm = Arc::new(restore_vm_from_ram(ram)?);
            let mounts_snapshot = self.current_mounts();
            reattach_mounts_after_ram_restore(&restored_vm, &mounts_snapshot)?;
            let new_bridge = VsockBridgeServer::start(
                &restored_vm,
                self.registry.clone(),
                Arc::clone(&self.workspaces),
            )?;
            // Replay any non-empty :cow workspace edits that existed at snapshot time.
            for ws in &snap.workspaces {
                if !ws.is_empty() {
                    let (e, d) = replay_cow_workspace(&restored_vm, ws)?;
                    total_entries += e;
                    total_deletions += d;
                }
            }
            // Only reinstall stubs if host programs were registered after the snapshot.
            if self.registry.version() != snap.registry_version {
                let progs = self.registry.list();
                if !progs.is_empty() {
                    install_program_stubs(&restored_vm, &progs)?;
                }
            }
            let old_bridge = self.bridge.replace(new_bridge);
            let old_vm = self.vm.replace(restored_vm);
            std::thread::Builder::new()
                .name("cloaksh-vm-reap".into())
                .spawn(move || {
                    if let Some(mut b) = old_bridge {
                        b.shutdown();
                    }
                    if let Some(v) = old_vm {
                        v.shutdown();
                    }
                })
                .ok();
            RestoreReport {
                snapshot_id: snap.id,
                label: snap.label.clone(),
                mode: snap.mode,
                restore_ms: t0.elapsed().as_secs_f64() * 1000.0,
                ram_restored: true,
                cow_replayed_entries: total_entries,
                cow_replayed_deletions: total_deletions,
            }
        } else {
            // Fast in-place :cow workspace rollback (no VM restart!).
            // Keep a pre-discard capture to roll back if a replay fails mid-way.
            let vm = self.vm()?;
            let ws_mappings = self.workspaces.read().unwrap().clone();
            let pre_discard = crate::snapshot::capture_cow_workspaces(vm, &ws_mappings).ok();
            // Mounts added after the snapshot had no staged changes at that point.
            let mut mounts = snap.workspaces.clone();
            for ws in ws_mappings.iter().filter(|ws| ws.copy_on_write) {
                if !mounts.iter().any(|m| m.guest_path == ws.guest_path) {
                    mounts.push(CapturedCowWorkspace {
                        guest_path: ws.guest_path.clone(),
                        entries: BTreeMap::new(),
                        deleted: Vec::new(),
                    });
                }
            }
            let (total_entries, total_deletions) =
                Self::replace_overlays(vm, &mounts, pre_discard.as_deref())?;
            RestoreReport {
                snapshot_id: snap.id,
                label: snap.label.clone(),
                mode: snap.mode,
                restore_ms: t0.elapsed().as_secs_f64() * 1000.0,
                ram_restored: false,
                cow_replayed_entries: total_entries,
                cow_replayed_deletions: total_deletions,
            }
        };
        self.dag.restored(snap.id);
        Ok(report)
    }

    fn replace_overlay(vm: &Vm, ws: &CapturedCowWorkspace) -> Result<(usize, usize)> {
        vm.discard_workspace(&ws.guest_path)
            .map_err(|e| CloakError::Vm(format!("discard_workspace({}): {e}", ws.guest_path)))?;
        if ws.is_empty() {
            return Ok((0, 0));
        }
        replay_cow_workspace(vm, ws)
    }

    fn replace_overlays(
        vm: &Vm,
        mounts: &[CapturedCowWorkspace],
        pre_discard: Option<&[CapturedCowWorkspace]>,
    ) -> Result<(usize, usize)> {
        let (mut total_entries, mut total_deletions) = (0, 0);
        let mut applied = Vec::new();
        for ws in mounts {
            match Self::replace_overlay(vm, ws) {
                Ok((e, d)) => {
                    applied.push(ws.guest_path.as_str());
                    total_entries += e;
                    total_deletions += d;
                }
                Err(err) => {
                    let mut failed = Vec::new();
                    for prev_ws in pre_discard.unwrap_or_default() {
                        if (applied.contains(&prev_ws.guest_path.as_str())
                            || prev_ws.guest_path == ws.guest_path)
                            && let Err(e) = Self::replace_overlay(vm, prev_ws)
                        {
                            failed.push(format!("{}: {e}", prev_ws.guest_path));
                        }
                    }
                    if failed.is_empty() {
                        return Err(err);
                    }
                    return Err(CloakError::Vm(format!(
                        "{err}; rollback also failed, staged changes were lost: {}",
                        failed.join("; ")
                    )));
                }
            }
        }
        Ok((total_entries, total_deletions))
    }

    /// Fork an independent child [`CloakShell`] branching from the current state.
    pub fn fork(&mut self) -> Result<CloakShell> {
        let snap = self.snapshot(None)?;
        self.fork_from_snapshot(&snap)
    }

    /// Fork an independent child [`CloakShell`] starting from an existing [`CloakSnapshot`].
    pub fn fork_from_snapshot(&self, snap: &CloakSnapshot) -> Result<CloakShell> {
        let child_vm = Arc::new(if let Some(ram) = &snap.ram {
            let vm = restore_vm_from_ram(ram)?;
            let mounts_snapshot = self.current_mounts();
            reattach_mounts_after_ram_restore(&vm, &mounts_snapshot)?;
            vm
        } else if let Some(vm_snap) = &snap.vm_snapshot {
            vm_snap
                .boot_branch(None, None)
                .map_err(|e| CloakError::Vm(format!("boot_branch failed: {e}")))?
        } else {
            return Err(CloakError::Vm(
                "snapshot contains neither RAM checkpoint nor VmSnapshot".into(),
            ));
        });
        let child_registry = self.registry.snapshot_clone();
        let child_workspaces = Arc::new(RwLock::new(self.workspaces.read().unwrap().clone()));
        let child_bridge = VsockBridgeServer::start(
            &child_vm,
            child_registry.clone(),
            Arc::clone(&child_workspaces),
        )?;

        // If booted from Tier-A VmSnapshot (no RAM restore), install bridge + stubs.
        if snap.ram.is_none() {
            install_guest_bridge(&child_vm)?;
            let progs = child_registry.list();
            if !progs.is_empty() {
                install_program_stubs(&child_vm, &progs)?;
            }
        } else {
            for ws in &snap.workspaces {
                if !ws.is_empty() {
                    let _ = replay_cow_workspace(&child_vm, ws)?;
                }
            }
        }

        let mut dag = self.dag.clone();
        dag.restored(snap.id);
        Ok(CloakShell {
            config: self.config.clone(),
            vm: Some(child_vm),
            bridge: Some(child_bridge),
            registry: child_registry,
            workspaces: child_workspaces,
            history: self.history.clone_history(),
            dag,
            named_snapshots: self.named_snapshots.clone(),
            mcp_clients: self.mcp_clients.clone(),
        })
    }

    /// Return summaries of all snapshots currently in the undo stack.
    pub fn history(&self) -> Vec<SnapshotSummary> {
        self.history.summaries()
    }

    /// Inspect pending created/modified/deleted files in a `:cow` workspace mount.
    pub fn workspace_diff(&self, guest_path: &str) -> Result<WorkspaceDiff> {
        self.vm()?
            .workspace_diff(guest_path)
            .map_err(|e| CloakError::Vm(format!("workspace_diff({guest_path}): {e}")))
    }

    /// Inspect pending diffs for all `:cow` workspace mounts.
    pub fn diff_all_workspaces(&self) -> Result<Vec<WorkspaceDiff>> {
        Ok(self.vm()?.diff_all_workspaces())
    }

    /// List immediate guest-visible names in a `:cow` directory, including dotfiles.
    /// Pass an empty relative path for the mount root.
    pub fn list_workspace_dir(&self, guest_path: &str, rel_path: &str) -> Result<Vec<String>> {
        let parts = self.workspace_path(guest_path, rel_path)?;
        let script = r#"
cd "$1" || exit 1
shift
for part in "$@"; do
    [ ! -L "./$part" ] && cd "./$part" || exit 1
done
for p in ./* ./.[!.]* ./..?*; do
    if [ -e "$p" ] || [ -L "$p" ]; then printf '%s\0' "${p#./}"; fi
done"#;
        let bytes = crate::snapshot::exec_on_paths(
            self.vm()?,
            script,
            guest_path,
            &parts,
            None,
            "list_workspace_dir",
        )?;
        let mut names = bytes
            .split(|b| *b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| {
                String::from_utf8(s.to_vec())
                    .map_err(|_| CloakError::Vm("non-UTF-8 workspace entry".into()))
            })
            .collect::<Result<Vec<_>>>()?;
        names.sort();
        Ok(names)
    }

    /// Read the staged (or underlying host) bytes of `rel_path` in a `:cow` mount.
    pub fn read_workspace_file(&self, guest_path: &str, rel_path: &str) -> Result<Option<Vec<u8>>> {
        let parts = self.workspace_path(guest_path, rel_path)?;
        self.vm()?
            .read_workspace_file(guest_path, &parts.join("/"))
            .map_err(|e| CloakError::Vm(format!("read_workspace_file({rel_path}): {e}")))
    }

    /// Stage `data` as the content of `rel_path` in a `:cow` mount, creating missing parent
    /// directories. The host file stays unchanged until [`Self::commit_workspace`].
    ///
    /// Refuses to pass through or replace symlinks and to overwrite anything but a regular file.
    /// An existing file keeps its mode.
    pub fn write_workspace_file(
        &self,
        guest_path: &str,
        rel_path: &str,
        data: &[u8],
    ) -> Result<()> {
        let parts = self.workspace_path(guest_path, rel_path)?;
        if parts.is_empty() || rel_path.ends_with('/') {
            return Err(CloakError::InvalidMount(format!(
                "workspace path {rel_path:?} does not name a file"
            )));
        }
        crate::snapshot::exec_on_paths(
            self.vm()?,
            WRITE_FILE_SCRIPT,
            guest_path,
            &parts,
            Some(data.to_vec()),
            "write_workspace_file",
        )?;
        Ok(())
    }

    /// Split a path relative to a `:cow` mount, rejecting other mounts and traversal.
    fn workspace_path(&self, guest_path: &str, rel_path: &str) -> Result<Vec<String>> {
        let parts = relative_parts(rel_path)?;
        if !self
            .workspaces
            .read()
            .unwrap()
            .iter()
            .any(|ws| ws.copy_on_write && ws.guest_path == guest_path)
        {
            return Err(CloakError::InvalidMount(format!(
                "{guest_path:?} is not a :cow mount"
            )));
        }
        Ok(parts)
    }

    /// Commit staged `:cow` edits for `guest_path` back to the real host directory.
    pub fn commit_workspace(&self, guest_path: &str) -> Result<WorkspaceDiff> {
        self.vm()?
            .commit_workspace(guest_path)
            .map_err(|e| CloakError::Vm(format!("commit_workspace({guest_path}): {e}")))
    }

    /// Discard all staged `:cow` edits for `guest_path`, reverting to the unmodified host directory.
    pub fn discard_workspace(&self, guest_path: &str) -> Result<()> {
        self.vm()?
            .discard_workspace(guest_path)
            .map_err(|e| CloakError::Vm(format!("discard_workspace({guest_path}): {e}")))
    }

    /// Dynamically mount an additional host directory in `:cow` mode at an unused guest path.
    pub fn mount_cow(&self, host_path: &Path, guest_path: &str) -> Result<()> {
        reject_mounted_path(
            guest_path,
            self.workspaces
                .read()
                .unwrap()
                .iter()
                .map(|ws| &ws.guest_path),
        )?;
        self.vm()?
            .mount_cow(host_path, guest_path)
            .map_err(|e| CloakError::Vm(format!("mount_cow({guest_path}): {e}")))?;
        self.workspaces.write().unwrap().push(WorkspaceMapping {
            guest_path: guest_path.to_string(),
            host_path: host_path.to_path_buf(),
            copy_on_write: true,
        });
        Ok(())
    }

    /// Access the underlying `unkernel_rs::Vm` for advanced inspection (timings, VMI, etc.).
    pub fn inner_vm(&self) -> Result<&Vm> {
        self.vm()
    }

    /// Cleanly shut down the vsock bridge and underlying VM.
    pub fn shutdown(&mut self) {
        if let Some(mut b) = self.bridge.take() {
            b.shutdown();
        }
        if let Some(vm) = self.vm.take() {
            vm.shutdown();
        }
    }
}

impl Drop for CloakShell {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn reject_mounted_path<'a>(
    guest_path: &str,
    mounted: impl IntoIterator<Item = &'a String>,
) -> Result<()> {
    let wanted = normalize_posix_path(guest_path);
    if mounted
        .into_iter()
        .any(|path| normalize_posix_path(path) == wanted)
    {
        return Err(CloakError::InvalidMount(format!(
            "guest path {guest_path:?} is already mounted"
        )));
    }
    Ok(())
}

/// Guest stubs identify their handler by name only, so one name cannot serve two guest paths.
fn reject_name_conflict(registry: &ProgramRegistry, prog: &RegisteredProgram) -> Result<()> {
    match registry.get(&prog.name) {
        Some(other) if other.guest_path != prog.guest_path => {
            Err(CloakError::InvalidProgram(format!(
                "program name {:?} of {:?} is already registered at {:?}",
                prog.name, prog.guest_path, other.guest_path
            )))
        }
        _ => Ok(()),
    }
}

/// Write stdin to the file below `$1` named by the remaining arguments, one path component each.
const WRITE_FILE_SCRIPT: &str = r#"
fail() { echo "$1" >&2; exit 1; }
cd "$1" || exit 1
shift
while [ $# -gt 1 ]; do
    [ ! -L "./$1" ] || fail "symlink in path: $1"
    [ -d "./$1" ] || mkdir "./$1" || exit 1
    cd "./$1" || exit 1
    shift
done
[ ! -L "./$1" ] || fail "is a symlink: $1"
[ ! -e "./$1" ] || [ -f "./$1" ] || fail "not a regular file: $1"
cat > "./$1""#;

/// Split a relative path into components without `.` and empty ones. Rejects absolute paths, NUL
/// and every `..`, even one that would stay inside.
fn relative_parts(path: &str) -> Result<Vec<String>> {
    if path.starts_with('/') || path.contains('\0') || path.split('/').any(|part| part == "..") {
        return Err(CloakError::InvalidMount(format!(
            "invalid workspace path {path:?}"
        )));
    }
    Ok(path
        .split('/')
        .filter(|part| !matches!(*part, "" | "."))
        .map(str::to_owned)
        .collect())
}

fn restore_vm_from_ram(ram: &unkernel_rs::RamSnapshot) -> Result<Vm> {
    ram.restore(None, None)
        .map_err(|e| CloakError::Vm(format!("ram_snapshot restore failed: {e}")))
}

fn reattach_mounts_after_ram_restore(vm: &Vm, mounts: &[MountSpec]) -> Result<()> {
    if mounts.is_empty() {
        return Ok(());
    }
    // Detach stale pre-snapshot 9P mount points lazily so fresh 9P mounts bind cleanly.
    let mut args = vec![
        "-c".to_string(),
        r#"for m in "$@"; do umount -l "$m" 2>/dev/null || true; done"#.to_string(),
        "_".to_string(),
    ];
    for m in mounts {
        args.push(m.guest_path.clone());
    }
    let mut opts = ExecOptions::new("sh", args);
    opts.user = Some("root".to_string());
    opts.timeout_ms = Some(5_000);
    let _ = vm.exec(&opts);

    for m in mounts {
        if m.copy_on_write {
            vm.mount_cow(&m.host_path, &m.guest_path)
                .map_err(|e| CloakError::Vm(format!("re-mount_cow({}): {e}", m.guest_path)))?;
        } else {
            vm.mount(&m.host_path, &m.guest_path, m.read_only)
                .map_err(|e| CloakError::Vm(format!("re-mount({}): {e}", m.guest_path)))?;
        }
    }
    Ok(())
}

fn install_guest_bridge(vm: &Vm) -> Result<()> {
    let script = format!(
        "mkdir -p \"$(dirname '{GUEST_BRIDGE_PATH}')\" && rm -f '{GUEST_BRIDGE_PATH}' && cat > '{GUEST_BRIDGE_PATH}' && chmod 755 '{GUEST_BRIDGE_PATH}'"
    );
    let mut opts = ExecOptions::shell(script);
    opts.user = Some("root".to_string());
    opts.stdin = Some(CLOAK_BRIDGE_BINARY.to_vec());
    opts.timeout_ms = Some(15_000);
    let res = vm
        .exec(&opts)
        .map_err(|e| CloakError::Vm(format!("install cloak-bridge failed: {e}")))?;
    if res.exit_code != Some(0) {
        return Err(CloakError::Vm(format!(
            "install cloak-bridge exited {:?}: {}",
            res.exit_code,
            res.stderr_lossy()
        )));
    }
    Ok(())
}

/// Programs installed per guest request, which `unkernel-rs` limits to 64 KiB.
const STUB_BATCH: usize = 64;

fn install_program_stubs(vm: &Vm, programs: &[RegisteredProgram]) -> Result<()> {
    let script = r#"set -e
while [ $# -gt 0 ]; do
  mkdir -p "$(dirname "$1")"
  rm -f "$1"
  printf '%s' "$2" > "$1"
  chmod 755 "$1"
  shift 2
done"#;
    for batch in programs.chunks(STUB_BATCH) {
        let mut args: Vec<String> = ["-c", script, "_"].map(String::from).into();
        for prog in batch {
            args.push(prog.guest_path.clone());
            args.push(prog.stub_contents());
        }
        let mut opts = ExecOptions::new("sh", args);
        opts.user = Some("root".to_string());
        opts.timeout_ms = Some(10_000);
        let res = vm
            .exec(&opts)
            .map_err(|e| CloakError::Vm(format!("install program stubs failed: {e}")))?;
        if res.exit_code != Some(0) {
            return Err(CloakError::Vm(format!(
                "install program stubs exited {:?}: {}",
                res.exit_code,
                res.stderr_lossy()
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_guest_mounts_are_rejected_before_boot() {
        let cfg = CloakConfig::default()
            .with_offline(true)
            .with_cow_mount(".", "/work")
            .with_cow_mount(".", "/work/");
        assert!(matches!(
            CloakShell::boot(cfg),
            Err(CloakError::InvalidMount(_))
        ));
    }

    #[test]
    fn one_program_name_cannot_serve_two_guest_paths() {
        let prog = |path: &str| RegisteredProgram::new(path, |_| 0).unwrap();
        let registry = ProgramRegistry::new();
        registry.insert(prog("tool"));
        assert!(reject_name_conflict(&registry, &prog("/usr/bin/tool")).is_ok());
        assert!(reject_name_conflict(&registry, &prog("/opt/other")).is_ok());
        assert!(reject_name_conflict(&registry, &prog("/opt/tool")).is_err());

        let cfg = CloakConfig::default()
            .with_offline(true)
            .with_program(prog("tool"))
            .with_program(prog("/opt/tool"));
        assert!(matches!(
            CloakShell::boot(cfg),
            Err(CloakError::InvalidProgram(_))
        ));
    }

    #[test]
    fn workspace_paths_never_traverse() {
        for path in [
            "/",
            "/etc/passwd",
            "//x",
            "..",
            "../x",
            "a/..",
            "a/../b",
            "a//../b",
            "./..",
            "a\0b",
        ] {
            assert!(relative_parts(path).is_err(), "{path:?}");
        }
        assert!(relative_parts("").unwrap().is_empty());
        assert_eq!(
            relative_parts("./a//b/./..c/d../").unwrap(),
            ["a", "b", "..c", "d.."]
        );
        // Every string over the interesting alphabet is rejected or yields plain components.
        let mut paths = vec![String::new()];
        for _ in 0..6 {
            let longer = paths
                .iter()
                .flat_map(|p| ["/", ".", "a", "\0"].map(|c| format!("{p}{c}")));
            paths = longer.chain([String::new()]).collect();
            for path in &paths {
                for part in relative_parts(path).unwrap_or_default() {
                    assert!(!part.is_empty() && part != "." && part != "..", "{path:?}");
                    assert!(!part.contains(['/', '\0']), "{path:?}");
                }
            }
        }
    }

    /// Run the guest script with the host `sh` to check it without a VM.
    #[cfg(unix)]
    #[test]
    fn write_script_stays_below_the_mount() {
        use std::process::{Command, Stdio};

        let outer = tempfile::tempdir().unwrap();
        let root = outer.path().join("mount");
        let outside = outer.path().join("outside");
        std::fs::create_dir_all(root.join("dir")).unwrap();
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("f"), "outside").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("out")).unwrap();
        std::os::unix::fs::symlink(outside.join("f"), root.join("link")).unwrap();
        std::os::unix::fs::symlink(outside.join("new"), root.join("dangling")).unwrap();
        let write = |parts: &[&str]| {
            let mut child = Command::new("sh")
                .args(["-c", WRITE_FILE_SCRIPT, "_"])
                .arg(&root)
                .args(parts)
                .stdin(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            // A refused write may close the pipe before it reads the data.
            let _ = std::io::Write::write_all(&mut child.stdin.take().unwrap(), b"\0data");
            child.wait().unwrap().success()
        };
        for parts in [
            &["out", "f"][..],
            &["out", "new"],
            &["link"],
            &["dangling"],
            &["dir"],
        ] {
            assert!(!write(parts), "{parts:?}");
        }
        assert_eq!(std::fs::read(outside.join("f")).unwrap(), b"outside");
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 1);
        for parts in [&["dir", "f"][..], &["-n", "$(x) *", "-e"], &["dir", "f"]] {
            assert!(write(parts), "{parts:?}");
            let path = parts.iter().fold(root.clone(), |p, part| p.join(part));
            assert_eq!(std::fs::read(path).unwrap(), b"\0data");
        }
    }
}
