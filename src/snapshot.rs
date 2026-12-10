//! Snapshot capture, history stack (`undo(n)`), and branch/fork support.
//!
//! Combines `unkernel-rs` live-RAM checkpoints (`RamSnapshot`) with `:cow` 9P
//! workspace overlay captures (`CapturedCowWorkspace`) so both in-VM state
//! (`/tmp`, `/root`, installed stubs) and `:cow` mounted workspaces (`/work`)
//! can be rolled back or forked cleanly.

use crate::bridge::WorkspaceMapping;
use crate::error::{CloakError, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use unkernel_rs::{ExecOptions, RamSnapshot, Vm, VmSnapshot};

/// Controls what state is captured before each command for `undo()`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SnapshotMode {
    /// Capture both full guest RAM (`RamSnapshot`) and `:cow` workspace overlays.
    /// Restores `/tmp`, guest RAM state, and `:cow` workspaces together via `kw_resume`.
    #[default]
    FullRam,
    /// Capture only `:cow` workspace overlays (sub-millisecond capture, fast in-place restore).
    /// Restores `:cow` workspace files without rebooting or restoring guest RAM.
    WorkspaceFast,
    /// Disable automatic per-command snapshots (manual `snapshot()` still works).
    Manual,
}

/// Captured entry inside a `:cow` workspace overlay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CowEntrySnapshot {
    File { data: Vec<u8>, mode: u32 },
    Dir { mode: u32 },
    Symlink { target: String },
}

/// Captured diff & file contents of a single `:cow` workspace mount.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedCowWorkspace {
    pub guest_path: String,
    pub entries: BTreeMap<String, CowEntrySnapshot>,
    pub deleted: Vec<String>,
}

impl CapturedCowWorkspace {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.deleted.is_empty()
    }

    pub fn total_bytes(&self) -> usize {
        self.entries
            .values()
            .map(|e| match e {
                CowEntrySnapshot::File { data, .. } => data.len(),
                CowEntrySnapshot::Dir { .. } | CowEntrySnapshot::Symlink { .. } => 0,
            })
            .sum()
    }
}

/// Immutable point-in-time snapshot of a `CloakShell` session.
#[derive(Clone)]
pub struct CloakSnapshot {
    pub id: u64,
    pub label: Option<String>,
    pub command: Option<String>,
    pub created_at_ms: u64,
    pub mode: SnapshotMode,
    pub capture_duration: Duration,
    pub registry_version: u64,
    pub ram: Option<RamSnapshot>,
    pub vm_snapshot: Option<VmSnapshot>,
    pub workspaces: Vec<CapturedCowWorkspace>,
}

impl CloakSnapshot {
    pub fn summary(&self) -> SnapshotSummary {
        SnapshotSummary {
            id: self.id,
            label: self.label.clone(),
            command: self.command.clone(),
            created_at_ms: self.created_at_ms,
            mode: self.mode,
            capture_ms: self.capture_duration.as_secs_f64() * 1000.0,
            ram_saved_bytes: self.ram.as_ref().map(|r| r.saved_bytes()),
            cow_entries: self.workspaces.iter().map(|w| w.entries.len()).sum(),
            cow_deleted: self.workspaces.iter().map(|w| w.deleted.len()).sum(),
            cow_bytes: self.workspaces.iter().map(|w| w.total_bytes()).sum(),
        }
    }
}

/// Serializable metadata summary of a snapshot in the history stack.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotSummary {
    pub id: u64,
    pub label: Option<String>,
    pub command: Option<String>,
    pub created_at_ms: u64,
    pub mode: SnapshotMode,
    pub capture_ms: f64,
    pub ram_saved_bytes: Option<usize>,
    pub cow_entries: usize,
    pub cow_deleted: usize,
    pub cow_bytes: usize,
}

/// Telemetry returned by [`crate::CloakShell::undo`] / [`crate::CloakShell::restore_snapshot`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreReport {
    pub snapshot_id: u64,
    pub label: Option<String>,
    pub mode: SnapshotMode,
    pub restore_ms: f64,
    pub ram_restored: bool,
    pub cow_replayed_entries: usize,
    pub cow_replayed_deletions: usize,
}

pub fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Capture all `:cow` workspace overlays from `vm`.
pub fn capture_cow_workspaces(
    vm: &Vm,
    workspaces: &[WorkspaceMapping],
) -> Result<Vec<CapturedCowWorkspace>> {
    let mut captured = Vec::new();
    for ws in workspaces {
        if !ws.copy_on_write {
            continue;
        }
        let diff = vm
            .workspace_diff(&ws.guest_path)
            .map_err(|e| CloakError::Vm(format!("workspace_diff({}): {e}", ws.guest_path)))?;
        let mut entries = BTreeMap::new();
        let dirty_paths: Vec<String> = diff
            .created
            .iter()
            .chain(diff.modified.iter())
            .cloned()
            .collect();
        if !dirty_paths.is_empty() {
            let meta = inspect_guest_entries(vm, &ws.guest_path, &dirty_paths)?;
            for (rel, kind) in meta {
                match kind {
                    GuestEntryMeta::Symlink(target) => {
                        entries.insert(rel, CowEntrySnapshot::Symlink { target });
                    }
                    GuestEntryMeta::Dir(mode) => {
                        entries.insert(rel, CowEntrySnapshot::Dir { mode });
                    }
                    GuestEntryMeta::File(mode) => {
                        match vm.read_workspace_file(&ws.guest_path, &rel).map_err(|e| {
                            CloakError::Vm(format!("read_workspace_file({rel}): {e}"))
                        })? {
                            Some(data) => {
                                entries.insert(rel, CowEntrySnapshot::File { data, mode });
                            }
                            None => {
                                entries.insert(rel, CowEntrySnapshot::Dir { mode: 0o755 });
                            }
                        }
                    }
                    GuestEntryMeta::Unknown => {
                        match vm.read_workspace_file(&ws.guest_path, &rel).map_err(|e| {
                            CloakError::Vm(format!("read_workspace_file({rel}): {e}"))
                        })? {
                            Some(data) => {
                                entries.insert(rel, CowEntrySnapshot::File { data, mode: 0o644 });
                            }
                            None => {
                                entries.insert(rel, CowEntrySnapshot::Dir { mode: 0o755 });
                            }
                        }
                    }
                }
            }
        }
        captured.push(CapturedCowWorkspace {
            guest_path: ws.guest_path.clone(),
            entries,
            deleted: diff.deleted,
        });
    }
    Ok(captured)
}

enum GuestEntryMeta {
    File(u32),
    Dir(u32),
    Symlink(String),
    Unknown,
}

fn inspect_guest_entries(
    vm: &Vm,
    guest_root: &str,
    rel_paths: &[String],
) -> Result<Vec<(String, GuestEntryMeta)>> {
    let script = r#"
cd "$1" || exit 1
shift
for p in "$@"; do
  if [ -L "$p" ]; then
    t=$(readlink "$p" 2>/dev/null || true)
    printf 'L\0%s\0%s\0' "$p" "$t"
  elif [ -d "$p" ]; then
    m=$(stat -c '%a' "$p" 2>/dev/null || echo 755)
    printf 'D\0%s\0%s\0' "$p" "$m"
  elif [ -e "$p" ]; then
    m=$(stat -c '%a' "$p" 2>/dev/null || echo 644)
    printf 'F\0%s\0%s\0' "$p" "$m"
  else
    cand=${p%% -> *}
    if [ "$cand" != "$p" ] && [ -L "$cand" ]; then
      t=$(readlink "$cand" 2>/dev/null || true)
      printf 'L\0%s\0%s\0' "$cand" "$t"
    else
      printf 'X\0%s\0\0' "$p"
    fi
  fi
done
"#;
    let mut args = Vec::with_capacity(rel_paths.len() + 3);
    args.push("-c".to_string());
    args.push(script.to_string());
    args.push("_".to_string());
    args.push(guest_root.to_string());
    args.extend(rel_paths.iter().cloned());

    let mut opts = ExecOptions::new("sh", args);
    opts.user = Some("root".to_string());
    opts.timeout_ms = Some(10_000);
    let res = vm
        .exec(&opts)
        .map_err(|e| CloakError::Vm(format!("inspect_guest_entries({guest_root}): {e}")))?;
    if res.exit_code != Some(0) {
        return Err(CloakError::Vm(format!(
            "inspect_guest_entries({guest_root}) exited {:?}: {}",
            res.exit_code,
            res.stderr_lossy()
        )));
    }

    let mut out = Vec::with_capacity(rel_paths.len());
    let mut fields = res.stdout.split(|&b| b == 0);
    while let (Some(kind_b), Some(path_b), Some(val_b)) =
        (fields.next(), fields.next(), fields.next())
    {
        if kind_b.is_empty() {
            break;
        }
        let path = String::from_utf8_lossy(path_b).into_owned();
        let val = String::from_utf8_lossy(val_b);
        let meta = match kind_b {
            b"F" => GuestEntryMeta::File(u32::from_str_radix(val.trim(), 8).unwrap_or(0o644)),
            b"D" => GuestEntryMeta::Dir(u32::from_str_radix(val.trim(), 8).unwrap_or(0o755)),
            b"L" => GuestEntryMeta::Symlink(val.into_owned()),
            _ => GuestEntryMeta::Unknown,
        };
        out.push((path, meta));
    }
    Ok(out)
}

/// Capture a [`CloakSnapshot`] from `vm` according to `mode`.
#[allow(clippy::too_many_arguments)]
pub fn capture_snapshot(
    vm: &Vm,
    workspaces: &[WorkspaceMapping],
    id: u64,
    label: Option<String>,
    command: Option<String>,
    mode: SnapshotMode,
    capture_ram: bool,
    registry_version: u64,
) -> Result<CloakSnapshot> {
    let t0 = Instant::now();
    let cow_state = capture_cow_workspaces(vm, workspaces)?;
    let ram = if capture_ram {
        Some(
            vm.ram_snapshot()
                .map_err(|e| CloakError::Vm(format!("ram_snapshot failed: {e}")))?,
        )
    } else {
        None
    };
    let vm_snapshot = if !capture_ram {
        Some(
            vm.snapshot()
                .map_err(|e| CloakError::Vm(format!("vm.snapshot failed: {e}")))?,
        )
    } else {
        None
    };
    Ok(CloakSnapshot {
        id,
        label,
        command,
        created_at_ms: now_epoch_ms(),
        mode,
        capture_duration: t0.elapsed(),
        registry_version,
        ram,
        vm_snapshot,
        workspaces: cow_state,
    })
}

/// Replay a [`CapturedCowWorkspace`] onto a clean `:cow` mount inside `vm`.
pub fn replay_cow_workspace(vm: &Vm, ws: &CapturedCowWorkspace) -> Result<(usize, usize)> {
    let mut replayed_deletions = 0usize;
    let mut replayed_entries = 0usize;

    if !ws.deleted.is_empty() {
        let mut args = vec![
            "-c".to_string(),
            r#"cd "$1" && shift && for p in "$@"; do rm -rf -- "$p"; done"#.to_string(),
            "_".to_string(),
            ws.guest_path.clone(),
        ];
        for rel in &ws.deleted {
            args.push(rel.clone());
        }
        let mut opts = ExecOptions::new("sh", args);
        opts.user = Some("root".to_string());
        opts.timeout_ms = Some(10_000);
        let res = vm
            .exec(&opts)
            .map_err(|e| CloakError::Vm(format!("replay deletions failed: {e}")))?;
        if res.exit_code != Some(0) {
            return Err(CloakError::Vm(format!(
                "replay deletions exited {:?}: {}",
                res.exit_code,
                res.stderr_lossy()
            )));
        }
        replayed_deletions = ws.deleted.len();
    }

    if !ws.entries.is_empty() {
        let tar_bytes = build_ustar_archive(&ws.entries)?;
        let mut opts = ExecOptions::new("tar", ["-xpf", "-", "-C", &ws.guest_path]);
        opts.user = Some("root".to_string());
        opts.stdin = Some(tar_bytes);
        opts.timeout_ms = Some(15_000);
        let res = vm
            .exec(&opts)
            .map_err(|e| CloakError::Vm(format!("replay cow tar failed: {e}")))?;
        if res.exit_code != Some(0) {
            return Err(CloakError::Vm(format!(
                "replay cow tar exited {:?}: {}",
                res.exit_code,
                res.stderr_lossy()
            )));
        }
        replayed_entries = ws.entries.len();
    }

    Ok((replayed_entries, replayed_deletions))
}

/// Validate that all entries in `ws` can be encoded into a POSIX USTAR archive before
/// discarding any live workspace state.
pub(crate) fn validate_cow_workspace_replay(ws: &CapturedCowWorkspace) -> Result<()> {
    if !ws.entries.is_empty() {
        let _ = build_ustar_archive(&ws.entries)?;
    }
    Ok(())
}

/// Build a minimal POSIX USTAR tar archive in memory so binary files and arbitrary
/// filenames can be restored in one guest invocation without shell escaping.
fn build_ustar_archive(entries: &BTreeMap<String, CowEntrySnapshot>) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut created_dirs = std::collections::BTreeSet::new();

    for (rel, entry) in entries {
        let clean = rel.trim_start_matches('/');
        if clean.is_empty() {
            continue;
        }
        // Ensure parent directories exist before writing nested files.
        let mut prefix = String::new();
        let parts: Vec<&str> = clean.split('/').collect();
        for dir_part in &parts[..parts.len().saturating_sub(1)] {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(dir_part);
            if created_dirs.insert(prefix.clone()) {
                push_ustar_entry(&mut out, &format!("{prefix}/"), b"", b'5', 0o755, None)?;
            }
        }
        match entry {
            CowEntrySnapshot::Dir { mode } => {
                if created_dirs.insert(clean.to_string()) {
                    push_ustar_entry(&mut out, &format!("{clean}/"), b"", b'5', *mode, None)?;
                }
            }
            CowEntrySnapshot::File { data, mode } => {
                push_ustar_entry(&mut out, clean, data, b'0', *mode, None)?;
            }
            CowEntrySnapshot::Symlink { target } => {
                push_ustar_entry(&mut out, clean, b"", b'2', 0o777, Some(target.as_str()))?;
            }
        }
    }

    // Standard 1024-byte EOF trailer.
    out.resize(out.len() + 1024, 0);
    Ok(out)
}

fn push_ustar_entry(
    out: &mut Vec<u8>,
    name: &str,
    data: &[u8],
    typeflag: u8,
    mode: u32,
    linkname: Option<&str>,
) -> Result<()> {
    let name_bytes = name.as_bytes();
    let (prefix_bytes, short_name) = if name_bytes.len() <= 100 {
        (&b""[..], name_bytes)
    } else if let Some(pos) = name_bytes[..name_bytes.len().min(155)]
        .iter()
        .rposition(|&b| b == b'/')
        && name_bytes.len() - pos - 1 <= 100
    {
        (&name_bytes[..pos], &name_bytes[pos + 1..])
    } else {
        return Err(CloakError::Vm(format!(
            "cow path too long for ustar header: {name:?}"
        )));
    };

    let mut hdr = [0u8; 512];
    hdr[..short_name.len()].copy_from_slice(short_name);
    write_octal(&mut hdr[100..108], (mode & 0o7777) as u64);
    write_octal(&mut hdr[108..116], 0); // uid
    write_octal(&mut hdr[116..124], 0); // gid
    write_octal(&mut hdr[124..136], data.len() as u64);
    write_octal(&mut hdr[136..148], now_epoch_ms() / 1000);
    hdr[148..156].fill(b' '); // checksum placeholder
    hdr[156] = typeflag;
    if let Some(target) = linkname {
        let target_bytes = target.as_bytes();
        if target_bytes.len() > 100 {
            return Err(CloakError::Vm(format!(
                "cow symlink target too long for ustar header: {target:?}"
            )));
        }
        hdr[157..157 + target_bytes.len()].copy_from_slice(target_bytes);
    }
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    if !prefix_bytes.is_empty() {
        hdr[345..345 + prefix_bytes.len()].copy_from_slice(prefix_bytes);
    }

    let cksum: u32 = hdr.iter().map(|&b| b as u32).sum();
    let cksum_str = format!("{cksum:06o}\0 ");
    hdr[148..156].copy_from_slice(cksum_str.as_bytes());

    out.extend_from_slice(&hdr);
    out.extend_from_slice(data);
    let pad = (512 - (data.len() % 512)) % 512;
    out.resize(out.len() + pad, 0);
    Ok(())
}

fn write_octal(dst: &mut [u8], val: u64) {
    let width = dst.len() - 1;
    let s = format!("{val:0width$o}");
    let bytes = s.as_bytes();
    let take = bytes.len().min(width);
    dst[..take].copy_from_slice(&bytes[bytes.len() - take..]);
    dst[width] = 0;
}

/// Bounded linear history of automatic pre-command snapshots for `undo(n)`.
pub struct SnapshotHistory {
    entries: Vec<CloakSnapshot>,
    max_entries: usize,
    next_id: u64,
}

impl SnapshotHistory {
    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: Vec::new(),
            max_entries: max_entries.max(1),
            next_id: 1,
        }
    }

    pub fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    pub fn push(&mut self, snap: CloakSnapshot) {
        self.entries.push(snap);
        if self.entries.len() > self.max_entries {
            let excess = self.entries.len() - self.max_entries;
            self.entries.drain(0..excess);
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn summaries(&self) -> Vec<SnapshotSummary> {
        self.entries.iter().map(CloakSnapshot::summary).collect()
    }

    /// Return the target snapshot `steps` back without mutating history.
    pub fn peek_steps(&self, steps: usize) -> Result<CloakSnapshot> {
        if steps == 0 {
            return Err(CloakError::NoHistory("undo steps must be >= 1".into()));
        }
        if self.entries.len() < steps {
            return Err(CloakError::NoHistory(format!(
                "requested undo({steps}), but only {} snapshot(s) in history",
                self.entries.len()
            )));
        }
        let target_idx = self.entries.len() - steps;
        Ok(self.entries[target_idx].clone())
    }

    /// Commit a previously peeked `steps` pop by truncating history.
    pub fn commit_pop_steps(&mut self, steps: usize) {
        let target_idx = self.entries.len().saturating_sub(steps);
        self.entries.truncate(target_idx);
    }

    /// Run `restore` against the target snapshot `steps` back, truncating history
    /// only if `restore` succeeds.
    pub fn pop_steps_with<F, T>(&mut self, steps: usize, restore: F) -> Result<T>
    where
        F: FnOnce(&CloakSnapshot) -> Result<T>,
    {
        let target = self.peek_steps(steps)?;
        let result = restore(&target)?;
        self.commit_pop_steps(steps);
        Ok(result)
    }

    /// Pop `steps` snapshots from the stack and return the target snapshot to restore.
    /// `steps = 1` pops the most recent pre-command snapshot (undoing the last command).
    pub fn pop_steps(&mut self, steps: usize) -> Result<CloakSnapshot> {
        let target = self.peek_steps(steps)?;
        self.commit_pop_steps(steps);
        Ok(target)
    }

    pub fn clone_history(&self) -> Self {
        Self {
            entries: self.entries.clone(),
            max_entries: self.max_entries,
            next_id: self.next_id,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verify_ustar_checksum(hdr: &[u8]) {
        assert_eq!(hdr.len(), 512);
        let stored_str = std::str::from_utf8(&hdr[148..154]).unwrap().trim();
        let stored = u32::from_str_radix(stored_str, 8).unwrap();
        let computed: u32 = hdr
            .iter()
            .enumerate()
            .map(|(i, &b)| {
                if (148..156).contains(&i) {
                    b' ' as u32
                } else {
                    b as u32
                }
            })
            .sum();
        assert_eq!(stored, computed);
    }

    #[test]
    fn ustar_archive_builds_valid_checksum() {
        let mut entries = BTreeMap::new();
        entries.insert(
            "dir/hello.txt".to_string(),
            CowEntrySnapshot::File {
                data: b"hello world\n".to_vec(),
                mode: 0o644,
            },
        );
        let tar = build_ustar_archive(&entries).unwrap();
        // 1 dir header + 1 file header + 1 data block + 2 EOF blocks = 5 * 512 bytes
        assert_eq!(tar.len(), 5 * 512);
        assert_eq!(&tar[257..262], b"ustar");
        verify_ustar_checksum(&tar[0..512]);
        verify_ustar_checksum(&tar[512..1024]);
    }

    #[test]
    fn ustar_preserves_mode() {
        let mut entries = BTreeMap::new();
        entries.insert(
            "s.sh".to_string(),
            CowEntrySnapshot::File {
                data: b"#!/bin/sh\necho ok\n".to_vec(),
                mode: 0o755,
            },
        );
        entries.insert(
            "link".to_string(),
            CowEntrySnapshot::Symlink {
                target: "s.sh".to_string(),
            },
        );
        let tar = build_ustar_archive(&entries).unwrap();
        // BTreeMap order: "link" (header only) then "s.sh" (header + 1 data block)
        let link_hdr = &tar[0..512];
        verify_ustar_checksum(link_hdr);
        assert_eq!(link_hdr[156], b'2');
        assert_eq!(&link_hdr[157..161], b"s.sh");

        let file_hdr = &tar[512..1024];
        verify_ustar_checksum(file_hdr);
        assert_eq!(file_hdr[156], b'0');
        let mode_str = std::str::from_utf8(&file_hdr[100..107]).unwrap().trim();
        assert_eq!(u32::from_str_radix(mode_str, 8).unwrap(), 0o755);
    }

    #[test]
    fn pop_steps_keeps_history_on_restore_error() {
        let mut history = SnapshotHistory::new(8);
        for i in 1..=2 {
            history.push(CloakSnapshot {
                id: i,
                label: None,
                command: Some(format!("cmd-{i}")),
                created_at_ms: 0,
                mode: SnapshotMode::WorkspaceFast,
                capture_duration: Duration::ZERO,
                registry_version: 0,
                ram: None,
                vm_snapshot: None,
                workspaces: Vec::new(),
            });
        }

        let err: Result<()> = history.pop_steps_with(1, |_| Err(CloakError::Vm("boom".into())));
        assert!(err.is_err());
        assert_eq!(history.len(), 2, "history must not be truncated on error");

        let ok = history.pop_steps_with(1, |snap| Ok(snap.id)).unwrap();
        assert_eq!(ok, 2);
        assert_eq!(history.len(), 1);
    }
}
