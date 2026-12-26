//! Host-side program bridge (`VsockBridgeServer`, `HostContext`, `HostHandler`, `CancellationToken`).
//!
//! Each registered host program is exposed inside the guest Linux VM as a small
//! executable shebang file at `/usr/bin/<name>` invoking `/usr/lib/cloaksh/cloak-bridge`.
//! When any guest process (including inside shell pipelines or redirects) executes it,
//! the stub opens an `AF_VSOCK` stream to the host and transparently bridges
//! `args`, `cwd`, `stdin`, `stdout`, `stderr`, signals (`SIGINT`/`SIGTERM`/`SIGHUP`),
//! and `exit_code` to the registered Rust closure.

use crate::error::{CloakError, Result};
use crate::protocol::{
    BRIDGE_IO_CHUNK, CLOAK_BRIDGE_PORT, MSG_OPEN, MSG_PIPE_CLOSED, MSG_SIGNAL, MSG_STDERR_DATA,
    MSG_STDIN_DATA, MSG_STDIN_EOF, MSG_STDOUT_DATA, decode_open, read_frame, write_exit,
    write_frame,
};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock, Weak};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use unkernel_rs::{Vm, VsockStream, WorkspaceDiff};

/// Embedded static `aarch64-linux-musl` guest bridge binary.
pub const CLOAK_BRIDGE_BINARY: &[u8] = include_bytes!("../guest/cloak-bridge.aarch64");
pub const GUEST_BRIDGE_PATH: &str = "/usr/lib/cloaksh/cloak-bridge";

/// Sentinel stored in [`CancellationToken`] when the guest disconnected (`SIGKILL` / EOF).
const CANCEL_DISCONNECTED: i32 = -1;

/// Cloneable cancellation token triggered when the guest process receives a signal
/// (`SIGINT`, `SIGTERM`, `SIGHUP`) or terminates unexpectedly.
#[derive(Clone, Default)]
pub struct CancellationToken {
    /// `0` = active, `>0` = POSIX signal number, `-1` = guest disconnected.
    state: Arc<AtomicI32>,
}

impl CancellationToken {
    pub fn new() -> Self {
        Self::default()
    }

    /// Trigger cancellation with a POSIX signal number (`> 0`) or disconnect sentinel (`-1`).
    pub(crate) fn trigger(&self, signal_or_sentinel: i32) {
        let _ =
            self.state
                .compare_exchange(0, signal_or_sentinel, Ordering::AcqRel, Ordering::Acquire);
    }

    /// Returns `true` if the guest process was signalled or disconnected.
    pub fn is_cancelled(&self) -> bool {
        self.state.load(Ordering::Acquire) != 0
    }

    /// Returns the POSIX signal number if cancelled by a guest signal (`SIGINT` = 2, `SIGTERM` = 15, etc.).
    pub fn signal(&self) -> Option<i32> {
        let v = self.state.load(Ordering::Acquire);
        if v > 0 { Some(v) } else { None }
    }

    /// Recommended POSIX exit code (`128 + signal`, or `130` if disconnected).
    pub fn exit_code(&self) -> i32 {
        match self.signal() {
            Some(sig) => 128 + sig,
            None => 130,
        }
    }
}

/// Mapping between a guest `:cow` / host mount path and its backing host directory.
#[derive(Debug, Clone)]
pub struct WorkspaceMapping {
    pub guest_path: String,
    pub host_path: PathBuf,
    pub copy_on_write: bool,
}

/// Resolved guest path inside a configured mount.
#[derive(Debug, Clone)]
pub struct ResolvedMountPath {
    /// Guest mount root (e.g. `"/work"`).
    pub guest_mount: String,
    /// Host backing directory for the mount.
    pub host_root: PathBuf,
    /// Relative POSIX path inside the mount (empty string for mount root itself).
    pub rel_path: String,
    /// Full path on the host filesystem (`host_root.join(rel_path)`).
    pub host_path: PathBuf,
    /// Whether this mount uses Copy-on-Write (`:cow`) staging.
    pub copy_on_write: bool,
}

/// Execution context passed to a host-side Rust command closure.
pub struct HostContext<'a> {
    pub program: &'a str,
    pub args: &'a [String],
    pub cwd: &'a str,
    pub guest_env: &'a BTreeMap<String, String>,
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    pub stdin: &'a mut (dyn Read + Send),
    pub stdout: &'a mut (dyn Write + Send),
    pub stderr: &'a mut (dyn Write + Send),
    pub(crate) workspaces: &'a [WorkspaceMapping],
    pub(crate) vm: Weak<Vm>,
    pub(crate) cancel: CancellationToken,
    pub(crate) stdin_closer: Option<StdinCloser>,
}

impl<'a> HostContext<'a> {
    /// Resolve a guest path (absolute or relative to `self.cwd`) onto a mounted host directory,
    /// returning both mount metadata and host path.
    ///
    /// The most specific mount wins when mounts are nested. Returns `None` for paths outside
    /// every mount, including paths that leave the mount root through a host-side symlink.
    pub fn resolve_mount_path(&self, guest_path: &str) -> Option<ResolvedMountPath> {
        let abs = if guest_path.starts_with('/') {
            normalize_posix_path(guest_path)
        } else {
            let joined = format!("{}/{}", self.cwd.trim_end_matches('/'), guest_path);
            normalize_posix_path(&joined)
        };
        let (mount, rel_path) = self
            .workspaces
            .iter()
            .filter_map(|m| {
                let rel = strip_mount(&abs, &normalize_posix_path(&m.guest_path))?;
                Some((m, rel.to_string()))
            })
            .min_by_key(|(_, rel)| rel.len())?;
        let host_path = if rel_path.is_empty() {
            mount.host_path.clone()
        } else {
            mount.host_path.join(&rel_path)
        };
        if !stays_inside(&mount.host_path, &host_path) {
            return None;
        }
        Some(ResolvedMountPath {
            guest_mount: mount.guest_path.clone(),
            host_root: mount.host_path.clone(),
            rel_path,
            host_path,
            copy_on_write: mount.copy_on_write,
        })
    }

    /// Resolve a guest path (absolute or relative to `self.cwd`) onto a mounted host directory.
    pub fn resolve_host_path(&self, guest_path: &str) -> Option<PathBuf> {
        self.resolve_mount_path(guest_path).map(|r| r.host_path)
    }

    /// Inspect pending `:cow` workspace mutations for `guest_mount` (e.g. `"/work"`).
    pub fn workspace_diff(&self, guest_mount: &str) -> Option<WorkspaceDiff> {
        let vm = self.vm.upgrade()?;
        vm.workspace_diff(guest_mount).ok()
    }

    /// Read the effective staged (or host-backed) bytes of `rel_path` inside a `:cow` mount.
    pub fn read_workspace_file(&self, guest_mount: &str, rel_path: &str) -> Option<Vec<u8>> {
        let vm = self.vm.upgrade()?;
        vm.read_workspace_file(guest_mount, rel_path).ok().flatten()
    }

    /// Return the configured host mount mappings.
    pub fn workspaces(&self) -> &[WorkspaceMapping] {
        self.workspaces
    }

    /// Clone the [`CancellationToken`] notified when the guest process receives a signal or dies.
    pub fn cancellation(&self) -> CancellationToken {
        self.cancel.clone()
    }

    /// Returns `true` if the guest process has been signalled (`SIGINT`/`SIGTERM`/`SIGHUP`) or died.
    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    /// Returns the guest POSIX signal number if cancelled by a signal.
    pub fn cancel_signal(&self) -> Option<i32> {
        self.cancel.signal()
    }

    /// Convenience helper to read all of `stdin` into a UTF-8 string.
    pub fn read_stdin_to_string(&mut self) -> io::Result<String> {
        let mut s = String::new();
        self.stdin.read_to_string(&mut s)?;
        Ok(s)
    }
}

/// Return the part of the normalized path `abs` below the normalized mount point `mount`.
fn strip_mount<'p>(abs: &'p str, mount: &str) -> Option<&'p str> {
    let rest = abs.strip_prefix(mount.trim_end_matches('/'))?;
    if rest.is_empty() {
        Some(rest)
    } else {
        rest.strip_prefix('/')
    }
}

/// Check that `path`, after resolving the symlinks in its existing part, is below `root`.
fn stays_inside(root: &Path, path: &Path) -> bool {
    let Ok(root) = root.canonicalize() else {
        return false;
    };
    path.ancestors()
        .find(|p| p.symlink_metadata().is_ok())
        .and_then(|p| p.canonicalize().ok())
        .is_some_and(|p| p.starts_with(&root))
}

pub(crate) fn normalize_posix_path(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    }
}

/// Host-side closure handling invocations of a registered guest command.
/// Returns the POSIX exit code (0–255).
pub type HostHandler = Arc<dyn Fn(&mut HostContext<'_>) -> i32 + Send + Sync + 'static>;

#[derive(Clone)]
pub struct RegisteredProgram {
    pub name: String,
    pub guest_path: String,
    pub description: Option<String>,
    pub handler: HostHandler,
}

impl RegisteredProgram {
    pub fn new<F>(name: impl Into<String>, handler: F) -> Result<Self>
    where
        F: Fn(&mut HostContext<'_>) -> i32 + Send + Sync + 'static,
    {
        let raw = name.into();
        let (canonical_name, guest_path) = validate_program_name(&raw)?;
        Ok(Self {
            name: canonical_name,
            guest_path,
            description: None,
            handler: Arc::new(handler),
        })
    }

    pub fn with_description(mut self, desc: impl Into<String>) -> Self {
        self.description = Some(desc.into());
        self
    }

    /// Content of the executable shebang stub placed inside the guest.
    pub fn stub_contents(&self) -> String {
        format!("#!{GUEST_BRIDGE_PATH}\ncloaksh-program:{}\n", self.name)
    }
}

/// Longest file name supported by Linux filesystems.
const MAX_NAME_BYTES: usize = 255;

/// Validate a program name (either bare command like `"rg"` -> `"/usr/bin/rg"` or absolute path).
pub fn validate_program_name(name: &str) -> Result<(String, String)> {
    if name.is_empty() || name.chars().any(char::is_control) {
        return Err(CloakError::InvalidProgram(format!(
            "program name {name:?} cannot be empty or contain control characters"
        )));
    }
    if name.split('/').any(|part| part.len() > MAX_NAME_BYTES) {
        return Err(CloakError::InvalidProgram(format!(
            "program name {name:?} exceeds {MAX_NAME_BYTES} bytes"
        )));
    }
    if name.starts_with('/') {
        let norm = normalize_posix_path(name);
        if norm == "/" || norm == GUEST_BRIDGE_PATH {
            return Err(CloakError::InvalidProgram(format!(
                "invalid guest path {norm:?}"
            )));
        }
        let base = Path::new(&norm)
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| CloakError::InvalidProgram(format!("invalid path {norm:?}")))?;
        Ok((base.to_string(), norm))
    } else {
        if name.contains('/') || name == "." || name == ".." || name == "cloak-bridge" {
            return Err(CloakError::InvalidProgram(format!(
                "bare command name {name:?} must not contain '/' or be reserved"
            )));
        }
        Ok((name.to_string(), format!("/usr/bin/{name}")))
    }
}

/// Thread-safe registry of host programs shared across bridge threads and forks.
#[derive(Clone, Default)]
pub struct ProgramRegistry {
    inner: Arc<RwLock<HashMap<String, RegisteredProgram>>>,
    version: Arc<AtomicU64>,
}

impl ProgramRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, prog: RegisteredProgram) {
        self.inner.write().unwrap().insert(prog.name.clone(), prog);
        self.version.fetch_add(1, Ordering::AcqRel);
    }

    pub fn version(&self) -> u64 {
        self.version.load(Ordering::Acquire)
    }

    pub fn get(&self, name: &str) -> Option<RegisteredProgram> {
        self.inner.read().unwrap().get(name).cloned()
    }

    pub fn list(&self) -> Vec<RegisteredProgram> {
        let mut items: Vec<_> = self.inner.read().unwrap().values().cloned().collect();
        items.sort_by(|a, b| a.name.cmp(&b.name));
        items
    }

    pub fn snapshot_clone(&self) -> Self {
        let cloned = self.inner.read().unwrap().clone();
        Self {
            inner: Arc::new(RwLock::new(cloned)),
            version: Arc::new(AtomicU64::new(self.version())),
        }
    }
}

/// Bounded producer-consumer byte queue used to stream `MSG_STDIN_DATA` from
/// the vsock reader thread into the host command closure's `stdin: &mut dyn Read`.
struct StdinQueue {
    buf: Mutex<StdinQueueInner>,
    cv: Condvar,
}

struct StdinQueueInner {
    bytes: VecDeque<u8>,
    spill: Option<std::fs::File>,
    /// Total bytes read from and written to the spill file, which is a ring of `max_spill` bytes.
    spill_read_pos: u64,
    spill_write_pos: u64,
    max_spill: u64,
    /// Input was lost because the spill file is full or unusable.
    overflowed: bool,
    eof: bool,
    closed_by_reader: bool,
}

/// Lets a host command stop waiting for guest stdin, for example once its child has exited.
#[derive(Clone)]
pub(crate) struct StdinCloser(Arc<StdinQueue>);

impl StdinCloser {
    pub(crate) fn close(&self) {
        self.0.close_reader();
    }
}

const MAX_STDIN_BUFFER: usize = 512 * 1024;
const MAX_STDIN_SPILL_BYTES: u64 = 64 * 1024 * 1024;

impl StdinQueueInner {
    fn append_spill(&mut self, chunk: &[u8]) -> io::Result<()> {
        let end = self.spill_write_pos.saturating_add(chunk.len() as u64);
        if end - self.spill_read_pos > self.max_spill {
            return Err(io::Error::from(io::ErrorKind::StorageFull));
        }
        if self.spill.is_none() {
            self.spill = Some(tempfile::tempfile()?);
            self.spill_read_pos = 0;
        }
        if let Some(file) = &mut self.spill {
            let offset = self.spill_write_pos % self.max_spill;
            let until_wrap = (self.max_spill - offset).min(chunk.len() as u64) as usize;
            let (tail, head) = chunk.split_at(until_wrap);
            file.seek(SeekFrom::Start(offset))?;
            file.write_all(tail)?;
            if !head.is_empty() {
                file.rewind()?;
                file.write_all(head)?;
            }
        }
        self.spill_write_pos = end;
        Ok(())
    }
}

impl StdinQueue {
    fn new() -> Arc<Self> {
        Self::with_max_spill(MAX_STDIN_SPILL_BYTES)
    }

    fn with_max_spill(max_spill: u64) -> Arc<Self> {
        Arc::new(Self {
            buf: Mutex::new(StdinQueueInner {
                bytes: VecDeque::new(),
                spill: None,
                spill_read_pos: 0,
                spill_write_pos: 0,
                max_spill,
                overflowed: false,
                eof: false,
                closed_by_reader: false,
            }),
            cv: Condvar::new(),
        })
    }

    /// Push stdin bytes without ever blocking the vsock rx thread, so `MSG_SIGNAL`
    /// and `MSG_PIPE_CLOSED` frames are always processed promptly. Input beyond the spill
    /// limit makes the reader fail after the buffered bytes instead of truncating silently.
    fn push(&self, chunk: &[u8]) {
        if chunk.is_empty() {
            return;
        }
        let mut g = self.buf.lock().unwrap();
        if g.closed_by_reader || g.overflowed {
            return;
        }
        if g.spill.is_none() && g.bytes.len().saturating_add(chunk.len()) <= MAX_STDIN_BUFFER {
            g.bytes.extend(chunk);
        } else if g.append_spill(chunk).is_err() {
            g.overflowed = true;
        }
        self.cv.notify_all();
    }

    fn mark_eof(&self) {
        let mut g = self.buf.lock().unwrap();
        g.eof = true;
        self.cv.notify_all();
    }

    fn close_reader(&self) {
        let mut g = self.buf.lock().unwrap();
        g.closed_by_reader = true;
        g.bytes.clear();
        g.spill = None;
        g.spill_read_pos = 0;
        g.spill_write_pos = 0;
        self.cv.notify_all();
    }
}

struct StdinReader {
    queue: Arc<StdinQueue>,
}

impl Read for StdinReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        let mut g = self.queue.buf.lock().unwrap();
        loop {
            if !g.bytes.is_empty() {
                let n = g.bytes.read(out)?;
                self.queue.cv.notify_all();
                return Ok(n);
            }
            if g.spill_read_pos < g.spill_write_pos {
                let read_pos = g.spill_read_pos;
                let offset = read_pos % g.max_spill;
                let avail = (g.spill_write_pos - read_pos).min(g.max_spill - offset);
                let want = out.len().min(avail as usize);
                if let Some(ref mut file) = g.spill {
                    file.seek(SeekFrom::Start(offset))?;
                    let n = file.read(&mut out[..want])?;
                    g.spill_read_pos = read_pos.saturating_add(n as u64);
                    if g.spill_read_pos >= g.spill_write_pos {
                        g.spill = None;
                        g.spill_read_pos = 0;
                        g.spill_write_pos = 0;
                    }
                    if n > 0 {
                        self.queue.cv.notify_all();
                        return Ok(n);
                    }
                }
            }
            if g.closed_by_reader {
                return Ok(0);
            }
            if g.overflowed {
                return Err(io::Error::new(
                    io::ErrorKind::StorageFull,
                    "guest stdin exceeded the host buffer limit",
                ));
            }
            if g.eof {
                return Ok(0);
            }
            g = self.queue.cv.wait(g).unwrap();
        }
    }
}

impl Drop for StdinReader {
    fn drop(&mut self) {
        self.queue.close_reader();
    }
}

/// Framed writer sending `MSG_STDOUT_DATA` or `MSG_STDERR_DATA` over vsock.
struct FramedWriter {
    stream: VsockStream,
    tx_lock: Arc<Mutex<()>>,
    kind: u8,
    broken: Arc<AtomicBool>,
}

impl Write for FramedWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.kind == MSG_STDOUT_DATA && self.broken.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "guest downstream pipe closed",
            ));
        }
        for chunk in buf.chunks(BRIDGE_IO_CHUNK) {
            let _guard = self.tx_lock.lock().unwrap();
            write_frame(&self.stream, self.kind, chunk, None)?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Background host vsock listener dispatching guest host-program connections.
pub struct VsockBridgeServer {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl VsockBridgeServer {
    pub fn start(
        vm: &Arc<Vm>,
        registry: ProgramRegistry,
        workspaces: Arc<RwLock<Vec<WorkspaceMapping>>>,
    ) -> Result<Self> {
        let listener = vm.vsock_listen(CLOAK_BRIDGE_PORT);
        let vm_weak = Arc::downgrade(vm);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);

        let handle = std::thread::Builder::new()
            .name("cloaksh-vsock-bridge".into())
            .spawn(move || {
                while !stop_flag.load(Ordering::Acquire) {
                    match listener.accept(Duration::from_millis(5)) {
                        Ok(stream) => {
                            let reg = registry.clone();
                            let ws = Arc::clone(&workspaces);
                            let vm_w = Weak::clone(&vm_weak);
                            let _ = std::thread::Builder::new()
                                .name("cloaksh-hostprog".into())
                                .spawn(move || handle_connection(stream, reg, ws, vm_w));
                        }
                        Err(e) if e.kind() == io::ErrorKind::TimedOut => continue,
                        Err(_) => break,
                    }
                }
            })
            .map_err(CloakError::Io)?;

        Ok(Self {
            stop,
            handle: Some(handle),
        })
    }

    pub fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for VsockBridgeServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Time allowed for the guest stub to send `MSG_OPEN` after connecting.
const OPEN_TIMEOUT: Duration = Duration::from_secs(30);

/// Decode a `MSG_SIGNAL` payload, mapping anything but a valid signal number to `SIGTERM`.
fn decode_signal(payload: &[u8]) -> i32 {
    payload
        .first_chunk::<4>()
        .map(|bytes| i32::from_le_bytes(*bytes))
        .filter(|sig| (1..=64).contains(sig))
        .unwrap_or(15)
}

fn handle_connection(
    stream: VsockStream,
    registry: ProgramRegistry,
    workspaces: Arc<RwLock<Vec<WorkspaceMapping>>>,
    vm_weak: Weak<Vm>,
) {
    let open = match read_frame(&stream, Some(Instant::now() + OPEN_TIMEOUT)) {
        Ok((MSG_OPEN, payload)) => match decode_open(&payload) {
            Ok(req) => req,
            Err(err) => {
                let _ =
                    send_error_and_exit(&stream, &format!("cloaksh: bad open frame: {err}\n"), 126);
                return;
            }
        },
        Ok((kind, _)) => {
            let _ = send_error_and_exit(
                &stream,
                &format!("cloaksh: expected MSG_OPEN, got frame kind {kind}\n"),
                126,
            );
            return;
        }
        Err(err) if err.kind() == io::ErrorKind::InvalidData => {
            let _ = send_error_and_exit(&stream, &format!("cloaksh: {err}\n"), 126);
            return;
        }
        Err(_) => return,
    };

    let Some(program) = registry.get(&open.program) else {
        let _ = send_error_and_exit(
            &stream,
            &format!(
                "cloaksh: host program {:?} is not registered\n",
                open.program
            ),
            127,
        );
        return;
    };

    let stdin_queue = StdinQueue::new();
    let stdout_broken = Arc::new(AtomicBool::new(false));
    let cancel = CancellationToken::new();
    let handler_done = Arc::new(AtomicBool::new(false));

    let rx_stream = stream.clone();
    let rx_queue = Arc::clone(&stdin_queue);
    let rx_broken = Arc::clone(&stdout_broken);
    let rx_cancel = cancel.clone();
    let rx_done = Arc::clone(&handler_done);

    let rx_thread = std::thread::Builder::new()
        .name("cloaksh-stdin-rx".into())
        .spawn(move || {
            loop {
                match read_frame(&rx_stream, None) {
                    Ok((MSG_STDIN_DATA, data)) => rx_queue.push(&data),
                    Ok((MSG_STDIN_EOF, _)) => {
                        rx_queue.mark_eof();
                        // Keep reading for MSG_SIGNAL / MSG_PIPE_CLOSED until stream closes.
                    }
                    Ok((MSG_PIPE_CLOSED, _)) => {
                        rx_broken.store(true, Ordering::Release);
                    }
                    Ok((MSG_SIGNAL, payload)) => {
                        rx_cancel.trigger(decode_signal(&payload));
                        rx_queue.close_reader();
                        rx_queue.mark_eof();
                    }
                    Ok(_) => {}
                    Err(_) => {
                        if !rx_done.load(Ordering::Acquire) {
                            rx_cancel.trigger(CANCEL_DISCONNECTED);
                        }
                        rx_queue.close_reader();
                        rx_queue.mark_eof();
                        break;
                    }
                }
            }
        });
    let rx_thread = match rx_thread {
        Ok(handle) => handle,
        Err(err) => {
            let msg = format!("cloaksh: failed to start stdin reader: {err}\n");
            let _ = send_error_and_exit(&stream, &msg, 126);
            return;
        }
    };

    let tx_lock = Arc::new(Mutex::new(()));
    let mut stdin_reader = StdinReader {
        queue: Arc::clone(&stdin_queue),
    };
    let mut stdout_writer = FramedWriter {
        stream: stream.clone(),
        tx_lock: Arc::clone(&tx_lock),
        kind: MSG_STDOUT_DATA,
        broken: Arc::clone(&stdout_broken),
    };
    let mut stderr_writer = FramedWriter {
        stream: stream.clone(),
        tx_lock: Arc::clone(&tx_lock),
        kind: MSG_STDERR_DATA,
        broken: Arc::clone(&stdout_broken),
    };
    let ws_snapshot = workspaces.read().unwrap().clone();

    let mut ctx = HostContext {
        program: &open.program,
        args: &open.args,
        cwd: &open.cwd,
        guest_env: &open.guest_env,
        pid: open.pid,
        ppid: open.ppid,
        uid: open.uid,
        gid: open.gid,
        stdin: &mut stdin_reader,
        stdout: &mut stdout_writer,
        stderr: &mut stderr_writer,
        workspaces: &ws_snapshot,
        vm: vm_weak,
        cancel,
        stdin_closer: Some(StdinCloser(stdin_queue)),
    };

    let exit_code =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (program.handler)(&mut ctx)))
            .unwrap_or_else(|_| {
                let _ = writeln!(
                    ctx.stderr,
                    "cloaksh: host program {:?} panicked",
                    open.program
                );
                126
            });

    handler_done.store(true, Ordering::Release);
    drop(stdin_reader);
    {
        let _guard = tx_lock.lock().unwrap();
        let _ = write_exit(&stream, exit_code, None);
    }
    stream.shutdown_write();
    stream.close();
    let _ = rx_thread.join();
}

fn send_error_and_exit(stream: &VsockStream, msg: &str, code: i32) -> io::Result<()> {
    let _ = write_frame(stream, MSG_STDERR_DATA, msg.as_bytes(), None);
    let _ = write_exit(stream, code, None);
    stream.shutdown_write();
    stream.close();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stdin_queue_spills_without_blocking_and_preserves_order() {
        let q = StdinQueue::new();
        let chunk_a = vec![b'A'; MAX_STDIN_BUFFER];
        let chunk_b = vec![b'B'; 64 * 1024];
        q.push(&chunk_a);
        // Must not block even when exceeding MAX_STDIN_BUFFER.
        q.push(&chunk_b);
        q.mark_eof();

        let mut reader = StdinReader { queue: q };
        let mut got = Vec::new();
        reader.read_to_end(&mut got).unwrap();
        assert_eq!(got.len(), MAX_STDIN_BUFFER + 64 * 1024);
        assert!(got[..MAX_STDIN_BUFFER].iter().all(|&b| b == b'A'));
        assert!(got[MAX_STDIN_BUFFER..].iter().all(|&b| b == b'B'));
    }

    #[test]
    fn stdin_queue_reports_overflow_after_buffered_bytes() {
        let q = StdinQueue::with_max_spill(4);
        q.push(&vec![b'A'; MAX_STDIN_BUFFER]);
        q.push(b"BBBB");
        q.push(b"C");
        q.mark_eof();

        let mut got = Vec::new();
        let err = StdinReader { queue: q }.read_to_end(&mut got).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::StorageFull);
        assert_eq!(got.len(), MAX_STDIN_BUFFER + 4);
    }

    #[test]
    fn stdin_queue_limits_unread_bytes_and_reuses_the_spill_file() {
        const MAX_SPILL: u64 = 1000;
        let q = StdinQueue::with_max_spill(MAX_SPILL);
        q.push(&vec![0; MAX_STDIN_BUFFER]);
        let mut reader = StdinReader {
            queue: Arc::clone(&q),
        };
        let mut skipped = vec![0; MAX_STDIN_BUFFER];
        let input: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();
        let mut chunks = input.chunks(300);
        q.push(chunks.next().unwrap());
        q.push(chunks.next().unwrap());
        reader.read_exact(&mut skipped).unwrap();

        let mut got = Vec::new();
        for chunk in chunks {
            q.push(chunk);
            let len = q.buf.lock().unwrap().spill.as_ref().unwrap().metadata();
            assert!(len.unwrap().len() <= MAX_SPILL);
            let mut out = [0; 300];
            reader.read_exact(&mut out).unwrap();
            got.extend(out);
        }
        q.mark_eof();
        reader.read_to_end(&mut got).unwrap();
        assert!(got == input);
    }

    #[test]
    fn signal_payloads_always_cancel_with_a_valid_signal() {
        assert_eq!(decode_signal(&2u32.to_le_bytes()), 2);
        for payload in [&0u32.to_le_bytes()[..], &u32::MAX.to_le_bytes(), &[1, 0]] {
            assert_eq!(decode_signal(payload), 15);
        }
        assert_eq!(decode_signal(&i32::MAX.to_le_bytes()), 15);
    }

    #[test]
    fn program_names_reject_control_characters_and_oversized_components() {
        for name in ["", "a\tb", "a\u{7f}", "a/b", "cloak-bridge", "/"] {
            assert!(validate_program_name(name).is_err(), "{name:?}");
        }
        assert!(validate_program_name(&"x".repeat(256)).is_err());
        assert_eq!(
            validate_program_name("/opt/bin/../tool").unwrap(),
            ("tool".to_string(), "/opt/tool".to_string())
        );
    }

    fn resolve(workspaces: &[WorkspaceMapping], path: &str) -> Option<ResolvedMountPath> {
        let ctx = HostContext {
            program: "test",
            args: &[],
            cwd: "/work",
            guest_env: &BTreeMap::new(),
            pid: 1,
            ppid: 1,
            uid: 0,
            gid: 0,
            stdin: &mut io::empty(),
            stdout: &mut io::sink(),
            stderr: &mut io::sink(),
            workspaces,
            vm: Weak::new(),
            cancel: CancellationToken::new(),
            stdin_closer: None,
        };
        ctx.resolve_mount_path(path)
    }

    fn mapping(guest: &str, host: &Path) -> WorkspaceMapping {
        WorkspaceMapping {
            guest_path: guest.into(),
            host_path: host.into(),
            copy_on_write: true,
        }
    }

    #[test]
    fn mount_paths_prefer_the_most_specific_mount() {
        let outer = tempfile::tempdir().unwrap();
        let inner = tempfile::tempdir().unwrap();
        let ws = [
            mapping("/work", outer.path()),
            mapping("/work/sub/", inner.path()),
        ];
        let hit = resolve(&ws, "sub/new.txt").unwrap();
        assert_eq!(hit.host_root, inner.path());
        assert_eq!(hit.rel_path, "new.txt");
        assert_eq!(resolve(&ws, "/work").unwrap().host_path, outer.path());
        assert_eq!(resolve(&ws, "subway").unwrap().host_root, outer.path());
        assert!(resolve(&ws, "/workspace").is_none());
        assert!(resolve(&ws, "../etc").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn mount_paths_reject_symlinks_leaving_the_mount() {
        use std::os::unix::fs::symlink;
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret"), "s").unwrap();
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("real")).unwrap();
        symlink(outside.path(), root.path().join("escape")).unwrap();
        symlink("missing", root.path().join("dangling")).unwrap();
        symlink("real", root.path().join("inside")).unwrap();
        let ws = [mapping("/work", root.path())];

        for path in ["escape", "escape/secret", "escape/new/file", "dangling"] {
            assert!(resolve(&ws, path).is_none(), "{path}");
        }
        for path in ["inside", "inside/new", "real/new/file"] {
            assert!(resolve(&ws, path).is_some(), "{path}");
        }
    }
}
