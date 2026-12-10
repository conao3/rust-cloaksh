//! Binary framing protocol spoken between the guest `cloak-bridge` stub and the
//! host-side `VsockBridgeServer` over virtio-vsock (CID 2, port 4242).

use std::collections::BTreeMap;
use std::io;
use std::time::Instant;
use unkernel_rs::VsockStream;

/// Host vsock port where `cloaksh` listens for guest host-program invocations.
pub const CLOAK_BRIDGE_PORT: u32 = 4242;
pub const CLOAK_PROTO_VERSION: u32 = 1;
pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
pub const BRIDGE_IO_CHUNK: usize = 16 * 1024;

pub const MSG_OPEN: u8 = 0x01;
pub const MSG_STDIN_DATA: u8 = 0x02;
pub const MSG_STDIN_EOF: u8 = 0x03;
pub const MSG_PIPE_CLOSED: u8 = 0x04;
pub const MSG_SIGNAL: u8 = 0x05;

pub const MSG_STDOUT_DATA: u8 = 0x11;
pub const MSG_STDERR_DATA: u8 = 0x12;
pub const MSG_EXIT: u8 = 0x13;

/// Parsed `MSG_OPEN` header sent by the guest stub at process startup.
#[derive(Debug, Clone)]
pub struct OpenRequest {
    pub version: u32,
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    pub program: String,
    pub cwd: String,
    pub args: Vec<String>,
    pub guest_env: BTreeMap<String, String>,
}

/// Read one length-prefixed frame `[u8 kind][u32 len_le][payload]` from vsock.
pub fn read_frame(stream: &VsockStream, deadline: Option<Instant>) -> io::Result<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 5];
    stream.read_exact_deadline(&mut hdr, deadline)?;
    let kind = hdr[0];
    let len = u32::from_le_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("cloak-bridge frame too large ({len} bytes)"),
        ));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        stream.read_exact_deadline(&mut payload, deadline)?;
    }
    Ok((kind, payload))
}

/// Write one length-prefixed frame `[u8 kind][u32 len_le][payload]` to vsock.
pub fn write_frame(
    stream: &VsockStream,
    kind: u8,
    payload: &[u8],
    deadline: Option<Instant>,
) -> io::Result<()> {
    if payload.len() > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("cloak-bridge frame exceeds max ({} bytes)", payload.len()),
        ));
    }
    let mut buf = Vec::with_capacity(5 + payload.len());
    buf.push(kind);
    buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    buf.extend_from_slice(payload);
    stream.write_all_deadline(&buf, deadline)
}

/// Write an `MSG_EXIT` frame carrying the guest process exit code.
pub fn write_exit(
    stream: &VsockStream,
    exit_code: i32,
    deadline: Option<Instant>,
) -> io::Result<()> {
    write_frame(stream, MSG_EXIT, &exit_code.to_le_bytes(), deadline)
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn read_u32(&mut self) -> io::Result<u32> {
        if self.pos + 4 > self.bytes.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated u32 in MSG_OPEN",
            ));
        }
        let v = u32::from_le_bytes([
            self.bytes[self.pos],
            self.bytes[self.pos + 1],
            self.bytes[self.pos + 2],
            self.bytes[self.pos + 3],
        ]);
        self.pos += 4;
        Ok(v)
    }

    fn read_string(&mut self) -> io::Result<String> {
        let len = self.read_u32()? as usize;
        if self.pos + len > self.bytes.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated string in MSG_OPEN",
            ));
        }
        let slice = &self.bytes[self.pos..self.pos + len];
        self.pos += len;
        Ok(String::from_utf8_lossy(slice).into_owned())
    }
}

/// Decode a binary `MSG_OPEN` payload into [`OpenRequest`].
pub fn decode_open(payload: &[u8]) -> io::Result<OpenRequest> {
    let mut c = Cursor::new(payload);
    let version = c.read_u32()?;
    if version != CLOAK_PROTO_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported cloak-bridge protocol version {version}"),
        ));
    }
    let pid = c.read_u32()?;
    let ppid = c.read_u32()?;
    let uid = c.read_u32()?;
    let gid = c.read_u32()?;
    let program = c.read_string()?;
    let cwd = c.read_string()?;

    let argc = c.read_u32()? as usize;
    if argc > 16_384 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("excessive argc ({argc})"),
        ));
    }
    let mut args = Vec::with_capacity(argc);
    for _ in 0..argc {
        args.push(c.read_string()?);
    }

    let envc = c.read_u32()? as usize;
    if envc > 16_384 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("excessive envc ({envc})"),
        ));
    }
    let mut guest_env = BTreeMap::new();
    for _ in 0..envc {
        let entry = c.read_string()?;
        if let Some((k, v)) = entry.split_once('=') {
            guest_env.insert(k.to_string(), v.to_string());
        }
    }

    Ok(OpenRequest {
        version,
        pid,
        ppid,
        uid,
        gid,
        program,
        cwd,
        args,
        guest_env,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_str(out: &mut Vec<u8>, s: &str) {
        out.extend_from_slice(&(s.len() as u32).to_le_bytes());
        out.extend_from_slice(s.as_bytes());
    }

    #[test]
    fn decode_open_roundtrip() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&CLOAK_PROTO_VERSION.to_le_bytes());
        buf.extend_from_slice(&42u32.to_le_bytes());
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.extend_from_slice(&1000u32.to_le_bytes());
        buf.extend_from_slice(&1000u32.to_le_bytes());
        push_str(&mut buf, "gh");
        push_str(&mut buf, "/work");
        buf.extend_from_slice(&2u32.to_le_bytes());
        push_str(&mut buf, "pr");
        push_str(&mut buf, "list");
        buf.extend_from_slice(&1u32.to_le_bytes());
        push_str(&mut buf, "PATH=/usr/bin:/bin");

        let req = decode_open(&buf).unwrap();
        assert_eq!(req.pid, 42);
        assert_eq!(req.program, "gh");
        assert_eq!(req.cwd, "/work");
        assert_eq!(req.args, vec!["pr", "list"]);
        assert_eq!(
            req.guest_env.get("PATH").map(String::as_str),
            Some("/usr/bin:/bin")
        );
    }
}
