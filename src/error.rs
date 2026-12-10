use std::fmt;

/// Error type returned by `cloaksh` operations.
#[derive(Debug)]
pub enum CloakError {
    Vm(String),
    Io(std::io::Error),
    Protocol(String),
    InvalidProgram(String),
    InvalidMount(String),
    NoHistory(String),
    PolicyDenied(String),
    Json(serde_json::Error),
}

impl fmt::Display for CloakError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Vm(msg) => write!(f, "vm error: {msg}"),
            Self::Io(err) => write!(f, "io error: {err}"),
            Self::Protocol(msg) => write!(f, "bridge protocol error: {msg}"),
            Self::InvalidProgram(msg) => write!(f, "invalid host program: {msg}"),
            Self::InvalidMount(msg) => write!(f, "invalid mount specification: {msg}"),
            Self::NoHistory(msg) => write!(f, "snapshot history error: {msg}"),
            Self::PolicyDenied(msg) => write!(f, "policy denied: {msg}"),
            Self::Json(err) => write!(f, "json error: {err}"),
        }
    }
}

impl std::error::Error for CloakError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Json(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for CloakError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<serde_json::Error> for CloakError {
    fn from(err: serde_json::Error) -> Self {
        Self::Json(err)
    }
}

pub type Result<T> = std::result::Result<T, CloakError>;
