pub mod openscap;
pub mod trivy;

use std::path::PathBuf;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ScannerError {
    #[error("invalid scanner parameter: {0}")]
    InvalidInput(String),

    #[error("content checksum mismatch: expected {expected}, got {actual}")]
    ChecksumMismatch { expected: String, actual: String },

    #[error("scanner I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("scanner {engine} exited with code {code:?}: {stderr}")]
    ExecutionFailed {
        engine: &'static str,
        code: Option<i32>,
        stderr: String,
    },
}
