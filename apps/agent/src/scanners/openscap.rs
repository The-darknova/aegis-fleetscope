use std::ffi::OsString;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use tokio::process::Command;

use crate::scanners::ScannerError;

#[derive(Debug, Clone)]
pub struct OpenScapRunner {
    oscap_bin: PathBuf,
    work_dir: PathBuf,
}

impl OpenScapRunner {
    pub fn new(oscap_bin: impl Into<PathBuf>, work_dir: impl Into<PathBuf>) -> Self {
        Self {
            oscap_bin: oscap_bin.into(),
            work_dir: work_dir.into(),
        }
    }

    pub fn validate_profile_id(profile_id: &str) -> Result<(), ScannerError> {
        if profile_id.is_empty() || profile_id.len() > 256 {
            return Err(ScannerError::InvalidInput(
                "profile_id must be 1..=256 characters".to_string(),
            ));
        }
        if profile_id.starts_with('-') {
            return Err(ScannerError::InvalidInput(
                "profile_id must not start with '-'".to_string(),
            ));
        }
        if !profile_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
        {
            return Err(ScannerError::InvalidInput(format!(
                "profile_id '{profile_id}' contains disallowed characters"
            )));
        }
        Ok(())
    }

    pub fn validate_content_ref(content_ref: &str) -> Result<(), ScannerError> {
        if content_ref.is_empty() || content_ref.contains('\0') {
            return Err(ScannerError::InvalidInput(
                "content_ref must be a non-empty valid path".to_string(),
            ));
        }
        if content_ref.starts_with('-') {
            return Err(ScannerError::InvalidInput(
                "content_ref must not start with '-'".to_string(),
            ));
        }
        Ok(())
    }

    pub fn build_eval_args(
        profile_id: &str,
        results_arf_path: &Path,
        content_ref: &str,
    ) -> Result<Vec<OsString>, ScannerError> {
        Self::validate_profile_id(profile_id)?;
        Self::validate_content_ref(content_ref)?;

        Ok(vec![
            OsString::from("xccdf"),
            OsString::from("eval"),
            OsString::from("--profile"),
            OsString::from(profile_id),
            OsString::from("--results-arf"),
            results_arf_path.as_os_str().to_os_string(),
            OsString::from(content_ref),
        ])
    }

    pub async fn run(
        &self,
        scan_job_id: &str,
        profile_id: &str,
        content_ref: &str,
        content_sha256: &str,
    ) -> Result<PathBuf, ScannerError> {
        Self::validate_profile_id(profile_id)?;
        Self::validate_content_ref(content_ref)?;

        let content_path = PathBuf::from(content_ref);
        let expected_sha = content_sha256.trim().to_ascii_lowercase();
        let verify_path = content_path.clone();

        tokio::task::spawn_blocking(move || -> Result<(), ScannerError> {
            let mut file = File::open(&verify_path).map_err(|source| ScannerError::Io {
                path: verify_path.clone(),
                source,
            })?;
            if !expected_sha.is_empty() {
                let mut hasher = Sha256::new();
                let mut buf = [0u8; 32 * 1024];
                loop {
                    let n = file.read(&mut buf).map_err(|source| ScannerError::Io {
                        path: verify_path.clone(),
                        source,
                    })?;
                    if n == 0 {
                        break;
                    }
                    hasher.update(&buf[..n]);
                }
                let actual = hex::encode(hasher.finalize());
                if actual != expected_sha {
                    return Err(ScannerError::ChecksumMismatch {
                        expected: expected_sha,
                        actual,
                    });
                }
            }
            Ok(())
        })
        .await
        .map_err(|e| ScannerError::InvalidInput(format!("content verification panicked: {e}")))??;

        tokio::fs::create_dir_all(&self.work_dir)
            .await
            .map_err(|source| ScannerError::Io {
                path: self.work_dir.clone(),
                source,
            })?;

        let sanitized_job: String = scan_job_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        let out_path = self.work_dir.join(format!("arf-{sanitized_job}.xml"));

        let args = Self::build_eval_args(profile_id, &out_path, content_ref)?;

        // Invoke oscap directly without any shell wrapper.
        let output = Command::new(&self.oscap_bin)
            .args(&args)
            .kill_on_drop(true)
            .output()
            .await
            .map_err(|source| ScannerError::Io {
                path: self.oscap_bin.clone(),
                source,
            })?;

        // OpenSCAP returns 0 when all rules pass and 2 when one or more rules fail.
        if !matches!(output.status.code(), Some(0) | Some(2)) {
            return Err(ScannerError::ExecutionFailed {
                engine: "openscap",
                code: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }

        let meta = tokio::fs::metadata(&out_path)
            .await
            .map_err(|source| ScannerError::Io {
                path: out_path.clone(),
                source,
            })?;
        if meta.len() == 0 {
            return Err(ScannerError::ExecutionFailed {
                engine: "openscap",
                code: output.status.code(),
                stderr: "openscap produced an empty ARF output file".to_string(),
            });
        }

        Ok(out_path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_discrete_oscap_args_and_rejects_shell_or_flag_injection() {
        let out = Path::new("/tmp/arf-1.xml");
        let args = OpenScapRunner::build_eval_args(
            "xccdf_org.ssgproject.content_profile_cis",
            out,
            "/usr/share/xml/scap/ssg-ds.xml",
        )
        .expect("valid args");

        let strs: Vec<String> = args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            strs,
            vec![
                "xccdf",
                "eval",
                "--profile",
                "xccdf_org.ssgproject.content_profile_cis",
                "--results-arf",
                "/tmp/arf-1.xml",
                "/usr/share/xml/scap/ssg-ds.xml",
            ]
        );

        assert!(OpenScapRunner::build_eval_args("prof; rm -rf /", out, "/tmp/ds.xml").is_err());
        assert!(OpenScapRunner::build_eval_args("--evil", out, "/tmp/ds.xml").is_err());
        assert!(OpenScapRunner::build_eval_args("cis", out, "--evil-file").is_err());
    }
}
