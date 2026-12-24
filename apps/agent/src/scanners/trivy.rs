use std::ffi::OsString;
use std::path::{Path, PathBuf};

use tokio::process::Command;

use crate::scanners::ScannerError;

#[derive(Debug, Clone)]
pub struct TrivyRunner {
    trivy_bin: PathBuf,
    work_dir: PathBuf,
}

impl TrivyRunner {
    pub fn new(trivy_bin: impl Into<PathBuf>, work_dir: impl Into<PathBuf>) -> Self {
        Self {
            trivy_bin: trivy_bin.into(),
            work_dir: work_dir.into(),
        }
    }

    pub fn validate_target_ref(target_ref: &str) -> Result<(), ScannerError> {
        if target_ref.is_empty() || target_ref.len() > 512 {
            return Err(ScannerError::InvalidInput(
                "trivy target_ref must be 1..=512 characters".to_string(),
            ));
        }
        if target_ref.starts_with('-')
            || target_ref
                .chars()
                .any(|c| c == '\0' || c == '\n' || c == '\r')
        {
            return Err(ScannerError::InvalidInput(
                "trivy target_ref contains invalid leading '-' or control characters".to_string(),
            ));
        }
        Ok(())
    }

    pub fn build_scan_args(
        target_type: &str,
        output_path: &Path,
        target_ref: &str,
    ) -> Result<Vec<OsString>, ScannerError> {
        Self::validate_target_ref(target_ref)?;

        let subcommand = match target_type {
            "filesystem" => "fs",
            "image" => "image",
            "kubernetes" => "k8s",
            other => {
                return Err(ScannerError::InvalidInput(format!(
                    "unsupported trivy target_type '{other}'"
                )));
            }
        };

        Ok(vec![
            OsString::from(subcommand),
            OsString::from("--format"),
            OsString::from("json"),
            OsString::from("--output"),
            output_path.as_os_str().to_os_string(),
            OsString::from("--quiet"),
            OsString::from(target_ref),
        ])
    }

    pub async fn run(
        &self,
        scan_job_id: &str,
        target_type: &str,
        target_ref: &str,
    ) -> Result<PathBuf, ScannerError> {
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
        let out_path = self.work_dir.join(format!("trivy-{sanitized_job}.json"));

        let args = Self::build_scan_args(target_type, &out_path, target_ref)?;

        // Invoke trivy directly without any shell wrapper.
        let output = Command::new(&self.trivy_bin)
            .args(&args)
            .kill_on_drop(true)
            .output()
            .await
            .map_err(|source| ScannerError::Io {
                path: self.trivy_bin.clone(),
                source,
            })?;

        if !output.status.success() {
            return Err(ScannerError::ExecutionFailed {
                engine: "trivy",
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
                engine: "trivy",
                code: output.status.code(),
                stderr: "trivy produced an empty JSON report".to_string(),
            });
        }

        Ok(out_path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_discrete_trivy_args_and_rejects_bad_inputs() {
        let out = Path::new("/tmp/trivy-1.json");

        let fs_args = TrivyRunner::build_scan_args("filesystem", out, "/srv/app").unwrap();
        assert_eq!(
            fs_args
                .iter()
                .map(|a| a.to_string_lossy().into_owned())
                .collect::<Vec<_>>(),
            vec![
                "fs",
                "--format",
                "json",
                "--output",
                "/tmp/trivy-1.json",
                "--quiet",
                "/srv/app"
            ]
        );

        let img_args = TrivyRunner::build_scan_args("image", out, "alpine:3.20").unwrap();
        assert_eq!(img_args[0], "image");

        let k8s_args = TrivyRunner::build_scan_args("kubernetes", out, "cluster").unwrap();
        assert_eq!(k8s_args[0], "k8s");

        assert!(TrivyRunner::build_scan_args("host", out, "/").is_err());
        assert!(TrivyRunner::build_scan_args("filesystem", out, "--evil-flag").is_err());
        assert!(TrivyRunner::build_scan_args("image", out, "img\nrm -rf").is_err());
    }
}
