use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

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

    pub fn validate_target_ref(target_type: &str, target_ref: &str) -> Result<(), ScannerError> {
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
        if target_type == "filesystem"
            && Path::new(target_ref)
                .components()
                .any(|c| matches!(c, Component::ParentDir))
        {
            return Err(ScannerError::InvalidInput(
                "trivy filesystem target_ref must not contain '..' path traversal".to_string(),
            ));
        }
        Ok(())
    }

    pub fn build_scan_args(
        target_type: &str,
        output_path: &Path,
        target_ref: &str,
    ) -> Result<Vec<OsString>, ScannerError> {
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

        Self::validate_target_ref(target_type, target_ref)?;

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
        let job_tag = if sanitized_job.is_empty() {
            "scan"
        } else {
            sanitized_job.as_str()
        };
        let out_path = self.work_dir.join(format!("trivy-{job_tag}.json"));

        let args = Self::build_scan_args(target_type, &out_path, target_ref)?;

        // Invoke trivy directly without any shell wrapper.
        let output = match Command::new(&self.trivy_bin)
            .args(&args)
            .kill_on_drop(true)
            .output()
            .await
        {
            Ok(out) => out,
            Err(source) => {
                let _ = tokio::fs::remove_file(&out_path).await;
                return Err(ScannerError::Io {
                    path: self.trivy_bin.clone(),
                    source,
                });
            }
        };

        if !output.status.success() {
            let _ = tokio::fs::remove_file(&out_path).await;
            return Err(ScannerError::ExecutionFailed {
                engine: "trivy",
                code: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }

        let meta = match tokio::fs::metadata(&out_path).await {
            Ok(m) => m,
            Err(source) => {
                let _ = tokio::fs::remove_file(&out_path).await;
                return Err(ScannerError::Io {
                    path: out_path,
                    source,
                });
            }
        };
        if meta.len() == 0 {
            let _ = tokio::fs::remove_file(&out_path).await;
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
        assert!(TrivyRunner::build_scan_args("filesystem", out, "/srv/../etc").is_err());
        assert!(TrivyRunner::build_scan_args("image", out, "img\nrm -rf").is_err());
    }

    #[cfg(unix)]
    fn write_mock_trivy(dir: &Path, exit_code: i32, payload: &[u8]) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let script_path = dir.join(format!("mock-trivy-{exit_code}.py"));
        let payload_escaped = String::from_utf8_lossy(payload)
            .replace('\\', "\\\\")
            .replace('\'', "\\'");
        let body = format!(
            "#!/usr/bin/env python3\nimport sys\nargs = sys.argv[1:]\nout = args[args.index('--output') + 1]\nopen(out, 'wb').write(b'{payload_escaped}')\nsys.exit({exit_code})\n"
        );
        std::fs::write(&script_path, body).unwrap();
        std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();
        script_path
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn executes_trivy_runner_and_cleans_up_on_failures() {
        let dir = tempfile::tempdir().unwrap();
        let work_dir = dir.path().join("work");

        let bin_ok = write_mock_trivy(dir.path(), 0, br#"{"Results":[]}"#);
        let runner_ok = TrivyRunner::new(&bin_ok, &work_dir);
        let out_path = runner_ok
            .run("trivy-ok", "filesystem", "/tmp")
            .await
            .expect("trivy run succeeds");
        assert_eq!(
            tokio::fs::read(&out_path).await.unwrap(),
            br#"{"Results":[]}"#
        );

        let bin_fail = write_mock_trivy(dir.path(), 1, b"partial");
        let runner_fail = TrivyRunner::new(&bin_fail, &work_dir);
        let err = runner_fail
            .run("trivy-fail", "image", "alpine:3.20")
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            ScannerError::ExecutionFailed { code: Some(1), .. }
        ));
        assert!(!work_dir.join("trivy-trivy-fail.json").exists());

        let bin_empty = write_mock_trivy(dir.path(), 0, b"");
        let runner_empty = TrivyRunner::new(&bin_empty, &work_dir);
        let err_empty = runner_empty
            .run("trivy-empty", "kubernetes", "cluster")
            .await
            .unwrap_err();
        assert!(matches!(err_empty, ScannerError::ExecutionFailed { .. }));
        assert!(!work_dir.join("trivy-trivy-empty.json").exists());
    }
}
