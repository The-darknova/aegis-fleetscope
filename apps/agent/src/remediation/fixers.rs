use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use chrono::{SecondsFormat, Utc};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::process::Command;

use crate::config::AgentConfig;
use crate::remediation::{validate_target_ref, RemediationKind, VerifiedRemediationCommand};
use crate::scanners::openscap::OpenScapRunner;

pub const MAX_OUTPUT_SUMMARY_BYTES: usize = 4096;

pub const ALLOWLISTED_BUILTIN_FIXERS: &[&str] = &[
    "aegis.dry_run_noop",
    "sysctl.net_ipv4_ip_forward_disable",
    "sshd.permit_root_login_no",
    "file_perms.etc_shadow_0000",
];

#[derive(Debug, Error)]
pub enum FixerError {
    #[error("unallowlisted builtin fixer '{0}'")]
    UnallowlistedFixer(String),

    #[error("invalid remediation target_ref '{0}'")]
    InvalidTargetRef(String),

    #[error("invalid oscap remediation content path: {0}")]
    InvalidContentPath(String),

    #[error("fixer I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("fixer task panicked: {0}")]
    Join(String),
}

#[derive(Debug, Clone)]
pub struct FixerPaths {
    pub sysctl_dropin: PathBuf,
    pub sshd_dropin: PathBuf,
    pub shadow_file: PathBuf,
    pub apply_live_sysctl: bool,
}

impl FixerPaths {
    pub fn system() -> Self {
        Self {
            sysctl_dropin: PathBuf::from("/etc/sysctl.d/99-aegis-ip-forward.conf"),
            sshd_dropin: PathBuf::from("/etc/ssh/sshd_config.d/99-aegis-hardening.conf"),
            shadow_file: PathBuf::from("/etc/shadow"),
            apply_live_sysctl: true,
        }
    }

    pub fn for_root(root: &Path) -> Self {
        Self {
            sysctl_dropin: root.join("etc/sysctl.d/99-aegis-ip-forward.conf"),
            sshd_dropin: root.join("etc/ssh/sshd_config.d/99-aegis-hardening.conf"),
            shadow_file: root.join("etc/shadow"),
            apply_live_sysctl: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ExecutionOutcome {
    pub dry_run: bool,
    pub exit_code: i32,
    pub changed: bool,
    pub output_summary: String,
    pub output_sha256: String,
    pub started_at: String,
    pub completed_at: String,
}

pub fn sanitize_and_hash_output(raw: &[u8]) -> (String, String) {
    let sha256 = hex::encode(Sha256::digest(raw));
    let lossy = String::from_utf8_lossy(raw);
    let cleaned: String = lossy
        .chars()
        .filter(|c| *c == '\n' || *c == '\t' || !c.is_control())
        .collect();

    let summary = if cleaned.len() <= MAX_OUTPUT_SUMMARY_BYTES {
        cleaned
    } else {
        let mut cut = MAX_OUTPUT_SUMMARY_BYTES;
        while cut > 0 && !cleaned.is_char_boundary(cut) {
            cut -= 1;
        }
        format!("{}...[truncated]", &cleaned[..cut])
    };

    (summary, sha256)
}

pub fn build_oscap_rule_args(
    rule_id: &str,
    content_ref: &str,
    dry_run: bool,
) -> Result<Vec<OsString>, FixerError> {
    validate_target_ref(rule_id).map_err(|_| FixerError::InvalidTargetRef(rule_id.to_string()))?;
    OpenScapRunner::validate_content_ref(content_ref)
        .map_err(|e| FixerError::InvalidContentPath(e.to_string()))?;

    let mut args = vec![OsString::from("xccdf"), OsString::from("eval")];
    if !dry_run {
        args.push(OsString::from("--remediate"));
    }
    args.push(OsString::from("--rule"));
    args.push(OsString::from(rule_id));
    args.push(OsString::from(content_ref));
    Ok(args)
}

pub fn is_allowlisted_builtin_fixer(id: &str) -> bool {
    ALLOWLISTED_BUILTIN_FIXERS.contains(&id)
}

pub async fn execute_verified_remediation(
    cfg: &AgentConfig,
    fixer_paths: &FixerPaths,
    cmd: &VerifiedRemediationCommand,
) -> ExecutionOutcome {
    let started_at = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);

    let (exit_code, changed, raw_output) = match cmd.kind {
        RemediationKind::OscapRule => execute_oscap_rule(cfg, &cmd.target_ref, cmd.dry_run).await,
        RemediationKind::BuiltinFixer => {
            execute_builtin_fixer(fixer_paths, &cmd.target_ref, cmd.dry_run).await
        }
    };

    let completed_at = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
    let (output_summary, output_sha256) = sanitize_and_hash_output(&raw_output);

    ExecutionOutcome {
        dry_run: cmd.dry_run,
        exit_code,
        changed,
        output_summary,
        output_sha256,
        started_at,
        completed_at,
    }
}

async fn execute_oscap_rule(
    cfg: &AgentConfig,
    rule_id: &str,
    dry_run: bool,
) -> (i32, bool, Vec<u8>) {
    let content_ref = cfg.oscap_remediation_content.to_string_lossy().to_string();
    let args = match build_oscap_rule_args(rule_id, &content_ref, dry_run) {
        Ok(a) => a,
        Err(err) => return (1, false, err.to_string().into_bytes()),
    };

    let output = match Command::new(&cfg.oscap_bin).args(&args).output().await {
        Ok(out) => out,
        Err(err) => {
            return (
                1,
                false,
                format!("failed to invoke oscap {}: {err}", cfg.oscap_bin.display()).into_bytes(),
            );
        }
    };

    let raw_code = output.status.code().unwrap_or(1);
    let mut combined = Vec::new();
    combined.extend_from_slice(&output.stdout);
    if !output.stderr.is_empty() {
        if !combined.is_empty() && !combined.ends_with(b"\n") {
            combined.push(b'\n');
        }
        combined.extend_from_slice(&output.stderr);
    }

    if dry_run {
        // oscap returns 0 (pass) or 2 (fail) on normal check evaluation.
        match raw_code {
            0 => {
                let note = format!("dry-run check: rule {rule_id} already compliant\n");
                let mut buf = note.into_bytes();
                buf.extend_from_slice(&combined);
                (0, false, buf)
            }
            2 => {
                let note = format!("dry-run check: rule {rule_id} would be remediated\n");
                let mut buf = note.into_bytes();
                buf.extend_from_slice(&combined);
                (0, false, buf)
            }
            other => (other, false, combined),
        }
    } else if raw_code == 0 {
        (0, true, combined)
    } else {
        (raw_code, false, combined)
    }
}

async fn execute_builtin_fixer(
    paths: &FixerPaths,
    fixer_id: &str,
    dry_run: bool,
) -> (i32, bool, Vec<u8>) {
    if !is_allowlisted_builtin_fixer(fixer_id) {
        return (
            1,
            false,
            FixerError::UnallowlistedFixer(fixer_id.to_string())
                .to_string()
                .into_bytes(),
        );
    }

    match fixer_id {
        "aegis.dry_run_noop" => {
            let msg = if dry_run {
                "dry-run noop preview: no host changes required"
            } else {
                "noop fixer applied: no host changes required"
            };
            (0, false, msg.as_bytes().to_vec())
        }
        "sysctl.net_ipv4_ip_forward_disable" => {
            let sysctl_path = paths.sysctl_dropin.clone();
            let apply_live = paths.apply_live_sysctl;
            let res = tokio::task::spawn_blocking(move || {
                apply_config_dropin(
                    &sysctl_path,
                    "net.ipv4.ip_forward = 0\n",
                    dry_run,
                    "sysctl net.ipv4.ip_forward=0",
                )
            })
            .await;

            match res {
                Ok(Ok((changed, mut summary))) => {
                    if !dry_run && apply_live {
                        match Command::new("sysctl")
                            .args(["-w", "net.ipv4.ip_forward=0"])
                            .output()
                            .await
                        {
                            Ok(out) if out.status.success() => {
                                summary.push_str("; applied live sysctl");
                            }
                            Ok(out) => {
                                let err = String::from_utf8_lossy(&out.stderr);
                                return (
                                    out.status.code().unwrap_or(1),
                                    changed,
                                    format!("{summary}; live sysctl failed: {err}").into_bytes(),
                                );
                            }
                            Err(err) => {
                                return (
                                    1,
                                    changed,
                                    format!("{summary}; failed to run sysctl: {err}").into_bytes(),
                                );
                            }
                        }
                    }
                    (0, changed, summary.into_bytes())
                }
                Ok(Err(err)) => (1, false, err.to_string().into_bytes()),
                Err(err) => (1, false, format!("fixer task failed: {err}").into_bytes()),
            }
        }
        "sshd.permit_root_login_no" => {
            let sshd_path = paths.sshd_dropin.clone();
            let res = tokio::task::spawn_blocking(move || {
                apply_config_dropin(
                    &sshd_path,
                    "PermitRootLogin no\n",
                    dry_run,
                    "sshd PermitRootLogin no",
                )
            })
            .await;

            match res {
                Ok(Ok((changed, summary))) => (0, changed, summary.into_bytes()),
                Ok(Err(err)) => (1, false, err.to_string().into_bytes()),
                Err(err) => (1, false, format!("fixer task failed: {err}").into_bytes()),
            }
        }
        "file_perms.etc_shadow_0000" => {
            let shadow_path = paths.shadow_file.clone();
            let res =
                tokio::task::spawn_blocking(move || apply_shadow_perms(&shadow_path, dry_run))
                    .await;
            match res {
                Ok(Ok((changed, summary))) => (0, changed, summary.into_bytes()),
                Ok(Err(err)) => (1, false, err.to_string().into_bytes()),
                Err(err) => (1, false, format!("fixer task failed: {err}").into_bytes()),
            }
        }
        other => (
            1,
            false,
            FixerError::UnallowlistedFixer(other.to_string())
                .to_string()
                .into_bytes(),
        ),
    }
}

fn apply_config_dropin(
    path: &Path,
    desired: &str,
    dry_run: bool,
    label: &str,
) -> Result<(bool, String), FixerError> {
    let existing = match fs::read_to_string(path) {
        Ok(content) => Some(content),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(source) => {
            return Err(FixerError::Io {
                path: path.to_path_buf(),
                source,
            })
        }
    };

    if existing.as_deref() == Some(desired) {
        return Ok((
            false,
            format!("{label} already compliant at {}", path.display()),
        ));
    }

    if dry_run {
        return Ok((
            false,
            format!("dry-run: would update {} with {label}", path.display()),
        ));
    }

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|source| FixerError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }

    fs::write(path, desired.as_bytes()).map_err(|source| FixerError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    Ok((true, format!("applied {label} to {}", path.display())))
}

#[cfg(unix)]
fn apply_shadow_perms(path: &Path, dry_run: bool) -> Result<(bool, String), FixerError> {
    use std::os::unix::fs::PermissionsExt;

    let meta = fs::metadata(path).map_err(|source| FixerError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let current_mode = meta.permissions().mode() & 0o777;
    if current_mode == 0o000 {
        return Ok((
            false,
            format!("{} permissions already 0000", path.display()),
        ));
    }

    if dry_run {
        return Ok((
            false,
            format!(
                "dry-run: would change {} permissions from {:04o} to 0000",
                path.display(),
                current_mode
            ),
        ));
    }

    fs::set_permissions(path, fs::Permissions::from_mode(0o000)).map_err(|source| {
        FixerError::Io {
            path: path.to_path_buf(),
            source,
        }
    })?;

    Ok((
        true,
        format!(
            "updated {} permissions from {:04o} to 0000",
            path.display(),
            current_mode
        ),
    ))
}

#[cfg(not(unix))]
fn apply_shadow_perms(path: &Path, _dry_run: bool) -> Result<(bool, String), FixerError> {
    Ok((
        false,
        format!(
            "file permission remediation unsupported on non-unix for {}",
            path.display()
        ),
    ))
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;

    fn test_cmd(
        kind: RemediationKind,
        target_ref: &str,
        dry_run: bool,
    ) -> VerifiedRemediationCommand {
        VerifiedRemediationCommand {
            remediation_request_id: Uuid::new_v4(),
            org_id: Uuid::new_v4(),
            agent_id: Uuid::new_v4(),
            kind,
            target_ref: target_ref.to_string(),
            dry_run,
            nonce: Uuid::new_v4().hyphenated().to_string(),
            expires_at: Utc::now() + chrono::Duration::minutes(15),
        }
    }

    #[test]
    fn builds_discrete_oscap_args_and_rejects_bad_inputs() {
        let dry_args = build_oscap_rule_args(
            "xccdf_org.ssgproject.content_rule_accounts_tmout",
            "/usr/share/xml/scap/ssg/content/ssg-ubuntu2404-ds.xml",
            true,
        )
        .unwrap();
        assert_eq!(
            dry_args,
            vec![
                OsString::from("xccdf"),
                OsString::from("eval"),
                OsString::from("--rule"),
                OsString::from("xccdf_org.ssgproject.content_rule_accounts_tmout"),
                OsString::from("/usr/share/xml/scap/ssg/content/ssg-ubuntu2404-ds.xml"),
            ]
        );

        let apply_args = build_oscap_rule_args(
            "xccdf_org.ssgproject.content_rule_accounts_tmout",
            "/usr/share/xml/scap/ssg/content/ssg-ubuntu2404-ds.xml",
            false,
        )
        .unwrap();
        assert_eq!(
            apply_args,
            vec![
                OsString::from("xccdf"),
                OsString::from("eval"),
                OsString::from("--remediate"),
                OsString::from("--rule"),
                OsString::from("xccdf_org.ssgproject.content_rule_accounts_tmout"),
                OsString::from("/usr/share/xml/scap/ssg/content/ssg-ubuntu2404-ds.xml"),
            ]
        );

        for bad_rule in [
            "",
            "-remediate",
            "rule;rm -rf /",
            "../etc/passwd",
            "rule with spaces",
        ] {
            assert!(
                build_oscap_rule_args(bad_rule, "/tmp/ssg.xml", false).is_err(),
                "expected rejection for rule '{bad_rule}'"
            );
        }

        for bad_content in ["", "-flag", "/tmp/../etc/shadow"] {
            assert!(
                build_oscap_rule_args("valid_rule_1", bad_content, false).is_err(),
                "expected rejection for content '{bad_content}'"
            );
        }
    }

    #[tokio::test]
    async fn rejects_unallowlisted_builtin_fixer_and_runs_dry_run_and_apply_fixers() {
        let dir = tempfile::tempdir().unwrap();
        let paths = FixerPaths::for_root(dir.path());
        let cfg = AgentConfig::default();

        // Unallowlisted fixer rejected
        let bad = execute_verified_remediation(
            &cfg,
            &paths,
            &test_cmd(RemediationKind::BuiltinFixer, "shell.arbitrary_exec", true),
        )
        .await;
        assert_ne!(bad.exit_code, 0);
        assert!(!bad.changed);
        assert!(bad.output_summary.contains("unallowlisted builtin fixer"));

        // Noop fixer
        let noop = execute_verified_remediation(
            &cfg,
            &paths,
            &test_cmd(RemediationKind::BuiltinFixer, "aegis.dry_run_noop", true),
        )
        .await;
        assert_eq!(noop.exit_code, 0);
        assert!(!noop.changed);

        // Sysctl dry_run does not write file; apply writes file and marks changed=true; second apply is changed=false
        let sysctl_dry = execute_verified_remediation(
            &cfg,
            &paths,
            &test_cmd(
                RemediationKind::BuiltinFixer,
                "sysctl.net_ipv4_ip_forward_disable",
                true,
            ),
        )
        .await;
        assert_eq!(sysctl_dry.exit_code, 0);
        assert!(!sysctl_dry.changed);
        assert!(!paths.sysctl_dropin.exists());

        let sysctl_apply = execute_verified_remediation(
            &cfg,
            &paths,
            &test_cmd(
                RemediationKind::BuiltinFixer,
                "sysctl.net_ipv4_ip_forward_disable",
                false,
            ),
        )
        .await;
        assert_eq!(sysctl_apply.exit_code, 0);
        assert!(sysctl_apply.changed);
        assert_eq!(
            fs::read_to_string(&paths.sysctl_dropin).unwrap(),
            "net.ipv4.ip_forward = 0\n"
        );

        let sysctl_idempotent = execute_verified_remediation(
            &cfg,
            &paths,
            &test_cmd(
                RemediationKind::BuiltinFixer,
                "sysctl.net_ipv4_ip_forward_disable",
                false,
            ),
        )
        .await;
        assert_eq!(sysctl_idempotent.exit_code, 0);
        assert!(!sysctl_idempotent.changed);

        // SSHD PermitRootLogin no
        let sshd_apply = execute_verified_remediation(
            &cfg,
            &paths,
            &test_cmd(
                RemediationKind::BuiltinFixer,
                "sshd.permit_root_login_no",
                false,
            ),
        )
        .await;
        assert_eq!(sshd_apply.exit_code, 0);
        assert!(sshd_apply.changed);
        assert_eq!(
            fs::read_to_string(&paths.sshd_dropin).unwrap(),
            "PermitRootLogin no\n"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn file_perms_fixer_supports_dry_run_and_apply_and_oscap_executes_without_shell() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let paths = FixerPaths::for_root(dir.path());
        fs::create_dir_all(paths.shadow_file.parent().unwrap()).unwrap();
        fs::write(&paths.shadow_file, b"root:*:19000:0:99999:7:::\n").unwrap();
        fs::set_permissions(&paths.shadow_file, fs::Permissions::from_mode(0o644)).unwrap();

        let ds_path = dir.path().join("ssg.xml");
        fs::write(&ds_path, b"<Benchmark/>").unwrap();
        let oscap_bin = dir.path().join("mock-oscap.py");
        fs::write(
            &oscap_bin,
            "#!/usr/bin/env python3\nimport sys\nprint('ARGS:' + '|'.join(sys.argv[1:]))\nif '--remediate' in sys.argv:\n    sys.exit(0)\nsys.exit(2)\n",
        )
        .unwrap();
        fs::set_permissions(&oscap_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let cfg = AgentConfig {
            oscap_bin,
            oscap_remediation_content: ds_path,
            ..Default::default()
        };

        // file_perms dry_run leaves 0644 intact
        let perms_dry = execute_verified_remediation(
            &cfg,
            &paths,
            &test_cmd(
                RemediationKind::BuiltinFixer,
                "file_perms.etc_shadow_0000",
                true,
            ),
        )
        .await;
        assert_eq!(perms_dry.exit_code, 0);
        assert!(!perms_dry.changed);
        assert_eq!(
            fs::metadata(&paths.shadow_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );

        // file_perms apply sets 0000
        let perms_apply = execute_verified_remediation(
            &cfg,
            &paths,
            &test_cmd(
                RemediationKind::BuiltinFixer,
                "file_perms.etc_shadow_0000",
                false,
            ),
        )
        .await;
        assert_eq!(perms_apply.exit_code, 0);
        assert!(perms_apply.changed);
        assert_eq!(
            fs::metadata(&paths.shadow_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o000
        );

        // oscap_rule dry_run omits --remediate
        let oscap_dry = execute_verified_remediation(
            &cfg,
            &paths,
            &test_cmd(RemediationKind::OscapRule, "xccdf_rule_1", true),
        )
        .await;
        assert_eq!(oscap_dry.exit_code, 0);
        assert!(!oscap_dry.changed);
        assert!(!oscap_dry.output_summary.contains("--remediate"));
        assert!(oscap_dry
            .output_summary
            .contains("xccdf|eval|--rule|xccdf_rule_1"));

        // oscap_rule apply passes --remediate
        let oscap_apply = execute_verified_remediation(
            &cfg,
            &paths,
            &test_cmd(RemediationKind::OscapRule, "xccdf_rule_1", false),
        )
        .await;
        assert_eq!(oscap_apply.exit_code, 0);
        assert!(oscap_apply.changed);
        assert!(oscap_apply
            .output_summary
            .contains("xccdf|eval|--remediate|--rule|xccdf_rule_1"));

        // Restore mode so tempdir cleanup succeeds cleanly
        fs::set_permissions(&paths.shadow_file, fs::Permissions::from_mode(0o600)).unwrap();
    }
}
