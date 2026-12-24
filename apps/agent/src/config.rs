use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read agent config file {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to parse TOML config: {0}")]
    Toml(#[from] toml::de::Error),

    #[error("invalid agent configuration: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EnrollmentMode {
    #[default]
    Token,
    External,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentConfig {
    pub server_endpoint: String,
    pub server_domain_override: Option<String>,
    pub ca_cert_path: PathBuf,
    pub state_dir: PathBuf,
    pub enrollment_mode: EnrollmentMode,
    pub enrollment_token: Option<String>,
    pub external_client_cert_path: Option<PathBuf>,
    pub external_client_key_path: Option<PathBuf>,
    pub heartbeat_interval_secs: u64,
    pub inventory_interval_secs: u64,
    pub host_kind: String,
    pub hostname_override: Option<String>,
    pub oscap_bin: PathBuf,
    pub oscap_remediation_content: PathBuf,
    pub trivy_bin: PathBuf,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            server_endpoint: "https://127.0.0.1:50051".to_string(),
            server_domain_override: None,
            ca_cert_path: PathBuf::from("deploy/certs/dev/ca.crt"),
            state_dir: PathBuf::from("/var/lib/aegis-agent"),
            enrollment_mode: EnrollmentMode::Token,
            enrollment_token: None,
            external_client_cert_path: None,
            external_client_key_path: None,
            heartbeat_interval_secs: 15,
            inventory_interval_secs: 60,
            host_kind: "linux_host".to_string(),
            hostname_override: None,
            oscap_bin: PathBuf::from("oscap"),
            oscap_remediation_content: PathBuf::from(
                "/usr/share/xml/scap/ssg/content/ssg-ubuntu2404-ds.xml",
            ),
            trivy_bin: PathBuf::from("trivy"),
        }
    }
}

impl AgentConfig {
    pub fn load(config_path: Option<&Path>) -> Result<Self, ConfigError> {
        let toml_content = match config_path {
            Some(path) => {
                Some(
                    std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
                        path: path.to_path_buf(),
                        source,
                    })?,
                )
            }
            None => None,
        };
        Self::load_from_parts(toml_content.as_deref(), |key| std::env::var(key).ok())
    }

    pub fn load_from_parts<F>(toml_str: Option<&str>, env_fn: F) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let mut cfg = match toml_str {
            Some(raw) => toml::from_str::<AgentConfig>(raw)?,
            None => AgentConfig::default(),
        };

        if let Some(val) = non_empty(env_fn("AEGIS_AGENT_SERVER_ENDPOINT")) {
            cfg.server_endpoint = val;
        }
        if let Some(val) = non_empty(env_fn("AEGIS_AGENT_SERVER_DOMAIN")) {
            cfg.server_domain_override = Some(val);
        }
        if let Some(val) = non_empty(env_fn("AEGIS_AGENT_CA_CERT_PATH")) {
            cfg.ca_cert_path = PathBuf::from(val);
        }
        if let Some(val) = non_empty(env_fn("AEGIS_AGENT_STATE_DIR")) {
            cfg.state_dir = PathBuf::from(val);
        }
        if let Some(val) = non_empty(env_fn("AEGIS_AGENT_ENROLLMENT_MODE")) {
            cfg.enrollment_mode = match val.to_ascii_lowercase().as_str() {
                "token" => EnrollmentMode::Token,
                "external" => EnrollmentMode::External,
                other => {
                    return Err(ConfigError::Validation(format!(
                        "unsupported AEGIS_AGENT_ENROLLMENT_MODE '{other}'"
                    )));
                }
            };
        }
        if let Some(val) = non_empty(env_fn("AEGIS_AGENT_ENROLLMENT_TOKEN")) {
            cfg.enrollment_token = Some(val);
        }
        if let Some(val) = non_empty(env_fn("AEGIS_AGENT_EXTERNAL_CERT_PATH")) {
            cfg.external_client_cert_path = Some(PathBuf::from(val));
        }
        if let Some(val) = non_empty(env_fn("AEGIS_AGENT_EXTERNAL_KEY_PATH")) {
            cfg.external_client_key_path = Some(PathBuf::from(val));
        }
        if let Some(val) = non_empty(env_fn("AEGIS_AGENT_HEARTBEAT_INTERVAL_SECS")) {
            cfg.heartbeat_interval_secs = val.parse().map_err(|e| {
                ConfigError::Validation(format!("invalid AEGIS_AGENT_HEARTBEAT_INTERVAL_SECS: {e}"))
            })?;
        }
        if let Some(val) = non_empty(env_fn("AEGIS_AGENT_INVENTORY_INTERVAL_SECS")) {
            cfg.inventory_interval_secs = val.parse().map_err(|e| {
                ConfigError::Validation(format!("invalid AEGIS_AGENT_INVENTORY_INTERVAL_SECS: {e}"))
            })?;
        }
        if let Some(val) = non_empty(env_fn("AEGIS_AGENT_HOST_KIND")) {
            cfg.host_kind = val;
        }
        if let Some(val) = non_empty(env_fn("AEGIS_AGENT_HOSTNAME")) {
            cfg.hostname_override = Some(val);
        }
        if let Some(val) = non_empty(env_fn("AEGIS_AGENT_OSCAP_BIN")) {
            cfg.oscap_bin = PathBuf::from(val);
        }
        if let Some(val) = non_empty(env_fn("AEGIS_AGENT_OSCAP_REMEDIATION_CONTENT")) {
            cfg.oscap_remediation_content = PathBuf::from(val);
        }
        if let Some(val) = non_empty(env_fn("AEGIS_AGENT_TRIVY_BIN")) {
            cfg.trivy_bin = PathBuf::from(val);
        }

        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if !self.server_endpoint.starts_with("https://") {
            return Err(ConfigError::Validation(
                "server_endpoint must use https:// (TLS 1.3 mTLS)".to_string(),
            ));
        }
        if self.heartbeat_interval_secs == 0 {
            return Err(ConfigError::Validation(
                "heartbeat_interval_secs must be >= 1".to_string(),
            ));
        }
        if self.inventory_interval_secs == 0 {
            return Err(ConfigError::Validation(
                "inventory_interval_secs must be >= 1".to_string(),
            ));
        }
        if !matches!(
            self.host_kind.as_str(),
            "linux_host" | "container_host" | "k8s_node"
        ) {
            return Err(ConfigError::Validation(format!(
                "unsupported host_kind '{}'",
                self.host_kind
            )));
        }
        if self.enrollment_mode == EnrollmentMode::External
            && (self.external_client_cert_path.is_none() || self.external_client_key_path.is_none())
        {
            return Err(ConfigError::Validation(
                "external enrollment_mode requires external_client_cert_path and external_client_key_path"
                    .to_string(),
            ));
        }
        Ok(())
    }
}

fn non_empty(v: Option<String>) -> Option<String> {
    v.and_then(|s| {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    #[test]
    fn loads_toml_and_applies_env_overrides() {
        let toml_raw = r#"
            server_endpoint = "https://10.0.0.10:50051"
            ca_cert_path = "/etc/aegis/ca.crt"
            state_dir = "/var/lib/aegis-toml"
            enrollment_mode = "token"
            enrollment_token = "toml-token"
            heartbeat_interval_secs = 20
            host_kind = "container_host"
        "#;

        let mut env = HashMap::new();
        env.insert(
            "AEGIS_AGENT_SERVER_ENDPOINT",
            "https://control.aegis.local:50051",
        );
        env.insert("AEGIS_AGENT_STATE_DIR", "/tmp/aegis-env-state");
        env.insert("AEGIS_AGENT_ENROLLMENT_TOKEN", "env-token-override");
        env.insert("AEGIS_AGENT_HEARTBEAT_INTERVAL_SECS", "5");

        let cfg =
            AgentConfig::load_from_parts(Some(toml_raw), |k| env.get(k).map(|s| (*s).to_string()))
                .expect("load config");

        assert_eq!(cfg.server_endpoint, "https://control.aegis.local:50051");
        assert_eq!(cfg.ca_cert_path, PathBuf::from("/etc/aegis/ca.crt"));
        assert_eq!(cfg.state_dir, PathBuf::from("/tmp/aegis-env-state"));
        assert_eq!(cfg.enrollment_token.as_deref(), Some("env-token-override"));
        assert_eq!(cfg.heartbeat_interval_secs, 5);
        assert_eq!(cfg.host_kind, "container_host");
    }

    #[test]
    fn rejects_insecure_or_incomplete_external_config() {
        let insecure = AgentConfig::load_from_parts(
            Some(r#"server_endpoint = "http://127.0.0.1:50051""#),
            |_| None,
        );
        assert!(matches!(insecure, Err(ConfigError::Validation(_))));

        let missing_ext =
            AgentConfig::load_from_parts(Some(r#"enrollment_mode = "external""#), |_| None);
        assert!(matches!(missing_ext, Err(ConfigError::Validation(_))));
    }
}
