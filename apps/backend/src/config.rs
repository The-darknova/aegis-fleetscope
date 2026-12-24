use std::net::SocketAddr;
use std::path::PathBuf;

use crate::error::BackendError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppEnv {
    Dev,
    Production,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PkiMode {
    Internal,
    External,
}

#[derive(Debug, Clone)]
pub struct BackendConfig {
    pub env: AppEnv,
    pub database_url: String,
    pub migrator_database_url: Option<String>,
    pub nats_url: String,
    pub http_bind_addr: SocketAddr,
    pub grpc_bind_addr: SocketAddr,
    pub pki_mode: PkiMode,
    pub ca_cert_path: PathBuf,
    pub ca_key_path: Option<PathBuf>,
    pub server_cert_path: PathBuf,
    pub server_key_path: PathBuf,
    pub jwt_private_key_path: PathBuf,
    pub jwt_public_key_path: PathBuf,
    pub remediation_signing_key_id: String,
    pub remediation_signing_key_path: PathBuf,
    pub remediation_public_key_path: PathBuf,
    pub agent_cert_ttl_days: u32,
    pub oidc_redirect_url: String,
}

impl BackendConfig {
    pub fn from_env() -> Result<Self, BackendError> {
        let env_str = std::env::var("AEGIS_ENV").unwrap_or_else(|_| "dev".to_string());
        let env = match env_str.trim().to_ascii_lowercase().as_str() {
            "dev" | "development" => AppEnv::Dev,
            "prod" | "production" => AppEnv::Production,
            other => {
                return Err(BackendError::Config(format!(
                    "unsupported AEGIS_ENV value '{other}'; expected 'dev' or 'production'"
                )));
            }
        };

        let is_dev = env == AppEnv::Dev;

        let database_url = required_or_dev(
            "DATABASE_URL",
            is_dev,
            "postgres://aegis_app:aegis_app_dev@127.0.0.1:5432/aegis_fleetscope",
        )?;
        let migrator_database_url = std::env::var("MIGRATOR_DATABASE_URL")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .or_else(|| {
                is_dev.then(|| {
                    "postgres://aegis_migrator:aegis_migrator_dev@127.0.0.1:5432/aegis_fleetscope"
                        .to_string()
                })
            });

        let nats_url = required_or_dev("NATS_URL", is_dev, "nats://127.0.0.1:4222")?;

        let http_bind_raw =
            std::env::var("HTTP_BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".to_string());
        let http_bind_addr: SocketAddr = http_bind_raw
            .parse()
            .map_err(|e| BackendError::Config(format!("invalid HTTP_BIND_ADDR: {e}")))?;

        let grpc_bind_raw =
            std::env::var("GRPC_BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:50051".to_string());
        let grpc_bind_addr: SocketAddr = grpc_bind_raw
            .parse()
            .map_err(|e| BackendError::Config(format!("invalid GRPC_BIND_ADDR: {e}")))?;

        let pki_mode_raw = std::env::var("PKI_MODE").unwrap_or_else(|_| "internal".to_string());
        let pki_mode = match pki_mode_raw.trim().to_ascii_lowercase().as_str() {
            "internal" => PkiMode::Internal,
            "external" => PkiMode::External,
            other => {
                return Err(BackendError::Config(format!(
                    "invalid PKI_MODE '{other}'; expected 'internal' or 'external'"
                )));
            }
        };

        let ca_cert_path = PathBuf::from(required_or_dev(
            "CA_CERT_PATH",
            is_dev,
            "deploy/certs/dev/ca.crt",
        )?);
        let ca_key_path = match pki_mode {
            PkiMode::Internal => Some(PathBuf::from(required_or_dev(
                "CA_KEY_PATH",
                is_dev,
                "deploy/certs/dev/ca.key",
            )?)),
            PkiMode::External => std::env::var("CA_KEY_PATH")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .map(PathBuf::from),
        };

        let server_cert_path = PathBuf::from(required_or_dev(
            "SERVER_CERT_PATH",
            is_dev,
            "deploy/certs/dev/server.crt",
        )?);
        let server_key_path = PathBuf::from(required_or_dev(
            "SERVER_KEY_PATH",
            is_dev,
            "deploy/certs/dev/server.key",
        )?);

        let jwt_private_key_path = PathBuf::from(required_or_dev(
            "JWT_PRIVATE_KEY_PATH",
            is_dev,
            "deploy/certs/dev/jwt-ed25519.key",
        )?);
        let jwt_public_key_path = PathBuf::from(required_or_dev(
            "JWT_PUBLIC_KEY_PATH",
            is_dev,
            "deploy/certs/dev/jwt-ed25519.pub",
        )?);

        let remediation_signing_key_id =
            required_or_dev("REMEDIATION_SIGNING_KEY_ID", is_dev, "dev-ed25519-v1")?;
        let remediation_signing_key_path = PathBuf::from(required_or_dev(
            "REMEDIATION_SIGNING_KEY_PATH",
            is_dev,
            "deploy/certs/dev/remediation-ed25519.key",
        )?);
        let remediation_public_key_path = PathBuf::from(required_or_dev(
            "REMEDIATION_PUBLIC_KEY_PATH",
            is_dev,
            "deploy/certs/dev/remediation-ed25519.pub",
        )?);

        let agent_cert_ttl_days = std::env::var("AGENT_CERT_TTL_DAYS")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(|v| {
                v.parse::<u32>()
                    .map_err(|e| BackendError::Config(format!("invalid AGENT_CERT_TTL_DAYS: {e}")))
            })
            .transpose()?
            .unwrap_or(7);

        if agent_cert_ttl_days == 0 || agent_cert_ttl_days > 365 {
            return Err(BackendError::Config(
                "AGENT_CERT_TTL_DAYS must be between 1 and 365".to_string(),
            ));
        }

        let oidc_redirect_url = std::env::var("OIDC_REDIRECT_URL")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "https://127.0.0.1:8443/api/v1/auth/oidc/callback".to_string());

        let cfg = Self {
            env,
            database_url,
            migrator_database_url,
            nats_url,
            http_bind_addr,
            grpc_bind_addr,
            pki_mode,
            ca_cert_path,
            ca_key_path,
            server_cert_path,
            server_key_path,
            jwt_private_key_path,
            jwt_public_key_path,
            remediation_signing_key_id,
            remediation_signing_key_path,
            remediation_public_key_path,
            agent_cert_ttl_days,
            oidc_redirect_url,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), BackendError> {
        if self.env == AppEnv::Production && self.database_url.contains("aegis_app_dev") {
            return Err(BackendError::Config(
                "refusing to start in production with dev DATABASE_URL".to_string(),
            ));
        }
        if self.pki_mode == PkiMode::Internal && self.ca_key_path.is_none() {
            return Err(BackendError::Config(
                "CA_KEY_PATH is required when PKI_MODE=internal".to_string(),
            ));
        }
        Ok(())
    }
}

fn required_or_dev(key: &str, is_dev: bool, dev_default: &str) -> Result<String, BackendError> {
    match std::env::var(key) {
        Ok(val) if !val.trim().is_empty() => Ok(val),
        _ if is_dev => Ok(dev_default.to_string()),
        _ => Err(BackendError::Config(format!(
            "missing required environment variable {key} outside AEGIS_ENV=dev"
        ))),
    }
}
