use std::time::Duration;

use async_nats::jetstream;
use async_nats::jetstream::stream::{Config, RetentionPolicy, StorageType};

use crate::error::BackendError;
use crate::nats::subjects::{
    STREAM_CONTROL, STREAM_EVENTS, STREAM_REMEDIATIONS, STREAM_SCANS, SUBJECT_CONTROL_PATTERN,
    SUBJECT_EVENTS_PATTERN, SUBJECT_REMEDIATIONS_PATTERN, SUBJECT_SCANS_PATTERN,
};

pub fn desired_stream_configs() -> [Config; 4] {
    [
        Config {
            name: STREAM_SCANS.to_string(),
            subjects: vec![SUBJECT_SCANS_PATTERN.to_string()],
            retention: RetentionPolicy::WorkQueue,
            storage: StorageType::File,
            max_age: Duration::from_secs(7 * 24 * 3600),
            ..Default::default()
        },
        Config {
            name: STREAM_REMEDIATIONS.to_string(),
            subjects: vec![SUBJECT_REMEDIATIONS_PATTERN.to_string()],
            retention: RetentionPolicy::WorkQueue,
            storage: StorageType::File,
            max_age: Duration::from_secs(30 * 24 * 3600),
            ..Default::default()
        },
        Config {
            name: STREAM_CONTROL.to_string(),
            subjects: vec![SUBJECT_CONTROL_PATTERN.to_string()],
            retention: RetentionPolicy::Limits,
            storage: StorageType::File,
            max_age: Duration::from_secs(24 * 3600),
            ..Default::default()
        },
        Config {
            name: STREAM_EVENTS.to_string(),
            subjects: vec![SUBJECT_EVENTS_PATTERN.to_string()],
            retention: RetentionPolicy::Limits,
            storage: StorageType::File,
            max_age: Duration::from_secs(3600),
            ..Default::default()
        },
    ]
}

/// Idempotently creates or verifies all 4 Aegis JetStream streams.
pub async fn provision_streams(js: &jetstream::Context) -> Result<(), BackendError> {
    for cfg in desired_stream_configs() {
        let name = cfg.name.clone();
        js.get_or_create_stream(cfg)
            .await
            .map_err(|e| BackendError::Nats(format!("failed to provision stream {name}: {e}")))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use testcontainers::core::{IntoContainerPort, WaitFor};
    use testcontainers::runners::AsyncRunner;
    use testcontainers::{GenericImage, ImageExt};

    use super::*;

    #[tokio::test]
    async fn provisions_all_jetstream_streams_idempotently() {
        let container = GenericImage::new("nats", "2.10-alpine")
            .with_exposed_port(4222.tcp())
            .with_wait_for(WaitFor::message_on_stderr("Server is ready"))
            .with_cmd(["-js"])
            .start()
            .await
            .expect("start nats container");

        let host = container.get_host().await.expect("nats host");
        let port = container.get_host_port_ipv4(4222).await.expect("nats port");
        let client = async_nats::connect(format!("nats://{host}:{port}"))
            .await
            .expect("connect nats");
        let js = jetstream::new(client);

        // First creation
        provision_streams(&js).await.expect("provision streams");
        // Second call must be idempotent
        provision_streams(&js)
            .await
            .expect("idempotent re-provision");

        let mut scans = js.get_stream(STREAM_SCANS).await.expect("get AEGIS_SCANS");
        let scans_info = scans.info().await.expect("scans info");
        assert_eq!(scans_info.config.retention, RetentionPolicy::WorkQueue);
        assert_eq!(scans_info.config.storage, StorageType::File);
        assert_eq!(scans_info.config.subjects, vec![SUBJECT_SCANS_PATTERN]);

        let mut rem = js
            .get_stream(STREAM_REMEDIATIONS)
            .await
            .expect("get AEGIS_REMEDIATIONS");
        let rem_info = rem.info().await.expect("rem info");
        assert_eq!(rem_info.config.retention, RetentionPolicy::WorkQueue);
        assert_eq!(rem_info.config.subjects, vec![SUBJECT_REMEDIATIONS_PATTERN]);

        let mut ctrl = js
            .get_stream(STREAM_CONTROL)
            .await
            .expect("get AEGIS_CONTROL");
        let ctrl_info = ctrl.info().await.expect("ctrl info");
        assert_eq!(ctrl_info.config.retention, RetentionPolicy::Limits);
        assert_eq!(ctrl_info.config.subjects, vec![SUBJECT_CONTROL_PATTERN]);

        let mut ev = js
            .get_stream(STREAM_EVENTS)
            .await
            .expect("get AEGIS_EVENTS");
        let ev_info = ev.info().await.expect("ev info");
        assert_eq!(ev_info.config.retention, RetentionPolicy::Limits);
        assert_eq!(ev_info.config.subjects, vec![SUBJECT_EVENTS_PATTERN]);
    }
}
