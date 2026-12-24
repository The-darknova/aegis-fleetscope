use uuid::Uuid;

pub const STREAM_SCANS: &str = "AEGIS_SCANS";
pub const STREAM_REMEDIATIONS: &str = "AEGIS_REMEDIATIONS";
pub const STREAM_CONTROL: &str = "AEGIS_CONTROL";
pub const STREAM_EVENTS: &str = "AEGIS_EVENTS";

pub const SUBJECT_SCANS_PATTERN: &str = "aegis.org.*.scans.incoming";
pub const SUBJECT_REMEDIATIONS_PATTERN: &str = "aegis.org.*.remediations.results";
pub const SUBJECT_CONTROL_PATTERN: &str = "aegis.org.*.agents.*.commands";
pub const SUBJECT_EVENTS_PATTERN: &str = "aegis.org.*.events.*";

pub const CONSUMER_SCANS_INGESTOR: &str = "worker-scans-ingestor";
pub const CONSUMER_REMEDIATION_INGESTOR: &str = "worker-remediation-ingestor";
pub const CONSUMER_AGENT_TELEMETRY: &str = "worker-agent-telemetry";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventTopic {
    Agents,
    Scans,
    Findings,
    Remediations,
    Audit,
}

impl EventTopic {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Agents => "agents",
            Self::Scans => "scans",
            Self::Findings => "findings",
            Self::Remediations => "remediations",
            Self::Audit => "audit",
        }
    }
}

pub fn scans_incoming(org_id: Uuid) -> String {
    format!("aegis.org.{org_id}.scans.incoming")
}

pub fn remediations_results(org_id: Uuid) -> String {
    format!("aegis.org.{org_id}.remediations.results")
}

pub fn agent_commands(org_id: Uuid, agent_id: Uuid) -> String {
    format!("aegis.org.{org_id}.agents.{agent_id}.commands")
}

pub fn org_events_topic(org_id: Uuid, topic: EventTopic) -> String {
    format!("aegis.org.{org_id}.events.{}", topic.as_str())
}

pub fn org_events_wildcard(org_id: Uuid) -> String {
    format!("aegis.org.{org_id}.events.*")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_strictly_org_scoped_subjects() {
        let org_id = Uuid::nil();
        let agent_id = Uuid::max();

        assert_eq!(
            scans_incoming(org_id),
            "aegis.org.00000000-0000-0000-0000-000000000000.scans.incoming"
        );
        assert_eq!(
            remediations_results(org_id),
            "aegis.org.00000000-0000-0000-0000-000000000000.remediations.results"
        );
        assert_eq!(
            agent_commands(org_id, agent_id),
            "aegis.org.00000000-0000-0000-0000-000000000000.agents.ffffffff-ffff-ffff-ffff-ffffffffffff.commands"
        );
        assert_eq!(
            org_events_topic(org_id, EventTopic::Agents),
            "aegis.org.00000000-0000-0000-0000-000000000000.events.agents"
        );
        assert_eq!(
            org_events_wildcard(org_id),
            "aegis.org.00000000-0000-0000-0000-000000000000.events.*"
        );
    }
}
