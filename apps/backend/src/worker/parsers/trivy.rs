use serde::Deserialize;

use crate::error::BackendError;
use crate::worker::parsers::openscap::normalize_severity;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedVulnerabilityFinding {
    pub vuln_id: String,
    pub finding_kind: String,
    pub target: String,
    pub package_name: String,
    pub installed_version: String,
    pub fixed_version: Option<String>,
    pub severity: String,
    pub title: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTrivyReport {
    pub critical_count: i32,
    pub high_count: i32,
    pub medium_count: i32,
    pub low_count: i32,
    pub findings: Vec<ParsedVulnerabilityFinding>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct TrivyDocument {
    #[serde(default)]
    results: Option<Vec<TrivyResult>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct TrivyResult {
    #[serde(default)]
    target: String,
    #[serde(default)]
    vulnerabilities: Option<Vec<TrivyVulnerability>>,
    #[serde(default)]
    misconfigurations: Option<Vec<TrivyMisconfiguration>>,
    #[serde(default)]
    secrets: Option<Vec<TrivySecret>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct TrivyVulnerability {
    #[serde(rename = "VulnerabilityID")]
    vulnerability_id: String,
    #[serde(default)]
    pkg_name: String,
    #[serde(default)]
    installed_version: String,
    #[serde(default)]
    fixed_version: Option<String>,
    #[serde(default)]
    severity: String,
    #[serde(default)]
    title: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct TrivyMisconfiguration {
    #[serde(rename = "ID", default)]
    id: String,
    #[serde(rename = "AVDID", default)]
    avd_id: String,
    #[serde(default)]
    title: String,
    #[serde(default)]
    message: String,
    #[serde(default)]
    severity: String,
    #[serde(default)]
    status: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct TrivySecret {
    #[serde(rename = "RuleID", default)]
    rule_id: String,
    #[serde(default)]
    category: String,
    #[serde(default)]
    severity: String,
    #[serde(default)]
    title: String,
}

pub async fn parse_trivy_report_async(
    json_bytes: Vec<u8>,
) -> Result<ParsedTrivyReport, BackendError> {
    tokio::task::spawn_blocking(move || parse_trivy_report(&json_bytes))
        .await
        .map_err(|e| BackendError::Internal(format!("Trivy parser task panicked: {e}")))?
}

pub fn parse_trivy_report(json_bytes: &[u8]) -> Result<ParsedTrivyReport, BackendError> {
    let doc: TrivyDocument = serde_json::from_slice(json_bytes)
        .map_err(|e| BackendError::BadRequest(format!("malformed Trivy JSON report: {e}")))?;

    let mut findings = Vec::new();
    let mut critical_count = 0i32;
    let mut high_count = 0i32;
    let mut medium_count = 0i32;
    let mut low_count = 0i32;

    for result in doc.results.unwrap_or_default() {
        let target = result.target;

        for v in result.vulnerabilities.unwrap_or_default() {
            let severity = normalize_severity(&v.severity);
            increment_severity_count(
                &severity,
                &mut critical_count,
                &mut high_count,
                &mut medium_count,
                &mut low_count,
            );
            findings.push(ParsedVulnerabilityFinding {
                vuln_id: v.vulnerability_id,
                finding_kind: "vulnerability".to_string(),
                target: target.clone(),
                package_name: v.pkg_name,
                installed_version: v.installed_version,
                fixed_version: v.fixed_version.filter(|s| !s.trim().is_empty()),
                severity,
                title: v.title,
            });
        }

        for m in result.misconfigurations.unwrap_or_default() {
            if m.status.eq_ignore_ascii_case("PASS") {
                continue;
            }
            let severity = normalize_severity(&m.severity);
            increment_severity_count(
                &severity,
                &mut critical_count,
                &mut high_count,
                &mut medium_count,
                &mut low_count,
            );
            let vuln_id = if !m.id.is_empty() { m.id } else { m.avd_id };
            let title = if !m.title.is_empty() {
                m.title
            } else {
                m.message
            };
            findings.push(ParsedVulnerabilityFinding {
                vuln_id,
                finding_kind: "misconfig".to_string(),
                target: target.clone(),
                package_name: String::new(),
                installed_version: String::new(),
                fixed_version: None,
                severity,
                title,
            });
        }

        for s in result.secrets.unwrap_or_default() {
            let severity = normalize_severity(&s.severity);
            increment_severity_count(
                &severity,
                &mut critical_count,
                &mut high_count,
                &mut medium_count,
                &mut low_count,
            );
            // Never record raw matched secret material in title or package_name.
            findings.push(ParsedVulnerabilityFinding {
                vuln_id: s.rule_id,
                finding_kind: "secret".to_string(),
                target: target.clone(),
                package_name: s.category,
                installed_version: String::new(),
                fixed_version: None,
                severity,
                title: s.title,
            });
        }
    }

    Ok(ParsedTrivyReport {
        critical_count,
        high_count,
        medium_count,
        low_count,
        findings,
    })
}

fn increment_severity_count(
    severity: &str,
    critical: &mut i32,
    high: &mut i32,
    medium: &mut i32,
    low: &mut i32,
) {
    match severity {
        "critical" => *critical += 1,
        "high" => *high += 1,
        "medium" => *medium += 1,
        "low" => *low += 1,
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn parses_real_trivy_report_fixture() {
        let json = include_bytes!("../../../tests/fixtures/trivy_report.json").to_vec();
        let report = parse_trivy_report_async(json)
            .await
            .expect("parse trivy_report.json");

        assert_eq!(report.critical_count, 2);
        assert_eq!(report.high_count, 1);
        assert_eq!(report.medium_count, 1);
        assert_eq!(report.low_count, 0);
        // 2 CVEs + 1 FAIL misconfig (PASS misconfig excluded) + 1 secret = 4
        assert_eq!(report.findings.len(), 4);

        let cve = report
            .findings
            .iter()
            .find(|f| f.vuln_id == "CVE-2024-5535")
            .expect("CVE finding");
        assert_eq!(cve.finding_kind, "vulnerability");
        assert_eq!(cve.package_name, "openssl");
        assert_eq!(cve.installed_version, "3.0.13");
        assert_eq!(cve.fixed_version.as_deref(), Some("3.0.14"));
        assert_eq!(cve.severity, "critical");

        let misconfig = report
            .findings
            .iter()
            .find(|f| f.finding_kind == "misconfig")
            .expect("misconfig finding");
        assert_eq!(misconfig.vuln_id, "DS002");
        assert_eq!(misconfig.severity, "high");

        let secret = report
            .findings
            .iter()
            .find(|f| f.finding_kind == "secret")
            .expect("secret finding");
        assert_eq!(secret.vuln_id, "aws-access-key-id");
        assert_eq!(secret.severity, "critical");
    }

    #[test]
    fn rejects_malformed_json() {
        let err = parse_trivy_report(b"{not-json").unwrap_err();
        assert!(matches!(err, BackendError::BadRequest(_)));
    }
}
