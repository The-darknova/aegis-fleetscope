use std::collections::{HashMap, HashSet};

use aegis_database::repos::scans::{
    NewComplianceFinding, NewVulnerabilityFinding, PriorScanSnapshot,
};

use crate::worker::parsers::openscap::ParsedOpenScapReport;
use crate::worker::parsers::trivy::ParsedTrivyReport;

#[derive(Debug, Clone)]
pub struct ComplianceDriftResult {
    pub previous_score: Option<f32>,
    pub score_delta: Option<f32>,
    pub drift_new_failures: i32,
    pub drift_resolved: i32,
    pub findings: Vec<NewComplianceFinding>,
}

#[derive(Debug, Clone)]
pub struct VulnerabilityDriftResult {
    pub drift_new_failures: i32,
    pub drift_resolved: i32,
    pub findings: Vec<NewVulnerabilityFinding>,
}

fn is_fail_status(result: &str) -> bool {
    matches!(result, "fail" | "error")
}

fn is_pass_status(result: &str) -> bool {
    matches!(result, "pass" | "fixed")
}

pub fn compute_compliance_drift(
    report: ParsedOpenScapReport,
    prior: Option<&PriorScanSnapshot>,
) -> ComplianceDriftResult {
    let current_score = report.score.is_finite().then_some(report.score);
    let previous_score = prior.and_then(|p| p.score).filter(|s| s.is_finite());
    let score_delta = match (current_score, previous_score) {
        (Some(curr), Some(prev)) => Some(curr - prev),
        _ => None,
    };

    let prior_map: Option<HashMap<&str, &str>> = prior.map(|p| {
        p.compliance_findings
            .iter()
            .map(|f| (f.rule_id.as_str(), f.result.as_str()))
            .collect()
    });

    let mut drift_new_failures = 0i32;
    let mut drift_resolved = 0i32;
    let mut seen_rules: HashSet<String> = HashSet::with_capacity(report.findings.len());
    let mut out = Vec::with_capacity(report.findings.len());

    for f in report.findings {
        if !seen_rules.insert(f.rule_id.clone()) {
            continue;
        }
        let drift_state = match &prior_map {
            None => {
                if is_fail_status(&f.result) {
                    drift_new_failures += 1;
                }
                "new"
            }
            Some(map) => match map.get(f.rule_id.as_str()).copied() {
                None => {
                    if is_fail_status(&f.result) {
                        drift_new_failures += 1;
                    }
                    "new"
                }
                Some(prev) if is_pass_status(prev) && is_fail_status(&f.result) => {
                    drift_new_failures += 1;
                    "regressed"
                }
                Some(prev) if is_fail_status(prev) && is_pass_status(&f.result) => {
                    drift_resolved += 1;
                    "resolved"
                }
                Some(_) => "unchanged",
            },
        };

        out.push(NewComplianceFinding {
            rule_id: f.rule_id,
            title: f.title,
            severity: f.severity,
            result: f.result,
            drift_state: drift_state.to_string(),
            remediation_available: f.remediation_available,
            fixer_id: f.fixer_id,
        });
    }

    ComplianceDriftResult {
        previous_score,
        score_delta,
        drift_new_failures,
        drift_resolved,
        findings: out,
    }
}

pub fn compute_vulnerability_drift(
    report: ParsedTrivyReport,
    prior: Option<&PriorScanSnapshot>,
) -> VulnerabilityDriftResult {
    let mut drift_new_failures = 0i32;
    let mut drift_resolved = 0i32;

    let mut prior_active: HashSet<(&str, &str, &str)> = HashSet::new();
    if let Some(p) = prior {
        for pf in &p.vulnerability_findings {
            prior_active.insert((
                pf.vuln_id.as_str(),
                pf.target.as_str(),
                pf.package_name.as_str(),
            ));
        }
    }

    let mut current_keys: HashSet<(String, String, String)> =
        HashSet::with_capacity(report.findings.len());
    let mut out = Vec::with_capacity(report.findings.len());

    for f in report.findings {
        if !current_keys.insert((f.vuln_id.clone(), f.target.clone(), f.package_name.clone())) {
            continue;
        }
        let key_ref = (
            f.vuln_id.as_str(),
            f.target.as_str(),
            f.package_name.as_str(),
        );
        let drift_state = if prior.is_none() || !prior_active.contains(&key_ref) {
            drift_new_failures += 1;
            "new"
        } else {
            "unchanged"
        };

        out.push(NewVulnerabilityFinding {
            vuln_id: f.vuln_id,
            finding_kind: f.finding_kind,
            target: f.target,
            package_name: f.package_name,
            installed_version: f.installed_version,
            fixed_version: f.fixed_version,
            severity: f.severity,
            title: f.title,
            drift_state: drift_state.to_string(),
        });
    }

    if prior.is_some() {
        for &(vuln_id, target, package_name) in &prior_active {
            if !current_keys.contains(&(
                vuln_id.to_string(),
                target.to_string(),
                package_name.to_string(),
            )) {
                drift_resolved += 1;
                out.push(NewVulnerabilityFinding {
                    vuln_id: vuln_id.to_string(),
                    finding_kind: "vulnerability".to_string(),
                    target: target.to_string(),
                    package_name: package_name.to_string(),
                    installed_version: String::new(),
                    fixed_version: None,
                    severity: "unknown".to_string(),
                    title: "Resolved since prior scan".to_string(),
                    drift_state: "resolved".to_string(),
                });
            }
        }
    }

    VulnerabilityDriftResult {
        drift_new_failures,
        drift_resolved,
        findings: out,
    }
}

#[cfg(test)]
mod tests {
    use aegis_database::repos::scans::{PriorComplianceFinding, PriorVulnerabilityFinding};
    use uuid::Uuid;

    use super::*;
    use crate::worker::parsers::openscap::ParsedComplianceFinding;
    use crate::worker::parsers::trivy::ParsedVulnerabilityFinding;

    #[test]
    fn computes_compliance_drift_across_first_and_second_scan() {
        let first_report = ParsedOpenScapReport {
            score: 50.0,
            passed_count: 1,
            failed_count: 1,
            critical_count: 0,
            high_count: 1,
            medium_count: 0,
            low_count: 0,
            findings: vec![
                ParsedComplianceFinding {
                    rule_id: "r1".into(),
                    title: "Rule 1".into(),
                    severity: "high".into(),
                    result: "fail".into(),
                    remediation_available: true,
                    fixer_id: Some("r1".into()),
                },
                ParsedComplianceFinding {
                    rule_id: "r2".into(),
                    title: "Rule 2".into(),
                    severity: "medium".into(),
                    result: "pass".into(),
                    remediation_available: false,
                    fixer_id: None,
                },
            ],
        };

        let d1 = compute_compliance_drift(first_report, None);
        assert_eq!(d1.previous_score, None);
        assert_eq!(d1.score_delta, None);
        assert_eq!(d1.drift_new_failures, 1);
        assert_eq!(d1.drift_resolved, 0);
        assert!(d1.findings.iter().all(|f| f.drift_state == "new"));

        let prior = PriorScanSnapshot {
            scan_result_id: Uuid::new_v4(),
            score: Some(50.0),
            compliance_findings: vec![
                PriorComplianceFinding {
                    rule_id: "r1".into(),
                    result: "fail".into(),
                },
                PriorComplianceFinding {
                    rule_id: "r2".into(),
                    result: "pass".into(),
                },
                PriorComplianceFinding {
                    rule_id: "r3".into(),
                    result: "pass".into(),
                },
            ],
            vulnerability_findings: Vec::new(),
        };

        // r1: fail -> pass (resolved), r2: pass -> fail (regressed), r3: pass -> pass (unchanged), r4: new fail
        let second_report = ParsedOpenScapReport {
            score: 50.0,
            passed_count: 2,
            failed_count: 2,
            critical_count: 0,
            high_count: 1,
            medium_count: 1,
            low_count: 0,
            findings: vec![
                ParsedComplianceFinding {
                    rule_id: "r1".into(),
                    title: "Rule 1".into(),
                    severity: "high".into(),
                    result: "pass".into(),
                    remediation_available: true,
                    fixer_id: Some("r1".into()),
                },
                ParsedComplianceFinding {
                    rule_id: "r2".into(),
                    title: "Rule 2".into(),
                    severity: "medium".into(),
                    result: "fail".into(),
                    remediation_available: false,
                    fixer_id: None,
                },
                ParsedComplianceFinding {
                    rule_id: "r3".into(),
                    title: "Rule 3".into(),
                    severity: "low".into(),
                    result: "pass".into(),
                    remediation_available: false,
                    fixer_id: None,
                },
                ParsedComplianceFinding {
                    rule_id: "r4".into(),
                    title: "Rule 4".into(),
                    severity: "high".into(),
                    result: "fail".into(),
                    remediation_available: false,
                    fixer_id: None,
                },
            ],
        };

        let d2 = compute_compliance_drift(second_report, Some(&prior));
        assert_eq!(d2.previous_score, Some(50.0));
        assert_eq!(d2.score_delta, Some(0.0));
        assert_eq!(d2.drift_new_failures, 2); // r2 regressed + r4 new fail
        assert_eq!(d2.drift_resolved, 1); // r1 resolved
        assert_eq!(d2.findings[0].drift_state, "resolved");
        assert_eq!(d2.findings[1].drift_state, "regressed");
        assert_eq!(d2.findings[2].drift_state, "unchanged");
        assert_eq!(d2.findings[3].drift_state, "new");
    }

    #[test]
    fn computes_vulnerability_drift_new_unchanged_and_resolved() {
        let prior = PriorScanSnapshot {
            scan_result_id: Uuid::new_v4(),
            score: None,
            compliance_findings: Vec::new(),
            vulnerability_findings: vec![
                PriorVulnerabilityFinding {
                    vuln_id: "CVE-1".into(),
                    target: "img".into(),
                    package_name: "openssl".into(),
                },
                PriorVulnerabilityFinding {
                    vuln_id: "CVE-2".into(),
                    target: "img".into(),
                    package_name: "curl".into(),
                },
            ],
        };

        let report = ParsedTrivyReport {
            critical_count: 1,
            high_count: 1,
            medium_count: 0,
            low_count: 0,
            findings: vec![
                ParsedVulnerabilityFinding {
                    vuln_id: "CVE-1".into(),
                    finding_kind: "vulnerability".into(),
                    target: "img".into(),
                    package_name: "openssl".into(),
                    installed_version: "1.0".into(),
                    fixed_version: Some("1.1".into()),
                    severity: "critical".into(),
                    title: "OpenSSL".into(),
                },
                ParsedVulnerabilityFinding {
                    vuln_id: "CVE-3".into(),
                    finding_kind: "vulnerability".into(),
                    target: "img".into(),
                    package_name: "zlib".into(),
                    installed_version: "1.2".into(),
                    fixed_version: None,
                    severity: "high".into(),
                    title: "Zlib".into(),
                },
            ],
        };

        let res = compute_vulnerability_drift(report, Some(&prior));
        assert_eq!(res.drift_new_failures, 1); // CVE-3
        assert_eq!(res.drift_resolved, 1); // CVE-2
        assert_eq!(res.findings.len(), 3);
        assert_eq!(res.findings[0].drift_state, "unchanged");
        assert_eq!(res.findings[1].drift_state, "new");
        assert_eq!(res.findings[2].drift_state, "resolved");
        assert_eq!(res.findings[2].vuln_id, "CVE-2");
    }

    #[test]
    fn deduplicates_duplicate_findings_and_guards_non_finite_scores() {
        let report = ParsedOpenScapReport {
            score: f32::NAN,
            passed_count: 0,
            failed_count: 2,
            critical_count: 0,
            high_count: 2,
            medium_count: 0,
            low_count: 0,
            findings: vec![
                ParsedComplianceFinding {
                    rule_id: "dup-rule".into(),
                    title: "Dup".into(),
                    severity: "high".into(),
                    result: "fail".into(),
                    remediation_available: false,
                    fixer_id: None,
                },
                ParsedComplianceFinding {
                    rule_id: "dup-rule".into(),
                    title: "Dup".into(),
                    severity: "high".into(),
                    result: "fail".into(),
                    remediation_available: false,
                    fixer_id: None,
                },
            ],
        };
        let prior = PriorScanSnapshot {
            scan_result_id: Uuid::new_v4(),
            score: Some(f32::INFINITY),
            compliance_findings: Vec::new(),
            vulnerability_findings: Vec::new(),
        };
        let comp = compute_compliance_drift(report, Some(&prior));
        assert_eq!(comp.previous_score, None);
        assert_eq!(comp.score_delta, None);
        assert_eq!(comp.findings.len(), 1);
        assert_eq!(comp.drift_new_failures, 1);

        let trivy = ParsedTrivyReport {
            critical_count: 2,
            high_count: 0,
            medium_count: 0,
            low_count: 0,
            findings: vec![
                ParsedVulnerabilityFinding {
                    vuln_id: "CVE-DUP".into(),
                    finding_kind: "vulnerability".into(),
                    target: "img".into(),
                    package_name: "pkg".into(),
                    installed_version: "1".into(),
                    fixed_version: None,
                    severity: "critical".into(),
                    title: "Dup".into(),
                },
                ParsedVulnerabilityFinding {
                    vuln_id: "CVE-DUP".into(),
                    finding_kind: "vulnerability".into(),
                    target: "img".into(),
                    package_name: "pkg".into(),
                    installed_version: "1".into(),
                    fixed_version: None,
                    severity: "critical".into(),
                    title: "Dup".into(),
                },
            ],
        };
        let v_res = compute_vulnerability_drift(trivy, None);
        assert_eq!(v_res.findings.len(), 1);
        assert_eq!(v_res.drift_new_failures, 1);
    }
}
