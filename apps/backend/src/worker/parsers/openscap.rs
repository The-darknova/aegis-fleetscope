use std::collections::HashMap;

use quick_xml::events::Event;
use quick_xml::{Reader, XmlVersion};

use crate::error::BackendError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedComplianceFinding {
    pub rule_id: String,
    pub title: String,
    pub severity: String,
    pub result: String,
    pub remediation_available: bool,
    pub fixer_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ParsedOpenScapReport {
    pub score: f32,
    pub passed_count: i32,
    pub failed_count: i32,
    pub critical_count: i32,
    pub high_count: i32,
    pub medium_count: i32,
    pub low_count: i32,
    pub findings: Vec<ParsedComplianceFinding>,
}

#[derive(Default)]
struct RuleMeta {
    title: String,
    severity: String,
    remediation_available: bool,
    fixer_id: Option<String>,
}

pub fn normalize_severity(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "critical" => "critical",
        "high" => "high",
        "medium" | "moderate" => "medium",
        "low" => "low",
        _ => "unknown",
    }
    .to_string()
}

pub fn normalize_xccdf_result(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "pass" => "pass",
        "fail" => "fail",
        "error" => "error",
        "notapplicable" => "notapplicable",
        "fixed" => "fixed",
        _ => "notchecked",
    }
    .to_string()
}

pub async fn parse_openscap_arf_async(
    xml_bytes: Vec<u8>,
) -> Result<ParsedOpenScapReport, BackendError> {
    tokio::task::spawn_blocking(move || parse_openscap_arf(&xml_bytes))
        .await
        .map_err(|e| BackendError::Internal(format!("OpenSCAP parser task panicked: {e}")))?
}

pub fn parse_openscap_arf(xml_bytes: &[u8]) -> Result<ParsedOpenScapReport, BackendError> {
    let mut reader = Reader::from_reader(xml_bytes);
    reader.config_mut().trim_text(true);

    let mut rules_meta: HashMap<String, RuleMeta> = HashMap::new();
    let mut findings: Vec<ParsedComplianceFinding> = Vec::new();
    let mut explicit_score: Option<f32> = None;

    let mut current_rule_id: Option<String> = None;
    let mut in_rule_title = false;
    let mut in_test_result = false;
    let mut current_result_rule_id: Option<String> = None;
    let mut current_result_severity = String::new();
    let mut current_result_status = String::new();
    let mut current_result_has_fix = false;
    let mut current_result_fixer_id: Option<String> = None;
    let mut in_result_value = false;
    let mut in_score = false;

    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let local = e.local_name();
                match local.as_ref() {
                    "Rule" => {
                        let mut id = String::new();
                        let mut sev = String::from("unknown");
                        for attr in e.attributes().flatten() {
                            if attr.key.as_ref() == "id" {
                                id = attr
                                    .normalized_value(XmlVersion::Implicit1_0)
                                    .map(|v| v.into_owned())
                                    .unwrap_or_else(|_| attr.value.into_owned());
                            } else if attr.key.as_ref() == "severity" {
                                let raw = attr
                                    .normalized_value(XmlVersion::Implicit1_0)
                                    .map(|v| v.into_owned())
                                    .unwrap_or_else(|_| attr.value.into_owned());
                                sev = normalize_severity(&raw);
                            }
                        }
                        if !id.is_empty() {
                            let entry = rules_meta.entry(id.clone()).or_default();
                            if entry.severity.is_empty() || entry.severity == "unknown" {
                                entry.severity = sev;
                            }
                            current_rule_id = Some(id);
                        }
                    }
                    "title" if current_rule_id.is_some() => {
                        in_rule_title = true;
                    }
                    "fix" => {
                        if let Some(ref rid) = current_rule_id {
                            let entry = rules_meta.entry(rid.clone()).or_default();
                            entry.remediation_available = true;
                            if entry.fixer_id.is_none() {
                                entry.fixer_id = Some(rid.clone());
                            }
                        }
                        if current_result_rule_id.is_some() {
                            current_result_has_fix = true;
                            if current_result_fixer_id.is_none() {
                                current_result_fixer_id = current_result_rule_id.clone();
                            }
                        }
                    }
                    "TestResult" => {
                        in_test_result = true;
                    }
                    "rule-result" if in_test_result => {
                        let mut idref = String::new();
                        let mut sev = String::new();
                        for attr in e.attributes().flatten() {
                            if attr.key.as_ref() == "idref" {
                                idref = attr
                                    .normalized_value(XmlVersion::Implicit1_0)
                                    .map(|v| v.into_owned())
                                    .unwrap_or_else(|_| attr.value.into_owned());
                            } else if attr.key.as_ref() == "severity" {
                                let raw = attr
                                    .normalized_value(XmlVersion::Implicit1_0)
                                    .map(|v| v.into_owned())
                                    .unwrap_or_else(|_| attr.value.into_owned());
                                sev = normalize_severity(&raw);
                            }
                        }
                        if !idref.is_empty() {
                            current_result_rule_id = Some(idref);
                            current_result_severity = sev;
                            current_result_status.clear();
                            current_result_has_fix = false;
                            current_result_fixer_id = None;
                        }
                    }
                    "result" if current_result_rule_id.is_some() => {
                        in_result_value = true;
                    }
                    "score" if in_test_result => {
                        in_score = true;
                    }
                    _ => {}
                }
            }
            Ok(Event::Empty(e)) => {
                let local = e.local_name();
                if local.as_ref() == "fix" {
                    if let Some(ref rid) = current_rule_id {
                        let entry = rules_meta.entry(rid.clone()).or_default();
                        entry.remediation_available = true;
                        if entry.fixer_id.is_none() {
                            entry.fixer_id = Some(rid.clone());
                        }
                    }
                    if current_result_rule_id.is_some() {
                        current_result_has_fix = true;
                        if current_result_fixer_id.is_none() {
                            current_result_fixer_id = current_result_rule_id.clone();
                        }
                    }
                }
            }
            Ok(Event::Text(e)) => {
                let text = e.xml10_content().into_owned();
                if in_rule_title {
                    if let Some(ref rid) = current_rule_id {
                        if let Some(meta) = rules_meta.get_mut(rid) {
                            meta.title.push_str(&text);
                        }
                    }
                } else if in_result_value {
                    current_result_status = normalize_xccdf_result(&text);
                } else if in_score {
                    if let Ok(parsed) = text.trim().parse::<f32>() {
                        if !parsed.is_finite() {
                            return Err(BackendError::BadRequest(
                                "OpenSCAP score must be a finite number".to_string(),
                            ));
                        }
                        explicit_score = Some(parsed.clamp(0.0, 100.0));
                    }
                }
            }
            Ok(Event::GeneralRef(e)) => {
                let resolved = match e.resolve_char_ref() {
                    Ok(Some(ch)) => ch.to_string(),
                    Ok(None) => match e.as_ref() {
                        "lt" => "<".to_string(),
                        "gt" => ">".to_string(),
                        "amp" => "&".to_string(),
                        "apos" => "'".to_string(),
                        "quot" => "\"".to_string(),
                        other => format!("&{other};"),
                    },
                    Err(err) => {
                        return Err(BackendError::BadRequest(format!(
                            "invalid XML entity reference: {err}"
                        )));
                    }
                };
                if in_rule_title {
                    if let Some(ref rid) = current_rule_id {
                        if let Some(meta) = rules_meta.get_mut(rid) {
                            meta.title.push_str(&resolved);
                        }
                    }
                } else if in_result_value {
                    current_result_status.push_str(&resolved);
                    current_result_status = normalize_xccdf_result(&current_result_status);
                }
            }
            Ok(Event::End(e)) => {
                let local = e.local_name();
                match local.as_ref() {
                    "Rule" => {
                        current_rule_id = None;
                    }
                    "title" => {
                        in_rule_title = false;
                    }
                    "result" => {
                        in_result_value = false;
                    }
                    "score" => {
                        in_score = false;
                    }
                    "rule-result" if current_result_rule_id.is_some() => {
                        let rule_id = current_result_rule_id.take().unwrap_or_default();
                        let meta = rules_meta.get(&rule_id);
                        let title = meta
                            .map(|m| m.title.clone())
                            .filter(|t| !t.is_empty())
                            .unwrap_or_else(|| rule_id.clone());
                        let severity = if !current_result_severity.is_empty() {
                            current_result_severity.clone()
                        } else {
                            meta.map(|m| m.severity.clone())
                                .filter(|s| !s.is_empty())
                                .unwrap_or_else(|| "unknown".to_string())
                        };
                        let remediation_available =
                            current_result_has_fix || meta.is_some_and(|m| m.remediation_available);
                        let fixer_id = if remediation_available {
                            current_result_fixer_id
                                .take()
                                .or_else(|| meta.and_then(|m| m.fixer_id.clone()))
                                .or_else(|| Some(rule_id.clone()))
                        } else {
                            None
                        };
                        let result = if current_result_status.is_empty() {
                            "notchecked".to_string()
                        } else {
                            current_result_status.clone()
                        };

                        findings.push(ParsedComplianceFinding {
                            rule_id,
                            title,
                            severity,
                            result,
                            remediation_available,
                            fixer_id,
                        });
                    }
                    "TestResult" => {
                        in_test_result = false;
                    }
                    _ => {}
                }
            }
            Ok(Event::Eof) => break,
            Err(err) => {
                return Err(BackendError::BadRequest(format!(
                    "malformed OpenSCAP XCCDF/ARF XML: {err}"
                )));
            }
            _ => {}
        }
        buf.clear();
    }

    if findings.is_empty() && explicit_score.is_none() {
        return Err(BackendError::BadRequest(
            "OpenSCAP report contained no TestResult rule findings".to_string(),
        ));
    }

    let mut passed_count = 0i32;
    let mut failed_count = 0i32;
    let mut critical_count = 0i32;
    let mut high_count = 0i32;
    let mut medium_count = 0i32;
    let mut low_count = 0i32;

    for f in &findings {
        match f.result.as_str() {
            "pass" | "fixed" => passed_count += 1,
            "fail" | "error" => {
                failed_count += 1;
                match f.severity.as_str() {
                    "critical" => critical_count += 1,
                    "high" => high_count += 1,
                    "medium" => medium_count += 1,
                    "low" => low_count += 1,
                    _ => {}
                }
            }
            _ => {}
        }
    }

    let score = explicit_score.unwrap_or_else(|| {
        let total_evaluated = passed_count + failed_count;
        if total_evaluated == 0 {
            100.0
        } else {
            ((passed_count as f32) / (total_evaluated as f32)) * 100.0
        }
    });

    Ok(ParsedOpenScapReport {
        score,
        passed_count,
        failed_count,
        critical_count,
        high_count,
        medium_count,
        low_count,
        findings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn parses_real_openscap_arf_fixture() {
        let xml = include_bytes!("../../../tests/fixtures/openscap_arf.xml").to_vec();
        let report = parse_openscap_arf_async(xml)
            .await
            .expect("parse openscap_arf.xml");

        assert!((report.score - 50.0).abs() < 0.01);
        assert_eq!(report.passed_count, 2);
        assert_eq!(report.failed_count, 2);
        assert_eq!(report.high_count, 1);
        assert_eq!(report.medium_count, 1);
        assert_eq!(report.findings.len(), 5);

        let ssh_rule = report
            .findings
            .iter()
            .find(|f| f.rule_id == "xccdf_org.ssgproject.content_rule_sshd_disable_root_login")
            .expect("sshd rule");
        assert_eq!(ssh_rule.result, "fail");
        assert_eq!(ssh_rule.severity, "high");
        assert_eq!(ssh_rule.title, "Disable SSH Root Login");
        assert!(ssh_rule.remediation_available);
        assert_eq!(
            ssh_rule.fixer_id.as_deref(),
            Some("xccdf_org.ssgproject.content_rule_sshd_disable_root_login")
        );
    }

    #[test]
    fn rejects_malformed_xml() {
        let err = parse_openscap_arf(b"<not-closed").unwrap_err();
        assert!(matches!(err, BackendError::BadRequest(_)));
    }

    #[test]
    fn rejects_non_finite_score() {
        let xml = br#"
<TestResult id="t1">
  <rule-result idref="rule-1" severity="high"><result>pass</result></rule-result>
  <score maximum="100">NaN</score>
</TestResult>"#;
        let err = parse_openscap_arf(xml).unwrap_err();
        assert!(matches!(err, BackendError::BadRequest(_)));

        let inf_xml = br#"
<TestResult id="t1">
  <rule-result idref="rule-1" severity="high"><result>pass</result></rule-result>
  <score maximum="100">inf</score>
</TestResult>"#;
        let err_inf = parse_openscap_arf(inf_xml).unwrap_err();
        assert!(matches!(err_inf, BackendError::BadRequest(_)));
    }
}
