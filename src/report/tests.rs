use super::*;
use crate::catalog;
use serde_json::Value;

fn sample(source: Option<Source>) -> Report {
    // An empty folder: most checks cannot run, which is enough to test the report itself
    let dir = std::env::temp_dir().join(format!("monknux-harden-empty-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    build(&catalog::load().unwrap(), &Host::new(dir, false), source)
}

#[test]
fn results_never_claim_more_than_the_checks() {
    use Status::*;
    let basic = |checks: &[Status]| rule_result(Decision::Basic, checks);
    assert_eq!(basic(&[Pass, Fail, NotChecked]), RuleResult::Fail);
    assert_eq!(basic(&[Pass, NotChecked]), RuleResult::NotChecked);
    assert_eq!(basic(&[]), RuleResult::NotChecked);
    assert_eq!(basic(&[Pass, NotApplicable]), RuleResult::Pass);
    assert_eq!(basic(&[NotApplicable]), RuleResult::NotApplicable);
    assert_eq!(
        rule_result(Decision::Reinforced, &[Pass]),
        RuleResult::NotChecked
    );
    assert_eq!(rule_result(Decision::Report, &[Info]), RuleResult::Review);
}

#[test]
fn every_rule_is_listed_once() {
    let report = sample(None);
    let s = &report.summary;
    assert_eq!(report.rules.len(), 275);
    let total = s.fail
        + s.pass
        + s.review
        + s.not_checked
        + s.alternative
        + s.not_applicable
        + s.not_adopted;
    assert_eq!(total, 275);
}

#[test]
fn one_guide_only() {
    let report = sample(Some(Source::Anssi));
    assert_eq!(report.rules.len(), 80);
    assert_eq!(report.guides.len(), 1);
    assert!(
        report
            .checks
            .iter()
            .all(|c| c.rules.iter().any(|r| r.starts_with('R')))
    );
}

#[test]
fn report_only_rules_do_not_fail() {
    // Nothing separates /tmp between accounts in an empty folder
    let report = sample(None);
    let check = report
        .checks
        .iter()
        .find(|c| c.id == "MNX-ACC-005")
        .unwrap();
    assert_eq!(check.status, Status::Info);
    assert_eq!(check.found, "all accounts share /tmp and /var/tmp");
    let rule = report.rules.iter().find(|r| r.id == "R55").unwrap();
    assert_eq!(rule.result, RuleResult::Review);
}

#[test]
fn control_characters_do_not_reach_the_terminal() {
    assert_eq!(clean("a\u{1b}[31m\nb"), "a?[31m?b");
}

/// Supports only the keywords that our schema uses, and rejects any other.
fn validate(schema: &Value, value: &Value, at: &str) {
    for (keyword, rule) in schema.as_object().unwrap() {
        match keyword.as_str() {
            "$schema" | "$id" | "title" | "description" => {}
            "type" => {
                let ok = match rule.as_str().unwrap() {
                    "object" => value.is_object(),
                    "array" => value.is_array(),
                    "string" => value.is_string(),
                    "boolean" => value.is_boolean(),
                    "integer" => value.is_u64() || value.is_i64(),
                    other => panic!("unsupported type {other}"),
                };
                assert!(ok, "{at}: expected {rule}");
            }
            "const" => assert_eq!(rule, value, "{at}"),
            "enum" => assert!(rule.as_array().unwrap().contains(value), "{at}: {value}"),
            "minimum" => assert!(value.as_i64() >= rule.as_i64(), "{at}"),
            "required" => {
                for key in rule.as_array().unwrap() {
                    assert!(value.get(key.as_str().unwrap()).is_some(), "{at}: no {key}");
                }
            }
            "additionalProperties" => {
                assert_eq!(rule, &Value::Bool(false));
                for key in value.as_object().unwrap().keys() {
                    assert!(schema["properties"].get(key).is_some(), "{at}: extra {key}");
                }
            }
            "properties" => {
                for (key, inner) in rule.as_object().unwrap() {
                    if let Some(found) = value.get(key) {
                        validate(inner, found, &format!("{at}.{key}"));
                    }
                }
            }
            "items" => {
                for (n, found) in value.as_array().unwrap().iter().enumerate() {
                    validate(rule, found, &format!("{at}[{n}]"));
                }
            }
            other => panic!("unsupported keyword {other}"),
        }
    }
}

#[test]
fn json_follows_the_schema() {
    let schema: Value = serde_json::from_str(include_str!(
        "../../schemas/v1/monknux-harden-report.schema.json"
    ))
    .unwrap();
    validate(
        &schema,
        &serde_json::to_value(sample(None)).unwrap(),
        "report",
    );
}
