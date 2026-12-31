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
    let basic = |checks: &[Status]| rule_result(Decision::Basic, checks, false);
    assert_eq!(basic(&[Pass, Fail, NotChecked]), RuleResult::Fail);
    assert_eq!(basic(&[Pass, NotChecked]), RuleResult::NotChecked);
    assert_eq!(basic(&[]), RuleResult::NotChecked);
    assert_eq!(basic(&[Pass, NotApplicable]), RuleResult::Pass);
    assert_eq!(basic(&[NotApplicable]), RuleResult::NotApplicable);
    let partial = |checks: &[Status]| rule_result(Decision::Reinforced, checks, true);
    assert_eq!(partial(&[Pass]), RuleResult::Review);
    assert_eq!(partial(&[Pass, Fail]), RuleResult::Fail);
    assert_eq!(partial(&[Pass, NotChecked]), RuleResult::NotChecked);
    let reinforced = |checks: &[Status]| rule_result(Decision::Reinforced, checks, false);
    assert_eq!(reinforced(&[Pass]), RuleResult::Pass);
    assert_eq!(reinforced(&[]), RuleResult::NotChecked);
    assert_eq!(
        rule_result(Decision::Maximum, &[Pass], false),
        RuleResult::NotChecked
    );
    assert_eq!(
        rule_result(Decision::Report, &[Info], false),
        RuleResult::Review
    );
}

#[test]
fn rules_that_are_partly_checked_say_so() {
    let report = sample(None);
    for (id, text) in PARTIAL {
        let rule = report.rules.iter().find(|r| r.id == *id).unwrap();
        assert_eq!(rule.decision, Decision::Reinforced, "{id}");
        assert!(!rule.checks.is_empty(), "{id}");
        assert_eq!(rule.note, *text);
    }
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

#[test]
fn every_check_belongs_to_one_group() {
    for check in CHECKS {
        let groups = GROUPS.iter().filter(|(p, _)| check.id.starts_with(p));
        assert_eq!(groups.count(), 1, "{}", check.id);
    }
}

#[test]
fn checks_that_need_root_take_one_line() {
    let report = sample(None);
    let count = CHECKS.iter().filter(|c| c.needs_root).count();
    let short = to_text(&report, false, false).unwrap();
    assert!(short.contains(&format!(
        "\n{count} checks need root: run again with sudo.\n"
    )));
    assert!(!short.contains(REQUIRES_ROOT));
    assert!(!short.contains("MNX-SSH-002"));
    // With --all they are still listed one by one
    let long = to_text(&report, true, false).unwrap();
    assert_eq!(long.matches(REQUIRES_ROOT).count(), count);
    assert!(CHECKS.iter().all(|c| long.contains(c.id)));
}

#[test]
fn failures_show_what_was_found_and_expected() {
    let mut report = sample(None);
    let check = &mut report.checks[1];
    assert_eq!(check.id, "MNX-KRN-002");
    check.status = Status::Fail;
    check.found = "kernel.dmesg_restrict = 0".to_string();
    let text = to_text(&report, false, false).unwrap();
    assert!(text.contains(
        "  FAIL     MNX-KRN-002  Kernel log is restricted\n           \
         kernel.dmesg_restrict = 0 (expected: kernel.dmesg_restrict = 1)\n           \
         Rules: R9, UBTU-24-600140\n"
    ));
}

#[test]
fn failures_of_the_reinforced_level_point_to_the_plan() {
    let mut report = sample(None);
    assert!(
        !to_text(&report, false, false)
            .unwrap()
            .contains("plan reinforced")
    );
    // The first one also belongs to a basic rule, so it is not only about the level
    for id in ["MNX-KRN-002", "MNX-KRN-008"] {
        let check = report.checks.iter_mut().find(|c| c.id == id);
        check.unwrap().status = Status::Fail;
    }
    let text = to_text(&report, false, false).unwrap();
    assert!(text.contains("\n1 failed check belongs to the reinforced level."));
}

#[test]
fn colors_only_add_escape_codes() {
    let report = sample(None);
    let plain = to_text(&report, true, false).unwrap();
    let mut colored = to_text(&report, true, true).unwrap();
    assert!(!plain.contains('\u{1b}'));
    assert!(colored.contains('\u{1b}'));
    for code in [
        term::RED,
        term::GREEN,
        term::YELLOW,
        term::BOLD,
        term::DIM,
        "0",
    ] {
        colored = colored.replace(&format!("\u{1b}[{code}m"), "");
    }
    assert_eq!(colored, plain);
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
