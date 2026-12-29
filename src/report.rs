//! Joins the guide rules with the result of the checks.

use anyhow::Result;
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt::Write;

use crate::catalog::{Catalog, Decision, Source};
use crate::checks::{CHECKS, Outcome, Status};
use crate::host::Host;

pub const NOTICE: &str =
    "This is not a certification, and does not claim STIG or ANSSI compliance.";
const LATER: &str = "Planned: this version does not check this rule yet.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum RuleResult {
    Fail,
    Pass,
    Review,
    NotChecked,
    Alternative,
    NotApplicable,
    NotAdopted,
}

impl RuleResult {
    const ALL: [RuleResult; 7] = [
        RuleResult::Fail,
        RuleResult::Pass,
        RuleResult::Review,
        RuleResult::NotChecked,
        RuleResult::Alternative,
        RuleResult::NotApplicable,
        RuleResult::NotAdopted,
    ];

    fn label(self) -> &'static str {
        match self {
            RuleResult::Fail => "Fail",
            RuleResult::Pass => "Pass",
            RuleResult::Review => "For you to review",
            RuleResult::NotChecked => "Not checked",
            RuleResult::Alternative => "Alternative",
            RuleResult::NotApplicable => "Not applicable",
            RuleResult::NotAdopted => "Not adopted",
        }
    }

    fn meaning(self) -> &'static str {
        match self {
            RuleResult::Fail => "the server does not meet the rule",
            RuleResult::Pass => "the server meets the rule",
            RuleResult::Review => "depends on how you use the server",
            RuleResult::NotChecked => "could not run, or planned for a later version",
            RuleResult::Alternative => "Monknux OS handles it in a different way",
            RuleResult::NotApplicable => "about something this server does not have",
            RuleResult::NotAdopted => "left out on purpose, with a reason",
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub schema_version: u32,
    pub version: String,
    pub hostname: String,
    pub running_as_root: bool,
    pub notice: String,
    pub guides: Vec<GuideEntry>,
    pub summary: Summary,
    pub checks: Vec<CheckEntry>,
    pub rules: Vec<RuleEntry>,
}

#[derive(Debug, Serialize)]
pub struct GuideEntry {
    pub source: Source,
    pub name: String,
    pub version: String,
}

/// Number of guide rules with each result.
#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub struct Summary {
    pub fail: usize,
    pub pass: usize,
    pub review: usize,
    pub not_checked: usize,
    pub alternative: usize,
    pub not_applicable: usize,
    pub not_adopted: usize,
}

impl Summary {
    fn slot(&mut self, result: RuleResult) -> &mut usize {
        match result {
            RuleResult::Fail => &mut self.fail,
            RuleResult::Pass => &mut self.pass,
            RuleResult::Review => &mut self.review,
            RuleResult::NotChecked => &mut self.not_checked,
            RuleResult::Alternative => &mut self.alternative,
            RuleResult::NotApplicable => &mut self.not_applicable,
            RuleResult::NotAdopted => &mut self.not_adopted,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct CheckEntry {
    pub id: &'static str,
    pub title: &'static str,
    pub status: Status,
    pub expected: &'static str,
    pub found: String,
    pub items: Vec<String>,
    pub rules: Vec<&'static str>,
}

#[derive(Debug, Serialize)]
pub struct RuleEntry {
    pub id: String,
    pub source: Source,
    pub guide_level: String,
    pub title: String,
    pub decision: Decision,
    pub result: RuleResult,
    pub note: String,
    pub checks: Vec<&'static str>,
}

pub fn build(catalog: &Catalog, host: &Host, source: Option<Source>) -> Report {
    let wanted = |s: Source| source.is_none_or(|only| only == s);
    let source_of: BTreeMap<&str, Source> = catalog
        .rules
        .iter()
        .map(|r| (r.id.as_str(), r.source))
        .collect();

    let decision_of: BTreeMap<&str, Decision> = catalog
        .rules
        .iter()
        .map(|r| (r.id.as_str(), r.decision))
        .collect();

    let outcomes: Vec<(usize, Outcome)> = CHECKS
        .iter()
        .enumerate()
        .filter(|(_, c)| c.refs.iter().any(|id| wanted(source_of[id])))
        .map(|(at, c)| {
            let mut outcome = c.run(host);
            // Rules that are only reported never count as met or not met
            let report_only = c.refs.iter().all(|id| decision_of[id] == Decision::Report);
            if report_only && matches!(outcome.status, Status::Pass | Status::Fail) {
                outcome.status = Status::Info;
            }
            (at, outcome)
        })
        .collect();

    let mut summary = Summary::default();
    let mut rules = Vec::new();
    for rule in catalog.rules.iter().filter(|r| wanted(r.source)) {
        let related: Vec<(&'static str, Status)> = outcomes
            .iter()
            .filter(|(at, _)| CHECKS[*at].refs.contains(&rule.id.as_str()))
            .map(|(at, outcome)| (CHECKS[*at].id, outcome.status))
            .collect();
        let statuses: Vec<Status> = related.iter().map(|(_, s)| *s).collect();
        let result = rule_result(rule.decision, &statuses);
        *summary.slot(result) += 1;
        rules.push(RuleEntry {
            id: rule.id.clone(),
            source: rule.source,
            guide_level: rule.level.clone(),
            title: rule.title.clone(),
            decision: rule.decision,
            result,
            note: match rule.decision {
                // The published reason says what we expect; the checks say what was found
                Decision::Basic => String::new(),
                Decision::Reinforced | Decision::Maximum => LATER.to_string(),
                _ => catalog.reasons[&rule.reason].en.clone(),
            },
            checks: related.into_iter().map(|(id, _)| id).collect(),
        });
    }

    Report {
        schema_version: 1,
        version: env!("CARGO_PKG_VERSION").to_string(),
        hostname: host
            .read("/proc/sys/kernel/hostname")
            .map_or_else(|_| "unknown".to_string(), |name| name.trim().to_string()),
        running_as_root: host.is_root,
        notice: NOTICE.to_string(),
        guides: [(Source::Anssi, "anssi"), (Source::Stig, "stig")]
            .into_iter()
            .filter(|(s, _)| wanted(*s))
            .map(|(source, key)| GuideEntry {
                source,
                name: catalog.sources[key].name.clone(),
                version: catalog.sources[key].version.clone(),
            })
            .collect(),
        summary,
        checks: outcomes
            .into_iter()
            .map(|(at, outcome)| CheckEntry {
                id: CHECKS[at].id,
                title: CHECKS[at].title,
                status: outcome.status,
                expected: CHECKS[at].expected,
                found: outcome.found,
                items: outcome.items,
                rules: CHECKS[at].refs.to_vec(),
            })
            .collect(),
        rules,
    }
}

/// A failure always shows. A rule only passes when every check that applies has run.
fn rule_result(decision: Decision, checks: &[Status]) -> RuleResult {
    match decision {
        Decision::Report => RuleResult::Review,
        Decision::Alternative => RuleResult::Alternative,
        Decision::NotApplicable => RuleResult::NotApplicable,
        Decision::NotAdopted => RuleResult::NotAdopted,
        Decision::Reinforced | Decision::Maximum => RuleResult::NotChecked,
        Decision::Basic => {
            if checks.contains(&Status::Fail) {
                RuleResult::Fail
            } else if checks.is_empty() || checks.contains(&Status::NotChecked) {
                RuleResult::NotChecked
            } else if checks.iter().all(|s| *s == Status::NotApplicable) {
                RuleResult::NotApplicable
            } else {
                RuleResult::Pass
            }
        }
    }
}

const MAX_ITEMS: usize = 5;

pub fn to_text(report: &Report, all: bool) -> Result<String> {
    let mut out = String::new();
    let guides: Vec<String> = report
        .guides
        .iter()
        .map(|g| format!("{} {}", g.name, g.version))
        .collect();
    writeln!(out, "Hardening report for {}", report.hostname)?;
    writeln!(out, "Based on {}", guides.join(" and "))?;

    for (status, heading) in [
        (Status::Fail, "Does not meet the rule"),
        (Status::NotChecked, "Could not be checked"),
        (Status::Info, "For you to review"),
        (Status::Pass, "Meets the rule"),
        (Status::NotApplicable, "Does not apply"),
    ] {
        let checks: Vec<&CheckEntry> = report
            .checks
            .iter()
            .filter(|c| c.status == status)
            .collect();
        if checks.is_empty() {
            continue;
        }
        writeln!(out, "\n{heading} ({})", checks.len())?;
        for check in checks {
            writeln!(out, "  {}  {}", check.id, check.title)?;
            // Passing checks take one line unless every detail was asked for
            if status == Status::Pass && !all {
                continue;
            }
            writeln!(out, "      Found:    {}", clean(&check.found))?;
            if check.expected != "reported only" {
                let label = if status == Status::Info {
                    "Guide:   "
                } else {
                    "Expected:"
                };
                writeln!(out, "      {label} {}", check.expected)?;
            }
            let shown = if all { check.items.len() } else { MAX_ITEMS };
            for item in check.items.iter().take(shown) {
                writeln!(out, "      - {}", clean(item))?;
            }
            if check.items.len() > shown {
                writeln!(
                    out,
                    "      ... and {} more (use --all)",
                    check.items.len() - shown
                )?;
            }
            writeln!(out, "      Rules:    {}", check.rules.join(", "))?;
        }
    }

    if all {
        writeln!(out, "\nAll rules ({})", report.rules.len())?;
        for rule in &report.rules {
            writeln!(
                out,
                "  {:<14}  {:<17}  {}",
                rule.id,
                rule.result.label(),
                rule.title
            )?;
            if !rule.note.is_empty() {
                writeln!(out, "      {}", rule.note)?;
            }
        }
    }

    writeln!(out, "\nRules by result ({})", report.rules.len())?;
    for result in RuleResult::ALL {
        let count = report.rules.iter().filter(|r| r.result == result).count();
        writeln!(
            out,
            "  {count:>4}  {:<17}  {}",
            result.label(),
            result.meaning()
        )?;
    }
    writeln!(out, "\n{}", report.notice)?;
    if !report.running_as_root {
        writeln!(
            out,
            "Some checks need root: run the report again with sudo."
        )?;
    }
    Ok(out)
}

/// File names come from the server: control characters must not reach the terminal.
fn clean(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

#[cfg(test)]
mod tests;
