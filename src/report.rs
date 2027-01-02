//! Joins the guide rules with the result of the checks.

use anyhow::Result;
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt::Write;

use crate::catalog::{Catalog, Decision, Source};
use crate::checks::{CHECKS, Outcome, REQUIRES_ROOT, Status};
use crate::host::Host;
use crate::term::{self, clean};

pub const NOTICE: &str =
    "This is not a certification, and does not claim STIG or ANSSI compliance.";
const LATER: &str = "Planned: this version does not check this rule yet.";

/// Rules of which the checks only cover a part, and the part that is left out.
/// They can fail, but they never count as met.
#[rustfmt::skip]
const PARTIAL: &[(&str, &str)] = &[
    ("R9", "Left out: the limits on process IDs and perf samples, and stopping the server on any kernel error."),
    ("R12", "Left out: forwarding and strict source checks, which containers and WireGuard depend on, and other ARP and TCP options."),
    ("R14", "Left out: hiding the processes of other accounts in /proc."),
    ("R39", "Left out: noexec and requiretty, which break automation, and umask, ignore_dot, and env_reset."),
    ("R73", "Left out: rules that produce a lot of records, as every file that is opened, deleted, or changes owner."),
    ("R76", "Programs, libraries, settings, and the kernel are checked. Left out: the boot files that each update writes again, and your data."),
    ("R79", "Only SSH is checked. Other services depend on what you run."),
    ("UBTU-24-100120", "The check has its own daily timer, instead of the script of the aide-common package."),
    ("UBTU-24-100130", "Changes appear in monknuxctl doctor. Nobody receives a message."),
    ("UBTU-24-500010", "Uses of sudo are recorded by auditd and the journal. There is no /var/log/sudo.log."),
    ("UBTU-24-901300", "The adm group can read them, as it reads the other logs in Debian."),
    ("UBTU-24-901350", "They belong to the adm group, as other logs in Debian."),
];

fn left_out(id: &str) -> Option<&'static str> {
    PARTIAL
        .iter()
        .find(|(rule, _)| *rule == id)
        .map(|(_, text)| *text)
}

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
            RuleResult::Review => "depends on how you use the server, or is only partly checked",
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
        let partial = left_out(&rule.id);
        let result = rule_result(rule.decision, &statuses, partial.is_some());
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
                Decision::Reinforced if !statuses.is_empty() => {
                    partial.unwrap_or_default().to_string()
                }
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
fn rule_result(decision: Decision, checks: &[Status], partial: bool) -> RuleResult {
    match decision {
        Decision::Report => RuleResult::Review,
        Decision::Alternative => RuleResult::Alternative,
        Decision::NotApplicable => RuleResult::NotApplicable,
        Decision::NotAdopted => RuleResult::NotAdopted,
        Decision::Maximum => RuleResult::NotChecked,
        Decision::Basic | Decision::Reinforced => {
            if checks.contains(&Status::Fail) {
                RuleResult::Fail
            } else if checks.is_empty() || checks.contains(&Status::NotChecked) {
                RuleResult::NotChecked
            } else if checks.iter().all(|s| *s == Status::NotApplicable) {
                RuleResult::NotApplicable
            } else if partial {
                RuleResult::Review
            } else {
                RuleResult::Pass
            }
        }
    }
}

const MAX_ITEMS: usize = 5;

/// Prefix of the check IDs and the heading of each group, in the order shown.
const GROUPS: &[(&str, &str)] = &[
    ("MNX-KRN-", "Kernel"),
    ("MNX-MAC-", "AppArmor"),
    ("MNX-PKG-", "Packages and updates"),
    ("MNX-SSH-", "SSH"),
    ("MNX-ACC-", "Accounts and passwords"),
    ("MNX-SUD-", "sudo"),
    ("MNX-FIL-", "Files"),
    ("MNX-LOG-", "Logs"),
    ("MNX-AUD-", "Auditing"),
    ("MNX-INT-", "File integrity"),
    ("MNX-SYS-", "Clock, mail, disk, and network"),
];

/// Order inside each group, with the label, its color, and the wording of the summary.
const STATUSES: [(Status, &str, &str, &str); 5] = [
    (Status::Fail, "FAIL", term::RED, "failed"),
    (Status::NotChecked, "NOT RUN", term::YELLOW, "not run"),
    (Status::Info, "REVIEW", term::YELLOW, "to review"),
    (Status::Pass, "PASS", term::GREEN, "passed"),
    (Status::NotApplicable, "N/A", term::DIM, "not applicable"),
];

pub fn to_text(report: &Report, all: bool, color: bool) -> Result<String> {
    let paint = |code: &str, text: &str| term::paint(color, code, text);
    let mut out = String::new();
    let guides: Vec<String> = report
        .guides
        .iter()
        .map(|g| format!("{} {}", g.name, g.version))
        .collect();
    let title = format!("Hardening report for {}", clean(&report.hostname));
    writeln!(out, "{}", paint(term::BOLD, &title))?;
    writeln!(out, "Based on {}", guides.join(" and "))?;

    let counts: Vec<String> = STATUSES
        .iter()
        .filter_map(|(status, _, code, wording)| {
            let count = report.checks.iter().filter(|c| c.status == *status).count();
            (count > 0).then(|| paint(code, &format!("{count} {wording}")))
        })
        .collect();
    writeln!(
        out,
        "\nChecks ({}): {}",
        report.checks.len(),
        counts.join(", ")
    )?;
    let need_root = report.checks.iter().filter(|c| needs_root(c)).count();
    if need_root > 0 {
        let checks = if need_root == 1 {
            "check needs"
        } else {
            "checks need"
        };
        writeln!(out, "{need_root} {checks} root: run again with sudo.")?;
    }

    let reinforced = report.checks.iter().filter(|c| {
        c.status == Status::Fail
            && belongs_to(report, c, Decision::Reinforced)
            && !belongs_to(report, c, Decision::Basic)
    });
    let count = reinforced.count();
    if count > 0 {
        let checks = if count == 1 {
            "failed check belongs"
        } else {
            "failed checks belong"
        };
        writeln!(
            out,
            "{count} {checks} to the reinforced level. To see what it would change:\n  {} plan reinforced",
            crate::PROGRAM
        )?;
    }

    for (prefix, heading) in GROUPS {
        let shown: Vec<&CheckEntry> = report
            .checks
            .iter()
            .filter(|c| c.id.starts_with(prefix) && (all || !needs_root(c)))
            .collect();
        if shown.is_empty() {
            continue;
        }
        writeln!(out, "\n{}", paint(term::BOLD, heading))?;
        for (status, label, code, _) in STATUSES {
            for check in shown.iter().filter(|c| c.status == status) {
                let label = paint(code, &format!("{label:<7}"));
                writeln!(out, "  {label}  {}  {}", check.id, check.title)?;
                // Passing checks take one line unless every detail was asked for
                if status != Status::Pass || all {
                    write_details(&mut out, check, all, color)?;
                }
            }
        }
    }

    if all {
        let heading = format!("All rules ({})", report.rules.len());
        writeln!(out, "\n{}", paint(term::BOLD, &heading))?;
        for rule in &report.rules {
            writeln!(
                out,
                "  {:<14}  {:<17}  {}",
                rule.id,
                rule.result.label(),
                rule.title
            )?;
            if !rule.note.is_empty() {
                writeln!(out, "      {}", paint(term::DIM, &rule.note))?;
            }
        }
    }

    let heading = format!("Rules by result ({})", report.rules.len());
    writeln!(out, "\n{}", paint(term::BOLD, &heading))?;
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
    Ok(out)
}

fn write_details(out: &mut String, check: &CheckEntry, all: bool, color: bool) -> Result<()> {
    const INDENT: &str = "           ";
    let found = clean(&check.found);
    if check.expected == "reported only" {
        writeln!(out, "{INDENT}{found}")?;
    } else {
        let label = if check.status == Status::Info {
            "guide"
        } else {
            "expected"
        };
        writeln!(out, "{INDENT}{found} ({label}: {})", check.expected)?;
    }
    let shown = if all { check.items.len() } else { MAX_ITEMS };
    for item in check.items.iter().take(shown) {
        writeln!(out, "{INDENT}- {}", clean(item))?;
    }
    if check.items.len() > shown {
        let more = check.items.len() - shown;
        writeln!(out, "{INDENT}... and {more} more (use --all)")?;
    }
    if all || check.status == Status::Fail {
        let rules = format!("Rules: {}", check.rules.join(", "));
        writeln!(out, "{INDENT}{}", term::paint(color, term::DIM, &rules))?;
    }
    Ok(())
}

fn belongs_to(report: &Report, check: &CheckEntry, decision: Decision) -> bool {
    let mut rules = report.rules.iter();
    rules.any(|r| r.decision == decision && r.checks.contains(&check.id))
}

fn needs_root(check: &CheckEntry) -> bool {
    check.status == Status::NotChecked && check.found == REQUIRES_ROOT
}

#[cfg(test)]
mod tests;
