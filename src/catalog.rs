//! The ANSSI and STIG rules, and what Monknux OS decided to do with each one.

use anyhow::{Context, Result};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const RULES_JSON: &str = include_str!("../data/rules.json");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    Anssi,
    Stig,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Decision {
    Basic,
    Reinforced,
    Maximum,
    Report,
    Alternative,
    NotApplicable,
    NotAdopted,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Rule {
    pub id: String,
    pub source: Source,
    pub level: String,
    pub title: String,
    pub decision: Decision,
    pub reason: String,
}

#[derive(Debug, Deserialize)]
pub struct Reason {
    pub en: String,
}

#[derive(Debug, Deserialize)]
pub struct Guide {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Deserialize)]
pub struct Catalog {
    pub sources: BTreeMap<String, Guide>,
    pub reasons: BTreeMap<String, Reason>,
    pub rules: Vec<Rule>,
}

pub fn load() -> Result<Catalog> {
    serde_json::from_str(RULES_JSON).context("the embedded rule list is invalid")
}
