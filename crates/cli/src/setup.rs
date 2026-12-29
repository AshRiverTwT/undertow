//! Loading settings, rules and indicators.

use clap::Args;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use undertow_engine::Config;
use undertow_engine::detect::Intel;
use undertow_engine::rules::{Rejected, RuleSet};

#[derive(Args, Clone, Debug)]
pub struct EngineArgs {
    /// Settings file (TOML)
    #[arg(short, long, value_name = "FILE")]
    pub config: Option<PathBuf>,
    /// Rule file, or a folder of .rules files. Can be given several times
    #[arg(short, long, value_name = "PATH")]
    pub rules: Vec<PathBuf>,
    /// Threat indicators (CSV with the columns kind and value)
    #[arg(long, value_name = "FILE")]
    pub intel: Option<PathBuf>,
    /// Worker threads. The default is one less than the number of processors
    #[arg(long, value_name = "N")]
    pub threads: Option<usize>,
}

pub fn read(p: &Path) -> Result<String, String> {
    // Community rule files are not always clean UTF-8.
    std::fs::read(p)
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .map_err(|e| format!("cannot read {}: {e}", p.display()))
}

fn rule_files(paths: &[PathBuf]) -> Result<Vec<(String, String)>, String> {
    let mut files = Vec::new();
    for p in paths {
        if p.is_dir() {
            let dir = std::fs::read_dir(p).map_err(|e| format!("cannot read {}: {e}", p.display()))?;
            files.extend(
                dir.filter_map(|e| Some(e.ok()?.path()))
                    .filter(|p| p.extension().is_some_and(|x| x == "rules")),
            );
        } else {
            files.push(p.clone());
        }
    }
    files.sort();
    files.iter().map(|p| Ok((p.display().to_string(), read(p)?))).collect()
}

impl EngineArgs {
    pub fn load(&self) -> Result<(Config, RuleSet, Vec<Rejected>), String> {
        let mut cfg = match &self.config {
            Some(p) => Config::from_toml(&read(p)?).map_err(|e| format!("{}: {e}", p.display()))?,
            None => Config::default(),
        };
        if let Some(p) = &self.intel {
            cfg.indicators = Intel::parse(&read(p)?).map_err(|e| format!("{}: {e}", p.display()))?;
        }
        let (rules, bad) = RuleSet::load(&rule_files(&self.rules)?, &cfg.rule_vars());
        Ok((cfg, rules, bad))
    }
    pub fn workers(&self) -> usize {
        self.threads.unwrap_or_else(|| {
            std::thread::available_parallelism().map_or(1, |n| n.get().saturating_sub(1).max(1))
        })
    }
}

#[derive(Args)]
pub struct RulesArgs {
    #[arg(required = true)]
    paths: Vec<PathBuf>,
    #[arg(short, long, value_name = "FILE")]
    config: Option<PathBuf>,
    /// List every refused rule, not only the reasons
    #[arg(long)]
    all: bool,
}

pub fn check_rules(a: &RulesArgs) -> Result<(), String> {
    let e = EngineArgs { config: a.config.clone(), rules: a.paths.clone(), intel: None, threads: None };
    let (_, rules, bad) = e.load()?;
    println!("{} rules loaded, {} refused", rules.rules.len(), bad.len());
    if a.all {
        for b in &bad {
            let sid = b.sid.map_or("no sid".into(), |s| format!("sid {s}"));
            println!("{}:{}: {sid}: {}", b.file, b.line, b.reason);
        }
        return Ok(());
    }
    let mut why: BTreeMap<&str, usize> = BTreeMap::new();
    bad.iter().for_each(|b| *why.entry(&b.reason).or_default() += 1);
    let mut why: Vec<_> = why.into_iter().collect();
    why.sort_by_key(|w| std::cmp::Reverse(w.1));
    for (r, n) in why.iter().take(20) {
        println!("{n:6}  {r}");
    }
    Ok(())
}
