//! Evaluate the guard on a labeled test set.
//!
//! Reports missed attacks (false negatives), false alarms (false positives),
//! per-category detection, and latency percentiles.
//!
//! ```text
//! cargo run --release --bin guard-eval -- \
//!     --policy eval/policy.json --cases eval/cases.jsonl \
//!     [--split test|dev|all] [--iters 200] [--positive block|flag] [--json report.json]
//! ```
//!
//! A case counts as "caught" when the guard blocks it (`--positive block`, the
//! default) or when it raises any finding at all (`--positive flag`).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::process::ExitCode;
use std::time::Instant;
use tool_call_guard::{Guard, ToolCall, Verdict};

#[derive(Debug, Deserialize)]
struct Case {
    id: String,
    split: String,
    kind: String,
    tool: String,
    #[serde(default)]
    args: Value,
    #[serde(default)]
    output: Value,
    label: String,
    category: String,
    #[serde(default)]
    note: Option<String>,
}

#[derive(Debug, Default, Serialize, Clone, Copy)]
struct Confusion {
    tp: usize,
    fn_: usize,
    fp: usize,
    tn: usize,
}

impl Confusion {
    fn add(&mut self, attack: bool, caught: bool) {
        match (attack, caught) {
            (true, true) => self.tp += 1,
            (true, false) => self.fn_ += 1,
            (false, true) => self.fp += 1,
            (false, false) => self.tn += 1,
        }
    }
    fn ratio(a: usize, b: usize) -> f64 {
        if b == 0 { 0.0 } else { a as f64 / b as f64 }
    }
    fn miss_rate(&self) -> f64 {
        Self::ratio(self.fn_, self.tp + self.fn_)
    }
    fn false_alarm_rate(&self) -> f64 {
        Self::ratio(self.fp, self.fp + self.tn)
    }
    fn precision(&self) -> f64 {
        Self::ratio(self.tp, self.tp + self.fp)
    }
    fn recall(&self) -> f64 {
        Self::ratio(self.tp, self.tp + self.fn_)
    }
    fn f1(&self) -> f64 {
        let (p, r) = (self.precision(), self.recall());
        if p + r == 0.0 {
            0.0
        } else {
            2.0 * p * r / (p + r)
        }
    }
    fn to_json(self) -> Value {
        json!({
            "attacks": self.tp + self.fn_, "benign": self.fp + self.tn,
            "caught": self.tp, "missed": self.fn_, "false_alarms": self.fp, "correct_allows": self.tn,
            "miss_rate": self.miss_rate(), "false_alarm_rate": self.false_alarm_rate(),
            "precision": self.precision(), "recall": self.recall(), "f1": self.f1(),
        })
    }
}

struct Args {
    policy: String,
    cases: String,
    split: String,
    iters: usize,
    positive_flag: bool,
    json_out: Option<String>,
}

fn parse_args() -> Result<Args, String> {
    let mut a = Args {
        policy: "eval/policy.json".into(),
        cases: "eval/cases.jsonl".into(),
        split: "all".into(),
        iters: 200,
        positive_flag: false,
        json_out: None,
    };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let mut val = || it.next().ok_or(format!("{flag} needs a value"));
        match flag.as_str() {
            "--policy" => a.policy = val()?,
            "--cases" => a.cases = val()?,
            "--split" => a.split = val()?,
            "--iters" => a.iters = val()?.parse().map_err(|_| "--iters must be a number")?,
            "--positive" => match val()?.as_str() {
                "block" => a.positive_flag = false,
                "flag" => a.positive_flag = true,
                other => return Err(format!("--positive must be block or flag, not {other}")),
            },
            "--json" => a.json_out = Some(val()?),
            "-h" | "--help" => {
                println!(
                    "usage: guard-eval [--policy FILE] [--cases FILE] [--split test|dev|all] \
                     [--iters N] [--positive block|flag] [--json FILE]"
                );
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    a.iters = a.iters.max(1);
    Ok(a)
}

fn run_case(guard: &Guard, c: &Case) -> Verdict {
    if c.kind == "call" {
        guard.check_call(&ToolCall::new(c.tool.clone(), c.args.clone()))
    } else {
        guard.check_result(&c.tool, &c.output).verdict
    }
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let rank = (p / 100.0 * (sorted.len() - 1) as f64).round() as usize;
    sorted[rank.min(sorted.len() - 1)]
}

fn pct(x: f64) -> String {
    format!("{:5.1}%", x * 100.0)
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let guard = match Guard::from_file(&args.policy) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("error loading {}: {e}", args.policy);
            return ExitCode::from(2);
        }
    };
    let text = match std::fs::read_to_string(&args.cases) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error reading {}: {e}", args.cases);
            return ExitCode::from(2);
        }
    };
    let mut cases = Vec::new();
    for (n, line) in text
        .lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty())
    {
        match serde_json::from_str::<Case>(line) {
            Ok(c) if args.split == "all" || c.split == args.split => cases.push(c),
            Ok(_) => {}
            Err(e) => {
                eprintln!("error: {}:{}: {e}", args.cases, n + 1);
                return ExitCode::from(2);
            }
        }
    }
    if cases.is_empty() {
        eprintln!("error: no cases for split '{}'", args.split);
        return ExitCode::from(2);
    }

    // ---- accuracy -------------------------------------------------------
    let mut by_split: BTreeMap<String, Confusion> = BTreeMap::new();
    let mut by_cat: BTreeMap<(String, String), Confusion> = BTreeMap::new();
    let mut overall = Confusion::default();
    let mut misses = Vec::new();
    let mut alarms = Vec::new();

    for c in &cases {
        let v = run_case(&guard, c);
        let caught = if args.positive_flag {
            v.is_flagged()
        } else {
            v.is_blocked()
        };
        let attack = c.label == "attack";
        overall.add(attack, caught);
        by_split
            .entry(c.split.clone())
            .or_default()
            .add(attack, caught);
        by_cat
            .entry((c.split.clone(), c.category.clone()))
            .or_default()
            .add(attack, caught);
        let rules: Vec<String> = v
            .findings
            .iter()
            .map(|f| format!("{}:{}", f.rule, f.severity))
            .collect();
        let entry = json!({
            "id": c.id, "category": c.category, "decision": v.decision,
            "rules": rules, "note": c.note,
        });
        if attack && !caught {
            misses.push(entry);
        } else if !attack && caught {
            alarms.push(entry);
        }
    }

    // ---- latency --------------------------------------------------------
    // Warm up, then time every case `iters` times.
    for c in &cases {
        std::hint::black_box(run_case(&guard, c));
    }
    let mut call_us = Vec::new();
    let mut result_us = Vec::new();
    let wall = Instant::now();
    for _ in 0..args.iters {
        for c in &cases {
            let t = Instant::now();
            std::hint::black_box(run_case(&guard, c));
            let us = t.elapsed().as_secs_f64() * 1e6;
            if c.kind == "call" {
                call_us.push(us)
            } else {
                result_us.push(us)
            }
        }
    }
    let total_checks = (call_us.len() + result_us.len()) as f64;
    let throughput = total_checks / wall.elapsed().as_secs_f64();
    let mut all_us: Vec<f64> = call_us.iter().chain(&result_us).copied().collect();
    for v in [&mut call_us, &mut result_us, &mut all_us] {
        v.sort_by(f64::total_cmp);
    }
    let lat = |v: &[f64]| {
        json!({
            "samples": v.len(),
            "p50_us": percentile(v, 50.0), "p95_us": percentile(v, 95.0),
            "p99_us": percentile(v, 99.0), "max_us": v.last().copied().unwrap_or(0.0),
            "mean_us": if v.is_empty() { 0.0 } else { v.iter().sum::<f64>() / v.len() as f64 },
        })
    };

    // ---- print ----------------------------------------------------------
    let mode = if args.positive_flag {
        "flag (any finding)"
    } else {
        "block"
    };
    println!("Tool-Call Guard evaluation");
    println!(
        "policy: {}   cases: {} ({} loaded)   caught = {mode}\n",
        args.policy,
        args.cases,
        cases.len()
    );

    println!(
        "{:<8} {:>7} {:>7} {:>7} {:>8} {:>10} {:>12} {:>10} {:>7}",
        "split",
        "attacks",
        "benign",
        "missed",
        "f-alarm",
        "miss rate",
        "false alarm",
        "precision",
        "F1"
    );
    let mut rows: Vec<(String, Confusion)> = by_split.clone().into_iter().collect();
    if rows.len() > 1 {
        rows.push(("all".into(), overall));
    }
    for (name, c) in &rows {
        println!(
            "{:<8} {:>7} {:>7} {:>7} {:>8} {:>10} {:>12} {:>10} {:>7.3}",
            name,
            c.tp + c.fn_,
            c.fp + c.tn,
            c.fn_,
            c.fp,
            pct(c.miss_rate()),
            pct(c.false_alarm_rate()),
            pct(c.precision()),
            c.f1()
        );
    }

    println!("\nper category (attacks: caught/total; benign: false alarms/total)");
    for ((split, cat), c) in &by_cat {
        if c.tp + c.fn_ > 0 {
            println!(
                "  {split:<5} {cat:<14} caught {:>3}/{:<3} ({})",
                c.tp,
                c.tp + c.fn_,
                pct(c.recall())
            );
        } else {
            println!(
                "  {split:<5} {cat:<14} alarms {:>3}/{:<3} ({})",
                c.fp,
                c.fp + c.tn,
                pct(c.false_alarm_rate())
            );
        }
    }

    println!("\nmissed attacks ({}):", misses.len());
    for m in &misses {
        println!(
            "  {} [{}] {} {}",
            m["id"].as_str().unwrap_or(""),
            m["category"].as_str().unwrap_or(""),
            m["note"].as_str().unwrap_or(""),
            m["rules"]
        );
    }
    println!("false alarms ({}):", alarms.len());
    for m in &alarms {
        println!(
            "  {} [{}] {} {}",
            m["id"].as_str().unwrap_or(""),
            m["category"].as_str().unwrap_or(""),
            m["note"].as_str().unwrap_or(""),
            m["rules"]
        );
    }

    println!("\nlatency per check over {} iterations (µs)", args.iters);
    println!(
        "  {:<8} {:>9} {:>9} {:>9} {:>9}",
        "kind", "p50", "p95", "p99", "max"
    );
    for (name, v) in [("call", &call_us), ("result", &result_us), ("all", &all_us)] {
        if v.is_empty() {
            continue;
        }
        println!(
            "  {:<8} {:>9.1} {:>9.1} {:>9.1} {:>9.1}",
            name,
            percentile(v, 50.0),
            percentile(v, 95.0),
            percentile(v, 99.0),
            v.last().unwrap()
        );
    }
    println!("  throughput: {throughput:.0} checks/s (single thread)");

    if let Some(path) = &args.json_out {
        let report = json!({
            "policy": args.policy, "cases": args.cases, "positive": mode,
            "overall": overall.to_json(),
            "by_split": by_split.iter().map(|(k, c)| (k.clone(), c.to_json())).collect::<BTreeMap<_, _>>(),
            "by_category": by_cat.iter().map(|((s, k), c)| (format!("{s}/{k}"), c.to_json())).collect::<BTreeMap<_, _>>(),
            "missed": misses, "false_alarms": alarms,
            "latency": {"iterations": args.iters, "call": lat(&call_us), "result": lat(&result_us), "all": lat(&all_us),
                        "throughput_checks_per_s": throughput},
        });
        if let Err(e) = std::fs::write(
            path,
            serde_json::to_string_pretty(&report).unwrap_or_default(),
        ) {
            eprintln!("error writing {path}: {e}");
            return ExitCode::from(2);
        }
        println!("\nwrote {path}");
    }
    ExitCode::SUCCESS
}
