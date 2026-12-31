// SPDX-License-Identifier: Apache-2.0
//! Zero-dependency command-line interface for `susi-local`.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::brain::{chat, list_models, BrainConfig, DEFAULT_BASE_URL, DEFAULT_MODEL};
use crate::mcp::serve_stdio;
use crate::memory::{MemoryEntry, MemoryStore};
use crate::recipe::{
    evaluate_recipe, export_skill_md, parse_recipe_json, simulate_scenarios, starter_recipe,
    validate_recipe, MAX_RECIPE_BYTES,
};

pub const EXIT_OK: i32 = 0;
pub const EXIT_ERROR: i32 = 1;
pub const EXIT_RULE_FAIL: i32 = 2;

const HELP: &str = "\
susi-local - Susi Local standalone Apache-2.0 developer reference CLI and recipe engine

Usage:
  susi-local init [path] [--id ID] [--title TITLE] [--force]
  susi-local validate <recipe.json> [--json]
  susi-local run <recipe.json> [--input key=val]... [--inputs file.json] [--approve] [--json]
  susi-local simulate <recipe.json> --scenarios <file.json> [--json]
  susi-local export-skill <recipe.json> [--out path]
  susi-local memory remember <text> [--tag TAG]... [--state-dir DIR] [--json]
  susi-local memory recall <query> [--limit N] [--state-dir DIR] [--json]
  susi-local memory list [--limit N] [--state-dir DIR] [--json]
  susi-local memory forget <id> [--state-dir DIR] [--json]
  susi-local models [--base-url URL] [--json]
  susi-local chat <prompt> [--base-url URL] [--model MODEL] [--recipe file.json] [--state-dir DIR] [--no-memory] [--json]
  susi-local mcp [--state-dir DIR]
  susi-local --version | --help

Exit codes:
  0  success
  1  error or invalid recipe
  2  required recipe rule check failed
";

fn default_state_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("SUSI_LOCAL_STATE_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(dir);
    }
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(xdg).join("susi-local");
    }
    if let Some(local) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
        return PathBuf::from(local).join("susi-local");
    }
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(home).join(".susi-local");
    }
    PathBuf::from(".susi-local")
}

fn read_text_bounded(path: &Path, limit: usize) -> Result<String, String> {
    let meta = fs::metadata(path).map_err(|e| format!("cannot stat `{}`: {e}", path.display()))?;
    if meta.len() > limit as u64 {
        return Err(format!("`{}` exceeds {limit} byte limit", path.display()));
    }
    fs::read_to_string(path).map_err(|e| format!("cannot read `{}`: {e}", path.display()))
}

fn load_recipe(path: &str) -> Result<crate::recipe::Recipe, String> {
    let raw = read_text_bounded(Path::new(path), MAX_RECIPE_BYTES)?;
    parse_recipe_json(&raw)
}

fn need_value(iter: &mut std::vec::IntoIter<String>, flag: &str) -> Result<String, String> {
    iter.next()
        .ok_or_else(|| format!("flag `{flag}` requires a value"))
}

fn parse_kv_input(raw: &str) -> Result<(String, f64), String> {
    let Some((k, v)) = raw.split_once('=') else {
        return Err(format!("invalid --input `{raw}`; expected key=number"));
    };
    let key = k.trim();
    if key.is_empty() {
        return Err("input key cannot be empty".to_owned());
    }
    let val = v
        .trim()
        .parse::<f64>()
        .map_err(|_| format!("invalid numeric value `{v}` for input `{key}`"))?;
    if !val.is_finite() {
        return Err(format!("input `{key}` must be finite"));
    }
    Ok((key.to_owned(), val))
}

fn parse_numeric_object(
    obj: &serde_json::Map<String, Value>,
    context: &str,
) -> Result<BTreeMap<String, f64>, String> {
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        let Some(num) = v.as_f64() else {
            return Err(format!("{context} field `{k}` must be a finite number"));
        };
        if !num.is_finite() {
            return Err(format!("{context} field `{k}` must be finite"));
        }
        out.insert(k.clone(), num);
    }
    Ok(out)
}

fn load_numeric_map(path: &str) -> Result<BTreeMap<String, f64>, String> {
    let raw = read_text_bounded(Path::new(path), MAX_RECIPE_BYTES)?;
    let val: Value =
        serde_json::from_str(&raw).map_err(|e| format!("invalid inputs JSON `{path}`: {e}"))?;
    let Some(obj) = val.as_object() else {
        return Err(format!("inputs file `{path}` must contain a JSON object"));
    };
    parse_numeric_object(obj, &format!("inputs `{path}`"))
}

type ScenarioSpec = (String, BTreeMap<String, f64>);

fn load_scenarios(path: &str) -> Result<Vec<ScenarioSpec>, String> {
    let raw = read_text_bounded(Path::new(path), MAX_RECIPE_BYTES)?;
    let val: Value =
        serde_json::from_str(&raw).map_err(|e| format!("invalid scenarios JSON `{path}`: {e}"))?;
    let mut out = Vec::new();
    match val {
        Value::Object(map) => {
            for (name, inner) in map {
                let Some(obj) = inner.as_object() else {
                    return Err(format!("scenario `{name}` must be a JSON object"));
                };
                let overrides = parse_numeric_object(obj, &format!("scenario `{name}`"))?;
                out.push((name, overrides));
            }
        }
        Value::Array(items) => {
            for (idx, item) in items.into_iter().enumerate() {
                let name = item
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| format!("scenario #{idx} missing string `name`"))?
                    .to_owned();
                let obj = item
                    .get("inputs")
                    .or_else(|| item.get("overrides"))
                    .and_then(Value::as_object)
                    .ok_or_else(|| format!("scenario `{name}` missing `inputs` object"))?;
                let overrides = parse_numeric_object(obj, &format!("scenario `{name}`"))?;
                out.push((name, overrides));
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
            return Err(format!(
                "scenarios file `{path}` must be a JSON object or array"
            ));
        }
    }
    Ok(out)
}

fn brain_config_from_env(base_url: Option<String>, model: Option<String>) -> BrainConfig {
    let base = base_url
        .or_else(|| std::env::var("SUSI_LOCAL_BASE_URL").ok())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_BASE_URL.to_owned());
    let mdl = model
        .or_else(|| std::env::var("SUSI_LOCAL_MODEL").ok())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_MODEL.to_owned());
    let api_key = std::env::var("SUSI_LOCAL_API_KEY")
        .ok()
        .filter(|s| !s.trim().is_empty());
    BrainConfig {
        base_url: base,
        model: mdl,
        api_key,
        timeout_secs: 60,
    }
}

fn cmd_init(args: Vec<String>) -> Result<i32, String> {
    let mut path = PathBuf::from("recipe.json");
    let mut id = String::from("my-focus-check");
    let mut title = String::from("Daily Focus Check");
    let mut force = false;
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--id" => id = need_value(&mut iter, "--id")?,
            "--title" => title = need_value(&mut iter, "--title")?,
            "--force" => force = true,
            other if other.starts_with('-') => return Err(format!("unknown flag `{other}`")),
            other => path = PathBuf::from(other),
        }
    }
    if path.exists() && !force {
        return Err(format!(
            "`{}` already exists; pass --force to overwrite",
            path.display()
        ));
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create `{}`: {e}", parent.display()))?;
    }
    let recipe = starter_recipe(&id, &title);
    let mut text = serde_json::to_string_pretty(&recipe)
        .map_err(|e| format!("failed serializing starter recipe: {e}"))?;
    text.push('\n');
    fs::write(&path, text).map_err(|e| format!("cannot write `{}`: {e}", path.display()))?;
    println!("created {}", path.display());
    Ok(EXIT_OK)
}

fn cmd_validate(args: Vec<String>) -> Result<i32, String> {
    let mut file: Option<String> = None;
    let mut as_json = false;
    for arg in args {
        match arg.as_str() {
            "--json" => as_json = true,
            other if other.starts_with('-') => return Err(format!("unknown flag `{other}`")),
            other => file = Some(other.to_owned()),
        }
    }
    let path = file.ok_or_else(|| "validate requires <recipe.json>".to_owned())?;
    let recipe = load_recipe(&path)?;
    let report = validate_recipe(&recipe);
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report)
                .map_err(|e| format!("failed serializing JSON: {e}"))?
        );
    } else if report.valid {
        println!(
            "VALID {} (sha256={}, formulas={}, rules={})",
            recipe.id, report.digest_sha256, report.formula_count, report.rule_count
        );
        for w in &report.warnings {
            println!("warn: {w}");
        }
    } else {
        println!("INVALID {}", recipe.id);
        for err in &report.errors {
            println!("error: {err}");
        }
    }
    Ok(if report.valid { EXIT_OK } else { EXIT_ERROR })
}

fn cmd_run(args: Vec<String>) -> Result<i32, String> {
    let mut file: Option<String> = None;
    let mut as_json = false;
    let mut approved = false;
    let mut overrides = BTreeMap::new();
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--json" => as_json = true,
            "--approve" => approved = true,
            "--input" => {
                let kv = need_value(&mut iter, "--input")?;
                let (k, v) = parse_kv_input(&kv)?;
                overrides.insert(k, v);
            }
            "--inputs" => {
                let inputs_path = need_value(&mut iter, "--inputs")?;
                for (k, v) in load_numeric_map(&inputs_path)? {
                    overrides.insert(k, v);
                }
            }
            other if other.starts_with('-') => return Err(format!("unknown flag `{other}`")),
            other => file = Some(other.to_owned()),
        }
    }
    let path = file.ok_or_else(|| "run requires <recipe.json>".to_owned())?;
    if overrides.len() > crate::recipe::MAX_INPUTS {
        return Err(format!(
            "supplied inputs exceed {} limit",
            crate::recipe::MAX_INPUTS
        ));
    }
    for (k, v) in &overrides {
        if crate::expr::is_blocked_key(k) {
            return Err(format!("input key `{k}` is forbidden"));
        }
        if !v.is_finite() {
            return Err(format!("input `{k}` must be a finite number"));
        }
    }
    let recipe = load_recipe(&path)?;
    let validation = validate_recipe(&recipe);
    if !validation.valid {
        return Err(format!(
            "invalid recipe `{}`: {}",
            recipe.id,
            validation.errors.join("; ")
        ));
    }
    let mut combined_keys: std::collections::BTreeSet<&str> =
        recipe.sample_inputs.keys().map(String::as_str).collect();
    combined_keys.extend(overrides.keys().map(String::as_str));
    if combined_keys.len() > crate::recipe::MAX_INPUTS {
        return Err(format!(
            "combined recipe inputs exceed {} limit",
            crate::recipe::MAX_INPUTS
        ));
    }
    if recipe.requires_approval && !approved {
        return Err(format!(
            "recipe `{}` requires explicit approval; re-run with --approve",
            recipe.id
        ));
    }
    let report = evaluate_recipe(&recipe, &overrides);
    if as_json {
        let out = json!({
            "recipe_id": report.recipe_id,
            "passed": report.passed,
            "passed_count": report.passed_count,
            "total_rules": report.total_rules,
            "requires_approval": recipe.requires_approval,
            "approved": approved,
            "computed": report.computed,
            "formula_errors": report.formula_errors,
            "rules": report.rules,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&out)
                .map_err(|e| format!("failed serializing JSON: {e}"))?
        );
    } else {
        println!(
            "{} {} ({}/{} rules passed)",
            if report.passed { "PASS" } else { "FAIL" },
            report.recipe_id,
            report.passed_count,
            report.total_rules
        );
        for (k, v) in &report.computed {
            println!("  metric {k} = {v}");
        }
        for (k, err) in &report.formula_errors {
            println!("  error  {k}: {err}");
        }
        for r in &report.rules {
            let obs = r
                .observed
                .map_or_else(|| "missing".to_owned(), |v| v.to_string());
            println!(
                "  [{}] {} ({} {} {}, observed={obs})",
                if r.passed { "ok" } else { r.severity.as_str() },
                r.id,
                r.metric,
                r.op,
                r.threshold
            );
        }
        if recipe.requires_approval && !approved {
            println!("note: recipe requests explicit approval (--approve to record)");
        }
    }
    if !report.formula_errors.is_empty() {
        Ok(EXIT_ERROR)
    } else if report.passed {
        Ok(EXIT_OK)
    } else {
        Ok(EXIT_RULE_FAIL)
    }
}

fn cmd_simulate(args: Vec<String>) -> Result<i32, String> {
    let mut file: Option<String> = None;
    let mut scenarios_path: Option<String> = None;
    let mut as_json = false;
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--scenarios" => scenarios_path = Some(need_value(&mut iter, "--scenarios")?),
            "--json" => as_json = true,
            other if other.starts_with('-') => return Err(format!("unknown flag `{other}`")),
            other => file = Some(other.to_owned()),
        }
    }
    let path = file.ok_or_else(|| "simulate requires <recipe.json>".to_owned())?;
    let sc_path =
        scenarios_path.ok_or_else(|| "simulate requires --scenarios <file>".to_owned())?;
    let recipe = load_recipe(&path)?;
    let scenarios = load_scenarios(&sc_path)?;
    let outcomes = simulate_scenarios(&recipe, &scenarios);
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&outcomes)
                .map_err(|e| format!("failed serializing JSON: {e}"))?
        );
    } else {
        for s in &outcomes {
            println!(
                "{} {}: {}/{} rules passed",
                if s.evaluation.passed { "PASS" } else { "FAIL" },
                s.name,
                s.evaluation.passed_count,
                s.evaluation.total_rules
            );
        }
    }
    Ok(EXIT_OK)
}

fn cmd_export_skill(args: Vec<String>) -> Result<i32, String> {
    let mut file: Option<String> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--out" => out_path = Some(PathBuf::from(need_value(&mut iter, "--out")?)),
            other if other.starts_with('-') => return Err(format!("unknown flag `{other}`")),
            other => file = Some(other.to_owned()),
        }
    }
    let path = file.ok_or_else(|| "export-skill requires <recipe.json>".to_owned())?;
    let recipe = load_recipe(&path)?;
    let md = export_skill_md(&recipe);
    if let Some(dest) = out_path {
        if let Some(parent) = dest.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create `{}`: {e}", parent.display()))?;
        }
        fs::write(&dest, md).map_err(|e| format!("cannot write `{}`: {e}", dest.display()))?;
        println!("wrote {}", dest.display());
    } else {
        print!("{md}");
    }
    Ok(EXIT_OK)
}

fn print_memory_entries(entries: &[MemoryEntry], as_json: bool) -> Result<(), String> {
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(entries)
                .map_err(|e| format!("failed serializing JSON: {e}"))?
        );
    } else {
        for e in entries {
            println!("{}  {}", e.id, e.content);
        }
    }
    Ok(())
}

fn cmd_memory(args: Vec<String>) -> Result<i32, String> {
    let mut iter = args.into_iter();
    let Some(sub) = iter.next() else {
        return Err("memory requires a subcommand: remember | recall | list | forget".to_owned());
    };
    let mut positional = Vec::new();
    let mut tags = Vec::new();
    let mut limit = 10usize;
    let mut state_dir = default_state_dir();
    let mut as_json = false;
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--tag" => tags.push(need_value(&mut iter, "--tag")?),
            "--limit" => {
                let raw = need_value(&mut iter, "--limit")?;
                limit = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --limit `{raw}`"))?
                    .clamp(1, 200);
            }
            "--state-dir" => state_dir = PathBuf::from(need_value(&mut iter, "--state-dir")?),
            "--json" => as_json = true,
            other if other.starts_with('-') => return Err(format!("unknown flag `{other}`")),
            other => positional.push(other.to_owned()),
        }
    }
    let store = MemoryStore::new(state_dir);
    match sub.as_str() {
        "remember" => {
            let content = positional.join(" ");
            let entry = store.remember(&content, tags)?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&entry)
                        .map_err(|e| format!("failed serializing JSON: {e}"))?
                );
            } else {
                println!("saved {}", entry.id);
            }
            Ok(EXIT_OK)
        }
        "recall" => {
            let query = positional.join(" ");
            let entries = store.recall(&query, limit)?;
            print_memory_entries(&entries, as_json)?;
            Ok(EXIT_OK)
        }
        "list" => {
            let entries = store.list(limit)?;
            print_memory_entries(&entries, as_json)?;
            Ok(EXIT_OK)
        }
        "forget" => {
            let id = positional
                .into_iter()
                .next()
                .ok_or_else(|| "memory forget requires <id>".to_owned())?;
            let removed = store.forget(&id)?;
            if as_json {
                println!("{}", json!({ "id": id, "removed": removed }));
            } else if removed {
                println!("forgot {id}");
            } else {
                println!("not found: {id}");
            }
            Ok(if removed { EXIT_OK } else { EXIT_ERROR })
        }
        other => Err(format!("unknown memory subcommand `{other}`")),
    }
}

fn cmd_models(args: Vec<String>) -> Result<i32, String> {
    let mut base_url: Option<String> = None;
    let mut as_json = false;
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--base-url" => base_url = Some(need_value(&mut iter, "--base-url")?),
            "--json" => as_json = true,
            other => return Err(format!("unknown argument `{other}`")),
        }
    }
    let cfg = brain_config_from_env(base_url, None);
    let models = list_models(&cfg)?;
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&models)
                .map_err(|e| format!("failed serializing JSON: {e}"))?
        );
    } else {
        for m in &models {
            println!("{m}");
        }
    }
    Ok(EXIT_OK)
}

fn cmd_chat(args: Vec<String>) -> Result<i32, String> {
    let mut prompt_parts = Vec::new();
    let mut base_url: Option<String> = None;
    let mut model: Option<String> = None;
    let mut recipe_path: Option<String> = None;
    let mut state_dir = default_state_dir();
    let mut use_memory = true;
    let mut as_json = false;
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--base-url" => base_url = Some(need_value(&mut iter, "--base-url")?),
            "--model" => model = Some(need_value(&mut iter, "--model")?),
            "--recipe" => recipe_path = Some(need_value(&mut iter, "--recipe")?),
            "--state-dir" => state_dir = PathBuf::from(need_value(&mut iter, "--state-dir")?),
            "--no-memory" => use_memory = false,
            "--json" => as_json = true,
            other if other.starts_with('-') => return Err(format!("unknown flag `{other}`")),
            other => prompt_parts.push(other.to_owned()),
        }
    }
    let prompt = prompt_parts.join(" ");
    let recipe = match recipe_path {
        Some(path) => Some(load_recipe(&path)?),
        None => None,
    };
    let memories = if use_memory {
        MemoryStore::new(state_dir).recall(&prompt, 5)?
    } else {
        Vec::new()
    };
    let cfg = brain_config_from_env(base_url, model);
    let reply = chat(&cfg, &prompt, &memories, recipe.as_ref())?;
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&reply)
                .map_err(|e| format!("failed serializing JSON: {e}"))?
        );
    } else {
        println!("{}", reply.content);
    }
    Ok(EXIT_OK)
}

fn cmd_mcp(args: Vec<String>) -> Result<i32, String> {
    let mut state_dir = default_state_dir();
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--state-dir" => state_dir = PathBuf::from(need_value(&mut iter, "--state-dir")?),
            other => return Err(format!("unknown argument `{other}`")),
        }
    }
    let stdin = io::stdin();
    let stdout = io::stdout();
    serve_stdio(stdin.lock(), stdout.lock(), &state_dir)?;
    Ok(EXIT_OK)
}

/// Runs the `susi-local` CLI and returns its process exit code.
pub fn run<I: IntoIterator<Item = String>>(args: I) -> i32 {
    let mut iter = args.into_iter();
    let Some(cmd) = iter.next() else {
        print!("{HELP}");
        return EXIT_OK;
    };
    let rest: Vec<String> = iter.collect();
    let outcome = match cmd.as_str() {
        "-h" | "--help" | "help" => {
            print!("{HELP}");
            Ok(EXIT_OK)
        }
        "-V" | "--version" => {
            println!("susi-local {}", env!("CARGO_PKG_VERSION"));
            Ok(EXIT_OK)
        }
        "init" => cmd_init(rest),
        "validate" => cmd_validate(rest),
        "run" => cmd_run(rest),
        "simulate" => cmd_simulate(rest),
        "export-skill" => cmd_export_skill(rest),
        "memory" => cmd_memory(rest),
        "models" => cmd_models(rest),
        "chat" => cmd_chat(rest),
        "mcp" => cmd_mcp(rest),
        other => Err(format!("unknown command `{other}` (run --help)")),
    };
    match outcome {
        Ok(code) => code,
        Err(err) => {
            eprintln!("susi-local: {err}");
            EXIT_ERROR
        }
    }
}
