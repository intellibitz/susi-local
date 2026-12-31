// SPDX-License-Identifier: Apache-2.0
//! Declarative `susi.user-dsl/v1` and `susi.marketplace-wall/v1` recipe parsing,
//! validation, deterministic evaluation, scenario simulation, and `SKILL.md` export.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::expr::{compare_rule, eval_expr, is_blocked_key, validate_expr, RULE_OPERATORS};

pub const USER_DSL_SCHEMA: &str = "susi.user-dsl/v1";
pub const MARKETPLACE_WALL_SCHEMA: &str = "susi.marketplace-wall/v1";
pub const MAX_RECIPE_BYTES: usize = 256 * 1024;
pub const MAX_FORMULAS: usize = 32;
pub const MAX_RULES: usize = 64;
pub const MAX_INPUTS: usize = 64;
pub const MAX_SCENARIOS: usize = 32;

pub const CANONICAL_BRICKS: [&str; 10] = [
    "memory-vault",
    "item-goal-ledger",
    "thread-organizer",
    "risk-shield",
    "device-bridge",
    "budget-ledger",
    "resource-meter",
    "cohort-pulse",
    "gate-matrix",
    "roi-value-ledger",
];

fn default_schema() -> String {
    USER_DSL_SCHEMA.to_owned()
}

fn default_kind() -> String {
    "wall".to_owned()
}

fn default_severity() -> String {
    "fail".to_owned()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Formula {
    pub id: String,
    #[serde(default)]
    pub label: String,
    pub expr: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    #[serde(default)]
    pub label: String,
    pub metric: String,
    pub op: String,
    pub threshold: f64,
    #[serde(default = "default_severity")]
    pub severity: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Recipe {
    #[serde(default = "default_schema")]
    pub schema: String,
    #[serde(default)]
    pub id: String,
    #[serde(default = "default_kind")]
    pub kind: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub allow_code_execution: bool,
    #[serde(default)]
    pub reusable_bricks: Vec<String>,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub meta_template: String,
    #[serde(default)]
    pub domain_triggers: Vec<String>,
    #[serde(default)]
    pub verification_rules: Vec<String>,
    #[serde(default)]
    pub requires_approval: bool,
    #[serde(default)]
    pub sample_inputs: BTreeMap<String, f64>,
    #[serde(default)]
    pub formulas: Vec<Formula>,
    #[serde(default)]
    pub rules: Vec<Rule>,
    #[serde(default)]
    pub child_walls: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationReport {
    pub valid: bool,
    pub digest_sha256: String,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub formula_count: usize,
    pub rule_count: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuleOutcome {
    pub id: String,
    pub label: String,
    pub metric: String,
    pub op: String,
    pub threshold: f64,
    pub observed: Option<f64>,
    pub missing_metric: bool,
    pub passed: bool,
    pub severity: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvaluationReport {
    pub recipe_id: String,
    pub passed: bool,
    pub passed_count: usize,
    pub total_rules: usize,
    pub computed: BTreeMap<String, f64>,
    pub formula_errors: BTreeMap<String, String>,
    pub rules: Vec<RuleOutcome>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScenarioOutcome {
    pub name: String,
    #[serde(default = "default_true")]
    pub dry_run: bool,
    pub overrides: BTreeMap<String, f64>,
    pub evaluation: EvaluationReport,
}

const MAX_RECIPE_JSON_DEPTH: usize = 64;

fn check_no_code_exec_flag(val: &Value) -> Result<(), String> {
    check_no_code_exec_flag_depth(val, 0)
}

fn check_no_code_exec_flag_depth(val: &Value, depth: usize) -> Result<(), String> {
    if depth > MAX_RECIPE_JSON_DEPTH {
        return Err(format!(
            "refused: recipe JSON nesting exceeds {MAX_RECIPE_JSON_DEPTH} levels"
        ));
    }
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                if k.eq_ignore_ascii_case("allow_code_execution") {
                    if v.as_bool() == Some(true) {
                        return Err(
                            "refused: allow_code_execution must be false for declarative recipes"
                                .to_owned(),
                        );
                    }
                    if !v.is_boolean() {
                        return Err(
                            "refused: allow_code_execution must be a boolean (false)".to_owned()
                        );
                    }
                }
                check_no_code_exec_flag_depth(v, depth + 1)?;
            }
        }
        Value::Array(items) => {
            for item in items {
                check_no_code_exec_flag_depth(item, depth + 1)?;
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
    Ok(())
}

fn copy_str_if_empty(target: &mut String, source: &Value, key: &str) {
    if target.trim().is_empty() {
        if let Some(val) = source.get(key).and_then(Value::as_str) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                *target = trimmed.to_owned();
            }
        }
    }
}

/// Parses a `susi.user-dsl/v1` object or `susi.marketplace-wall/v1` envelope,
/// refusing `allow_code_execution: true` and oversized or malformed inputs.
pub fn parse_recipe_json(raw: &str) -> Result<Recipe, String> {
    if raw.len() > MAX_RECIPE_BYTES {
        return Err(format!("recipe exceeds {MAX_RECIPE_BYTES} byte limit"));
    }
    let val: Value = serde_json::from_str(raw).map_err(|e| format!("invalid recipe JSON: {e}"))?;
    if !val.is_object() {
        return Err("recipe JSON root must be an object".to_owned());
    }
    check_no_code_exec_flag(&val)?;

    let schema_root = val.get("schema").and_then(Value::as_str).unwrap_or("");
    let (inner_val, outer_opt) =
        if schema_root == MARKETPLACE_WALL_SCHEMA || val.get("manifest").is_some() {
            let manifest = val.get("manifest").ok_or_else(|| {
                "marketplace envelope is missing required `manifest` object".to_owned()
            })?;
            if !manifest.is_object() {
                return Err("marketplace envelope `manifest` must be an object".to_owned());
            }
            check_no_code_exec_flag(manifest)?;
            (manifest.clone(), Some(&val))
        } else {
            (val.clone(), None)
        };

    let mut recipe: Recipe = serde_json::from_value(inner_val)
        .map_err(|e| format!("recipe manifest failed schema decoding: {e}"))?;
    if let Some(outer) = outer_opt {
        copy_str_if_empty(&mut recipe.id, outer, "id");
        copy_str_if_empty(&mut recipe.title, outer, "title");
        copy_str_if_empty(&mut recipe.summary, outer, "summary");
        copy_str_if_empty(&mut recipe.domain, outer, "domain");
    }
    if recipe.allow_code_execution {
        return Err(
            "refused: allow_code_execution must be false for declarative recipes".to_owned(),
        );
    }
    if recipe.formulas.len() > MAX_FORMULAS {
        return Err(format!("recipe exceeds {MAX_FORMULAS} formulas limit"));
    }
    if recipe.rules.len() > MAX_RULES {
        return Err(format!("recipe exceeds {MAX_RULES} rules limit"));
    }
    if recipe.sample_inputs.len() > MAX_INPUTS {
        return Err(format!("recipe exceeds {MAX_INPUTS} sample inputs limit"));
    }
    for key in recipe.sample_inputs.keys() {
        if is_blocked_key(key) {
            return Err(format!("sample_inputs key `{key}` is forbidden"));
        }
    }
    for f in &recipe.formulas {
        if is_blocked_key(&f.id) {
            return Err(format!("formula id `{}` is forbidden", f.id));
        }
    }
    for r in &recipe.rules {
        if is_blocked_key(&r.id) || is_blocked_key(&r.metric) {
            return Err(format!("rule `{}` contains a forbidden identifier", r.id));
        }
    }
    Ok(recipe)
}

/// Computes the SHA-256 hex digest of a recipe's canonical serialized JSON.
pub fn recipe_sha256(recipe: &Recipe) -> Result<String, String> {
    let bytes = serde_json::to_vec(recipe)
        .map_err(|e| format!("failed to serialize recipe for hashing: {e}"))?;
    Ok(hex::encode(Sha256::digest(bytes)))
}

/// Validates schema metadata, formula expressions, rule operators, metrics, and bricks.
pub fn validate_recipe(recipe: &Recipe) -> ValidationReport {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();

    if recipe.schema != USER_DSL_SCHEMA {
        errors.push(format!(
            "unsupported schema `{}`; expected `{USER_DSL_SCHEMA}`",
            recipe.schema
        ));
    }
    if recipe.id.trim().is_empty() {
        errors.push("recipe `id` cannot be empty".to_owned());
    }
    if recipe.title.trim().is_empty() {
        errors.push("recipe `title` cannot be empty".to_owned());
    }
    if recipe.allow_code_execution {
        errors.push("`allow_code_execution` must be false".to_owned());
    }
    if recipe.formulas.len() > MAX_FORMULAS {
        errors.push(format!("formulas exceed {MAX_FORMULAS} limit"));
    }
    if recipe.rules.len() > MAX_RULES {
        errors.push(format!("rules exceed {MAX_RULES} limit"));
    }
    if recipe.sample_inputs.len() > MAX_INPUTS {
        errors.push(format!("sample_inputs exceed {MAX_INPUTS} limit"));
    }
    for (k, v) in &recipe.sample_inputs {
        if is_blocked_key(k) {
            errors.push(format!("sample_inputs key `{k}` is forbidden"));
        }
        if !v.is_finite() {
            errors.push(format!("sample_inputs value `{k}` must be finite"));
        }
    }

    let mut available: BTreeSet<String> = recipe.sample_inputs.keys().cloned().collect();
    let mut formula_ids = BTreeSet::new();
    for f in &recipe.formulas {
        if f.id.trim().is_empty() {
            errors.push("formula `id` cannot be empty".to_owned());
            continue;
        }
        if is_blocked_key(&f.id) {
            errors.push(format!("formula id `{}` is forbidden", f.id));
        }
        if !formula_ids.insert(f.id.clone()) {
            errors.push(format!("duplicate formula id `{}`", f.id));
        }
        match validate_expr(&f.expr) {
            Ok(refs) => {
                for r in refs {
                    if !available.contains(&r) {
                        warnings.push(format!(
                            "formula `{}` references `{r}` not present in sample_inputs or prior formulas",
                            f.id
                        ));
                    }
                }
            }
            Err(err) => {
                errors.push(format!("formula `{}` invalid: {err}", f.id));
            }
        }
        available.insert(f.id.clone());
    }

    let mut rule_ids = BTreeSet::new();
    for r in &recipe.rules {
        if r.id.trim().is_empty() {
            errors.push("rule `id` cannot be empty".to_owned());
            continue;
        }
        if is_blocked_key(&r.id) || is_blocked_key(&r.metric) {
            errors.push(format!("rule `{}` contains a forbidden identifier", r.id));
        }
        if !rule_ids.insert(r.id.clone()) {
            errors.push(format!("duplicate rule id `{}`", r.id));
        }
        let op = r.op.trim().to_ascii_lowercase();
        if !RULE_OPERATORS.contains(&op.as_str()) {
            errors.push(format!(
                "rule `{}` uses unsupported operator `{}`",
                r.id, r.op
            ));
        }
        if !r.threshold.is_finite() {
            errors.push(format!("rule `{}` threshold must be finite", r.id));
        }
        if !available.contains(&r.metric) {
            errors.push(format!(
                "rule `{}` references unknown metric `{}`",
                r.id, r.metric
            ));
        }
    }

    for brick in &recipe.reusable_bricks {
        if !CANONICAL_BRICKS.contains(&brick.as_str()) {
            warnings.push(format!("non-canonical brick id `{brick}`"));
        }
    }

    let digest_sha256 = recipe_sha256(recipe).unwrap_or_default();
    ValidationReport {
        valid: errors.is_empty(),
        digest_sha256,
        errors,
        warnings,
        formula_count: recipe.formulas.len(),
        rule_count: recipe.rules.len(),
    }
}

/// Evaluates all formulas and rules deterministically against `sample_inputs`
/// merged with `overrides`.
pub fn evaluate_recipe(recipe: &Recipe, overrides: &BTreeMap<String, f64>) -> EvaluationReport {
    let mut vars = BTreeMap::new();
    let mut formula_errors = BTreeMap::new();

    for (k, &v) in &recipe.sample_inputs {
        if is_blocked_key(k) {
            formula_errors.insert(format!("input:{k}"), "forbidden input key".to_owned());
        } else if !v.is_finite() {
            formula_errors.insert(format!("input:{k}"), "non-finite input value".to_owned());
        } else {
            vars.insert(k.clone(), v);
        }
    }
    for (k, &v) in overrides {
        if is_blocked_key(k) {
            formula_errors.insert(format!("override:{k}"), "forbidden override key".to_owned());
        } else if !v.is_finite() {
            formula_errors.insert(
                format!("override:{k}"),
                "non-finite override value".to_owned(),
            );
        } else {
            vars.insert(k.clone(), v);
        }
    }

    let mut computed = BTreeMap::new();
    for f in &recipe.formulas {
        if is_blocked_key(&f.id) {
            formula_errors.insert(f.id.clone(), "forbidden formula id".to_owned());
            continue;
        }
        match eval_expr(&f.expr, &vars) {
            Ok(val) => {
                computed.insert(f.id.clone(), val);
                vars.insert(f.id.clone(), val);
            }
            Err(err) => {
                formula_errors.insert(f.id.clone(), err.to_string());
            }
        }
    }

    let mut rules = Vec::with_capacity(recipe.rules.len());
    let mut passed_count = 0usize;
    let mut required_ok = formula_errors.is_empty() && !recipe.rules.is_empty();
    for r in &recipe.rules {
        let severity = if r.severity.trim().is_empty() {
            "fail".to_owned()
        } else {
            r.severity.trim().to_ascii_lowercase()
        };
        let (passed, missing_metric, observed) = match vars.get(&r.metric).copied() {
            Some(val) => match compare_rule(val, &r.op, r.threshold) {
                Ok(ok) => (ok, false, Some(val)),
                Err(err) => {
                    formula_errors.insert(format!("rule:{}", r.id), err.to_string());
                    (false, false, Some(val))
                }
            },
            None => (false, true, None),
        };
        if passed {
            passed_count += 1;
        } else if severity != "warn" {
            required_ok = false;
        }
        rules.push(RuleOutcome {
            id: r.id.clone(),
            label: r.label.clone(),
            metric: r.metric.clone(),
            op: r.op.clone(),
            threshold: r.threshold,
            observed,
            missing_metric,
            passed,
            severity,
        });
    }
    if !formula_errors.is_empty() {
        required_ok = false;
    }

    EvaluationReport {
        recipe_id: recipe.id.clone(),
        passed: required_ok,
        passed_count,
        total_rules: rules.len(),
        computed,
        formula_errors,
        rules,
    }
}

/// Validates `recipe`, supplied `overrides`, combined input count, and approval gate before
/// evaluation or dry-run simulation (`R70-094`).
pub fn validate_inputs_for_recipe(
    recipe: &Recipe,
    overrides: &BTreeMap<String, f64>,
    approved: bool,
) -> Result<(), String> {
    if overrides.len() > MAX_INPUTS {
        return Err(format!("supplied inputs exceed {MAX_INPUTS} limit"));
    }
    for (k, v) in overrides {
        if is_blocked_key(k) {
            return Err(format!("input key `{k}` is forbidden"));
        }
        if !v.is_finite() {
            return Err(format!("input `{k}` must be a finite number"));
        }
    }
    let validation = validate_recipe(recipe);
    if !validation.valid {
        return Err(format!(
            "invalid recipe `{}`: {}",
            recipe.id,
            validation.errors.join("; ")
        ));
    }
    let mut combined_keys: BTreeSet<&str> =
        recipe.sample_inputs.keys().map(String::as_str).collect();
    combined_keys.extend(overrides.keys().map(String::as_str));
    if combined_keys.len() > MAX_INPUTS {
        return Err(format!("combined recipe inputs exceed {MAX_INPUTS} limit"));
    }
    if recipe.requires_approval && !approved {
        return Err(format!(
            "recipe `{}` requires explicit approval; re-run with --approve",
            recipe.id
        ));
    }
    Ok(())
}

/// Validates a scenario batch against `recipe` (recipe validity, `MAX_SCENARIOS`, per-scenario
/// input caps and blocked keys, and `requires_approval`) prior to dry-run simulation (`R70-094`).
pub fn validate_scenarios_for_recipe(
    recipe: &Recipe,
    scenarios: &[(String, BTreeMap<String, f64>)],
    approved: bool,
) -> Result<(), String> {
    if scenarios.len() > MAX_SCENARIOS {
        return Err(format!(
            "scenario count {} exceeds {MAX_SCENARIOS} limit",
            scenarios.len()
        ));
    }
    validate_inputs_for_recipe(recipe, &BTreeMap::new(), approved)?;
    for (name, overrides) in scenarios {
        if name.trim().is_empty() {
            return Err("scenario name cannot be empty".to_owned());
        }
        validate_inputs_for_recipe(recipe, overrides, approved)
            .map_err(|why| format!("scenario `{name}`: {why}"))?;
    }
    Ok(())
}

/// Evaluates up to `MAX_SCENARIOS` named what-if override maps against `recipe` in dry-run mode.
pub fn simulate_scenarios(
    recipe: &Recipe,
    scenarios: &[(String, BTreeMap<String, f64>)],
) -> Vec<ScenarioOutcome> {
    scenarios
        .iter()
        .take(MAX_SCENARIOS)
        .map(|(name, overrides)| ScenarioOutcome {
            name: name.clone(),
            dry_run: true,
            overrides: overrides.clone(),
            evaluation: evaluate_recipe(recipe, overrides),
        })
        .collect()
}

fn yaml_quote(s: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            c if c.is_control() => {
                let code = c as u32;
                if code <= 0xFF {
                    let _ = write!(out, "\\x{code:02X}");
                } else if code <= 0xFFFF {
                    let _ = write!(out, "\\u{code:04X}");
                } else {
                    let _ = write!(out, "\\U{code:08X}");
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Exports a declarative recipe as an Agent Skill (`SKILL.md`).
#[must_use]
pub fn export_skill_md(recipe: &Recipe) -> String {
    let mut out = String::new();
    out.push_str("---\n");
    out.push_str(&format!("name: {}\n", yaml_quote(&recipe.id)));
    let desc = if recipe.summary.trim().is_empty() {
        recipe.title.as_str()
    } else {
        recipe.summary.as_str()
    };
    out.push_str(&format!("description: {}\n", yaml_quote(desc)));
    out.push_str("license: Apache-2.0\n");
    out.push_str(&format!("schema: {}\n", USER_DSL_SCHEMA));
    out.push_str("allow_code_execution: false\n");
    out.push_str("---\n\n");
    out.push_str(&format!("# {}\n\n", recipe.title));
    if !recipe.summary.trim().is_empty() {
        out.push_str(&format!("{}\n\n", recipe.summary.trim()));
    }
    if !recipe.role.trim().is_empty() {
        out.push_str(&format!("**Role:** {}\n\n", recipe.role.trim()));
    }
    if !recipe.meta_template.trim().is_empty() {
        out.push_str("## Instructions\n\n");
        out.push_str(&format!("{}\n\n", recipe.meta_template.trim()));
    }
    if !recipe.domain_triggers.is_empty() {
        out.push_str("## Triggers\n\n");
        for trigger in &recipe.domain_triggers {
            out.push_str(&format!("- `{trigger}`\n"));
        }
        out.push('\n');
    }
    if !recipe.formulas.is_empty() {
        out.push_str("## Formulas\n\n| ID | Label | Expression |\n| :--- | :--- | :--- |\n");
        for f in &recipe.formulas {
            out.push_str(&format!("| `{}` | {} | `{}` |\n", f.id, f.label, f.expr));
        }
        out.push('\n');
    }
    if !recipe.rules.is_empty() {
        out.push_str(
            "## Verification Rules\n\n| ID | Metric | Check | Severity |\n| :--- | :--- | :--- | :--- |\n",
        );
        for r in &recipe.rules {
            out.push_str(&format!(
                "| `{}` | `{}` | `{} {}` | `{}` |\n",
                r.id, r.metric, r.op, r.threshold, r.severity
            ));
        }
        out.push('\n');
    }
    if recipe.requires_approval {
        out.push_str("## Approval Gate\n\nResults require explicit approval before acting.\n\n");
    }
    if !recipe.sample_inputs.is_empty() {
        out.push_str("## Sample Inputs\n\n```json\n");
        if let Ok(pretty) = serde_json::to_string_pretty(&recipe.sample_inputs) {
            out.push_str(&pretty);
            out.push('\n');
        }
        out.push_str("```\n");
    }
    out
}

/// Builds a ready-to-run Apache-2.0 starter `susi.user-dsl/v1` recipe.
#[must_use]
pub fn starter_recipe(id: &str, title: &str) -> Recipe {
    let mut sample_inputs = BTreeMap::new();
    sample_inputs.insert("completed_blocks".to_owned(), 3.0);
    sample_inputs.insert("planned_blocks".to_owned(), 4.0);
    sample_inputs.insert("distraction_mins".to_owned(), 20.0);

    Recipe {
        schema: USER_DSL_SCHEMA.to_owned(),
        id: id.to_owned(),
        kind: "wall".to_owned(),
        title: title.to_owned(),
        summary: "Plans realistic daily deep-work blocks and checks completion deterministically."
            .to_owned(),
        domain: "Personal".to_owned(),
        allow_code_execution: false,
        reusable_bricks: vec![
            "item-goal-ledger".to_owned(),
            "memory-vault".to_owned(),
            "roi-value-ledger".to_owned(),
        ],
        role: "Daily Focus Coach".to_owned(),
        meta_template: "Break the day into at most 4 focus blocks and score completion honestly."
            .to_owned(),
        domain_triggers: vec![
            "daily focus".to_owned(),
            "deep work".to_owned(),
            "morning plan".to_owned(),
        ],
        verification_rules: vec!["At least 75% of planned focus blocks completed.".to_owned()],
        requires_approval: true,
        sample_inputs,
        formulas: vec![
            Formula {
                id: "focus_pct".to_owned(),
                label: "Focus Completion %".to_owned(),
                expr: "round2((completed_blocks / max(planned_blocks, 1)) * 100)".to_owned(),
            },
            Formula {
                id: "distraction_ratio".to_owned(),
                label: "Distraction Minutes".to_owned(),
                expr: "distraction_mins".to_owned(),
            },
        ],
        rules: vec![
            Rule {
                id: "focus_target".to_owned(),
                label: "Focus >= 75%".to_owned(),
                metric: "focus_pct".to_owned(),
                op: "gte".to_owned(),
                threshold: 75.0,
                severity: "fail".to_owned(),
            },
            Rule {
                id: "distraction_cap".to_owned(),
                label: "Distractions <= 45m".to_owned(),
                metric: "distraction_ratio".to_owned(),
                op: "lte".to_owned(),
                threshold: 45.0,
                severity: "warn".to_owned(),
            },
        ],
        child_walls: Vec::new(),
    }
}
