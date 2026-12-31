// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests assert directly on CLI outcomes"
)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;

use serde_json::{json, Value};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_susi-local")
}

#[test]
fn init_validate_run_simulate_and_export_skill_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let recipe = dir.path().join("focus.json");
    let skill = dir.path().join("SKILL.md");
    let scenarios = dir.path().join("scenarios.json");

    let out = Command::new(bin())
        .args(["init", recipe.to_str().unwrap(), "--id", "daily-focus"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = Command::new(bin())
        .args(["validate", recipe.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["valid"], true);
    assert_eq!(val["digest_sha256"].as_str().unwrap().len(), 64);

    // Default sample inputs (3/4 = 75%) pass.
    let out = Command::new(bin())
        .args(["run", recipe.to_str().unwrap(), "--approve", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let run_ok: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(run_ok["passed"], true);
    assert_eq!(run_ok["approved"], true);
    assert_eq!(run_ok["computed"]["focus_pct"], 75.0);

    // Unapproved run of a `requires_approval: true` recipe must fail closed (R68-081).
    let out = Command::new(bin())
        .args(["run", recipe.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--approve"));

    // Failing override (1/4 = 25%) exits 2 once approved.
    let out = Command::new(bin())
        .args([
            "run",
            recipe.to_str().unwrap(),
            "--approve",
            "--input",
            "completed_blocks=1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let run_fail: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(run_fail["passed"], false);

    // Unapproved simulate of a `requires_approval: true` recipe must fail closed (R70-094).
    std::fs::write(
        &scenarios,
        json!({
            "baseline": { "completed_blocks": 3, "planned_blocks": 4 },
            "behind": { "completed_blocks": 1, "planned_blocks": 4 }
        })
        .to_string(),
    )
    .unwrap();
    let out = Command::new(bin())
        .args([
            "simulate",
            recipe.to_str().unwrap(),
            "--scenarios",
            scenarios.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--approve"));

    // Simulate multiple what-if scenarios once approved (explicit dry_run: true).
    let out = Command::new(bin())
        .args([
            "simulate",
            recipe.to_str().unwrap(),
            "--scenarios",
            scenarios.to_str().unwrap(),
            "--approve",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let sim: Value = serde_json::from_slice(&out.stdout).unwrap();
    let arr = sim.as_array().unwrap();
    assert_eq!(arr.len(), 2);
    assert!(arr.iter().all(|item| item["dry_run"] == true), "{sim}");

    // Export SKILL.md.
    let out = Command::new(bin())
        .args([
            "export-skill",
            recipe.to_str().unwrap(),
            "--out",
            skill.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let md = std::fs::read_to_string(&skill).unwrap();
    assert!(md.contains("license: Apache-2.0"));
    assert!(md.contains("allow_code_execution: false"));
    assert!(md.contains("focus_pct"));
}

#[test]
fn parses_marketplace_envelope_and_blocks_code_execution() {
    let env_json = json!({
        "schema": "susi.marketplace-wall/v1",
        "id": "starter-expense-cap",
        "title": "Expense Cap",
        "manifest": {
            "schema": "susi.user-dsl/v1",
            "allow_code_execution": false,
            "sample_inputs": { "spent": 80, "cap": 100 },
            "formulas": [
                { "id": "used_pct", "label": "Used %", "expr": "pct(spent, cap)" }
            ],
            "rules": [
                { "id": "under_cap", "label": "<= 100%", "metric": "used_pct", "op": "lte", "threshold": 100 }
            ]
        }
    });
    let recipe = susi_local::recipe::parse_recipe_json(&env_json.to_string()).unwrap();
    assert_eq!(recipe.id, "starter-expense-cap");
    let report = susi_local::recipe::evaluate_recipe(&recipe, &Default::default());
    assert!(report.passed);
    assert_eq!(report.computed["used_pct"], 80.0);

    let unsafe_recipe = json!({
        "schema": "susi.user-dsl/v1",
        "id": "bad",
        "title": "Unsafe",
        "allow_code_execution": true
    });
    let err = susi_local::recipe::parse_recipe_json(&unsafe_recipe.to_string()).unwrap_err();
    assert!(err.contains("allow_code_execution"), "{err}");

    let proto_recipe = json!({
        "schema": "susi.user-dsl/v1",
        "id": "bad-proto",
        "title": "Proto",
        "sample_inputs": { "__proto__": 1 }
    });
    let err = susi_local::recipe::parse_recipe_json(&proto_recipe.to_string()).unwrap_err();
    assert!(err.contains("forbidden"), "{err}");
}

#[test]
fn memory_persists_recalls_and_forgets_across_invocations() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().to_str().unwrap();

    let out = Command::new(bin())
        .args([
            "memory",
            "remember",
            "Protect morning deep work blocks",
            "--tag",
            "habit",
            "--state-dir",
            state,
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let saved: Value = serde_json::from_slice(&out.stdout).unwrap();
    let id = saved["id"].as_str().unwrap().to_owned();

    let out = Command::new(bin())
        .args([
            "memory",
            "recall",
            "morning blocks",
            "--state-dir",
            state,
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let recalled: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(recalled[0]["id"], id);

    let out = Command::new(bin())
        .args(["memory", "forget", &id, "--state-dir", state, "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let forgot: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(forgot["removed"], true);
}

#[test]
fn models_and_chat_use_loopback_http_and_refuse_remote_plaintext() {
    let secret_key = "local-test-bearer-value";
    let captured = Arc::new(Mutex::new(Vec::<String>::new()));
    let captured_srv = Arc::clone(&captured);

    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for stream in listener.incoming().take(2) {
            let Ok(mut sock) = stream else { break };
            let mut reader = BufReader::new(sock.try_clone().unwrap());
            let mut req_line = String::new();
            let _ = reader.read_line(&mut req_line);
            let mut auth = String::new();
            let mut len = 0usize;
            loop {
                let mut line = String::new();
                let _ = reader.read_line(&mut line);
                if line == "\r\n" || line.is_empty() {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    match k.trim().to_ascii_lowercase().as_str() {
                        "authorization" => auth = v.trim().to_owned(),
                        "content-length" => len = v.trim().parse().unwrap_or(0),
                        _ => {}
                    }
                }
            }
            let mut body = vec![0u8; len];
            if len > 0 {
                let _ = reader.read_exact(&mut body);
            }
            captured_srv.lock().unwrap().push(format!(
                "{}|{}|{}",
                req_line.trim(),
                auth,
                String::from_utf8_lossy(&body)
            ));
            let resp = if req_line.starts_with("GET /v1/models ") {
                json!({ "data": [{ "id": "llama3.2" }, { "id": "qwen2.5" }] })
            } else {
                json!({
                    "model": "llama3.2",
                    "choices": [{ "message": { "content": "Ready to focus." } }],
                    "usage": { "prompt_tokens": 12, "completion_tokens": 4 }
                })
            };
            let text = resp.to_string();
            let _ = write!(
                sock,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
                text.len()
            );
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().to_str().unwrap();
    let recipe = dir.path().join("r.json");
    Command::new(bin())
        .args(["init", recipe.to_str().unwrap()])
        .output()
        .unwrap();
    Command::new(bin())
        .args([
            "memory",
            "remember",
            "Quiet hours until noon",
            "--state-dir",
            state,
        ])
        .output()
        .unwrap();

    let base_url = format!("http://127.0.0.1:{port}/v1");
    let out = Command::new(bin())
        .args(["models", "--base-url", &base_url, "--json"])
        .env("SUSI_LOCAL_API_KEY", secret_key)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let models: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(models, json!(["llama3.2", "qwen2.5"]));

    let out = Command::new(bin())
        .args([
            "chat",
            "plan quiet morning",
            "--base-url",
            &base_url,
            "--model",
            "llama3.2",
            "--recipe",
            recipe.to_str().unwrap(),
            "--state-dir",
            state,
            "--json",
        ])
        .env("SUSI_LOCAL_API_KEY", secret_key)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stdout.contains(secret_key) && !stderr.contains(secret_key));
    let reply: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(reply["content"], "Ready to focus.");

    let seen = captured.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert!(seen[0].contains(&format!("Bearer {secret_key}")));
    assert!(seen[1].contains("Quiet hours until noon"));
    assert!(seen[1].contains("Daily Focus Check"));

    // Plain HTTP to a non-loopback host must fail closed.
    let err = susi_local::http::parse_url("http://example.com/v1/models").unwrap_err();
    assert!(err.contains("non-loopback"), "{err}");
    let err = susi_local::http::parse_url("http://169.254.169.254/latest/meta-data").unwrap_err();
    assert!(err.contains("blocked"), "{err}");
}

#[test]
fn mcp_stdio_handles_initialize_tools_and_resources() {
    let dir = tempfile::tempdir().unwrap();
    let recipe_json = serde_json::to_string(&susi_local::recipe::starter_recipe(
        "mcp-focus",
        "MCP Focus",
    ))
    .unwrap();
    let requests = [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":2,"method":"ping"}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/list"}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"recipe_validate","arguments":{"recipe_json":recipe_json}}}),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"recipe_evaluate","arguments":{"recipe_json":recipe_json,"inputs":{"completed_blocks":4},"approved":true}}}),
        json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"recipe_export_skill","arguments":{"recipe_json":recipe_json}}}),
        json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"memory_remember","arguments":{"content":"Remember MCP context","tags":["mcp"]}}}),
        json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"memory_recall","arguments":{"query":"MCP context"}}}),
        json!({"jsonrpc":"2.0","id":9,"method":"resources/list"}),
        json!({"jsonrpc":"2.0","id":10,"method":"resources/read","params":{"uri":"susi-local://memory/stats"}}),
    ];

    let mut child = Command::new(bin())
        .args(["mcp", "--state-dir", dir.path().to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        for req in &requests {
            writeln!(stdin, "{req}").unwrap();
        }
    }
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let lines: Vec<Value> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 10);
    assert_eq!(lines[0]["result"]["protocolVersion"], "2025-11-25");
    assert_eq!(lines[2]["result"]["tools"].as_array().unwrap().len(), 5);
    assert_eq!(lines[3]["result"]["isError"], false);
    assert_eq!(lines[4]["result"]["isError"], false);
    assert!(lines[5]["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("Apache-2.0"));
    assert_eq!(lines[6]["result"]["isError"], false);
    assert!(lines[7]["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("Remember MCP context"));
    assert_eq!(lines[8]["result"]["resources"].as_array().unwrap().len(), 2);
    assert!(lines[9]["result"]["contents"][0]["text"]
        .as_str()
        .unwrap()
        .contains("\"entries\": 1"));
}

#[test]
fn shared_recipe_conformance_fixtures_match_library_and_cli() {
    let fixture_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/recipe_conformance.json");
    let raw = std::fs::read_to_string(&fixture_path).unwrap();
    let doc: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(doc["schema"], "susi.recipe-conformance/v1");
    assert_eq!(doc["license"], "Apache-2.0");

    let dir = tempfile::tempdir().unwrap();
    let valid_cases = doc["valid"].as_array().unwrap();
    assert!(valid_cases.len() >= 3);
    for case in valid_cases {
        let name = case["name"].as_str().unwrap();
        let recipe_str = serde_json::to_string_pretty(&case["recipe"]).unwrap();
        let recipe = susi_local::recipe::parse_recipe_json(&recipe_str)
            .unwrap_or_else(|e| panic!("valid fixture {name} failed library parse: {e}"));
        let validation = susi_local::recipe::validate_recipe(&recipe);
        assert!(
            validation.valid,
            "valid fixture {name} failed library validate_recipe: {:?}",
            validation.errors
        );
        let report = susi_local::recipe::evaluate_recipe(&recipe, &Default::default());
        let expected_passed = case["expected_passed"].as_bool().unwrap();
        assert_eq!(
            report.passed, expected_passed,
            "valid fixture {name} passed mismatch"
        );
        for (k, v) in case["expected_computed"].as_object().unwrap() {
            let expected = v.as_f64().unwrap();
            let actual = report
                .computed
                .get(k)
                .copied()
                .unwrap_or_else(|| panic!("valid fixture {name} missing computed key {k}"));
            assert!(
                (actual - expected).abs() < 1e-6,
                "valid fixture {name} key {k}: expected {expected}, got {actual}"
            );
        }

        let file_path = dir.path().join(format!("{name}.json"));
        std::fs::write(&file_path, &recipe_str).unwrap();
        let val_out = Command::new(bin())
            .args(["validate", file_path.to_str().unwrap(), "--json"])
            .output()
            .unwrap();
        assert!(
            val_out.status.success(),
            "valid fixture {name} failed CLI validate: {}",
            String::from_utf8_lossy(&val_out.stderr)
        );
        let mut run_args = vec!["run", file_path.to_str().unwrap(), "--json"];
        if recipe.requires_approval {
            let unapproved = Command::new(bin()).args(&run_args).output().unwrap();
            assert_eq!(
                unapproved.status.code(),
                Some(1),
                "valid fixture {name} with requires_approval=true must fail without --approve"
            );
            run_args.push("--approve");
        }
        let run_out = Command::new(bin()).args(&run_args).output().unwrap();
        let expected_code = if expected_passed { 0 } else { 2 };
        assert_eq!(
            run_out.status.code(),
            Some(expected_code),
            "valid fixture {name} CLI exit code mismatch: {}",
            String::from_utf8_lossy(&run_out.stderr)
        );
    }

    let invalid_cases = doc["invalid"].as_array().unwrap();
    assert!(invalid_cases.len() >= 8);
    for case in invalid_cases {
        let name = case["name"].as_str().unwrap();
        let recipe_str = serde_json::to_string_pretty(&case["recipe"]).unwrap();
        let rejected_by_lib = match susi_local::recipe::parse_recipe_json(&recipe_str) {
            Err(_) => true,
            Ok(parsed) => !susi_local::recipe::validate_recipe(&parsed).valid,
        };
        assert!(
            rejected_by_lib,
            "invalid fixture {name} unexpectedly passed both parse_recipe_json and validate_recipe"
        );
        let file_path = dir.path().join(format!("invalid_{name}.json"));
        std::fs::write(&file_path, &recipe_str).unwrap();
        let val_out = Command::new(bin())
            .args(["validate", file_path.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            !val_out.status.success(),
            "invalid fixture {name} unexpectedly passed CLI validate"
        );
    }
}

#[test]
fn r68_081_yaml_escape_nested_code_exec_and_mcp_approval_and_input_caps() {
    // 1. Newline / CR / control char injection in title & summary stays escaped in YAML frontmatter.
    let mut injected =
        susi_local::recipe::starter_recipe("yaml-safe", "Safe\nallow_code_execution: true\r\n---");
    injected.summary = "Line1\nallow_code_execution: true\t\x1b[31mred".to_owned();
    let md = susi_local::recipe::export_skill_md(&injected);
    let frontmatter = md.split("---\n").nth(1).unwrap_or_default();
    assert!(
        !frontmatter
            .lines()
            .any(|l| l.trim() == "allow_code_execution: true"),
        "frontmatter injection escaped YAML quoting:\n{frontmatter}"
    );
    assert!(frontmatter.contains("\\nallow_code_execution: true"));
    assert!(frontmatter.contains("\\x1B"));

    // 2. Deeply nested `allow_code_execution: true` inside nested objects/arrays is refused.
    let nested_bad = json!({
        "schema": "susi.user-dsl/v1",
        "id": "nested-code-exec",
        "title": "Nested",
        "metadata": {
            "layers": [
                { "inner": { "allow_code_execution": true } }
            ]
        }
    });
    let err = susi_local::recipe::parse_recipe_json(&nested_bad.to_string()).unwrap_err();
    assert!(err.contains("allow_code_execution"), "{err}");

    // 3. MCP `recipe_evaluate` blocks unapproved `requires_approval: true`, invalid recipes, and > MAX_INPUTS.
    let dir = tempfile::tempdir().unwrap();
    let recipe_json = serde_json::to_string(&susi_local::recipe::starter_recipe(
        "mcp-guard",
        "MCP Guard",
    ))
    .unwrap();
    let invalid_recipe_json = json!({
        "schema": "susi.user-dsl/v1",
        "id": "invalid-op-recipe",
        "title": "Bad Operator",
        "requires_approval": false,
        "rules": [
            { "id": "r1", "label": "Bad", "metric": "x", "op": "not_an_op", "threshold": 1.0 }
        ]
    })
    .to_string();
    let mut too_many_inputs = serde_json::Map::new();
    for i in 0..=susi_local::recipe::MAX_INPUTS {
        too_many_inputs.insert(format!("k{i}"), json!(1.0));
    }
    let requests = [
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"recipe_evaluate","arguments":{"recipe_json":recipe_json}}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"recipe_evaluate","arguments":{"recipe_json":invalid_recipe_json,"approved":true}}}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"recipe_evaluate","arguments":{"recipe_json":recipe_json,"inputs":too_many_inputs,"approved":true}}}),
    ];
    let mut child = Command::new(bin())
        .args(["mcp", "--state-dir", dir.path().to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        for req in &requests {
            writeln!(stdin, "{req}").unwrap();
        }
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let replies: Vec<Value> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(replies.len(), 3);
    assert_eq!(replies[0]["result"]["isError"], true);
    assert!(replies[0]["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("requires explicit approval"));
    assert_eq!(replies[1]["result"]["isError"], true);
    assert!(replies[1]["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("invalid recipe"));
    assert_eq!(replies[2]["result"]["isError"], true);
    assert!(replies[2]["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("exceed"));
}

#[test]
fn r70_094_memory_secret_guard_concurrency_and_simulate_validation() {
    let dir = tempfile::tempdir().unwrap();
    let store = susi_local::memory::MemoryStore::new(dir.path());

    // 1. Secret-leak guard blocks credentials in content and tags without echoing them.
    let fake_aws = format!("AKIA{}", "7".repeat(16));
    let fake_ghp = ["ghp_", "1234567890", "abcdefghij"].concat();
    let fake_pem = ["-----BEGIN ", "PRIVATE KEY-----"].concat();
    for secret in [&fake_aws, &fake_ghp, &fake_pem] {
        let err = store.remember(secret, vec![]).unwrap_err();
        assert!(err.contains("secret-leak guard"), "{err}");
        assert!(!err.contains(secret), "secret leaked in error: {err}");
    }
    assert!(store
        .remember("benign note", vec![fake_ghp.clone()])
        .unwrap_err()
        .contains("secret-leak guard"));

    // 2. Concurrent remember() calls under exclusive kernel lock never lose entries.
    let threads: Vec<_> = (0..8)
        .map(|i| {
            let st = store.clone();
            thread::spawn(move || {
                st.remember(&format!("parallel entry {i}"), vec!["sync".to_owned()])
                    .unwrap();
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    let stats = store.stats().unwrap();
    assert_eq!(stats.entries, 8);

    // 3. Unix: symlinked memory.jsonl is refused and real file is 0600.
    #[cfg(unix)]
    {
        use std::os::unix::fs::{symlink, PermissionsExt as _};
        let mode = std::fs::metadata(store.file_path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let sym_dir = tempfile::tempdir().unwrap();
        let target = sym_dir.path().join("other.txt");
        std::fs::write(&target, "not memory\n").unwrap();
        symlink(&target, sym_dir.path().join("memory.jsonl")).unwrap();
        let sym_store = susi_local::memory::MemoryStore::new(sym_dir.path());
        assert!(sym_store.list(10).is_err());
        assert!(sym_store.remember("hello", vec![]).is_err());
    }

    // 4. `simulate` refuses blocked keys, invalid recipes, and > MAX_SCENARIOS.
    let recipe_path = dir.path().join("focus.json");
    Command::new(bin())
        .args(["init", recipe_path.to_str().unwrap()])
        .output()
        .unwrap();
    let bad_scenarios = dir.path().join("bad_scenarios.json");
    std::fs::write(
        &bad_scenarios,
        json!({ "poison": { "__proto__": 1.0 } }).to_string(),
    )
    .unwrap();
    let out = Command::new(bin())
        .args([
            "simulate",
            recipe_path.to_str().unwrap(),
            "--scenarios",
            bad_scenarios.to_str().unwrap(),
            "--approve",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("forbidden"));

    let mut too_many = serde_json::Map::new();
    for i in 0..=susi_local::recipe::MAX_SCENARIOS {
        too_many.insert(format!("s{i}"), json!({ "completed_blocks": 3 }));
    }
    let many_path = dir.path().join("many.json");
    std::fs::write(&many_path, Value::Object(too_many).to_string()).unwrap();
    let out = Command::new(bin())
        .args([
            "simulate",
            recipe_path.to_str().unwrap(),
            "--scenarios",
            many_path.to_str().unwrap(),
            "--approve",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("exceeds"));
}
