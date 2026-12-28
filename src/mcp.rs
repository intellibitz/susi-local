// SPDX-License-Identifier: Apache-2.0
//! MCP `2025-11-25` stdio JSON-RPC 2.0 server exposing `susi-local` recipe
//! tools, local memory tools, and read-only resources.

use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::path::Path;

use serde_json::{json, Value};

use crate::memory::MemoryStore;
use crate::recipe::{
    evaluate_recipe, export_skill_md, parse_recipe_json, validate_recipe, USER_DSL_SCHEMA,
};

pub const MCP_PROTOCOL_VERSION: &str = "2025-11-25";
pub const MAX_RPC_LINE_BYTES: usize = 512 * 1024;

fn rpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn rpc_err(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message },
    })
}

fn tools_list_payload() -> Value {
    json!({
        "tools": [
            {
                "name": "recipe_validate",
                "description": "Validate a susi.user-dsl/v1 or susi.marketplace-wall/v1 recipe JSON string.",
                "inputSchema": {
                    "type": "object",
                    "required": ["recipe_json"],
                    "properties": {
                        "recipe_json": { "type": "string" }
                    }
                }
            },
            {
                "name": "recipe_evaluate",
                "description": "Evaluate a declarative recipe deterministically with optional numeric input overrides.",
                "inputSchema": {
                    "type": "object",
                    "required": ["recipe_json"],
                    "properties": {
                        "recipe_json": { "type": "string" },
                        "inputs": { "type": "object", "additionalProperties": { "type": "number" } }
                    }
                }
            },
            {
                "name": "recipe_export_skill",
                "description": "Export a declarative recipe JSON string into Agent Skill Markdown (SKILL.md).",
                "inputSchema": {
                    "type": "object",
                    "required": ["recipe_json"],
                    "properties": {
                        "recipe_json": { "type": "string" }
                    }
                }
            },
            {
                "name": "memory_remember",
                "description": "Store a short note in the local-first JSONL memory store.",
                "inputSchema": {
                    "type": "object",
                    "required": ["content"],
                    "properties": {
                        "content": { "type": "string" },
                        "tags": { "type": "array", "items": { "type": "string" } }
                    }
                }
            },
            {
                "name": "memory_recall",
                "description": "Search local-first memory entries by query terms.",
                "inputSchema": {
                    "type": "object",
                    "required": ["query"],
                    "properties": {
                        "query": { "type": "string" },
                        "limit": { "type": "integer", "minimum": 1, "maximum": 100 }
                    }
                }
            }
        ]
    })
}

fn tool_text_result(text: String, is_error: bool) -> Value {
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": is_error,
    })
}

fn handle_tool_call(params: &Value, store: &MemoryStore) -> Result<Value, String> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| "tools/call missing string `name`".to_owned())?;
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    match name {
        "recipe_validate" => {
            let raw = args
                .get("recipe_json")
                .and_then(Value::as_str)
                .ok_or_else(|| "recipe_validate requires `recipe_json`".to_owned())?;
            let recipe = match parse_recipe_json(raw) {
                Ok(r) => r,
                Err(err) => return Ok(tool_text_result(err, true)),
            };
            let report = validate_recipe(&recipe);
            let txt = serde_json::to_string_pretty(&report)
                .map_err(|e| format!("failed formatting validation report: {e}"))?;
            Ok(tool_text_result(txt, !report.valid))
        }
        "recipe_evaluate" => {
            let raw = args
                .get("recipe_json")
                .and_then(Value::as_str)
                .ok_or_else(|| "recipe_evaluate requires `recipe_json`".to_owned())?;
            let recipe = match parse_recipe_json(raw) {
                Ok(r) => r,
                Err(err) => return Ok(tool_text_result(err, true)),
            };
            let mut overrides = BTreeMap::new();
            if let Some(obj) = args.get("inputs").and_then(Value::as_object) {
                for (k, v) in obj {
                    let Some(num) = v.as_f64() else {
                        return Ok(tool_text_result(
                            format!("input `{k}` must be a finite number"),
                            true,
                        ));
                    };
                    overrides.insert(k.clone(), num);
                }
            }
            let report = evaluate_recipe(&recipe, &overrides);
            let txt = serde_json::to_string_pretty(&report)
                .map_err(|e| format!("failed formatting evaluation report: {e}"))?;
            Ok(tool_text_result(txt, !report.formula_errors.is_empty()))
        }
        "recipe_export_skill" => {
            let raw = args
                .get("recipe_json")
                .and_then(Value::as_str)
                .ok_or_else(|| "recipe_export_skill requires `recipe_json`".to_owned())?;
            let recipe = match parse_recipe_json(raw) {
                Ok(r) => r,
                Err(err) => return Ok(tool_text_result(err, true)),
            };
            Ok(tool_text_result(export_skill_md(&recipe), false))
        }
        "memory_remember" => {
            let content = args
                .get("content")
                .and_then(Value::as_str)
                .ok_or_else(|| "memory_remember requires `content`".to_owned())?;
            let tags: Vec<String> = args
                .get("tags")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            match store.remember(content, tags) {
                Ok(entry) => {
                    let txt = serde_json::to_string_pretty(&entry)
                        .map_err(|e| format!("failed encoding entry: {e}"))?;
                    Ok(tool_text_result(txt, false))
                }
                Err(err) => Ok(tool_text_result(err, true)),
            }
        }
        "memory_recall" => {
            let query = args
                .get("query")
                .and_then(Value::as_str)
                .ok_or_else(|| "memory_recall requires `query`".to_owned())?;
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .map_or(10usize, |n| n.clamp(1, 100) as usize);
            match store.recall(query, limit) {
                Ok(entries) => {
                    let txt = serde_json::to_string_pretty(&entries)
                        .map_err(|e| format!("failed encoding entries: {e}"))?;
                    Ok(tool_text_result(txt, false))
                }
                Err(err) => Ok(tool_text_result(err, true)),
            }
        }
        other => Err(format!("unknown tool `{other}`")),
    }
}

fn handle_resource_read(params: &Value, store: &MemoryStore) -> Result<Value, String> {
    let uri = params
        .get("uri")
        .and_then(Value::as_str)
        .ok_or_else(|| "resources/read missing string `uri`".to_owned())?;
    match uri {
        "susi-local://memory/stats" => {
            let stats = store.stats()?;
            let text = serde_json::to_string_pretty(&stats)
                .map_err(|e| format!("failed encoding memory stats: {e}"))?;
            Ok(json!({
                "contents": [{ "uri": uri, "mimeType": "application/json", "text": text }]
            }))
        }
        "susi-local://recipes/schema" => {
            let schema = json!({
                "schema": USER_DSL_SCHEMA,
                "allow_code_execution": false,
                "required": ["id", "title"],
                "optional": ["summary", "domain", "role", "meta_template", "domain_triggers", "sample_inputs", "formulas", "rules", "requires_approval"]
            });
            let text = serde_json::to_string_pretty(&schema)
                .map_err(|e| format!("failed encoding schema: {e}"))?;
            Ok(json!({
                "contents": [{ "uri": uri, "mimeType": "application/json", "text": text }]
            }))
        }
        other => Err(format!("unknown resource `{other}`")),
    }
}

fn dispatch(msg: &Value, store: &MemoryStore) -> Option<Value> {
    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
    let id_opt = msg.get("id").cloned();
    let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));

    if method == "notifications/initialized" && id_opt.is_none() {
        return None;
    }
    let id = id_opt.unwrap_or(Value::Null);
    let reply = match method {
        "initialize" => rpc_ok(
            id,
            json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {},
                    "resources": {}
                },
                "serverInfo": {
                    "name": "susi-local",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }),
        ),
        "ping" => rpc_ok(id, json!({})),
        "tools/list" => rpc_ok(id, tools_list_payload()),
        "tools/call" => match handle_tool_call(&params, store) {
            Ok(res) => rpc_ok(id, res),
            Err(err) => rpc_err(id, -32602, &err),
        },
        "resources/list" => rpc_ok(
            id,
            json!({
                "resources": [
                    {
                        "uri": "susi-local://memory/stats",
                        "name": "Local Memory Stats",
                        "mimeType": "application/json"
                    },
                    {
                        "uri": "susi-local://recipes/schema",
                        "name": "Declarative Recipe Schema",
                        "mimeType": "application/json"
                    }
                ]
            }),
        ),
        "resources/read" => match handle_resource_read(&params, store) {
            Ok(res) => rpc_ok(id, res),
            Err(err) => rpc_err(id, -32602, &err),
        },
        other => rpc_err(id, -32601, &format!("method not found: {other}")),
    };
    Some(reply)
}

/// Runs the MCP `2025-11-25` stdio server over `reader` and `writer`.
pub fn serve_stdio<R: BufRead, W: Write>(
    mut reader: R,
    mut writer: W,
    state_dir: &Path,
) -> Result<(), String> {
    let store = MemoryStore::new(state_dir);
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("failed reading MCP input: {e}"))?;
        if n == 0 {
            break;
        }
        if line.len() > MAX_RPC_LINE_BYTES {
            let err = rpc_err(Value::Null, -32700, "request line exceeds 512 KiB limit");
            writeln!(writer, "{err}").map_err(|e| format!("failed writing MCP output: {e}"))?;
            writer
                .flush()
                .map_err(|e| format!("failed flushing MCP output: {e}"))?;
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let msg: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err = rpc_err(Value::Null, -32700, &format!("invalid JSON: {e}"));
                writeln!(writer, "{err}")
                    .map_err(|we| format!("failed writing MCP output: {we}"))?;
                writer
                    .flush()
                    .map_err(|fe| format!("failed flushing MCP output: {fe}"))?;
                continue;
            }
        };
        if let Some(reply) = dispatch(&msg, &store) {
            let encoded = serde_json::to_string(&reply)
                .map_err(|e| format!("failed serializing MCP reply: {e}"))?;
            writeln!(writer, "{encoded}").map_err(|e| format!("failed writing MCP output: {e}"))?;
            writer
                .flush()
                .map_err(|e| format!("failed flushing MCP output: {e}"))?;
        }
    }
    Ok(())
}
