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
                        "inputs": { "type": "object", "additionalProperties": { "type": "number" } },
                        "approved": { "type": "boolean" }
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
            let validation = validate_recipe(&recipe);
            if !validation.valid {
                return Ok(tool_text_result(
                    format!(
                        "invalid recipe `{}`: {}",
                        recipe.id,
                        validation.errors.join("; ")
                    ),
                    true,
                ));
            }
            let mut overrides = BTreeMap::new();
            if let Some(obj) = args.get("inputs").and_then(Value::as_object) {
                if obj.len() > crate::recipe::MAX_INPUTS {
                    return Ok(tool_text_result(
                        format!("supplied inputs exceed {} limit", crate::recipe::MAX_INPUTS),
                        true,
                    ));
                }
                for (k, v) in obj {
                    if crate::expr::is_blocked_key(k) {
                        return Ok(tool_text_result(
                            format!("input key `{k}` is forbidden"),
                            true,
                        ));
                    }
                    let Some(num) = v.as_f64().filter(|n| n.is_finite()) else {
                        return Ok(tool_text_result(
                            format!("input `{k}` must be a finite number"),
                            true,
                        ));
                    };
                    overrides.insert(k.clone(), num);
                }
            }
            let mut combined_keys: std::collections::BTreeSet<&str> =
                recipe.sample_inputs.keys().map(String::as_str).collect();
            combined_keys.extend(overrides.keys().map(String::as_str));
            if combined_keys.len() > crate::recipe::MAX_INPUTS {
                return Ok(tool_text_result(
                    format!(
                        "combined recipe inputs exceed {} limit",
                        crate::recipe::MAX_INPUTS
                    ),
                    true,
                ));
            }
            let approved = args
                .get("approved")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if recipe.requires_approval && !approved {
                return Ok(tool_text_result(
                    format!(
                        "recipe `{}` requires explicit approval; pass `\"approved\": true` to evaluate",
                        recipe.id
                    ),
                    true,
                ));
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

    // R67-086 / JSON-RPC 2.0 §4.1: any request omitting `"id"` is a notification;
    // the server must never emit a response (including `-32601`) for notifications.
    let id = id_opt?;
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

/// Drains the remainder of an oversized stdio frame up to `\n` or EOF in O(1) memory.
fn drain_until_newline<R: BufRead>(reader: &mut R) -> Result<(), String> {
    loop {
        let filled = reader
            .fill_buf()
            .map_err(|e| format!("failed draining oversized MCP input: {e}"))?;
        if filled.is_empty() {
            return Ok(());
        }
        if let Some(pos) = filled.iter().position(|&b| b == b'\n') {
            reader.consume(pos + 1);
            return Ok(());
        }
        let len = filled.len();
        reader.consume(len);
    }
}

/// Runs the MCP `2025-11-25` stdio server over `reader` and `writer`.
pub fn serve_stdio<R: BufRead, W: Write>(
    mut reader: R,
    mut writer: W,
    state_dir: &Path,
) -> Result<(), String> {
    use std::io::Read as _;

    let store = MemoryStore::new(state_dir);
    let mut buf = Vec::new();
    let frame_cap = u64::try_from(MAX_RPC_LINE_BYTES)
        .unwrap_or(u64::MAX - 1)
        .saturating_add(1);
    loop {
        buf.clear();
        // R67-086: read bounded frames via `take(MAX_RPC_LINE_BYTES + 1)` so a newline-free
        // payload cannot exhaust RAM before the size check runs.
        let n = reader
            .by_ref()
            .take(frame_cap)
            .read_until(b'\n', &mut buf)
            .map_err(|e| format!("failed reading MCP input: {e}"))?;
        if n == 0 {
            break;
        }
        if buf.len() > MAX_RPC_LINE_BYTES {
            if buf.last() != Some(&b'\n') {
                drain_until_newline(&mut reader)?;
            }
            let err = rpc_err(Value::Null, -32700, "request line exceeds 512 KiB limit");
            writeln!(writer, "{err}").map_err(|e| format!("failed writing MCP output: {e}"))?;
            writer
                .flush()
                .map_err(|e| format!("failed flushing MCP output: {e}"))?;
            continue;
        }
        let line = match std::str::from_utf8(&buf) {
            Ok(s) => s,
            Err(e) => {
                let err = rpc_err(Value::Null, -32700, &format!("invalid UTF-8: {e}"));
                writeln!(writer, "{err}")
                    .map_err(|we| format!("failed writing MCP output: {we}"))?;
                writer
                    .flush()
                    .map_err(|fe| format!("failed flushing MCP output: {fe}"))?;
                continue;
            }
        };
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

#[cfg(test)]
mod tests {
    use super::{serve_stdio, MAX_RPC_LINE_BYTES};
    use serde_json::Value;

    #[test]
    fn r67_086_bounds_oversized_frames_and_suppresses_all_jsonrpc_notifications(
    ) -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let mut input = vec![b'a'; MAX_RPC_LINE_BYTES + 1024];
        input.push(b'\n');
        input.extend_from_slice(
            br#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":99}}"#,
        );
        input.push(b'\n');
        input.extend_from_slice(br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
        input.push(b'\n');
        input.extend_from_slice(br#"{"jsonrpc":"2.0","id":7,"method":"ping"}"#);
        input.push(b'\n');

        let mut output = Vec::new();
        serve_stdio(std::io::Cursor::new(input), &mut output, dir.path())?;

        let text = String::from_utf8(output).map_err(|e| e.to_string())?;
        let lines: Vec<&str> = text.lines().collect();
        if lines.len() != 2 {
            return Err(format!(
                "expected exactly 2 replies (oversized error + ping), got {}: {text}",
                lines.len()
            ));
        }
        let first: Value = serde_json::from_str(lines[0]).map_err(|e| e.to_string())?;
        if first["error"]["code"].as_i64() != Some(-32700) {
            return Err(format!(
                "expected -32700 parse error on oversized frame: {first}"
            ));
        }
        let second: Value = serde_json::from_str(lines[1]).map_err(|e| e.to_string())?;
        if second["id"].as_i64() != Some(7) || !second["result"].is_object() {
            return Err(format!(
                "expected ping result for id=7 after drain/notifications: {second}"
            ));
        }
        Ok(())
    }

    #[test]
    fn r67_086_newline_free_oversized_eof_frame_emits_error_without_oom() -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let input = vec![b'x'; MAX_RPC_LINE_BYTES + 4096];
        let mut output = Vec::new();
        serve_stdio(std::io::Cursor::new(input), &mut output, dir.path())?;
        let text = String::from_utf8(output).map_err(|e| e.to_string())?;
        let reply: Value = serde_json::from_str(text.trim()).map_err(|e| e.to_string())?;
        if reply["error"]["code"].as_i64() != Some(-32700) {
            return Err(format!(
                "expected -32700 on newline-free oversized frame: {reply}"
            ));
        }
        Ok(())
    }
}
