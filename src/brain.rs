// SPDX-License-Identifier: Apache-2.0
//! OpenAI-compatible BYOK and local Ollama model listing and chat client.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::http::request_json;
use crate::memory::MemoryEntry;
use crate::recipe::Recipe;

pub const DEFAULT_BASE_URL: &str = "http://127.0.0.1:11434/v1";
pub const DEFAULT_MODEL: &str = "llama3.2";

#[derive(Debug, Clone)]
pub struct BrainConfig {
    pub base_url: String,
    pub model: String,
    pub api_key: Option<String>,
    pub timeout_secs: u64,
}

impl Default for BrainConfig {
    fn default() -> Self {
        Self {
            base_url: DEFAULT_BASE_URL.to_owned(),
            model: DEFAULT_MODEL.to_owned(),
            api_key: None,
            timeout_secs: 60,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    pub prompt_tokens: Option<u64>,
    pub completion_tokens: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatReply {
    pub model: String,
    pub content: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage: Option<Usage>,
}

fn normalized_base(raw: &str) -> String {
    raw.trim().trim_end_matches('/').to_owned()
}

/// Lists available model IDs from an OpenAI-compatible `/models` endpoint or
/// an Ollama `/api/tags` endpoint.
pub fn list_models(cfg: &BrainConfig) -> Result<Vec<String>, String> {
    let base = normalized_base(&cfg.base_url);
    let url = if base.ends_with("/api/tags") || base.ends_with("/models") {
        base
    } else if base.ends_with("/v1") {
        format!("{base}/models")
    } else {
        format!("{base}/v1/models")
    };
    let resp = request_json(
        "GET",
        &url,
        cfg.api_key.as_deref(),
        None,
        Duration::from_secs(cfg.timeout_secs),
    )?;
    if resp.status >= 400 {
        return Err(format!("model listing failed with HTTP {}", resp.status));
    }
    let body = resp.json()?;
    let mut ids = Vec::new();
    if let Some(items) = body.get("data").and_then(Value::as_array) {
        for item in items {
            if let Some(id) = item.get("id").and_then(Value::as_str) {
                ids.push(id.to_owned());
            }
        }
    } else if let Some(items) = body.get("models").and_then(Value::as_array) {
        for item in items {
            if let Some(name) = item
                .get("name")
                .or_else(|| item.get("model"))
                .and_then(Value::as_str)
            {
                ids.push(name.to_owned());
            }
        }
    }
    ids.sort();
    ids.dedup();
    Ok(ids)
}

fn build_system_prompt(memories: &[MemoryEntry], recipe: Option<&Recipe>) -> String {
    let mut parts = vec![
        "You are susi-local, a calm local-first assistant running without runtime code execution."
            .to_owned(),
    ];
    if let Some(r) = recipe {
        let mut block = format!("Active declarative recipe: {} ({}).", r.title, r.id);
        if !r.role.trim().is_empty() {
            block.push_str(&format!(" Role: {}.", r.role.trim()));
        }
        if !r.meta_template.trim().is_empty() {
            block.push_str(&format!(" Guidance: {}", r.meta_template.trim()));
        }
        if !r.verification_rules.is_empty() {
            block.push_str(" Rules: ");
            block.push_str(&r.verification_rules.join("; "));
        }
        parts.push(block);
    }
    if !memories.is_empty() {
        let mut mem_lines = vec!["Relevant local memory:".to_owned()];
        for m in memories {
            mem_lines.push(format!("- {}", m.content));
        }
        parts.push(mem_lines.join("\n"));
    }
    parts.join("\n\n")
}

/// Sends a single chat completion request to an OpenAI-compatible
/// `/chat/completions` endpoint using `cfg`, optional `recipe`, and `memories`.
pub fn chat(
    cfg: &BrainConfig,
    prompt: &str,
    memories: &[MemoryEntry],
    recipe: Option<&Recipe>,
) -> Result<ChatReply, String> {
    let clean_prompt = prompt.trim();
    if clean_prompt.is_empty() {
        return Err("chat prompt cannot be empty".to_owned());
    }
    let base = normalized_base(&cfg.base_url);
    let url = if base.ends_with("/chat/completions") {
        base
    } else if base.ends_with("/v1") {
        format!("{base}/chat/completions")
    } else {
        format!("{base}/v1/chat/completions")
    };
    let system_prompt = build_system_prompt(memories, recipe);
    let payload = json!({
        "model": cfg.model,
        "messages": [
            { "role": "system", "content": system_prompt },
            { "role": "user", "content": clean_prompt }
        ]
    });
    let resp = request_json(
        "POST",
        &url,
        cfg.api_key.as_deref(),
        Some(&payload),
        Duration::from_secs(cfg.timeout_secs),
    )?;
    if resp.status >= 400 {
        return Err(format!("chat request failed with HTTP {}", resp.status));
    }
    let body = resp.json()?;
    let content = body
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|first| first.get("message"))
        .and_then(|msg| msg.get("content"))
        .and_then(Value::as_str)
        .ok_or_else(|| "chat response missing choices[0].message.content".to_owned())?
        .to_owned();
    let model = body
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or(&cfg.model)
        .to_owned();
    let usage = body.get("usage").map(|u| Usage {
        prompt_tokens: u.get("prompt_tokens").and_then(Value::as_u64),
        completion_tokens: u.get("completion_tokens").and_then(Value::as_u64),
    });
    Ok(ChatReply {
        model,
        content,
        usage,
    })
}
