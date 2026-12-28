// SPDX-License-Identifier: Apache-2.0
//! Standalone Apache-2.0 local-first AI recipe engine, evaluator, `SKILL.md`
//! exporter, MCP `2025-11-25` stdio server, and Ollama/BYOK CLI.
//!
//! All declarative `susi.user-dsl/v1` and `susi.marketplace-wall/v1` recipes
//! run strictly with `allow_code_execution = false` inside a fuel-bounded pure
//! arithmetic evaluator.

#![forbid(unsafe_code)]

pub mod brain;
pub mod cli;
pub mod expr;
pub mod http;
pub mod mcp;
pub mod memory;
pub mod recipe;
