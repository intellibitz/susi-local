# Susi Local (`susi-local`)

**Susi Local** is the standalone **Apache-2.0 developer reference CLI and recipe
engine** for authoring, validating, simulating, and running free declarative
`susi.user-dsl/v1` and `susi.marketplace-wall/v1` recipes (`allow_code_execution: false`)
with local Ollama or OpenAI-compatible BYOK models and an MCP `2025-11-25` stdio
server.

## Role & Licensing Boundary

- **Developer reference CLI — not a second consumer app:** **Susi Buddy Free**
  ([susi.thevar.cc](https://susi.thevar.cc)) is the single consumer desktop,
  mobile, and web app across Windows, Linux, macOS, Android, iOS, and Web.
  **Susi Local** (`susi-local`) is a companion Apache-2.0 command-line developer
  tool for recipe authors, CI pipelines, and terminal/MCP workflows — it does
  not replace or compete with Susi Buddy.
- **Strictly free starter/community recipes & local/BYOK only:** `susi-local`
  carries **zero** paid Wall definitions, **zero** licence verification or
  licence-bypass logic, **zero** billing, **zero** cloud accounts, **zero**
  cross-device sync, and **zero** proprietary enterprise runtime crates.
- **License:** 100% open source under the [Apache License 2.0](LICENSE) with
  zero private dependencies and zero `unsafe` code (`#![forbid(unsafe_code)]`).

## The Public Susi Ecosystem Stack

| Layer | Repository | License | Purpose |
| :--- | :--- | :--- | :--- |
| **1. Consumer App Showcase & Releases** | [`intellibitz/susi-buddy`](https://github.com/intellibitz/susi-buddy) | Proprietary binaries · Apache-2.0 docs/manifests | Official **Susi Buddy Free** (`$0`) downloads, SHA-256 + Ed25519 verification metadata, package-manager manifests, and starter recipe gallery. |
| **2. Free Recipe & Skill Registry** | [`intellibitz/susi-marketplace`](https://github.com/intellibitz/susi-marketplace) | Apache-2.0 | Verified `$0` official starter & community declarative recipes (`walls/`), `SKILL.md` exports, Claude/Cursor/Gemini/MCP/A2A manifests, and shared conformance tests. |
| **3. JS Authoring & Lint Kit** | `susi-recipe-kit` (in `susi-marketplace`) | Apache-2.0 | Zero-dependency Node CLI for scaffolding, 5-layer zero-trust validation, linting, and exporting `SKILL.md` / MCP schemas. |
| **4. Rust Developer Reference Engine** | **`susi-local`** (this repo) | Apache-2.0 | Standalone Rust CLI & engine validating the exact same shared conformance fixtures (`tests/fixtures/recipe_conformance.json`), running deterministic evaluations/simulations, local JSONL memory, Ollama/BYOK chat, and MCP `2025-11-25` stdio. |

## Unified Developer Guide: Author → Validate → Run Locally → Use in Susi Buddy

1. **Author** a declarative recipe (`allow_code_execution: false`):
   ```sh
   susi-local init focus-recipe.json --id starter-daily-focus --title "Daily Focus Check"
   # or scaffold via Node in susi-marketplace:
   # node bin/susi-recipe-kit.mjs init starter-daily-focus --title "Daily Focus Check"
   ```
2. **Validate** against the shared schema, formula, rule, and safety constraints:
   ```sh
   susi-local validate focus-recipe.json --json
   # Both susi-local and susi-recipe-kit enforce the same conformance fixtures in
   # tests/fixtures/recipe_conformance.json (allow_code_execution: false, bounded math, safe keys).
   ```
3. **Run locally** with deterministic inputs, what-if scenarios, `SKILL.md` export, or local Ollama/BYOK:
   ```sh
   susi-local run focus-recipe.json --input completed_blocks=3 --input planned_blocks=4 --approve --json
   susi-local simulate focus-recipe.json --scenarios scenarios.json --json
   susi-local export-skill focus-recipe.json --out SKILL.md
   susi-local chat "Plan my top 3 priorities" --recipe focus-recipe.json
   ```
4. **Use in Susi Buddy:**
   - Open **Susi Buddy Free** (Web at [susi.thevar.cc/buddy](https://susi.thevar.cc/buddy) or Desktop/Mobile from [susi.thevar.cc/downloads](https://susi.thevar.cc/downloads)).
   - Import your verified recipe JSON or `SKILL.md` under **Settings → Marketplace**, or submit a free Apache-2.0 recipe through the [Marketplace issue form](https://github.com/intellibitz/susi-marketplace/issues/new?template=submit_free_wall.yml) or the in-app submission flow.

## Safety Model

- **Zero runtime code generation:** Recipes with `allow_code_execution: true`
  are rejected fail-closed at parse and validation time.
- **Fuel-bounded pure arithmetic:** Formulas execute inside a small recursive
  descent evaluator with explicit byte, depth, node, and step ceilings.
  Division by zero, non-finite numbers, and prototype-pollution keys
  (`__proto__`, `constructor`, `prototype`) are refused.
- **Loopback-only plaintext HTTP:** Plain `http://` requests are permitted only
  for loopback addresses (`127.0.0.1`, `localhost`, `::1`). All remote endpoints
  require TLS verified against the operating system trust store via pure-Rust
  `rustls` + `graviola`, with redirects disabled and cloud metadata / link-local
  hosts blocked.
- **Local-first storage:** Personal memory entries live on disk as JSONL
  (`<state_dir>/memory.jsonl`), written atomically with mode `0600` on Unix and
  symlink checks.

## Install

```sh
cargo install --path .
```

## Commands

```sh
# Scaffold a starter declarative recipe
susi-local init focus-recipe.json --id my-focus --title "Daily Focus Check"

# Validate schema, formulas, rules, and SHA-256 digest
susi-local validate focus-recipe.json [--json]

# Evaluate a recipe deterministically (exit 2 when a required rule fails)
susi-local run focus-recipe.json [--input key=val]... [--inputs file.json] [--approve] [--json]

# Compare up to 32 named what-if scenarios
susi-local simulate focus-recipe.json --scenarios scenarios.json [--json]

# Export a recipe as an Agent Skill (SKILL.md)
susi-local export-skill focus-recipe.json [--out SKILL.md]

# Local-first personal memory
susi-local memory remember "Prefer morning deep-work blocks" --tag habit
susi-local memory recall "morning focus" [--limit 5]
susi-local memory list [--limit 20]
susi-local memory forget <entry-id>

# Local Ollama or OpenAI-compatible BYOK endpoints
susi-local models [--base-url http://127.0.0.1:11434/v1] [--json]
susi-local chat "Plan my top 3 priorities" [--base-url URL] [--model MODEL] [--recipe focus-recipe.json] [--no-memory] [--json]

# MCP 2025-11-25 stdio server (tools & resources for recipes and local memory)
susi-local mcp [--state-dir /path/to/state]
```

## Environment Variables

| Variable | Purpose | Default |
| :--- | :--- | :--- |
| `SUSI_LOCAL_BASE_URL` | Ollama or OpenAI-compatible API base URL | `http://127.0.0.1:11434/v1` |
| `SUSI_LOCAL_MODEL` | Default model ID for `susi-local chat` | `llama3.2` |
| `SUSI_LOCAL_API_KEY` | Optional Bearer API key for `susi-local chat` / `models` (never printed) | unset |
| `SUSI_LOCAL_STATE_DIR` | Directory holding `memory.jsonl` | `$XDG_DATA_HOME/susi-local` or `$HOME/.susi-local` |
