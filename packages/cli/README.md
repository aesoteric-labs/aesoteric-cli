# `@aesoteric/cli`

Local developer and CI CLI (`aesoteric`) built on `@aesoteric/core`.

Full documentation: [`https://docs.aesoteric.ai/code-review`](https://docs.aesoteric.ai/code-review)

## Installation

Requires Node.js `>= 22.19.0`.

```bash
npm install -g @aesoteric/cli
aesoteric login
```

Or run directly without a global install:

```bash
npx @aesoteric/cli login
npx @aesoteric/cli review --uncommitted
```

## Commands

- `aesoteric login [--browser | --no-browser | --api-key <key> | --base-url <url> | --show]` — Sign in via 1-click browser device-code login (default in interactive TTY) or save an existing API key to `~/.config/aesoteric/config.json` (`chmod 600`), verifying `/v1/account` (with `/v1/key` fallback) and warning if `can_spend` is false.
- `aesoteric account [--json] [--api-key <key>] [--base-url <url>]` (alias: `aesoteric whoami`) — Inspect active account, bound staking wallet, daily `$AIKEK` allowance, and billing status (with automatic `/v1/key` fallback for capped keys or older servers).
- `aesoteric install-github-action [--repo <owner/repo>] [--level <mode>] [--effort <lvl>] [--fail-on <sev|none>] [--pr] [--dry-run] [--yes]` (alias: `aesoteric install-action`) — 1-click installer for `aesoteric-labs/aesoteric-action@v1`: verifies or mints an Aesoteric API key via browser login, checks `/v1/account` spend status, generates `.github/workflows/aesoteric-review.yml`, configures `AESOTERIC_API_KEY` via `gh secret set` (piped strictly over stdin), and optionally opens a ready-to-merge PR.
- `aesoteric review [--uncommitted | --base <ref> | --commit <sha> | --pr <n>]` — Multi-agent read-only code & security review (`--json`, `--sarif`, `--agent` NDJSON, `--prompt-only`, `--fail-on <severity>`, `--fix` on local targets).
- `aesoteric ultrareview [options]` — Deep multi-rollout review with secret-scanned local bundles and optional Docker sandbox PoC validation.
- `aesoteric agent --prompt <text> [--json-schema <json>] [--write]` — Read-only (or explicitly write-authorized) automation loop.
- `aesoteric fix --session <id>` — Apply fixes for findings saved from a local review session (refuses remote PR provenance on host).
- `aesoteric security <threat-model | scan | validate | remediate | triage-alert>` — Daybreak security workflows.

## Exit Codes

- `0`: Success (no `--fail-on` threshold breached)
- `1`: Runtime, argument, authorization, or configuration error
- `2`: `--fail-on <severity>` threshold breached
- `130`: Interrupted (`SIGINT` / `SIGTERM`)
