# `@aesoteric/cli`

Local developer and CI CLI (`aesoteric`) built on `@aesoteric/core`.

## Commands

- `aesoteric login --api-key <key>` — Persist credentials in `~/.config/aesoteric/config.json` (`chmod 600`).
- `aesoteric account [--json] [--api-key <key>] [--base-url <url>]` (alias: `aesoteric whoami`) — Inspect active account, bound staking wallet, daily `$AIKEK` allowance, and billing status (with automatic `/v1/key` fallback for capped keys or older servers).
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
