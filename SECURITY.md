# Security Policy

## Supported Versions

Security fixes are actively maintained on the latest `main` branch and the most recent published release of `aesoteric-cli` (`@aesoteric/core`, `@aesoteric/cli`, `@aesoteric/action`, `@aesoteric/integrations`).

## Reporting a Vulnerability

**Please do NOT open a public GitHub issue for security vulnerabilities.**

Instead, report vulnerabilities privately via:
1. **GitHub Security Advisories (preferred):** `https://github.com/aesoteric-labs/aesoteric-cli/security/advisories/new`
2. **Email:** `security@aesoteric.ai`

We aim to acknowledge reports within 48 hours and provide a remediation timeline after triage.

## Security Boundaries & Invariants

All pull request metadata, diffs, repository files at PR head, external SARIF/CVE alerts, and GitHub comments/issues are treated as **untrusted input**:

- Review, threat-model, scan, and alert-triage agents run with strictly read-only, path-confined tools and zero shell execution.
- Write/exec actions require a core `WriteAuthorization` grant; remote `--pr` targets are refused for host working-tree writes unless executed inside an air-gapped `DockerSandboxRunner` (`--network=none`, non-root, `--read-only`, `--cap-drop=ALL`).
- Base-ref `REVIEW.md`/`AGENTS.md`/`CLAUDE.md` and `THREAT_MODEL.md` are loaded strictly from `baseSha` via `git ls-tree` + `git show` (rejecting symlinks, submodules, >150 KB files, and >64 non-HTTP links).
- Local SQLite state lives under `~/.cache/aesoteric/` (`chmod 600`) with TTL expiry and `--ephemeral` deletion on exit.
