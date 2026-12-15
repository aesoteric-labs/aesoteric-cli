# Contributing to Aesoteric CLI

Thank you for contributing to `aesoteric-cli`!

## Development Setup

Requirements:
- Node.js `>= 22.19.0`
- `git` and `rg` (ripgrep) on `PATH`
- Optional: `ruff` (for `--static-check`) and Docker (for air-gapped sandbox tests)

```bash
npm install
npm run build
npm run typecheck
npm test
```

## Guidelines

1. **Conventional Commits:** Use `feat:`, `fix:`, `security:`, `refactor:`, `test:`, `docs:`, `chore:`.
2. **Security-First Engineering:**
   - Never expose write or shell tools to read-only review/scan/triage workflows.
   - Maintain strict prompt-injection separation (`messages[0]` trusted system vs `messages[1]` nonce-framed untrusted snapshot).
   - Confine all filesystem reads and writes strictly inside repository roots using `lstatSync` symlink checks and `.git/` exclusions.
   - Enforce `chmod 600` on local config and SQLite state files.
3. **Testing:** Add unit/integration tests under `packages/*/test/` and ensure `npm run build && npm run typecheck && npm test` passes with zero errors.
