# `@aesoteric/action` (`aesoteric-action@v1`)

Thin open-source GitHub Action (`runs.using: "node24"`) built directly on `@aesoteric/core` and bundled as a self-contained `dist/bin.js` artifact (no runtime `node_modules` required) for:

- **PR Code Review (`mode: review` / `auto` on `pull_request`)**: Multi-agent read-only review powered by `DeepSeek-V4.1-Flash-1214-aeso` with parallel tool calling, optional trusted `prompt` extra review instructions, live secret-redacted stderr progress logging, graceful `timeout_minutes` partial wrap-up, sticky summary updates, diff-anchored inline comments + `suggestion` blocks, SARIF 2.1.0 export, and `fail_on` severity gating.
- **Headless Automation (`mode: agent`)**: General read-only (or verified-human write-authorized) automation with optional `json_schema` structured output validation.
- **Interactive Mentions (`mode: tag` / `auto` on `issue_comment` with `@aesoteric`)**: Sticky progress comment, hardened nonce-framed untrusted comment/PR inputs, collaborator write-access gate, and 1-click Create PR links.

## Workflow Example (PR Code Review)

```yaml
name: Aesoteric Code Review

on:
  pull_request:
    types: [opened, synchronize, ready_for_review, reopened]

permissions:
  contents: read
  pull-requests: write
  issues: write

jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4
        with:
          # Required so base..head diffs and base-ref AGENTS.md/REVIEW.md/THREAT_MODEL.md resolve cleanly
          fetch-depth: 0
          # Recommended hardening (mandatory when enabling allow_bash: true so git credentials are not left on disk)
          persist-credentials: false

      - name: Run Aesoteric Review
        uses: aesoteric-labs/aesoteric-action@v1
        with:
          api_key: ${{ secrets.AESOTERIC_API_KEY }}
          github_token: ${{ secrets.GITHUB_TOKEN }}
          model: DeepSeek-V4.1-Flash-1214-aeso
          effort: high
          timeout_minutes: 15
          fail_on: high
```

## Security Model

- **Zero hardcoded secrets:** Read API keys from `${{ secrets.AESOTERIC_API_KEY }}` and GitHub tokens from `${{ secrets.GITHUB_TOKEN }}`. All posted comments, step summaries, workflow outputs, and error annotations pass through a fail-closed secret redactor (scrubbing raw, base64, base64url, `x-access-token:`-encoded, and URI-encoded variants plus truncated private key blocks).
- **Fork PR & public-repo protection:** Cross-repository fork PRs are denied by default (`allow_fork_prs: false`) across both `pull_request` and `issue_comment` events (with fail-closed PR lookup on `issue_comment`). Interactive `@aesoteric` `tag` mode requires verified human collaborator write/maintain/admin access by default (`allow_public_tag_mentions: false`).
- **Hard write-actor gate:** Delegates write/bash authorization to `@aesoteric/core`'s `createGitHubWriteAuthorization()` + `evaluateWriteAuthorization()`, blocking bots, anonymous actors, fork PRs, and users without repository write access. Always set `persist-credentials: false` on `actions/checkout` when enabling `allow_bash: true`.
- **Untrusted input isolation:** PR titles, descriptions, comments, and issue bodies are wrapped with 128-bit randomized nonce XML tags (`wrapUntrustedContent`) in user messages and are never injected into the trusted system prompt.
