# Threat Model — `acme/cloud-billing` (Example)

> **Security Boundary:** In production reviews, `THREAT_MODEL.md` is loaded strictly from the protected base branch (`baseSha`) via `git ls-tree` + `git show` so untrusted pull requests cannot tamper with threat assumptions. Keep entries concrete and grounded in real components, routes, and invariants.

---

## 1. System Architecture & Trust Boundaries

1. **Public Internet → Edge Ingress → API Gateway (`src/gateway/`):**
   - Public REST/JSON endpoints (`/v1/usage`, `/v1/invoices`, `/v1/webhooks/stripe`) fronted by rate-limiting and tenant-scoping middleware in `src/gateway/middleware.py`.
   - Internal observability endpoints (`/metrics`, `/healthz/detail`) MUST NOT be exposed on the public Ingress.
   - Downstream worker services trust gateway-derived tenant headers (`X-Acme-Tenant-Id`) — the gateway must strip any client-supplied copies before forwarding.

2. **Customer Portal (`web/`) → Billing Control Plane (`src/billing/`):**
   - Authenticated API handlers (`accounts.py`, `subscriptions.py`, `credits.py`, `invoices.py`, `pricing_callback.py`, `admin.py`).
   - Backed by PostgreSQL, Redis, Stripe Billing API, and an async settlement worker (`src/workers/settlement.py`).

3. **External Webhooks & CI/CD Surfaces:**
   - Inbound Stripe webhooks (`POST /v1/webhooks/stripe` in `src/billing/webhooks.py`) and replay job (`src/workers/event_replay.py`).
   - OAuth login (`src/auth/oauth.py`), API key management (`src/auth/keys.py`), and `.github/workflows/` CI pipelines.

---

## 2. Critical Assets & Security Invariants

### A. Multi-Tenant Isolation & Zero-Leakage Data Handling
- **Tenant Scoping (`src/gateway/middleware.py`, `src/billing/accounts.py`):**
  - Every tenant-scoped query MUST derive `tenant_id` solely from the verified session or API key — never from query parameters, JSON body fields, or spoofable request headers.
  - **Fail-closed invariant:** Requests lacking a verified tenant context MUST be rejected with `401`/`403` before reaching downstream handlers or caches.
- **Secret & PII Hygiene:**
  - Raw API keys, webhook signing secrets, payment tokens, and customer payloads MUST NEVER be written to structured logs, Prometheus metric labels, or external HTTP error responses.

### B. Billing, Credits & Settlement Integrity
- **Atomic Balance & Quota Enforcement (`src/billing/credits.py`, `src/billing/pricing_callback.py`, `src/workers/settlement.py`):**
  - Concurrent requests must not bypass prepaid credit or usage quota caps via check-then-act races.
  - Promotional credits and trial grants must enforce idempotency keys and deduplication so throwaway accounts cannot claim unbounded credits.
  - Settlement cursor advancement must not skip failed charges or double-bill retried events.

### C. Authentication, Authorization & CSRF Protection
- **Admin Routes (`src/billing/admin.py`, `src/auth/guards.py`):**
  - Every `/admin/*` endpoint MUST verify an admin credential using constant-time comparison (`hmac.compare_digest`) — never trust `X-Forwarded-For` or unverified headers for privilege elevation.
- **Browser Session Security (`src/auth/sessions.py`, `src/auth/oauth.py`):**
  - Cookie-authenticated state-changing endpoints MUST enforce `Origin` / CSRF token validation.
  - OAuth callbacks MUST validate `state` and require verified email addresses before linking accounts.

### D. Webhooks, SSRF & CI Supply Chain
- **Stripe Webhook Verification (`src/billing/webhooks.py`):**
  - `POST /v1/webhooks/stripe` MUST verify `Stripe-Signature` against the raw request body before parsing or mutating database state.
- **SSRF Prevention (`src/gateway/proxy.py`, `src/billing/exports.py`):**
  - User-supplied webhook callback URLs or export destinations MUST validate scheme (`https://` only) and block private, loopback, and cloud metadata IP ranges (`169.254.169.254`, `10.0.0.0/8`, `127.0.0.0/8`, `::1`).
- **GitHub Actions Security (`.github/workflows/`):**
  - Workflows MUST NOT interpolate untrusted PR titles, branch names, or commit messages directly into `run:` shell scripts or expose production secrets to fork PRs.

---

## 3. Out-of-Scope / Non-Goals for Security Auditor
- Do NOT report generic best-practice checklists ("add HSTS", "add WAF", "consider extra rate limits") without a concrete, reachable vulnerability in the code under review.
- Do NOT report theoretical timing or DoS issues on public non-secret endpoints without a realistic exploit path and measurable impact.
