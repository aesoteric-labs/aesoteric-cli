import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { compile } from "@earendil-works/pi-schema";
import {
  DEFAULT_MAX_TURNS_PARTITION,
  DEFAULT_MAX_TURNS_SURVEY,
  DEFAULT_MAX_TURNS_SYNTHESIZE,
  DEFAULT_SOFT_WRAP_UP_TURNS,
  DEFAULT_SURVEY_CONCURRENCY,
  SubmitSubsystemSurveyParams,
  SubmitThreatModelParams,
  SubmitTmPartitionParams,
  THREAT_MODEL_METADATA_VERSION,
  buildRepoInventory,
  classifyFileLanguage,
  extractCitedPath,
  extractHumanEditedSections,
  formatRepoInventorySummary,
  formatThreatModelMetadataFooter,
  generateThreatModel,
  globToRegExp,
  parseThreatModelMetadata,
  renderThreatModelMarkdown,
  validatePartitionSubmission,
} from "../src/workflows/security/index.js";

function git(cwd: string, args: string[]): string {
  return execFileSync("git", args, {
    cwd,
    encoding: "utf8",
    env: {
      PATH: process.env.PATH ?? "/usr/bin:/bin",
      GIT_AUTHOR_NAME: "Test Author",
      GIT_AUTHOR_EMAIL: "test@aesoteric.ai",
      GIT_COMMITTER_NAME: "Test Author",
      GIT_COMMITTER_EMAIL: "test@aesoteric.ai",
    },
  }).trim();
}

function writeFileRel(root: string, rel: string, content: string): void {
  const full = path.join(root, rel);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content, "utf8");
}

function writeSseToolCallResponse(
  res: http.ServerResponse,
  toolCallId: string,
  toolName: string,
  argsObj: unknown,
): void {
  res.writeHead(200, {
    "content-type": "text/event-stream",
    "cache-control": "no-cache",
    connection: "close",
  });
  const argsJson = JSON.stringify(argsObj);
  const chunk1 = {
    id: `chatcmpl-${toolCallId}`,
    object: "chat.completion.chunk",
    created: Math.floor(Date.now() / 1000),
    model: "DeepSeek-V4.1-Flash-1214-aeso",
    choices: [
      {
        index: 0,
        delta: {
          role: "assistant",
          tool_calls: [
            {
              index: 0,
              id: toolCallId,
              type: "function",
              function: { name: toolName, arguments: argsJson },
            },
          ],
        },
        finish_reason: null,
      },
    ],
  };
  const chunk2 = {
    id: `chatcmpl-${toolCallId}`,
    object: "chat.completion.chunk",
    created: Math.floor(Date.now() / 1000),
    model: "DeepSeek-V4.1-Flash-1214-aeso",
    choices: [{ index: 0, delta: {}, finish_reason: "tool_calls" }],
    usage: {
      prompt_tokens: 1200,
      completion_tokens: 180,
      total_tokens: 1380,
      prompt_tokens_details: { cached_tokens: 1000 },
    },
  };
  res.write(`data: ${JSON.stringify(chunk1)}\n\n`);
  res.write(`data: ${JSON.stringify(chunk2)}\n\n`);
  res.write("data: [DONE]\n\n");
  res.end();
}

interface CapturedWireCall {
  model: string;
  temperature?: number;
  top_p?: number;
  max_tokens?: number;
  reasoning_effort?: string;
  messages: Array<{ role: string; content: unknown; tool_calls?: unknown[] }>;
}

async function startMockOpenAiServer(
  handler: (body: CapturedWireCall, callIndex: number, res: http.ServerResponse) => void,
): Promise<{
  baseUrl: string;
  calls: CapturedWireCall[];
  close: () => Promise<void>;
}> {
  const calls: CapturedWireCall[] = [];
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk) => chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)));
    req.on("end", () => {
      const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8")) as CapturedWireCall;
      const idx = calls.length;
      calls.push(parsed);
      handler(parsed, idx, res);
    });
  });

  await new Promise<void>((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const addr = server.address();
  assert.ok(addr && typeof addr === "object");

  return {
    baseUrl: `http://127.0.0.1:${addr.port}/v1`,
    calls,
    close: () => new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}

function getAllMessageText(messages: CapturedWireCall["messages"]): string {
  return messages
    .map((m) => (typeof m.content === "string" ? m.content : JSON.stringify(m.content ?? "")))
    .join("\n");
}

function createSamplePolyglotRepo(): { dir: string; headSha: string; cleanup: () => void } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "aesoteric-tm-repo-"));
  git(dir, ["init", "-b", "main"]);

  // Multi-language source & manifests
  writeFileRel(dir, "AGENTS.md", "# Repo Rules\n- Always verify Stripe signatures.\n- Never expose /metrics publicly.\n");
  writeFileRel(dir, "README.md", "# Polyglot Security Test App\nMulti-service payments, auth, staking, and K8s infra.\n");
  writeFileRel(
    dir,
    "api/auth/middleware.py",
    [
      "import hmac",
      "def require_admin_bearer(header: str, secret: str) -> bool:",
      "    return hmac.compare_digest(header, f'Bearer {secret}')",
      "",
      "def verify_session_cookie(cookie: str) -> str:",
      "    return cookie.split(':')[0]",
    ].join("\n"),
  );
  writeFileRel(
    dir,
    "api/billing/webhooks.py",
    [
      "def handle_stripe_webhook(raw_body: bytes, sig: str):",
      "    # Verify stripe-signature via construct_event before DB mutation",
      "    return {'ok': True}",
    ].join("\n"),
  );
  writeFileRel(dir, "web/src/routes/wallet.ts", "export function connectWallet() { return true; }\n");
  writeFileRel(dir, "contracts/StakingVault.sol", "pragma solidity ^0.8.20;\ncontract StakingVault { function stake(uint256 amt) external {} }\n");
  writeFileRel(dir, "proxy/router/main.go", "package main\nfunc main() {}\n");
  writeFileRel(dir, "worker/signer/src/lib.rs", "pub fn sign_tx() {}\n");
  writeFileRel(dir, "db/migrations/001_init.sql", "CREATE TABLE accounts (id TEXT PRIMARY KEY);\n");
  writeFileRel(dir, "k8s/deploy.yaml", "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\n");
  writeFileRel(dir, "k8s/ingress.yaml", "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: public\n");
  writeFileRel(dir, ".github/workflows/ci.yml", "name: CI\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n");
  writeFileRel(dir, "docker/Dockerfile", "FROM python:3.12-slim\n");

  // Skipped noise directories & lockfiles (must be excluded by inventory!)
  writeFileRel(dir, "package-lock.json", '{"lockfileVersion": 3}\n');
  writeFileRel(dir, "pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
  writeFileRel(dir, "uv.lock", "version = 1\n");
  writeFileRel(dir, "Cargo.lock", "version = 3\n");
  writeFileRel(dir, "node_modules/evil/index.js", "module.exports = {};\n");
  writeFileRel(dir, "dist/bundle.js", "console.log('built');\n");
  writeFileRel(dir, "build/output.py", "x = 1\n");
  writeFileRel(dir, "api/__pycache__/middleware.cpython-312.pyc", "binary\n");
  writeFileRel(dir, ".venv/lib/site.py", "x = 1\n");

  git(dir, ["add", "-A"]);
  git(dir, ["commit", "-m", "feat: initial polyglot app"]);
  const headSha = git(dir, ["rev-parse", "HEAD"]);

  return {
    dir,
    headSha,
    cleanup: () => fs.rmSync(dir, { recursive: true, force: true }),
  };
}

describe("Pillar 1 — Deterministic Repo Inventory, Schemas & Human-Edit Helpers", () => {
  it("detects multi-language breakdown, workflows, K8s manifests, security candidates, and skips lockfiles/build dirs", async () => {
    const repo = createSamplePolyglotRepo();
    try {
      const inv = await buildRepoInventory(repo.dir, repo.headSha, "acme/polyglot");

      assert.equal(inv.headSha, repo.headSha);
      assert.equal(inv.repoName, "acme/polyglot");

      // Skipped build/vendor/lockfiles MUST NOT appear in allFiles
      for (const excluded of [
        "package-lock.json",
        "pnpm-lock.yaml",
        "uv.lock",
        "Cargo.lock",
        "node_modules/evil/index.js",
        "dist/bundle.js",
        "build/output.py",
        "api/__pycache__/middleware.cpython-312.pyc",
        ".venv/lib/site.py",
      ]) {
        assert.equal(inv.allFiles.includes(excluded), false, `Expected ${excluded} to be excluded`);
      }
      assert.ok(inv.skippedFilesCount >= 9);

      // Multi-language breakdown across all required Daybreak categories
      assert.equal(inv.languageBreakdown["Python"], 2);
      assert.equal(inv.languageBreakdown["TypeScript"], 1);
      assert.equal(inv.languageBreakdown["Solidity"], 1);
      assert.equal(inv.languageBreakdown["Go"], 1);
      assert.equal(inv.languageBreakdown["Rust"], 1);
      assert.equal(inv.languageBreakdown["K8s/YAML"], 2);
      assert.equal(inv.languageBreakdown["GitHub Workflows"], 1);
      assert.equal(inv.languageBreakdown["SQL Migrations"], 1);
      assert.equal(inv.languageBreakdown["Dockerfiles"], 1);

      // Candidate security entrypoints & manifests
      assert.deepEqual(inv.candidates.workflows, [".github/workflows/ci.yml"]);
      assert.ok(inv.candidates.k8sAndInfra.includes("k8s/deploy.yaml"));
      assert.ok(inv.candidates.k8sAndInfra.includes("k8s/ingress.yaml"));
      assert.ok(inv.candidates.k8sAndInfra.includes("docker/Dockerfile"));
      assert.ok(inv.candidates.authAndIdentity.includes("api/auth/middleware.py"));
      assert.ok(inv.candidates.billingAndPayments.includes("api/billing/webhooks.py"));
      assert.ok(inv.candidates.apiAndRouting.includes("api/billing/webhooks.py"));
      assert.ok(inv.candidates.apiAndRouting.includes("proxy/router/main.go"));
      assert.ok(inv.candidates.smartContractsAndCrypto.includes("contracts/StakingVault.sol"));
      assert.ok(inv.candidates.smartContractsAndCrypto.includes("worker/signer/src/lib.rs"));
      assert.ok(inv.candidates.databaseAndMigrations.includes("db/migrations/001_init.sql"));
      assert.ok(inv.candidates.docsAndRules.includes("AGENTS.md"));
      assert.ok(inv.candidates.docsAndRules.includes("README.md"));

      // Loaded governance docs
      assert.ok(inv.loadedDocs.some((d) => d.path === "AGENTS.md" && d.content.includes("Stripe signatures")));
      assert.ok(inv.loadedDocs.some((d) => d.path === "README.md"));

      // Summary formatting
      const summary = formatRepoInventorySummary(inv);
      assert.match(summary, /GitHub Workflows: 1/);
      assert.match(summary, /K8s\/YAML: 2/);
      assert.match(summary, /Solidity: 1/);
      assert.match(summary, /k8s\/ingress\.yaml/);
      assert.match(summary, /\.github\/workflows\/ci\.yml/);
    } finally {
      repo.cleanup();
    }
  });

  it("compiles all 3 stage schemas, enforces defaults, parses metadata footer, and extracts human-edited sections", () => {
    assert.equal(DEFAULT_SURVEY_CONCURRENCY, 3);
    assert.equal(DEFAULT_MAX_TURNS_PARTITION, 4);
    assert.equal(DEFAULT_MAX_TURNS_SURVEY, 500);
    assert.equal(DEFAULT_MAX_TURNS_SYNTHESIZE, 6);
    assert.equal(DEFAULT_SOFT_WRAP_UP_TURNS, 25);
    assert.equal(THREAT_MODEL_METADATA_VERSION, 1);

    // Schemas compile cleanly
    const partValidator = compile(SubmitTmPartitionParams);
    const surveyValidator = compile(SubmitSubsystemSurveyParams);
    const synthValidator = compile(SubmitThreatModelParams);
    assert.ok(partValidator && surveyValidator && synthValidator);

    assert.equal(classifyFileLanguage("Dockerfile.prod"), "Dockerfiles");
    assert.equal(classifyFileLanguage(".github/workflows/deploy.yaml"), "GitHub Workflows");
    assert.equal(classifyFileLanguage("k8s/ingress.yaml"), "K8s/YAML");
    assert.equal(classifyFileLanguage("migrations/002.sql"), "SQL Migrations");

    assert.equal(extractCitedPath("`api/auth/middleware.py:42-50`"), "api/auth/middleware.py");
    assert.equal(extractCitedPath("api/auth/middleware.py:12 require_admin"), "api/auth/middleware.py");
    assert.equal(extractCitedPath("verifyToken", true), undefined);
    assert.equal(globToRegExp("api/**/*.py").test("api/auth/middleware.py"), true);
    assert.equal(globToRegExp("api/**/*.py").test("web/src/routes/wallet.ts"), false);

    // Partition validator rejects empty subsystems in generate mode, allows 0 in update mode
    assert.ok(
      validatePartitionSubmission(
        { repo_summary: "x", architecture_overview: "y", subsystems: [] },
        "generate",
        false,
      ),
    );
    assert.equal(
      validatePartitionSubmission(
        { repo_summary: "x", architecture_overview: "y", subsystems: [] },
        "update",
        false,
      ),
      undefined,
    );

    // Metadata footer roundtrip
    const footer = formatThreatModelMetadataFooter({
      headSha: "abcdef1234567890",
      generatedAt: "2026-12-14T10:00:00.000Z",
      subsystems: ["auth-and-identity", "billing-and-payments"],
      version: 1,
    });
    assert.equal(
      footer,
      '<!-- aesoteric-threat-model: {"headSha":"abcdef1234567890","generatedAt":"2026-12-14T10:00:00.000Z","subsystems":["auth-and-identity","billing-and-payments"],"version":1} -->',
    );
    const parsedMeta = parseThreatModelMetadata(`# Threat Model\n\nBody\n${footer}\n`);
    assert.deepEqual(parsedMeta, {
      headSha: "abcdef1234567890",
      generatedAt: "2026-12-14T10:00:00.000Z",
      subsystems: ["auth-and-identity", "billing-and-payments"],
      version: 1,
    });

    // Human-edited section extraction
    const sampleMd = [
      "# Threat Model — `acme/app`",
      "",
      "## 1. System Architecture & Trust Boundaries",
      "Auto-generated content.",
      "",
      "## 6. Attacker Profiles & Non-Goals",
      "<!-- human-edited -->",
      "- Human-curated non-goal: ignore legacy CLI scripts.",
      "",
      "## Custom Security Rules",
      "- Rule 1: Never allow unauthenticated refund overrides.",
      "- Rule 2: All HSM keys stay in KMS.",
      "",
      footer,
    ].join("\n");

    const humanSections = extractHumanEditedSections(sampleMd);
    assert.equal(humanSections.length, 2);
    assert.equal(humanSections[0].heading, "## 6. Attacker Profiles & Non-Goals");
    assert.equal(humanSections[0].reason, "human_edited_marker");
    assert.match(humanSections[0].body, /Human-curated non-goal/);
    assert.equal(humanSections[1].heading, "## Custom Security Rules");
    assert.equal(humanSections[1].reason, "custom_section");
    assert.match(humanSections[1].body, /Never allow unauthenticated refund overrides/);
  });
});

describe("Pillar 1 — Full 3-Stage generateThreatModel E2E & Incremental Update (Local HTTP SSE Mock)", () => {
  it("runs Partition -> 2 parallel Surveyors (with tool calls + soft wrap-up steer) -> Synthesize, enforces model-card sampling & unified effort, drops hallucinated paths, and renders THREAT_MODEL.md", async () => {
    const repo = createSamplePolyglotRepo();
    const outPath = path.join(repo.dir, "THREAT_MODEL.md");
    let sawSoftWrapUpSteer = false;

    const mock = await startMockOpenAiServer((body, callIdx, res) => {
      const fullText = getAllMessageText(body.messages);
      const lastMsg = body.messages[body.messages.length - 1];

      // Stage 1: Architecture Partitioner
      if (fullText.includes("Stage 1 — Architecture Partitioner")) {
        writeSseToolCallResponse(res, `call-part-${callIdx}`, "submit_tm_partition", {
          repo_summary: "Polyglot payment, auth, staking, and K8s platform.",
          architecture_overview:
            "Public clients reach the Go proxy router and Python FastAPI auth/billing services backed by PostgreSQL and Solidity staking contracts.",
          subsystems: [
            {
              id: "auth-and-identity",
              name: "Authentication & Identity",
              description: "Admin bearer auth and session cookie verification.",
              paths: ["api/auth/middleware.py"],
              focus_questions: ["How are admin bearer tokens and session cookies verified?"],
              risk_level: "critical",
            },
            {
              id: "billing-and-payments",
              name: "Billing & Payments",
              description: "Inbound Stripe webhook handling and DB state mutations.",
              paths: ["api/billing/webhooks.py", "db/migrations/001_init.sql"],
              focus_questions: ["Does handle_stripe_webhook verify stripe-signature before mutating DB?"],
              risk_level: "critical",
            },
          ],
        });
        return;
      }

      // Stage 2A: Auth Surveyor — exercises multi-turn read_file -> soft wrap-up steer -> submit_subsystem_survey
      if (fullText.includes("Stage 2 — Deep Subsystem Surveyor: `auth-and-identity`")) {
        const toolResults = body.messages.filter((m) => m.role === "tool");
        if (toolResults.length === 0) {
          writeSseToolCallResponse(res, `call-auth-read1-${callIdx}`, "read_file", {
            path: "api/auth/middleware.py",
          });
          return;
        }
        if (toolResults.length === 1) {
          // Second read triggers softWrapUpTurns=1 steer on tool result
          writeSseToolCallResponse(res, `call-auth-read2-${callIdx}`, "list_files", {
            path: "api/auth",
          });
          return;
        }
        if (typeof lastMsg.content === "string" && lastMsg.content.includes("[Soft Wrap-Up Steer:")) {
          sawSoftWrapUpSteer = true;
        }
        writeSseToolCallResponse(res, `call-auth-submit-${callIdx}`, "submit_subsystem_survey", {
          subsystem_id: "auth-and-identity",
          subsystem_name: "Authentication & Identity",
          summary: "Handles constant-time admin Bearer authentication and user session cookies.",
          entry_points: [
            {
              name: "require_admin_bearer",
              kind: "http",
              path: "api/auth/middleware.py",
              line: 2,
              symbol: "require_admin_bearer",
              auth: "Constant-time Admin Bearer token (hmac.compare_digest)",
              notes: "Guards all /admin routes",
            },
          ],
          trust_boundaries: [
            {
              name: "External Caller -> Admin Middleware",
              from: "Public Internet",
              to: "Admin Control Plane",
              enforcement: "Constant-time Bearer comparison via hmac.compare_digest",
              citations: ["api/auth/middleware.py:2-3"],
            },
          ],
          high_value_assets: [
            {
              name: "Admin Bearer Secret",
              category: "credentials",
              description: "Grants full administrative access across tenant accounts.",
              locations: ["api/auth/middleware.py:2"],
            },
          ],
          security_invariants: [
            {
              id: "admin-constant-time-bearer",
              statement: "All /admin routes MUST verify Bearer tokens using constant-time hmac.compare_digest.",
              enforcement_symbols: ["api/auth/middleware.py:2 require_admin_bearer"],
              paths: ["api/auth/middleware.py"],
              severity: "critical",
              attack_class: "auth-bypass",
            },
          ],
          critical_file_globs: ["api/auth/**/*.py"],
          attacker_profiles: ["Unauthenticated internet attacker attempting /admin privilege escalation"],
          non_goals: ["Do not flag theoretical timing attacks on public non-secret routes"],
        });
        return;
      }

      // Stage 2B: Billing Surveyor
      if (fullText.includes("Stage 2 — Deep Subsystem Surveyor: `billing-and-payments`")) {
        const toolResults = body.messages.filter((m) => m.role === "tool");
        if (toolResults.length === 0) {
          writeSseToolCallResponse(res, `call-bill-read-${callIdx}`, "read_file", {
            path: "api/billing/webhooks.py",
          });
          return;
        }
        writeSseToolCallResponse(res, `call-bill-submit-${callIdx}`, "submit_subsystem_survey", {
          subsystem_id: "billing-and-payments",
          subsystem_name: "Billing & Payments",
          summary: "Processes inbound Stripe webhooks and mutates billing account rows.",
          entry_points: [
            {
              name: "POST /stripe/webhook",
              kind: "webhook",
              path: "api/billing/webhooks.py",
              line: 1,
              symbol: "handle_stripe_webhook",
              auth: "Stripe HMAC stripe-signature header via construct_event",
            },
          ],
          trust_boundaries: [
            {
              name: "Stripe Webhook -> Billing DB",
              from: "External Stripe Webhook Caller",
              to: "PostgreSQL accounts table",
              enforcement: "Raw payload HMAC signature verification before state change",
              citations: ["api/billing/webhooks.py:1-3", "db/migrations/001_init.sql:1"],
            },
          ],
          high_value_assets: [
            {
              name: "Customer Billing & Credit Balances",
              category: "payments",
              description: "Forged webhooks could grant unbounded free compute credits.",
              locations: ["api/billing/webhooks.py:1", "db/migrations/001_init.sql:1"],
            },
          ],
          security_invariants: [
            {
              id: "stripe-webhook-sig",
              statement: "POST /stripe/webhook MUST verify stripe-signature via construct_event before mutating DB.",
              enforcement_symbols: ["api/billing/webhooks.py:1 handle_stripe_webhook"],
              paths: ["api/billing/webhooks.py"],
              severity: "critical",
              attack_class: "webhook-spoofing",
            },
          ],
          critical_file_globs: ["api/billing/**/*.py", "db/migrations/*.sql"],
          attacker_profiles: ["Remote attacker forging Stripe webhook payloads"],
          non_goals: ["Do not report generic PCI checklists unrelated to code"],
        });
        return;
      }

      // Stage 3: Synthesizer — intentionally includes HALLUCINATED file paths alongside real ones!
      if (fullText.includes("Stage 3 — Threat Model Synthesizer")) {
        writeSseToolCallResponse(res, `call-synth-${callIdx}`, "submit_threat_model", {
          repo_name: "acme/polyglot",
          executive_summary: "Code-verified threat model covering authentication and Stripe webhook billing.",
          architecture_overview:
            "Public requests traverse the Go proxy into Python FastAPI auth & billing services backed by Postgres.",
          subsystems: [
            {
              subsystem_id: "auth-and-identity",
              subsystem_name: "Authentication & Identity",
              summary: "Handles admin Bearer authentication and session cookies.",
              entry_points: [
                {
                  name: "require_admin_bearer",
                  kind: "http",
                  path: "api/auth/middleware.py",
                  line: 2,
                  symbol: "require_admin_bearer",
                  auth: "Constant-time Admin Bearer token",
                },
                {
                  // HALLUCINATED FILE PATH — MUST BE DROPPED!
                  name: "POST /ghost/login",
                  kind: "http",
                  path: "api/ghost/hallucinated_login.py",
                  line: 99,
                  symbol: "ghost_login",
                  auth: "Public",
                },
              ],
              trust_boundaries: [
                {
                  name: "External Caller -> Admin Middleware",
                  from: "Public Internet",
                  to: "Admin Control Plane",
                  enforcement: "Constant-time Bearer comparison",
                  citations: ["api/auth/middleware.py:2-3", "api/ghost/missing_guard.py:10"],
                },
              ],
              high_value_assets: [
                {
                  name: "Admin Bearer Secret",
                  category: "credentials",
                  description: "Grants administrative access.",
                  locations: ["api/auth/middleware.py:2", "secrets/ghost_vault.yaml:4"],
                },
              ],
              security_invariants: [
                {
                  id: "admin-constant-time-bearer",
                  statement: "All /admin routes MUST verify Bearer tokens using constant-time hmac.compare_digest.",
                  enforcement_symbols: ["api/auth/middleware.py:2 require_admin_bearer"],
                  paths: ["api/auth/middleware.py"],
                  severity: "critical",
                  attack_class: "auth-bypass",
                },
              ],
              critical_file_globs: ["api/auth/**/*.py", "api/ghost/**/*.py"],
              attacker_profiles: ["Unauthenticated internet attacker"],
              non_goals: ["Do not flag theoretical timing attacks on public routes"],
            },
            {
              subsystem_id: "billing-and-payments",
              subsystem_name: "Billing & Payments",
              summary: "Processes inbound Stripe webhooks and account balance updates.",
              entry_points: [
                {
                  name: "POST /stripe/webhook",
                  kind: "webhook",
                  path: "api/billing/webhooks.py",
                  line: 1,
                  symbol: "handle_stripe_webhook",
                  auth: "Stripe HMAC stripe-signature header",
                },
              ],
              trust_boundaries: [
                {
                  name: "Stripe Webhook -> Billing DB",
                  from: "Stripe",
                  to: "PostgreSQL",
                  enforcement: "HMAC signature verification",
                  citations: ["api/billing/webhooks.py:1-3"],
                },
              ],
              high_value_assets: [
                {
                  name: "Customer Billing & Credit Balances",
                  category: "payments",
                  description: "Forged webhooks could grant free credits.",
                  locations: ["api/billing/webhooks.py:1"],
                },
              ],
              security_invariants: [
                {
                  id: "stripe-webhook-sig",
                  statement: "POST /stripe/webhook MUST verify stripe-signature via construct_event before mutating DB.",
                  enforcement_symbols: ["api/billing/webhooks.py:1 handle_stripe_webhook"],
                  paths: ["api/billing/webhooks.py"],
                  severity: "critical",
                  attack_class: "webhook-spoofing",
                },
              ],
              critical_file_globs: ["api/billing/**/*.py"],
              attacker_profiles: ["Remote webhook forger"],
              non_goals: ["Ignore generic PCI checklists"],
            },
          ],
          trust_boundaries: [
            {
              name: "External Caller -> Admin Middleware",
              from: "Public Internet",
              to: "Admin Control Plane",
              enforcement: "Constant-time Bearer comparison",
              citations: ["api/auth/middleware.py:2-3", "api/ghost/missing_top.py:1"],
            },
            {
              name: "Stripe Webhook -> Billing DB",
              from: "Stripe",
              to: "PostgreSQL",
              enforcement: "HMAC signature verification",
              citations: ["api/billing/webhooks.py:1-3"],
            },
          ],
          high_value_assets: [
            {
              name: "Admin Bearer Secret",
              category: "credentials",
              description: "Grants administrative access.",
              locations: ["api/auth/middleware.py:2"],
            },
            {
              name: "Customer Billing & Credit Balances",
              category: "payments",
              description: "Forged webhooks could grant free credits.",
              locations: ["api/billing/webhooks.py:1"],
            },
          ],
          security_invariants: [
            {
              id: "admin-constant-time-bearer",
              statement: "All /admin routes MUST verify Bearer tokens using constant-time hmac.compare_digest.",
              enforcement_symbols: ["api/auth/middleware.py:2 require_admin_bearer"],
              paths: ["api/auth/middleware.py"],
              severity: "critical",
              attack_class: "auth-bypass",
            },
            {
              id: "stripe-webhook-sig",
              statement: "POST /stripe/webhook MUST verify stripe-signature via construct_event before mutating DB.",
              enforcement_symbols: ["api/billing/webhooks.py:1 handle_stripe_webhook"],
              paths: ["api/billing/webhooks.py"],
              severity: "critical",
              attack_class: "webhook-spoofing",
            },
            {
              // Duplicate invariant — should be deduplicated!
              id: "stripe-webhook-sig-dup",
              statement: "POST /stripe/webhook MUST verify stripe-signature via construct_event before mutating DB.",
              enforcement_symbols: ["api/billing/webhooks.py:1 handle_stripe_webhook"],
              paths: ["api/billing/webhooks.py"],
              severity: "critical",
            },
            {
              // Completely hallucinated invariant — ALL cited paths don't exist, MUST BE DROPPED!
              id: "hallucinated-invariant",
              statement: "Fake service MUST validate phantom JWT tokens.",
              enforcement_symbols: ["api/phantom/jwt.py:12 verify_phantom"],
              paths: ["api/phantom/jwt.py"],
              severity: "high",
            },
          ],
          critical_file_globs: ["api/auth/**/*.py", "api/billing/**/*.py", "nonexistent/dir/**/*.ts"],
          attacker_profiles: ["Unauthenticated internet attacker", "Remote webhook forger"],
          non_goals: ["Do not flag theoretical timing attacks on public routes"],
        });
        return;
      }

      throw new Error(`Unexpected prompt in mock server at call ${callIdx}`);
    });

    try {
      const result = await generateThreatModel({
        repoPath: repo.dir,
        headSha: repo.headSha,
        repoName: "acme/polyglot",
        mode: "generate",
        outputPath: outPath,
        baseUrl: mock.baseUrl,
        apiKey: "test-key",
        softWrapUpTurns: 1,
      });

      // 1. Verify exact model-card sampling & unified reasoning_effort on EVERY wire call!
      assert.ok(mock.calls.length >= 6, `Expected >= 6 wire calls across 3 stages, got ${mock.calls.length}`);
      const firstSystemMsg = mock.calls[0].messages.find((m) => m.role === "system")?.content;
      assert.ok(typeof firstSystemMsg === "string" && firstSystemMsg.length > 100);
      for (const [idx, call] of mock.calls.entries()) {
        assert.equal(call.temperature, 1.0, `call ${idx} temperature must be 1.0`);
        assert.equal(call.top_p, 0.95, `call ${idx} top_p must be 0.95`);
        assert.equal(call.max_tokens, 131_072, `call ${idx} max_tokens must be 131072`);
        assert.equal(call.reasoning_effort, "high", `call ${idx} reasoning_effort must be unified "high"`);
        assert.equal(
          call.messages.find((m) => m.role === "system")?.content,
          firstSystemMsg,
          `call ${idx} system prompt must be byte-identical for KV prefix caching`,
        );
      }

      // 2. Soft wrap-up steer fired on multi-turn surveyor!
      assert.equal(sawSoftWrapUpSteer, true, "Expected soft wrap-up steer on Stage 2 surveyor");

      // 3. Programmatic verification dropped & flagged every hallucinated path
      const droppedPaths = result.validation.droppedHallucinatedPaths.map((d) => d.path);
      assert.ok(droppedPaths.includes("api/ghost/hallucinated_login.py"), "Must drop hallucinated entry_point");
      assert.ok(droppedPaths.includes("api/ghost/missing_guard.py"), "Must drop hallucinated trust_boundary citation");
      assert.ok(droppedPaths.includes("secrets/ghost_vault.yaml"), "Must drop hallucinated asset location");
      assert.ok(droppedPaths.includes("api/ghost/**/*.py"), "Must drop hallucinated subsystem glob");
      assert.ok(droppedPaths.includes("api/phantom/jwt.py"), "Must drop hallucinated invariant path");
      assert.ok(droppedPaths.includes("nonexistent/dir/**/*.ts"), "Must drop hallucinated top-level glob");

      // Hallucinated paths MUST NOT appear in spec or rendered markdown!
      assert.equal(result.markdown.includes("hallucinated_login.py"), false);
      assert.equal(result.markdown.includes("missing_guard.py"), false);
      assert.equal(result.markdown.includes("ghost_vault.yaml"), false);
      assert.equal(result.markdown.includes("api/phantom/jwt.py"), false);
      assert.equal(result.markdown.includes("nonexistent/dir"), false);

      // Valid paths and deduplicated invariants MUST be preserved!
      assert.equal(result.spec.subsystems.length, 2);
      assert.equal(result.spec.securityInvariants.length, 2, "Duplicate & hallucinated invariants must be removed");
      assert.ok(result.markdown.includes("api/auth/middleware.py:2"));
      assert.ok(result.markdown.includes("api/billing/webhooks.py:1"));
      assert.ok(result.markdown.includes("POST /stripe/webhook MUST verify stripe-signature"));

      // 4. Embedded metadata footer matches exact contract and parses back cleanly
      const footerMeta = parseThreatModelMetadata(result.markdown);
      assert.ok(footerMeta, "Metadata footer must be embedded in THREAT_MODEL.md");
      assert.equal(footerMeta.headSha, repo.headSha);
      assert.equal(footerMeta.version, 1);
      assert.deepEqual(footerMeta.subsystems, ["auth-and-identity", "billing-and-payments"]);

      // 5. Written to outputPath cleanly & telemetry accurate
      assert.equal(result.outputPath, outPath);
      assert.equal(fs.readFileSync(outPath, "utf8"), result.markdown);
      assert.equal(result.telemetry.subsystemsPartitioned, 2);
      assert.equal(result.telemetry.subsystemsSurveyed, 2);
      assert.equal(result.telemetry.agents.length, 4); // 1 Partitioner + 2 Surveyors + 1 Synthesizer
    } finally {
      await mock.close();
      repo.cleanup();
    }
  });

  it("performs incremental mode='update', surveys ONLY touched subsystems, updates headSha footer, and preserves human-authored '## Custom Security Rules' & '<!-- human-edited -->' sections", async () => {
    const repo = createSamplePolyglotRepo();
    const commit1 = repo.headSha;

    // Existing THREAT_MODEL.md at commit1 with human-authored custom section & human-edited marker
    const existingMd = [
      renderThreatModelMarkdown({
        version: 1,
        repoName: "acme/polyglot",
        headSha: commit1,
        generatedAt: "2026-12-01T00:00:00.000Z",
        mode: "generate",
        executiveSummary: "Initial v1 threat model.",
        architectureOverview: "Auth + Billing services.",
        subsystems: [
          {
            id: "auth-and-identity",
            name: "Authentication & Identity",
            description: "Admin auth",
            riskLevel: "critical",
            paths: ["api/auth/middleware.py"],
            summary: "Constant-time admin Bearer auth.",
            entryPoints: [
              {
                name: "require_admin_bearer",
                kind: "http",
                path: "api/auth/middleware.py",
                line: 2,
                auth: "Admin Bearer",
              },
            ],
            trustBoundaries: [],
            highValueAssets: [],
            securityInvariants: [
              {
                statement: "All /admin routes MUST verify Bearer tokens using hmac.compare_digest.",
                enforcement_symbols: ["api/auth/middleware.py:2 require_admin_bearer"],
                paths: ["api/auth/middleware.py"],
                severity: "critical",
              },
            ],
            criticalFileGlobs: ["api/auth/**/*.py"],
            attackerProfiles: [],
            nonGoals: [],
          },
          {
            id: "billing-and-payments",
            name: "Billing & Payments",
            description: "Stripe webhooks",
            riskLevel: "critical",
            paths: ["api/billing/webhooks.py"],
            summary: "Stripe webhook handling.",
            entryPoints: [],
            trustBoundaries: [],
            highValueAssets: [],
            securityInvariants: [],
            criticalFileGlobs: ["api/billing/**/*.py"],
            attackerProfiles: [],
            nonGoals: [],
          },
        ],
        trustBoundaries: [],
        highValueAssets: [],
        securityInvariants: [],
        criticalFileGlobs: ["api/auth/**/*.py", "api/billing/**/*.py"],
        attackerProfiles: ["External attacker"],
        nonGoals: ["No checklist filler"],
        preservedHumanSections: [
          {
            heading: "## 6. Attacker Profiles & Non-Goals",
            body: "<!-- human-edited -->\n- Human-pinned non-goal: ignore sandbox benchmark fixtures.",
            reason: "human_edited_marker",
          },
          {
            heading: "## Custom Security Rules",
            body: "- **Human Rule 1:** Never allow unauthenticated refund overrides.\n- **Human Rule 2:** Rotate Stripe webhook signing secret every 90 days.",
            reason: "custom_section",
          },
        ],
      }),
    ].join("\n");

    const tmPath = path.join(repo.dir, "THREAT_MODEL.md");
    fs.writeFileSync(tmPath, existingMd, "utf8");

    // Make commit2 touching ONLY api/billing/webhooks.py
    writeFileRel(
      repo.dir,
      "api/billing/webhooks.py",
      [
        "def handle_stripe_webhook(raw_body: bytes, sig: str):",
        "    # Added replay-idempotency guard via event_id table",
        "    return {'ok': True, 'idempotent': True}",
      ].join("\n"),
    );
    git(repo.dir, ["add", "api/billing/webhooks.py"]);
    git(repo.dir, ["commit", "-m", "feat(billing): enforce webhook idempotency"]);
    const commit2 = git(repo.dir, ["rev-parse", "HEAD"]);

    let partitionSawDiffFile = false;
    const surveyedSubsystems: string[] = [];

    const mock = await startMockOpenAiServer((body, callIdx, res) => {
      const fullText = getAllMessageText(body.messages);

      if (fullText.includes("Stage 1 — Incremental Architecture Partitioner")) {
        partitionSawDiffFile =
          fullText.includes("api/billing/webhooks.py") && fullText.includes("Custom Security Rules");
        writeSseToolCallResponse(res, `upd-part-${callIdx}`, "submit_tm_partition", {
          repo_summary: "Polyglot platform (incremental billing update).",
          architecture_overview: "Auth + updated idempotent Stripe billing webhooks.",
          subsystems: [
            {
              id: "billing-and-payments",
              name: "Billing & Payments",
              description: "Updated Stripe webhook handler with replay idempotency.",
              paths: ["api/billing/webhooks.py"],
              focus_questions: ["Verify webhook replay-idempotency invariant."],
              risk_level: "critical",
              touched_by_diff: true,
            },
          ],
          unchanged_subsystem_ids: ["auth-and-identity"],
        });
        return;
      }

      if (fullText.includes("Stage 2 — Deep Subsystem Surveyor: `billing-and-payments`")) {
        surveyedSubsystems.push("billing-and-payments");
        writeSseToolCallResponse(res, `upd-survey-${callIdx}`, "submit_subsystem_survey", {
          subsystem_id: "billing-and-payments",
          subsystem_name: "Billing & Payments",
          summary: "Idempotent Stripe webhook processing.",
          entry_points: [
            {
              name: "POST /stripe/webhook",
              kind: "webhook",
              path: "api/billing/webhooks.py",
              line: 1,
              symbol: "handle_stripe_webhook",
              auth: "Stripe HMAC stripe-signature + event_id idempotency",
            },
          ],
          trust_boundaries: [
            {
              name: "Stripe Webhook -> Billing State",
              from: "Stripe",
              to: "Billing DB",
              enforcement: "HMAC signature + event_id replay deduplication",
              citations: ["api/billing/webhooks.py:1-3"],
            },
          ],
          high_value_assets: [
            {
              name: "Billing Credits",
              category: "credits",
              description: "Protected against double-crediting via webhook replay.",
              locations: ["api/billing/webhooks.py:1"],
            },
          ],
          security_invariants: [
            {
              id: "webhook-idempotency",
              statement: "POST /stripe/webhook MUST deduplicate redelivered Stripe event_id values before crediting.",
              enforcement_symbols: ["api/billing/webhooks.py:1 handle_stripe_webhook"],
              paths: ["api/billing/webhooks.py"],
              severity: "critical",
              attack_class: "replay-double-credit",
            },
          ],
          critical_file_globs: ["api/billing/**/*.py"],
          attacker_profiles: ["Webhook replay attacker"],
          non_goals: [],
        });
        return;
      }

      if (fullText.includes("Stage 3 — Threat Model Synthesizer")) {
        // Note: LLM intentionally does NOT include Custom Security Rules in JSON — renderer MUST preserve it deterministically!
        writeSseToolCallResponse(res, `upd-synth-${callIdx}`, "submit_threat_model", {
          repo_name: "acme/polyglot",
          executive_summary: "Updated threat model reflecting idempotent Stripe webhook handling.",
          architecture_overview: "Auth + idempotent Stripe billing webhooks.",
          subsystems: [
            {
              subsystem_id: "auth-and-identity",
              subsystem_name: "Authentication & Identity",
              summary: "Constant-time admin Bearer auth (unchanged).",
              entry_points: [
                {
                  name: "require_admin_bearer",
                  kind: "http",
                  path: "api/auth/middleware.py",
                  line: 2,
                  symbol: "require_admin_bearer",
                  auth: "Admin Bearer",
                },
              ],
              trust_boundaries: [],
              high_value_assets: [],
              security_invariants: [
                {
                  statement: "All /admin routes MUST verify Bearer tokens using hmac.compare_digest.",
                  enforcement_symbols: ["api/auth/middleware.py:2 require_admin_bearer"],
                  paths: ["api/auth/middleware.py"],
                  severity: "critical",
                },
              ],
              critical_file_globs: ["api/auth/**/*.py"],
              attacker_profiles: [],
              non_goals: [],
            },
            {
              subsystem_id: "billing-and-payments",
              subsystem_name: "Billing & Payments",
              summary: "Idempotent Stripe webhook processing.",
              entry_points: [
                {
                  name: "POST /stripe/webhook",
                  kind: "webhook",
                  path: "api/billing/webhooks.py",
                  line: 1,
                  symbol: "handle_stripe_webhook",
                  auth: "Stripe HMAC stripe-signature + event_id idempotency",
                },
              ],
              trust_boundaries: [
                {
                  name: "Stripe Webhook -> Billing State",
                  from: "Stripe",
                  to: "Billing DB",
                  enforcement: "HMAC signature + event_id replay deduplication",
                  citations: ["api/billing/webhooks.py:1-3"],
                },
              ],
              high_value_assets: [
                {
                  name: "Billing Credits",
                  category: "credits",
                  description: "Protected against double-crediting via webhook replay.",
                  locations: ["api/billing/webhooks.py:1"],
                },
              ],
              security_invariants: [
                {
                  id: "webhook-idempotency",
                  statement: "POST /stripe/webhook MUST deduplicate redelivered Stripe event_id values before crediting.",
                  enforcement_symbols: ["api/billing/webhooks.py:1 handle_stripe_webhook"],
                  paths: ["api/billing/webhooks.py"],
                  severity: "critical",
                  attack_class: "replay-double-credit",
                },
              ],
              critical_file_globs: ["api/billing/**/*.py"],
              attacker_profiles: ["Webhook replay attacker"],
              non_goals: [],
            },
          ],
          trust_boundaries: [
            {
              name: "Stripe Webhook -> Billing State",
              from: "Stripe",
              to: "Billing DB",
              enforcement: "HMAC signature + event_id replay deduplication",
              citations: ["api/billing/webhooks.py:1-3"],
            },
          ],
          high_value_assets: [
            {
              name: "Billing Credits",
              category: "credits",
              description: "Protected against double-crediting via webhook replay.",
              locations: ["api/billing/webhooks.py:1"],
            },
          ],
          security_invariants: [
            {
              statement: "All /admin routes MUST verify Bearer tokens using hmac.compare_digest.",
              enforcement_symbols: ["api/auth/middleware.py:2 require_admin_bearer"],
              paths: ["api/auth/middleware.py"],
              severity: "critical",
            },
            {
              id: "webhook-idempotency",
              statement: "POST /stripe/webhook MUST deduplicate redelivered Stripe event_id values before crediting.",
              enforcement_symbols: ["api/billing/webhooks.py:1 handle_stripe_webhook"],
              paths: ["api/billing/webhooks.py"],
              severity: "critical",
              attack_class: "replay-double-credit",
            },
          ],
          critical_file_globs: ["api/auth/**/*.py", "api/billing/**/*.py"],
          attacker_profiles: ["Webhook replay attacker"],
          non_goals: ["Auto-generated non-goal (should be overridden by human-edited section)"],
        });
        return;
      }

      throw new Error(`Unexpected prompt in incremental update mock at call ${callIdx}`);
    });

    try {
      const result = await generateThreatModel({
        repoPath: repo.dir,
        headSha: commit2,
        mode: "update",
        existingThreatModelPath: tmPath,
        baseUrl: mock.baseUrl,
        apiKey: "test-key",
        effort: "medium",
      });

      // Stage 1 saw the incremental diff & ONLY surveyed billing-and-payments!
      assert.equal(partitionSawDiffFile, true);
      assert.deepEqual(surveyedSubsystems, ["billing-and-payments"]);
      assert.equal(result.telemetry.mode, "update");
      assert.equal(result.telemetry.effectiveMode, "update");
      assert.equal(result.telemetry.sinceSha, commit1);
      assert.equal(result.telemetry.changedFilesSinceCount, 1);
      assert.equal(result.telemetry.subsystemsPartitioned, 1);
      assert.equal(result.telemetry.subsystemsSurveyed, 1);

      // Unified effort respected across all wire calls
      for (const call of mock.calls) {
        assert.equal(call.reasoning_effort, "medium");
        assert.equal(call.temperature, 1.0);
        assert.equal(call.top_p, 0.95);
        assert.equal(call.max_tokens, 131_072);
      }

      // New invariant added AND untouched subsystem retained
      assert.ok(result.markdown.includes("deduplicate redelivered Stripe event_id"));
      assert.ok(result.markdown.includes("api/auth/middleware.py:2"));

      // Human-authored "## Custom Security Rules" & "<!-- human-edited -->" section preserved verbatim!
      assert.ok(result.markdown.includes("## Custom Security Rules"));
      assert.ok(result.markdown.includes("Never allow unauthenticated refund overrides."));
      assert.ok(result.markdown.includes("Rotate Stripe webhook signing secret every 90 days."));
      assert.ok(result.markdown.includes("<!-- human-edited -->"));
      assert.ok(result.markdown.includes("Human-pinned non-goal: ignore sandbox benchmark fixtures."));
      assert.equal(result.markdown.includes("Auto-generated non-goal (should be overridden"), false);

      // Metadata footer updated to commit2 with both subsystems
      const meta = parseThreatModelMetadata(result.markdown);
      assert.ok(meta);
      assert.equal(meta.headSha, commit2);
      assert.deepEqual(meta.subsystems, ["auth-and-identity", "billing-and-payments"]);
      assert.equal(meta.version, 1);
    } finally {
      await mock.close();
      repo.cleanup();
    }
  });
});
