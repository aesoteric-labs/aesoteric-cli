import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import {
  buildScanTargets,
  filterUnifiedDiffExcludingPocFiles,
  isEphemeralPocPath,
  parseExternalAlert,
  remediateFindings,
  scanRepository,
  triageExternalAlert,
  validateRemediationSubmission,
  validateScanFindingsSubmission,
  type ThreatModelSpec,
} from "../src/workflows/security/index.js";
import {
  DockerSandboxRunner,
  validateFindingsInSandbox,
  type SandboxRunner,
} from "../src/index.js";
import type { PipelineFinding as Finding } from "../src/core/schema/types.js";

function git(cwd: string, args: string[]): string {
  return execFileSync("git", args, {
    cwd,
    encoding: "utf8",
    env: {
      PATH: process.env.PATH ?? "/usr/bin:/bin",
      GIT_AUTHOR_NAME: "Daybreak Test",
      GIT_AUTHOR_EMAIL: "daybreak-test@aesoteric.ai",
      GIT_COMMITTER_NAME: "Daybreak Test",
      GIT_COMMITTER_EMAIL: "daybreak-test@aesoteric.ai",
    },
  }).trim();
}

function createTempVulnerableRepo(): {
  dir: string;
  headSha: string;
  cleanup: () => void;
} {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "aesoteric-daybreak-factory-"));
  git(dir, ["init", "-b", "main"]);

  fs.mkdirSync(path.join(dir, "billing"), { recursive: true });
  fs.mkdirSync(path.join(dir, "auth"), { recursive: true });

  fs.writeFileSync(
    path.join(dir, "billing", "pricing.py"),
    [
      "def compute_total(unit_price: int, quantity: int, discount_pct: int = 0) -> int:",
      '    """Compute integer cents total for a cart line item."""',
      "    if unit_price < 0:",
      '        raise ValueError("unit_price must be non-negative")',
      "    # Bug: missing validation for negative quantity or discount_pct > 100",
      "    subtotal = unit_price * quantity",
      "    discount = (subtotal * discount_pct) // 100",
      "    return subtotal - discount",
      "",
    ].join("\n"),
    "utf8",
  );

  fs.writeFileSync(
    path.join(dir, "test_valid_case.py"),
    [
      "from billing.pricing import compute_total",
      "",
      "def test_valid_purchases():",
      "    assert compute_total(1000, 2, 0) == 2000",
      "    assert compute_total(1000, 2, 10) == 1800",
      "    assert compute_total(500, 0, 0) == 0",
      "    assert compute_total(500, 1, 100) == 0",
      '    print("EXISTING_UNIT_TESTS_PASSED")',
      "",
      'if __name__ == "__main__":',
      "    test_valid_purchases()",
      "",
    ].join("\n"),
    "utf8",
  );

  fs.writeFileSync(
    path.join(dir, "auth", "tokens.py"),
    [
      "import hmac",
      "",
      "def verify_token(provided: str, expected: str) -> bool:",
      "    if not provided or not expected:",
      "        return False",
      "    return hmac.compare_digest(provided, expected)",
      "",
    ].join("\n"),
    "utf8",
  );

  fs.writeFileSync(
    path.join(dir, "pyproject.toml"),
    '[project]\nname = "daybreak-demo"\nversion = "0.1.0"\n',
    "utf8",
  );

  git(dir, ["add", "-A"]);
  git(dir, ["commit", "-m", "initial commit with billing logic bug and auth module"]);
  const headSha = git(dir, ["rev-parse", "HEAD"]);

  return {
    dir,
    headSha,
    cleanup: () => fs.rmSync(dir, { recursive: true, force: true }),
  };
}

interface MockToolCallSpec {
  id: string;
  name: string;
  args: unknown;
}

function writeSseToolCallsResponse(res: http.ServerResponse, calls: MockToolCallSpec[]): void {
  res.writeHead(200, {
    "content-type": "text/event-stream",
    "cache-control": "no-cache",
    connection: "close",
  });
  const chunk1 = {
    id: `chatcmpl-${calls[0]?.id ?? "empty"}`,
    object: "chat.completion.chunk",
    created: Math.floor(Date.now() / 1000),
    model: "DeepSeek-V4.1-Flash-1214-aeso",
    choices: [
      {
        index: 0,
        delta: {
          role: "assistant",
          tool_calls: calls.map((c, idx) => ({
            index: idx,
            id: c.id,
            type: "function",
            function: { name: c.name, arguments: JSON.stringify(c.args) },
          })),
        },
        finish_reason: null,
      },
    ],
  };
  const chunk2 = {
    id: `chatcmpl-${calls[0]?.id ?? "empty"}`,
    object: "chat.completion.chunk",
    created: Math.floor(Date.now() / 1000),
    model: "DeepSeek-V4.1-Flash-1214-aeso",
    choices: [{ index: 0, delta: {}, finish_reason: "tool_calls" }],
    usage: {
      prompt_tokens: 500,
      completion_tokens: 100,
      total_tokens: 600,
      prompt_tokens_details: { cached_tokens: 300 },
    },
  };
  res.write(`data: ${JSON.stringify(chunk1)}\n\n`);
  res.write(`data: ${JSON.stringify(chunk2)}\n\n`);
  res.write("data: [DONE]\n\n");
  res.end();
}

interface MockOpenAiBody {
  messages?: Array<{ role: string; content?: unknown }>;
  temperature?: number;
  top_p?: number;
  max_tokens?: number;
}

async function startMockOpenAiServer(
  handler: (body: MockOpenAiBody, reqIndex: number) => MockToolCallSpec[],
): Promise<{
  baseUrl: string;
  requests: MockOpenAiBody[];
  close: () => Promise<void>;
}> {
  const requests: MockOpenAiBody[] = [];
  let reqIndex = 0;

  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8")) as MockOpenAiBody;
      const idx = reqIndex++;
      requests.push(parsed);
      const calls = handler(parsed, idx);
      writeSseToolCallsResponse(res, calls);
    });
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  const addr = server.address();
  assert.ok(addr && typeof addr === "object");

  return {
    baseUrl: `http://127.0.0.1:${addr.port}/v1`,
    requests,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

function makeBillingFinding(overrides: Partial<Finding> = {}): Finding {
  return {
    path: "billing/pricing.py",
    start_line: 1,
    end_line: 8,
    side: "RIGHT",
    severity: "important",
    category: "security",
    title: "Negative quantity or >100% discount allows credit minting",
    explanation:
      "compute_total() checks unit_price < 0 but allows negative quantity or discount_pct > 100 / < 0, returning negative billing totals.",
    evidence: "billing/pricing.py:5-8 computes subtotal - discount with no bounds validation on quantity or discount_pct.",
    attack_path: {
      entry_point: "billing/pricing.py:compute_total",
      attacker_input: "quantity=-3 or discount_pct=150",
      bypassed_guard: "Only unit_price < 0 is validated at billing/pricing.py:3",
      impact: "Returns negative billing total (-3000 / -500), minting unauthorized account credit",
      repro_sketch: "Call compute_total(1000, -3, 0) and observe -3000 returned.",
    },
    ...overrides,
  };
}

describe("Pillar 5 — External Alert Parsers (SARIF 2.1.0, CVE JSON, Markdown)", () => {
  it("parses SARIF 2.1.0 JSON (Semgrep / CodeQL / Ruff style) with rules, locations, severity, and CWEs", () => {
    const sarif = JSON.stringify({
      version: "2.1.0",
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      runs: [
        {
          tool: {
            driver: {
              name: "Semgrep",
              rules: [
                {
                  id: "python.billing.negative-quantity",
                  shortDescription: { text: "Unvalidated negative quantity in billing calculation" },
                  fullDescription: { text: "Quantity parameter is multiplied without checking >= 0." },
                  properties: { tags: ["security", "CWE-20", "CWE-840"], "security-severity": "8.6" },
                },
              ],
            },
          },
          results: [
            {
              ruleId: "python.billing.negative-quantity",
              level: "error",
              message: { text: "compute_total accepts negative quantity" },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: "file:///billing/pricing.py" },
                    region: { startLine: 5, endLine: 8, snippet: { text: "subtotal = unit_price * quantity" } },
                  },
                },
              ],
              partialFingerprints: { primaryLocationLineHash: "abcdef1234567890" },
            },
          ],
        },
      ],
    });

    const parsed = parseExternalAlert(sarif);
    assert.equal(parsed.length, 1);
    assert.equal(parsed[0].sourceFormat, "sarif");
    assert.equal(parsed[0].sourceTool, "Semgrep");
    assert.equal(parsed[0].ruleId, "python.billing.negative-quantity");
    assert.equal(parsed[0].severity, "high");
    assert.deepEqual(parsed[0].cwe, ["CWE-20", "CWE-840"]);
    assert.equal(parsed[0].locations.length, 1);
    assert.equal(parsed[0].locations[0].path, "billing/pricing.py");
    assert.equal(parsed[0].locations[0].startLine, 5);
    assert.equal(parsed[0].locations[0].endLine, 8);
  });

  it("parses structured CVE 5.0 JSON and Trivy/Advisory JSON", () => {
    const cve5 = JSON.stringify({
      cveMetadata: { cveId: "CVE-2026-42424" },
      containers: {
        cna: {
          title: "Arbitrary credit minting via negative cart quantity",
          descriptions: [{ lang: "en", value: "Improper input validation (CWE-20) allows negative totals." }],
          metrics: [{ cvssV3_1: { baseScore: 9.1, baseSeverity: "CRITICAL" } }],
          problemTypes: [{ descriptions: [{ cweId: "CWE-20", description: "Improper Input Validation" }] }],
        },
      },
    });
    const parsedCve = parseExternalAlert(cve5);
    assert.equal(parsedCve.length, 1);
    assert.equal(parsedCve[0].sourceFormat, "cve_json");
    assert.equal(parsedCve[0].cveId, "CVE-2026-42424");
    assert.equal(parsedCve[0].severity, "critical");
    assert.deepEqual(parsedCve[0].cwe, ["CWE-20"]);

    const trivy = JSON.stringify({
      Results: [
        {
          Target: "pyproject.toml",
          Vulnerabilities: [
            {
              VulnerabilityID: "CVE-2025-99999",
              PkgName: "example-pkg",
              Title: "Prototype pollution in unused helper",
              Severity: "MEDIUM",
              CweIDs: ["CWE-1321"],
              Description: "Affects helper.parse_unsafe() only.",
            },
          ],
        },
      ],
    });
    const parsedTrivy = parseExternalAlert(trivy);
    assert.equal(parsedTrivy.length, 1);
    assert.equal(parsedTrivy[0].id, "CVE-2025-99999");
    assert.equal(parsedTrivy[0].severity, "medium");
    assert.equal(parsedTrivy[0].locations[0].path, "pyproject.toml");
  });

  it("parses single and multi-section free-form Markdown vulnerability reports", () => {
    const md = [
      "## Billing Negative Quantity Bypass (CVE-2026-10001)",
      "Severity: **High** (CWE-840)",
      "Observed in `billing/pricing.py:5-8`: negative quantity creates negative invoice totals.",
      "",
      "## Unused Legacy Helper Warning",
      "Severity: Low",
      "See `auth/tokens.py:3` — alleged weak comparison.",
    ].join("\n");

    const parsed = parseExternalAlert(md, "bug-bounty.md");
    assert.equal(parsed.length, 2);
    assert.equal(parsed[0].sourceFormat, "markdown");
    assert.equal(parsed[0].cveId, "CVE-2026-10001");
    assert.equal(parsed[0].severity, "high");
    assert.deepEqual(parsed[0].cwe, ["CWE-840"]);
    assert.equal(parsed[0].locations[0].path, "billing/pricing.py");
    assert.equal(parsed[0].locations[0].startLine, 5);
    assert.equal(parsed[0].locations[0].endLine, 8);

    assert.equal(parsed[1].severity, "low");
    assert.equal(parsed[1].locations[0].path, "auth/tokens.py");
    assert.equal(parsed[1].locations[0].startLine, 3);
  });
});

describe("Pillar 2 — Full-Repo Scan (Multi-Subsystem Hunt, Attack-Path Gate, Verifier & Tie-Breaker)", () => {
  it("validates mandatory attack_path and runs multi-subsystem scan + verifier + tie-breaker overturn", async () => {
    // Direct unit check on mandatory attack_path validation
    const badFinding = makeBillingFinding({ attack_path: undefined });
    assert.match(validateScanFindingsSubmission([badFinding]) ?? "", /MUST include a populated attack_path/);
    assert.equal(validateScanFindingsSubmission([makeBillingFinding()]), undefined);

    const repo = createTempVulnerableRepo();
    const spec: ThreatModelSpec = {
      version: 1,
      repoName: "daybreak-demo",
      headSha: repo.headSha,
      generatedAt: "2026-12-14T00:00:00Z",
      mode: "generate",
      executiveSummary: "Demo billing and auth repository.",
      architectureOverview: "Two subsystems: billing and auth.",
      subsystems: [
        {
          id: "billing",
          name: "Billing & Pricing",
          description: "Cart price & discount calculation",
          riskLevel: "critical",
          paths: ["billing"],
          summary: "Handles cart totals",
          entryPoints: [
            { name: "compute_total", kind: "other", path: "billing/pricing.py", line: 1, auth: "caller" },
          ],
          trustBoundaries: [],
          highValueAssets: [],
          securityInvariants: [
            {
              statement: "compute_total must never return a negative total",
              enforcement_symbols: ["compute_total"],
              paths: ["billing/pricing.py"],
              severity: "critical",
            },
          ],
          criticalFileGlobs: ["billing/**/*.py"],
          attackerProfiles: ["Unauthenticated shopper"],
          nonGoals: [],
        },
        {
          id: "auth",
          name: "Authentication",
          description: "Token comparison",
          riskLevel: "high",
          paths: ["auth"],
          summary: "HMAC constant-time token verification",
          entryPoints: [
            { name: "verify_token", kind: "other", path: "auth/tokens.py", line: 3, auth: "public" },
          ],
          trustBoundaries: [],
          highValueAssets: [],
          securityInvariants: [],
          criticalFileGlobs: ["auth/**/*.py"],
          attackerProfiles: ["External attacker"],
          nonGoals: [],
        },
      ],
      trustBoundaries: [],
      highValueAssets: [],
      securityInvariants: [],
      criticalFileGlobs: ["billing/**/*.py", "auth/**/*.py"],
      attackerProfiles: ["External attacker"],
      nonGoals: [],
      preservedHumanSections: [],
    };

    // Test subsystem filtering error on unknown ID
    const { buildRepoInventory } = await import("../src/workflows/security/threat-model.js");
    const inv = await buildRepoInventory(repo.dir, repo.headSha);
    assert.equal(buildScanTargets({ inventory: inv, spec, subsystemFilter: ["billing"] }).length, 1);
    assert.throws(
      () => buildScanTargets({ inventory: inv, spec, subsystemFilter: ["nonexistent"] }),
      /Available subsystems: billing, auth/,
    );

    let billingHunterAttemptedMissingAttackPath = false;
    let tieBreakerInvoked = false;

    const server = await startMockOpenAiServer((body) => {
      const text = JSON.stringify(body.messages ?? []);

      // Stage 2B Tie-Breaker
      if (text.includes("Stage 2B — Adversarial Tie-Breaker")) {
        tieBreakerInvoked = true;
        return [
          {
            id: "tb_keep",
            name: "submit_verification",
            args: {
              decision: "keep",
              confidence: 96,
              reason: "Verified billing/pricing.py:3 only checks unit_price < 0; Verifier #1 was wrong.",
              finding: makeBillingFinding(),
            },
          },
        ];
      }

      // Stage 2 Verifier #1 — intentionally drop the billing finding to trigger Tie-Breaker!
      if (text.includes("Stage 2 — Skeptical Per-Candidate Verifier")) {
        return [
          {
            id: "v1_drop",
            name: "submit_verification",
            args: {
              decision: "drop",
              confidence: 35,
              reason: "Mistakenly assumed upstream validates quantity.",
            },
          },
        ];
      }

      // Stage 1 Hunter for auth subsystem -> clean empty
      if (text.includes("Full-Repo Security Hunt Target: `auth`")) {
        return [
          {
            id: "auth_clean",
            name: "submit_scan_findings",
            args: { subsystem_id: "auth", summary: "hmac.compare_digest used properly", findings: [] },
          },
        ];
      }

      // Stage 1 Hunter for billing subsystem:
      // 1st attempt omits attack_path -> programmatic gate rejects -> 2nd attempt supplies full attack_path!
      if (text.includes("Full-Repo Security Hunt Target: `billing`")) {
        if (!text.includes("MUST include a populated attack_path")) {
          billingHunterAttemptedMissingAttackPath = true;
          return [
            {
              id: "billing_bad",
              name: "submit_scan_findings",
              args: {
                subsystem_id: "billing",
                findings: [makeBillingFinding({ attack_path: undefined })],
              },
            },
          ];
        }
        return [
          {
            id: "billing_ok",
            name: "submit_scan_findings",
            args: {
              subsystem_id: "billing",
              summary: "Found negative quantity credit minting bug",
              findings: [makeBillingFinding()],
            },
          },
        ];
      }

      return [{ id: "fallback", name: "submit_scan_findings", args: { findings: [] } }];
    });

    try {
      const scanResult = await scanRepository({
        repoPath: repo.dir,
        headSha: repo.headSha,
        spec,
        baseUrl: server.baseUrl,
        apiKey: "test-key",
        hunterConcurrency: 2,
        verifierConcurrency: 2,
        enableTieBreaker: true,
      });

      assert.equal(billingHunterAttemptedMissingAttackPath, true);
      assert.equal(tieBreakerInvoked, true);
      assert.equal(scanResult.targets.length, 2);
      assert.equal(scanResult.rawCandidates.length, 1);
      assert.equal(scanResult.findings.length, 1);
      assert.equal(scanResult.findings[0].path, "billing/pricing.py");
      assert.equal(scanResult.findings[0].confidence, 96);
      assert.match(scanResult.findings[0].tieBreakerNote ?? "", /Overturned Verifier #1 drop/);
      assert.equal(scanResult.telemetry.tieBreakersRun, 1);
      assert.equal(scanResult.telemetry.tieBreakersOverturned, 1);
      assert.match(scanResult.markdown, /Full-Repository Security Scan/);

      // DeepSeek-V4.1 model-card sampling preserved on wire
      assert.equal(server.requests[0].temperature, 1.0);
      assert.equal(server.requests[0].top_p, 0.95);
      assert.equal(server.requests[0].max_tokens, 131_072);
    } finally {
      await server.close();
      repo.cleanup();
    }
  });
});

describe("Pillar 5 — External Alert Reachability Triage (EXPLOITABLE_REACHABLE vs FALSE_POSITIVE_UNREACHABLE)", () => {
  it("classifies reachable vs false-positive SARIF alerts and promotes only EXPLOITABLE_REACHABLE to findings", async () => {
    const repo = createTempVulnerableRepo();
    const sarif = JSON.stringify({
      version: "2.1.0",
      runs: [
        {
          tool: { driver: { name: "CodeQL" } },
          results: [
            {
              ruleId: "py/negative-quantity",
              level: "error",
              message: { text: "Negative quantity allowed in compute_total" },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: "billing/pricing.py" },
                    region: { startLine: 5, endLine: 8 },
                  },
                },
              ],
            },
            {
              ruleId: "py/timing-attack",
              level: "warning",
              message: { text: "Potential non-constant-time token compare in verify_token" },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: "auth/tokens.py" },
                    region: { startLine: 3, endLine: 6 },
                  },
                },
              ],
            },
          ],
        },
      ],
    });

    const server = await startMockOpenAiServer((body) => {
      const text = JSON.stringify(body.messages ?? []);
      if (text.includes("py/negative-quantity")) {
        // First try EXPLOITABLE_REACHABLE without attack_path -> rejected by gate!
        if (!text.includes("requires a fully populated")) {
          return [
            {
              id: "triage_bad",
              name: "submit_alert_triage",
              args: {
                classification: "EXPLOITABLE_REACHABLE",
                confidence: 95,
                summary: "Reachable bug in billing/pricing.py",
                cited_evidence: ["billing/pricing.py:5-8 compute_total"],
              },
            },
          ];
        }
        return [
          {
            id: "triage_exploitable",
            name: "submit_alert_triage",
            args: {
              classification: "EXPLOITABLE_REACHABLE",
              confidence: 98,
              summary: "Confirmed reachable negative quantity bug in billing/pricing.py:5-8.",
              cited_evidence: ["billing/pricing.py:3 unit_price guard only", "billing/pricing.py:6-8 subtotal - discount"],
              path: "billing/pricing.py",
              start_line: 1,
              end_line: 8,
              attack_path: makeBillingFinding().attack_path,
              suggested_fix: "Reject quantity < 0 and discount_pct outside [0, 100].",
            },
          },
        ];
      }

      return [
        {
          id: "triage_fp",
          name: "submit_alert_triage",
          args: {
            classification: "FALSE_POSITIVE_UNREACHABLE",
            confidence: 99,
            summary: "verify_token already uses constant-time hmac.compare_digest.",
            cited_evidence: ["auth/tokens.py:6 hmac.compare_digest(provided, expected)"],
            path: "auth/tokens.py",
            start_line: 3,
            end_line: 6,
          },
        },
      ];
    });

    try {
      const report = await triageExternalAlert({
        repoPath: repo.dir,
        headSha: repo.headSha,
        rawAlertText: sarif,
        baseUrl: server.baseUrl,
        apiKey: "test-key",
        triageConcurrency: 2,
      });

      assert.equal(report.alertsParsedCount, 2);
      assert.equal(report.counts.EXPLOITABLE_REACHABLE, 1);
      assert.equal(report.counts.FALSE_POSITIVE_UNREACHABLE, 1);
      assert.equal(report.findings.length, 1);
      assert.equal(report.findings[0].path, "billing/pricing.py");
      assert.ok(report.findings[0].attack_path);
      assert.match(report.markdown, /EXPLOITABLE_REACHABLE/);
      assert.match(report.markdown, /FALSE_POSITIVE_UNREACHABLE/);
    } finally {
      await server.close();
      repo.cleanup();
    }
  });
});

describe("Pillar 4 — Programmatic Patch Gate, Diff Filter & Strictly-Draft Fix PR", () => {
  it("filters __aesoteric_poc__* hunks from unified diff and enforces post-edit passing test gate", () => {
    assert.equal(isEphemeralPocPath("__aesoteric_poc__.py"), true);
    assert.equal(isEphemeralPocPath("tests/__aesoteric_poc__1.mjs"), true);
    assert.equal(isEphemeralPocPath("billing/pricing.py"), false);

    const mixedDiff = [
      "diff --git a/__aesoteric_poc__.py b/__aesoteric_poc__.py",
      "new file mode 100644",
      "--- /dev/null",
      "+++ b/__aesoteric_poc__.py",
      "@@ -0,0 +1 @@",
      "+print('poc')",
      "diff --git a/billing/pricing.py b/billing/pricing.py",
      "--- a/billing/pricing.py",
      "+++ b/billing/pricing.py",
      "@@ -3,2 +3,4 @@",
      "     if unit_price < 0:",
      "+    if quantity < 0:",
      "+        raise ValueError('quantity must be non-negative')",
    ].join("\n");

    const filtered = filterUnifiedDiffExcludingPocFiles(mixedDiff);
    assert.deepEqual(filtered.modifiedFiles, ["billing/pricing.py"]);
    assert.ok(!filtered.cleanDiff.includes("__aesoteric_poc__"));
    assert.match(filtered.cleanDiff, /billing\/pricing\.py/);

    // Gate rejects empty diff
    const emptyGate = validateRemediationSubmission(
      { status: "PATCH_VERIFIED", summary: "fix", verification_notes: "ok" },
      { cleanDiff: "", execHistory: [{ seq: 2, command: "pytest", exitCode: 0, stdout: "", stderr: "", timedOut: false, durationMs: 5 }], lastWriteSeq: 1 },
    );
    assert.equal(emptyGate.ok, false);
    assert.match(emptyGate.error ?? "", /git diff.*empty/i);

    // Gate rejects when bash ran BEFORE the final write (stale test run)
    const staleGate = validateRemediationSubmission(
      { status: "PATCH_VERIFIED", summary: "fix", verification_notes: "ok" },
      {
        cleanDiff: filtered.cleanDiff,
        execHistory: [{ seq: 1, command: "pytest", exitCode: 0, stdout: "ok", stderr: "", timedOut: false, durationMs: 5 }],
        lastWriteSeq: 2,
      },
    );
    assert.equal(staleGate.ok, false);
    assert.match(staleGate.error ?? "", /AFTER your last `sandbox_write_file`/);

    // Gate rejects when post-edit bash exited non-zero
    const failRunGate = validateRemediationSubmission(
      { status: "PATCH_VERIFIED", summary: "fix", verification_notes: "ok" },
      {
        cleanDiff: filtered.cleanDiff,
        execHistory: [{ seq: 3, command: "pytest", exitCode: 1, stdout: "", stderr: "fail", timedOut: false, durationMs: 5 }],
        lastWriteSeq: 2,
      },
    );
    assert.equal(failRunGate.ok, false);

    // Gate accepts when clean diff is non-empty AND post-edit bash exited 0
    const passGate = validateRemediationSubmission(
      { status: "PATCH_VERIFIED", summary: "fix", verification_notes: "tests passed" },
      {
        cleanDiff: filtered.cleanDiff,
        execHistory: [{ seq: 3, command: "python3 test_valid_case.py", exitCode: 0, stdout: "ok", stderr: "", timedOut: false, durationMs: 5 }],
        lastWriteSeq: 2,
      },
    );
    assert.equal(passGate.ok, true);
  });
});

describe("LIVE Docker --network=none Full Defense Factory End-to-End Integration", () => {
  it("proves bug in Docker -> blocks premature PATCH_VERIFIED -> patches & re-verifies PoC + unit tests -> cleans PoC -> 0 leaked containers", async () => {
    const repo = createTempVulnerableRepo();
    const patchOutDir = fs.mkdtempSync(path.join(os.tmpdir(), "aesoteric-patches-"));
    const originalHostPricing = fs.readFileSync(path.join(repo.dir, "billing", "pricing.py"), "utf8");

    const baseRunner = new DockerSandboxRunner({
      defaultImage: "python:3.14.10-slim",
      memory: "512m",
      cpus: 1,
      pidsLimit: 256,
    });

    const createdContainerIds: string[] = [];
    const trackedRunner: SandboxRunner = {
      backend: "docker",
      create: async (opts) => {
        const handle = await baseRunner.create(opts);
        createdContainerIds.push(handle.id);
        return handle;
      },
    };

    try {
      // Step 1: Pillar 3 — Live Docker PoC Proof (`validateFindingsInSandbox`)
      const pocScript = [
        "from billing.pricing import compute_total",
        "neg_qty = compute_total(1000, -3, 0)",
        "over_disc = compute_total(1000, 1, 150)",
        'print(f"FACTORY_POC neg_qty={neg_qty} over_disc={over_disc}")',
        "assert neg_qty < 0 and over_disc < 0",
        'print("BUG_PROVEN_LIVE_IN_DOCKER")',
        "",
      ].join("\n");

      const valServer = await startMockOpenAiServer((_body, reqIdx) => {
        if (reqIdx === 0) {
          return [
            { id: "v_read", name: "sandbox_read_file", args: { path: "billing/pricing.py" } },
            { id: "v_write", name: "sandbox_write_file", args: { path: "__aesoteric_poc__.py", content: pocScript } },
          ];
        }
        if (reqIdx === 1) {
          return [{ id: "v_exec", name: "sandbox_bash", args: { command: "python3 __aesoteric_poc__.py" } }];
        }
        return [
          {
            id: "v_submit",
            name: "submit_sandbox_validation",
            args: {
              verdict: "EMPIRICALLY_PROVEN",
              confidence: 100,
              summary: "Reproduced negative billing totals (-3000 and -500) live inside --network=none Docker sandbox.",
              poc_command: "python3 __aesoteric_poc__.py",
              poc_script_path: "__aesoteric_poc__.py",
              observed_evidence: "BUG_PROVEN_LIVE_IN_DOCKER",
            },
          },
        ];
      });

      let validationReport;
      try {
        validationReport = await validateFindingsInSandbox({
          repoPath: repo.dir,
          headSha: repo.headSha,
          findings: [makeBillingFinding()],
          sandboxRunner: trackedRunner,
          sandboxImage: "python:3.14.10-slim",
          baseUrl: valServer.baseUrl,
          apiKey: "test-key",
        });
      } finally {
        await valServer.close();
      }

      assert.equal(validationReport.provenCount, 1);
      assert.equal(validationReport.results[0].verdict, "EMPIRICALLY_PROVEN");
      assert.equal(validationReport.results[0].pocScriptPath, "__aesoteric_poc__.py");
      assert.match(validationReport.results[0].sanitizedOutput ?? "", /BUG_PROVEN_LIVE_IN_DOCKER/);

      // Step 2: Pillar 4 — Live Docker Remediation (`remediateFindings`)
      const patchedPricingPy = [
        "def compute_total(unit_price: int, quantity: int, discount_pct: int = 0) -> int:",
        '    """Compute integer cents total for a cart line item."""',
        "    if unit_price < 0:",
        '        raise ValueError("unit_price must be non-negative")',
        "    if quantity < 0:",
        '        raise ValueError("quantity must be non-negative")',
        "    if discount_pct < 0 or discount_pct > 100:",
        '        raise ValueError("discount_pct must be between 0 and 100")',
        "    subtotal = unit_price * quantity",
        "    discount = (subtotal * discount_pct) // 100",
        "    return subtotal - discount",
        "",
      ].join("\n");

      const pocRecheckCmd =
        'python3 -c "from billing.pricing import compute_total\nfor args in [(1000, -3, 0), (1000, 1, 150), (1000, 1, -10)]:\n    try:\n        compute_total(*args)\n        raise SystemExit(1)\n    except ValueError:\n        pass\nprint(\'POC_CLOSED_ALL_BAD_INPUTS_REJECTED\')\n"';

      let sawPrematureGateRejection = false;
      const remServer = await startMockOpenAiServer((body, reqIdx) => {
        const serialized = JSON.stringify(body.messages ?? []);
        if (reqIdx === 0) {
          // Verify pre-written PoC file is readable and apply the real fix to billing/pricing.py
          return [
            { id: "r_read_poc", name: "sandbox_read_file", args: { path: "__aesoteric_poc__.py" } },
            { id: "r_patch", name: "sandbox_write_file", args: { path: "billing/pricing.py", content: patchedPricingPy } },
          ];
        }
        if (reqIdx === 1) {
          // Attempt premature PATCH_VERIFIED BEFORE running any post-edit sandbox_bash test!
          return [
            {
              id: "r_premature",
              name: "submit_remediation",
              args: {
                status: "PATCH_VERIFIED",
                summary: "Prematurely claiming verified without running tests after edit",
                verification_notes: "Untested",
              },
            },
          ];
        }
        if (reqIdx === 2) {
          assert.match(serialized, /Remediation proof gate rejected/);
          sawPrematureGateRejection = true;
          // Now run BOTH: post-patch PoC re-check (confirms bug CLOSED!) AND existing unit test (0 regressions!)
          return [
            { id: "r_recheck", name: "sandbox_bash", args: { command: pocRecheckCmd } },
            { id: "r_tests", name: "sandbox_bash", args: { command: "python3 test_valid_case.py" } },
            { id: "r_diff", name: "sandbox_git_diff", args: {} },
          ];
        }
        return [
          {
            id: "r_submit_ok",
            name: "submit_remediation",
            args: {
              status: "PATCH_VERIFIED",
              summary: "Added bounds checks rejecting quantity < 0 and discount_pct outside [0, 100] in billing/pricing.py.",
              poc_recheck_command: pocRecheckCmd,
              regression_test_command: "python3 test_valid_case.py",
              verification_notes:
                "Post-edit PoC re-check exited 0 (POC_CLOSED_ALL_BAD_INPUTS_REJECTED) and python3 test_valid_case.py exited 0 (EXISTING_UNIT_TESTS_PASSED).",
            },
          },
        ];
      });

      let remediationReport;
      try {
        remediationReport = await remediateFindings({
          repoPath: repo.dir,
          headSha: repo.headSha,
          validationReport,
          sandboxRunner: trackedRunner,
          sandboxImage: "python:3.14.10-slim",
          outDir: patchOutDir,
          baseUrl: remServer.baseUrl,
          apiKey: "test-key",
        });
      } finally {
        await remServer.close();
      }

      assert.equal(sawPrematureGateRejection, true, "programmatic proof gate must reject premature PATCH_VERIFIED");
      assert.equal(remediationReport.verifiedCount, 1);
      assert.equal(remediationReport.failedCount, 0);
      assert.equal(remediationReport.results.length, 1);

      const rem = remediationReport.results[0];
      assert.equal(rem.status, "PATCH_VERIFIED");
      assert.deepEqual(rem.modifiedFiles, ["billing/pricing.py"]);
      assert.match(rem.patchDiff, /diff --git a\/billing\/pricing\.py b\/billing\/pricing\.py/);
      assert.match(rem.patchDiff, /\+    if quantity < 0:/);
      assert.ok(!rem.patchDiff.includes("__aesoteric_poc__"), "temporary PoC file must NOT appear in final patchDiff");
      assert.match(rem.pocRecheckOutput ?? "", /POC_CLOSED_ALL_BAD_INPUTS_REJECTED/);
      assert.match(rem.testOutput ?? "", /EXISTING_UNIT_TESTS_PASSED/);
      assert.equal(rem.patchedFileContents?.["billing/pricing.py"], patchedPricingPy);
      assert.ok(rem.patchFilePath && fs.existsSync(rem.patchFilePath));

      // Verify host repository was NEVER mutated
      assert.equal(
        fs.readFileSync(path.join(repo.dir, "billing", "pricing.py"), "utf8"),
        originalHostPricing,
      );

      // Step 3: Verify ZERO leaked Docker containers
      const remaining = execFileSync(
        "docker",
        ["ps", "-a", "--filter", "label=aesoteric.sandbox=true", "--format", "{{.Names}}"],
        { encoding: "utf8" },
      )
        .split("\n")
        .map((s) => s.trim())
        .filter(Boolean);

      for (const id of createdContainerIds) {
        assert.ok(
          !remaining.includes(id),
          `Container ${id} leaked after Defense Factory run! Remaining: ${remaining.join(", ")}`,
        );
      }
      assert.equal(createdContainerIds.length, 2);
    } finally {
      fs.rmSync(patchOutDir, { recursive: true, force: true });
      repo.cleanup();
    }
  });
});

