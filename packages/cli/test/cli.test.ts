import assert from "node:assert/strict";
import { execFile, execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
import { LocalSqliteStore, LOCAL_TENANT_SCOPE } from "@aesoteric/core";
import {
  CLI_SUBCOMMANDS,
  EXIT_ERROR,
  EXIT_FAIL_ON,
  EXIT_OK,
  formatUnifiedHelp,
  loadCliConfig,
  parsePositiveIntFlag,
  resolveCliSubcommand,
  runCli,
  saveCliConfig,
} from "../src/index.js";

function git(cwd: string, args: string[]): string {
  return execFileSync("git", args, {
    cwd,
    encoding: "utf8",
    env: {
      PATH: process.env.PATH ?? "/usr/bin:/bin",
      GIT_AUTHOR_NAME: "CLI Test",
      GIT_AUTHOR_EMAIL: "cli-test@aesoteric.ai",
      GIT_COMMITTER_NAME: "CLI Test",
      GIT_COMMITTER_EMAIL: "cli-test@aesoteric.ai",
    },
  }).trim();
}

function createTempRepo(): { repoPath: string; baseSha: string; headSha: string; cleanup: () => void } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "aesoteric-cli-repo-"));
  git(dir, ["init", "-b", "main"]);
  fs.mkdirSync(path.join(dir, "src"), { recursive: true });
  fs.writeFileSync(path.join(dir, "src", "calc.ts"), "export const sum = (a: number, b: number) => a + b;\n", "utf8");
  git(dir, ["add", "."]);
  git(dir, ["commit", "-m", "base"]);
  const baseSha = git(dir, ["rev-parse", "HEAD"]);

  fs.writeFileSync(path.join(dir, "src", "calc.ts"), "export const sum = (a: number, b: number) => a - b;\n", "utf8");
  git(dir, ["add", "."]);
  git(dir, ["commit", "-m", "bug"]);
  const headSha = git(dir, ["rev-parse", "HEAD"]);

  return {
    repoPath: dir,
    baseSha,
    headSha,
    cleanup: () => fs.rmSync(dir, { recursive: true, force: true }),
  };
}

function startMockReviewServer(): Promise<{ baseUrl: string; close: () => void }> {
  return new Promise((resolve) => {
    const server = http.createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(c as Buffer);
      const body = JSON.parse(Buffer.concat(chunks).toString("utf8")) as {
        messages: Array<{ role: string; content: string }>;
      };
      const lastUser = [...body.messages].reverse().find((m) => m.role === "user")?.content ?? "";

      let toolName = "submit_findings";
      let toolArgs: unknown = {
        findings: [
          {
            path: "src/calc.ts",
            start_line: 1,
            end_line: 1,
            side: "RIGHT",
            severity: "important",
            category: "correctness",
            title: "sum subtracts instead of adding",
            explanation: "The change replaced `a + b` with `a - b`.",
            evidence: "src/calc.ts:1 returns a - b",
            suggested_fix: "export const sum = (a: number, b: number) => a + b;",
          },
        ],
      };

      if (lastUser.includes("Your Role: Stage 0")) {
        toolName = "submit_triage";
        toolArgs = {
          review_level: "standard",
          is_high_risk: false,
          rationale: "Single-file bug fix review",
          specialists: [
            {
              id: "correctness",
              label: "Correctness",
              focus_files: ["src/calc.ts"],
              focus_prompt: "Check arithmetic logic",
              is_security: true,
              rollouts: 1,
            },
          ],
        };
      } else if (lastUser.includes("Your Role: Stage 2")) {
        toolName = "submit_verification";
        toolArgs = {
          decision: "keep",
          confidence: 95,
          reason: "Confirmed subtraction bug in src/calc.ts:1",
          finding: {
            path: "src/calc.ts",
            start_line: 1,
            end_line: 1,
            side: "RIGHT",
            severity: "important",
            category: "correctness",
            title: "sum subtracts instead of adding",
            explanation: "The change replaced `a + b` with `a - b`.",
            evidence: "src/calc.ts:1 returns a - b",
            suggested_fix: "export const sum = (a: number, b: number) => a + b;",
          },
        };
      }

      const callId = `call_${Math.random().toString(36).slice(2, 8)}`;
      const sse = [
        `data: ${JSON.stringify({
          id: "chatcmpl-mock",
          object: "chat.completion.chunk",
          created: 1,
          model: "mock-model",
          choices: [
            {
              index: 0,
              delta: {
                role: "assistant",
                tool_calls: [
                  {
                    index: 0,
                    id: callId,
                    type: "function",
                    function: { name: toolName, arguments: JSON.stringify(toolArgs) },
                  },
                ],
              },
              finish_reason: null,
            },
          ],
        })}\n\n`,
        `data: ${JSON.stringify({
          id: "chatcmpl-mock",
          object: "chat.completion.chunk",
          created: 1,
          model: "mock-model",
          choices: [{ index: 0, delta: {}, finish_reason: "tool_calls" }],
          usage: {
            prompt_tokens: 1000,
            completion_tokens: 120,
            total_tokens: 1120,
            prompt_tokens_details: { cached_tokens: 800 },
          },
        })}\n\n`,
        "data: [DONE]\n\n",
      ].join("");

      res.writeHead(200, { "content-type": "text/event-stream" });
      res.end(sse);
    });

    server.listen(0, "127.0.0.1", () => {
      const addr = server.address() as { port: number };
      resolve({
        baseUrl: `http://127.0.0.1:${addr.port}/v1`,
        close: () => server.close(),
      });
    });
  });
}

describe("@aesoteric/cli — OSS Boundary, Config, Write Gate & Subcommands", () => {
  it("exposes strictly OSS subcommands with ZERO server/webhook commands", () => {
    assert.equal((CLI_SUBCOMMANDS as readonly string[]).includes("serve"), false);
    assert.equal((CLI_SUBCOMMANDS as readonly string[]).includes("account"), true);
    assert.equal((CLI_SUBCOMMANDS as readonly string[]).includes("whoami"), true);
    assert.equal((CLI_SUBCOMMANDS as readonly string[]).includes("install-github-action"), true);
    assert.equal((CLI_SUBCOMMANDS as readonly string[]).includes("install-action"), true);
    assert.equal(resolveCliSubcommand(["account"]).subcommand, "account");
    assert.equal(resolveCliSubcommand(["whoami", "--json"]).subcommand, "whoami");
    assert.equal(resolveCliSubcommand(["install-github-action", "--dry-run"]).subcommand, "install-github-action");
    assert.equal(resolveCliSubcommand(["install-action", "--help"]).subcommand, "install-action");
    assert.equal(resolveCliSubcommand(["review", "--uncommitted"]).subcommand, "review");
    assert.equal(resolveCliSubcommand(["--repo", "."]).subcommand, "review");
    assert.equal(resolveCliSubcommand(["security", "threat-model"]).subcommand, "security");
    assert.doesNotMatch(formatUnifiedHelp(), /webhook server|GITHUB_APP_ID/i);
    assert.match(formatUnifiedHelp(), /account \[--json\] \[--api-key <key>\] \[--base-url <url>\]/);
    assert.match(formatUnifiedHelp(), /whoami\s+Alias for account/);
    assert.match(formatUnifiedHelp(), /install-github-action \[options\]/);
    assert.match(formatUnifiedHelp(), /install-action\s+Alias for install-github-action/);
    assert.throws(() => parsePositiveIntFlag("--pr", "0", { min: 1 }));
    assert.throws(() => parsePositiveIntFlag("--pr", "abc", { min: 1 }));
    assert.equal(parsePositiveIntFlag("--pr", "42", { min: 1 }), 42);
  });

  it("persists login config with chmod 600 and reads it back", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "aesoteric-cfg-"));
    const cfgPath = path.join(tmpDir, "config.json");
    try {
      let stdout = "";
      const code = await runCli(
        ["login", "--api-key", "sk-test-secret-123456", "--base-url", "https://api.aesoteric.ai/v1", "--config", cfgPath],
        { io: { stdout: (s) => (stdout += s), stderr: () => {} } },
      );
      assert.equal(code, EXIT_OK);
      assert.match(stdout, /mode 0600/);
      if (process.platform !== "win32") {
        assert.equal(fs.statSync(cfgPath).mode & 0o777, 0o600);
      }
      const loaded = loadCliConfig(cfgPath);
      assert.equal(loaded.apiKey, "sk-test-secret-123456");

      saveCliConfig({ model: "custom-model" }, cfgPath);
      assert.equal(loadCliConfig(cfgPath).model, "custom-model");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("refuses `aesoteric review --pr 123 --fix` on host without --sandbox (write-actor gate)", async () => {
    let stderr = "";
    const code = await runCli(["review", "--pr", "123", "--fix"], {
      io: { stdout: () => {}, stderr: (s) => (stderr += s) },
    });
    assert.equal(code, EXIT_ERROR);
    assert.match(stderr, /Write\/exec action denied on remote untrusted target 'pr'/);
  });

  it("supports --prompt-only and ultrareview --dry-run-bundle without calling any LLM", async () => {
    const repo = createTempRepo();
    try {
      let promptOut = "";
      const code = await runCli(
        [
          "review",
          "--repo",
          repo.repoPath,
          "--base",
          repo.baseSha,
          "--head",
          repo.headSha,
          "--prompt",
          "Focus on arithmetic precision",
          "--level",
          "ultra",
          "--prompt-only",
        ],
        { io: { stdout: (s) => (promptOut += s), stderr: () => {} } },
      );
      assert.equal(code, EXIT_OK);
      assert.match(promptOut, /=== SYSTEM PROMPT ===/);
      assert.match(promptOut, /<operator_instructions source="operator">/);
      assert.match(promptOut, /Focus on arithmetic precision/);
      assert.match(promptOut, /=== SHARED USER SNAPSHOT ===/);
      assert.match(promptOut, /src\/calc\.ts/);

      let badLevelErr = "";
      const badLevelCode = await runCli(
        ["review", "--repo", repo.repoPath, "--base", repo.baseSha, "--head", repo.headSha, "--level", "bogus"],
        { io: { stdout: () => {}, stderr: (s) => (badLevelErr += s) } },
      );
      assert.equal(badLevelCode, EXIT_ERROR);
      assert.match(badLevelErr, /expected auto\|quick\|standard\|deep\|ultra/);

      fs.writeFileSync(path.join(repo.repoPath, ".env"), "KEY=val\n", "utf8");
      git(repo.repoPath, ["add", ".env"]);
      let ultraOut = "";
      let ultraErr = "";
      const uCode = await runCli(
        ["ultrareview", "--repo", repo.repoPath, "--dry-run-bundle"],
        { io: { stdout: (s) => (ultraOut += s), stderr: (s) => (ultraErr += s) } },
      );
      assert.equal(uCode, EXIT_OK);
      assert.match(ultraErr, /Left on this machine:/);
      const parsed = JSON.parse(ultraOut) as { strippedPaths: Array<{ path: string }> };
      assert.ok(parsed.strippedPaths.some((p) => p.path === ".env"));
    } finally {
      repo.cleanup();
    }
  });

  it("runs E2E review in --agent NDJSON (clean stderr!), --sarif, --fail-on (exit 2), and eval-harness --out-json/--out-md", async () => {
    const repo = createTempRepo();
    const server = await startMockReviewServer();
    const outDir = fs.mkdtempSync(path.join(os.tmpdir(), "aesoteric-cli-out-"));
    const bodyFile = path.join(outDir, "body.md");
    const outJson = path.join(outDir, "pr-1488.json");
    const outMd = path.join(outDir, "pr-1488.md");
    const outSarif = path.join(outDir, "pr-1488.sarif.json");
    fs.writeFileSync(bodyFile, "Fixes math helper", "utf8");

    const origKey = process.env.AESOTERIC_API_KEY;
    process.env.AESOTERIC_API_KEY = "mock-key";
    try {
      // 1. Eval-harness invocation style (implicit `review` subcommand + --out-json + --out-md + --fail-on high)
      let mdStdout = "";
      const rc = await runCli(
        [
          "--repo",
          repo.repoPath,
          "--base",
          repo.baseSha,
          "--head",
          repo.headSha,
          "--pr",
          "1488",
          "--title",
          "Fix calc",
          "--body-file",
          bodyFile,
          "--base-url",
          server.baseUrl,
          "--out-json",
          outJson,
          "--out-md",
          outMd,
          "--out-sarif",
          outSarif,
          "--fail-on",
          "high",
          "--ephemeral",
        ],
        { io: { stdout: (s) => (mdStdout += s), stderr: () => {} } },
      );
      assert.equal(rc, EXIT_FAIL_ON, "Expected exit code 2 when high finding breaches --fail-on high");
      assert.equal(fs.existsSync(outJson), true);
      assert.equal(fs.existsSync(outMd), true);
      assert.equal(fs.existsSync(outSarif), true);

      const jsonReport = JSON.parse(fs.readFileSync(outJson, "utf8")) as {
        prNumber: number;
        findings: Array<{ path: string; start_line: number; severity: string }>;
        report: { findings: Array<{ file: string; startLine: number; severity: string; origin: string }> };
        telemetry: { totalDurationMs: number };
      };
      assert.equal(jsonReport.prNumber, 1488);
      assert.equal(jsonReport.findings[0].path, "src/calc.ts");
      assert.equal(jsonReport.report.findings[0].file, "src/calc.ts");
      assert.equal(jsonReport.report.findings[0].severity, "high");
      assert.equal(jsonReport.report.findings[0].origin, "introduced");
      assert.ok(jsonReport.telemetry.totalDurationMs >= 0);

      const sarif = JSON.parse(fs.readFileSync(outSarif, "utf8")) as {
        version: string;
        runs: Array<{ results: Array<{ level: string; rank: number }> }>;
      };
      assert.equal(sarif.version, "2.1.0");
      assert.equal(sarif.runs[0].results[0].level, "error");
      assert.equal(sarif.runs[0].results[0].rank, 80.0);

      // 2. Compiled binary `--agent` NDJSON subprocess test verifying ZERO sqlite ExperimentalWarning on stderr!
      const binPath = path.resolve(import.meta.dirname, "..", "dist", "bin.js");
      const { stdout: procOut, stderr: procErr } = await execFileAsync(
        process.execPath,
        [
          binPath,
          "review",
          "--repo",
          repo.repoPath,
          "--base",
          repo.baseSha,
          "--head",
          repo.headSha,
          "--base-url",
          server.baseUrl,
          "--agent",
          "--ephemeral",
        ],
        {
          encoding: "utf8",
          env: { ...process.env, AESOTERIC_API_KEY: "mock-key" },
          timeout: 15_000,
        },
      );
      assert.equal(procErr, "", `Expected clean empty stderr in --agent mode, got: ${procErr}`);
      const events = procOut
        .trim()
        .split("\n")
        .map((line) => JSON.parse(line) as { type: string });
      assert.equal(events[0].type, "start");
      assert.ok(events.some((e) => e.type === "finding"));
      assert.equal(events[events.length - 1].type, "result");
    } finally {
      if (origKey === undefined) delete process.env.AESOTERIC_API_KEY;
      else process.env.AESOTERIC_API_KEY = origKey;
      server.close();
      repo.cleanup();
      fs.rmSync(outDir, { recursive: true, force: true });
    }
  });

  it("refuses `aesoteric fix --session` on host for remote PR provenance and unknown-provenance sessions", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "aesoteric-fix-prov-"));
    const dbPath = path.join(tmpDir, "state.sqlite");
    const store = new LocalSqliteStore({ dbPath });
    try {
      const sampleFinding = {
        id: "aeso-1",
        file: "src/calc.ts",
        startLine: 1,
        endLine: 1,
        severity: "high" as const,
        origin: "introduced" as const,
        category: "correctness" as const,
        confidence: 95,
        title: "Bug",
        body: "Bug body",
      };
      await store.putFindings(LOCAL_TENANT_SCOPE, "sess-pr", [sampleFinding], 300);
      await store.putRecord(
        LOCAL_TENANT_SCOPE,
        "session_meta",
        "sess-pr",
        { targetKind: "pr", isRemoteUntrusted: true, prNumber: 42 },
        300,
      );
      await store.putFindings(LOCAL_TENANT_SCOPE, "sess-unknown", [sampleFinding], 300);
      await store.close();

      let stderrPr = "";
      const codePr = await runCli(["fix", "--session", "sess-pr", "--state-db", dbPath], {
        io: { stdout: () => {}, stderr: (s) => (stderrPr += s) },
      });
      assert.equal(codePr, EXIT_ERROR);
      assert.match(stderrPr, /remote untrusted target 'pr'/i);

      let stderrUnk = "";
      const codeUnk = await runCli(["fix", "--session", "sess-unknown", "--state-db", dbPath], {
        io: { stdout: () => {}, stderr: (s) => (stderrUnk += s) },
      });
      assert.equal(codeUnk, EXIT_ERROR);
      assert.match(stderrUnk, /remote untrusted target 'pr'/i);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("supports `aesoteric account` and `aesoteric whoami` with credential precedence, --json, /v1/key fallback, and zero secret leakage", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "aesoteric-acct-cli-"));
    const cfgPath = path.join(tmpDir, "config.json");
    const walletAddr = "0x999900000000000000000000000000000000AaBb";
    const secretFromConfig = "sk-cfg-secret-111122223333";
    const secretFromEnv = "sk-env-secret-444455556666";
    const secretFromFlag = "sk-flag-secret-777788889999";
    const secretCapped = "sk-capped-secret-000011112222";
    const secretInvalid = "sk-invalid-secret-333344445555";

    const server = http.createServer((req, res) => {
      const auth = req.headers.authorization;
      if (auth === `Bearer ${secretInvalid}`) {
        res.writeHead(401, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: { message: "Invalid or missing API key." } }));
        return;
      }

      if (auth === `Bearer ${secretCapped}`) {
        if (req.url === "/v1/account") {
          res.writeHead(403, { "content-type": "application/json" });
          res.end(
            JSON.stringify({
              error: {
                message: "Account inspection details require an uncapped API key.",
                code: "insufficient_key_permissions",
              },
            }),
          );
          return;
        }
        if (req.url === "/v1/key") {
          res.writeHead(200, { "content-type": "application/json" });
          res.end(
            JSON.stringify({
              data: {
                label: "ci-capped",
                key_hint: "2222",
                usage: 3.5,
                limit: 10.0,
                limit_remaining: 6.5,
                is_free_tier: false,
                can_spend: true,
                spend_blocked_reason: null,
                remaining_usd: 6.5,
              },
            }),
          );
          return;
        }
      }

      if (req.url === "/v1/account") {
        res.writeHead(200, { "content-type": "application/json" });
        if (auth === `Bearer ${secretFromConfig}`) {
          res.end(
            JSON.stringify({
              data: {
                account: { slug: "wallet-cfg", type: "wallet", suspended: false, is_free_tier: true },
                key: { label: "cfg-key", key_hint: "3333" },
                staking: {
                  wallet: walletAddr,
                  staked_aikek: 0,
                  usd_per_aikek_per_day: 1,
                  daily_allowance_usd: 0,
                  allowance_remaining_usd: 0,
                  allowance_used_usd: 0,
                  indexed_through: "2026-12-29T13:00:00Z",
                },
                billing: {
                  can_spend: false,
                  spend_blocked_reason: "no_stake",
                  remaining_usd: 0,
                  credit_usd: 0,
                  pay_as_you_go: false,
                },
              },
            }),
          );
          return;
        }
        res.end(
          JSON.stringify({
            data: {
              account: {
                slug: auth === `Bearer ${secretFromFlag}` ? "from-flag" : "from-env",
                type: "email",
                suspended: false,
                is_free_tier: false,
              },
              key: {
                label: auth === `Bearer ${secretFromFlag}` ? "flag-key" : "env-key",
                key_hint: auth === `Bearer ${secretFromFlag}` ? "9999" : "6666",
              },
              staking: {
                wallet: null,
                staked_aikek: 0,
                usd_per_aikek_per_day: 1,
                daily_allowance_usd: 0,
                allowance_remaining_usd: 0,
                allowance_used_usd: 0,
                indexed_through: null,
              },
              billing: {
                can_spend: true,
                spend_blocked_reason: null,
                remaining_usd: 42.25,
                credit_usd: 10.0,
                pay_as_you_go: true,
              },
            },
          }),
        );
        return;
      }

      res.writeHead(404);
      res.end();
    });

    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    const addr = server.address() as { port: number };
    const originUrl = `http://127.0.0.1:${addr.port}`;
    const origKey = process.env.AESOTERIC_API_KEY;
    const origBase = process.env.AESOTERIC_BASE_URL;

    try {
      // 1. Missing API key fails cleanly with actionable hint
      delete process.env.AESOTERIC_API_KEY;
      delete process.env.AESOTERIC_BASE_URL;
      let missingErr = "";
      const missingCode = await runCli(["account", "--config", cfgPath], {
        io: { stdout: () => {}, stderr: (s) => (missingErr += s) },
      });
      assert.equal(missingCode, EXIT_ERROR);
      assert.match(missingErr, /Run 'aesoteric login --api-key <key>' or set AESOTERIC_API_KEY/);

      // 2. Help works for both account and whoami
      let helpOut = "";
      assert.equal(
        await runCli(["whoami", "--help"], { io: { stdout: (s) => (helpOut += s), stderr: () => {} } }),
        EXIT_OK,
      );
      assert.match(helpOut, /aesoteric account \[--json\] \[--api-key <key>\] \[--base-url <url>\]/);
      assert.match(helpOut, /aesoteric whoami\s+\(alias for account\)/);

      // 3. Config file credentials + base URL without /v1 + unstaked wallet no_stake guidance
      saveCliConfig({ apiKey: secretFromConfig, baseUrl: originUrl }, cfgPath);
      let cfgOut = "";
      const cfgCode = await runCli(["account", "--config", cfgPath], {
        io: { stdout: (s) => (cfgOut += s), stderr: () => {} },
      });
      assert.equal(cfgCode, EXIT_OK);
      assert.match(cfgOut, /wallet-cfg \(wallet, tier: Free, status: active\)/);
      assert.match(cfgOut, /cfg-key \(\.\.\.3333\) — uncapped/);
      assert.match(cfgOut, new RegExp(`No AIKEK staked on ${walletAddr}`));
      assert.doesNotMatch(cfgOut, new RegExp(secretFromConfig));

      // 3b. Explicit empty --api-key "" or --base-url "" must fail instead of falling back to config/env
      let emptyKeyErr = "";
      assert.equal(
        await runCli(["account", "--api-key", "", "--config", cfgPath], {
          io: { stdout: () => {}, stderr: (s) => (emptyKeyErr += s) },
        }),
        EXIT_ERROR,
      );
      assert.match(emptyKeyErr, /Invalid --api-key: value must not be empty/);

      let emptyUrlErr = "";
      assert.equal(
        await runCli(["account", "--base-url", "   ", "--config", cfgPath], {
          io: { stdout: () => {}, stderr: (s) => (emptyUrlErr += s) },
        }),
        EXIT_ERROR,
      );
      assert.match(emptyUrlErr, /Invalid --base-url: value must not be empty/);

      // 4. Env overrides config; `whoami` alias matches `account`
      process.env.AESOTERIC_API_KEY = secretFromEnv;
      let whoamiOut = "";
      const whoamiCode = await runCli(["whoami", "--config", cfgPath], {
        io: { stdout: (s) => (whoamiOut += s), stderr: () => {} },
      });
      assert.equal(whoamiCode, EXIT_OK);
      assert.match(whoamiOut, /from-env \(email, tier: Paid, status: active\)/);
      assert.doesNotMatch(whoamiOut, new RegExp(secretFromEnv));

      // 5. --api-key flag overrides env + --json mode has zero raw API key
      let jsonOut = "";
      const jsonCode = await runCli(
        ["account", "--json", "--api-key", secretFromFlag, "--base-url", `${originUrl}/v1`, "--config", cfgPath],
        { io: { stdout: (s) => (jsonOut += s), stderr: () => {} } },
      );
      assert.equal(jsonCode, EXIT_OK);
      assert.doesNotMatch(jsonOut, new RegExp(secretFromFlag));
      const parsedJson = JSON.parse(jsonOut) as {
        source: string;
        data: { account: { slug: string } };
      };
      assert.equal(parsedJson.source, "account");
      assert.equal(parsedJson.data.account.slug, "from-flag");

      // 6. 403 capped-key fallback to /v1/key in both human and --json modes
      let cappedText = "";
      const cappedCode = await runCli(
        ["account", "--api-key", secretCapped, "--base-url", `${originUrl}/v1`, "--config", cfgPath],
        { io: { stdout: (s) => (cappedText += s), stderr: () => {} } },
      );
      assert.equal(cappedCode, EXIT_OK);
      assert.match(cappedText, /budget-capped/i);
      assert.doesNotMatch(cappedText, /Account:\s+\(unknown\)/);
      assert.match(cappedText, /ci-capped \(\.\.\.2222\) — limit: \$10\.00 \(\$6\.50 remaining, \$3\.50 used\)/);
      assert.doesNotMatch(cappedText, new RegExp(secretCapped));

      let cappedJson = "";
      assert.equal(
        await runCli(
          ["whoami", "--json", "--api-key", secretCapped, "--base-url", `${originUrl}/v1`, "--config", cfgPath],
          { io: { stdout: (s) => (cappedJson += s), stderr: () => {} } },
        ),
        EXIT_OK,
      );
      const parsedCapped = JSON.parse(cappedJson) as { source: string; fallback_reason: string };
      assert.equal(parsedCapped.source, "key");
      assert.equal(parsedCapped.fallback_reason, "capped_key");
      assert.doesNotMatch(cappedJson, new RegExp(secretCapped));

      // 7. 401 invalid key returns crisp error with zero secret leak
      let invalidErr = "";
      const invalidCode = await runCli(
        ["account", "--api-key", secretInvalid, "--base-url", `${originUrl}/v1`, "--config", cfgPath],
        { io: { stdout: () => {}, stderr: (s) => (invalidErr += s) } },
      );
      assert.equal(invalidCode, EXIT_ERROR);
      assert.match(invalidErr, /Invalid or revoked API key/);
      assert.doesNotMatch(invalidErr, new RegExp(secretInvalid));
    } finally {
      if (origKey === undefined) delete process.env.AESOTERIC_API_KEY;
      else process.env.AESOTERIC_API_KEY = origKey;
      if (origBase === undefined) delete process.env.AESOTERIC_BASE_URL;
      else process.env.AESOTERIC_BASE_URL = origBase;
      await new Promise<void>((r) => server.close(() => r()));
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("supports --version, -v, -V, and version subcommand matching packages/cli/package.json", async () => {
    const pkg = JSON.parse(
      fs.readFileSync(path.resolve(import.meta.dirname, "..", "package.json"), "utf8"),
    ) as { version: string };
    assert.ok(pkg.version.length > 0);

    for (const argv of [["--version"], ["-v"], ["-V"], ["version"]]) {
      let stdout = "";
      let stderr = "";
      const code = await runCli(argv, {
        io: { stdout: (s) => (stdout += s), stderr: (s) => (stderr += s) },
      });
      assert.equal(code, EXIT_OK, `Expected EXIT_OK for ${argv.join(" ")}`);
      assert.equal(stdout.trim(), pkg.version, `Expected version ${pkg.version} for ${argv.join(" ")}`);
      assert.equal(stderr, "");
    }

    // Verify compiled dist/bin.js reports exact version too
    const binPath = path.resolve(import.meta.dirname, "..", "dist", "bin.js");
    const { stdout: binOut, stderr: binErr } = await execFileAsync(process.execPath, [binPath, "--version"], {
      encoding: "utf8",
      timeout: 10_000,
    });
    assert.equal(binOut.trim(), pkg.version);
    assert.equal(binErr, "");
  });

  it("fails fast on missing API key before Stage 0, fails closed (exit 1) on 401/total finder failure, and prints untracked files hint for --uncommitted", async () => {
    const repo = createTempRepo();
    const emptyCfgDir = fs.mkdtempSync(path.join(os.tmpdir(), "aesoteric-empty-xdg-"));
    const origKey = process.env.AESOTERIC_API_KEY;
    const origBase = process.env.AESOTERIC_BASE_URL;
    const origXdg = process.env.XDG_CONFIG_HOME;

    delete process.env.AESOTERIC_API_KEY;
    delete process.env.AESOTERIC_BASE_URL;
    process.env.XDG_CONFIG_HOME = emptyCfgDir;

    // 1. Missing API key fails fast with exit 1 and actionable message
    try {
      let missingErr = "";
      const missingCode = await runCli(
        ["review", "--repo", repo.repoPath, "--base", repo.baseSha, "--head", repo.headSha, "--ephemeral"],
        { io: { stdout: () => {}, stderr: (s) => (missingErr += s) } },
      );
      assert.equal(missingCode, EXIT_ERROR);
      assert.match(
        missingErr,
        /Missing AESOTERIC_API_KEY\. Run 'aesoteric login' or set AESOTERIC_API_KEY \(keys: https:\/\/app\.aesoteric\.ai\/keys\)/,
      );

      // 1b. Missing API key in --agent mode preserves clean stderr and emits structured NDJSON error
      let missingAgentOut = "";
      let missingAgentErr = "";
      const missingAgentCode = await runCli(
        ["review", "--repo", repo.repoPath, "--base", repo.baseSha, "--head", repo.headSha, "--agent", "--ephemeral"],
        { io: { stdout: (s) => (missingAgentOut += s), stderr: (s) => (missingAgentErr += s) } },
      );
      assert.equal(missingAgentCode, EXIT_ERROR);
      assert.equal(missingAgentErr, "");
      const missingAgentEv = JSON.parse(missingAgentOut.trim()) as { type: string; code: string; message: string };
      assert.equal(missingAgentEv.type, "error");
      assert.equal(missingAgentEv.code, "MISSING_API_KEY");
      assert.match(missingAgentEv.message, /Missing AESOTERIC_API_KEY/);

      // 2. Untracked files hint in `--uncommitted --prompt-only` without API key
      fs.writeFileSync(path.join(repo.repoPath, "src", "untracked_file.ts"), "export const u = 1;\n", "utf8");
      let hintOut = "";
      let hintErr = "";
      const promptHintCode = await runCli(
        ["review", "--repo", repo.repoPath, "--uncommitted", "--prompt-only"],
        { io: { stdout: (s) => (hintOut += s), stderr: (s) => (hintErr += s) } },
      );
      assert.equal(promptHintCode, EXIT_OK);
      assert.match(hintErr, /untracked file\(s\).*git diff HEAD.*git add/i);
      assert.match(hintOut, /=== SYSTEM PROMPT ===/);

      // 3. Localhost server without API key succeeds & also emits untracked hint in real --uncommitted run
      const okServer = await startMockReviewServer();
      try {
        let localErr = "";
        const localCode = await runCli(
          [
            "review",
            "--repo",
            repo.repoPath,
            "--uncommitted",
            "--base-url",
            okServer.baseUrl,
            "--level",
            "quick",
            "--ephemeral",
          ],
          { io: { stdout: () => {}, stderr: (s) => (localErr += s) } },
        );
        assert.equal(localCode, EXIT_OK);
        assert.match(localErr, /untracked file\(s\).*git diff HEAD.*git add/i);
      } finally {
        okServer.close();
      }

      // 4. Upstream 401 -> 0 completed finders -> fail closed (exit 1) in BOTH normal & --agent modes, surfacing 401 error
      const authFailServer = http.createServer((req, res) => {
        req.resume();
        req.on("end", () => {
          res.writeHead(401, { "content-type": "application/json", connection: "close" });
          res.end(JSON.stringify({ error: { message: "Invalid or revoked API key" } }));
        });
      });
      await new Promise<void>((r) => authFailServer.listen(0, "127.0.0.1", r));
      const failPort = (authFailServer.address() as { port: number }).port;
      try {
        let normalOut = "";
        let normalErr = "";
        const failCode = await runCli(
          [
            "review",
            "--repo",
            repo.repoPath,
            "--base",
            repo.baseSha,
            "--head",
            repo.headSha,
            "--base-url",
            `http://127.0.0.1:${failPort}/v1`,
            "--level",
            "quick",
            "--no-triage",
            "--ephemeral",
          ],
          { io: { stdout: (s) => (normalOut += s), stderr: (s) => (normalErr += s) } },
        );
        assert.equal(failCode, EXIT_ERROR, "Must exit 1 when 0 Finders complete on 401");
        assert.match(normalOut, /401.*Invalid or revoked API key/);
        assert.match(normalErr, /Review failed: 0 of 1 Finder agent\(s\) completed.*401.*Invalid or revoked API key/);

        // --agent NDJSON mode also exits 1 and emits an error event
        let agentOut = "";
        let agentErr = "";
        const agentFailCode = await runCli(
          [
            "review",
            "--repo",
            repo.repoPath,
            "--base",
            repo.baseSha,
            "--head",
            repo.headSha,
            "--base-url",
            `http://127.0.0.1:${failPort}/v1`,
            "--level",
            "quick",
            "--no-triage",
            "--agent",
            "--ephemeral",
          ],
          { io: { stdout: (s) => (agentOut += s), stderr: (s) => (agentErr += s) } },
        );
        assert.equal(agentFailCode, EXIT_ERROR);
        assert.equal(agentErr, "");
        const ndjson = agentOut
          .trim()
          .split("\n")
          .map((line) => JSON.parse(line) as { type: string; message?: string; code?: string });
        const errEv = ndjson.find((ev) => ev.type === "error");
        assert.ok(errEv, "Expected NDJSON error event on total review failure");
        assert.equal(errEv.code, "REVIEW_FAILED");
        assert.match(errEv.message ?? "", /401.*Invalid or revoked API key/);
      } finally {
        authFailServer.close();
      }
    } finally {
      if (origKey === undefined) delete process.env.AESOTERIC_API_KEY;
      else process.env.AESOTERIC_API_KEY = origKey;
      if (origBase === undefined) delete process.env.AESOTERIC_BASE_URL;
      else process.env.AESOTERIC_BASE_URL = origBase;
      if (origXdg === undefined) delete process.env.XDG_CONFIG_HOME;
      else process.env.XDG_CONFIG_HOME = origXdg;
      repo.cleanup();
      fs.rmSync(emptyCfgDir, { recursive: true, force: true });
    }
  });
});
