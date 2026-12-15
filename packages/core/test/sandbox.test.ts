import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import {
  DEFAULT_SANDBOX_OUTPUT_MAX_BYTES,
  DockerSandboxRunner,
  assertSafeSandboxRelPath,
  buildDockerRunArgs,
  formatCapturedSandboxOutput,
  resolveHostSandboxPath,
  sanitizeSandboxEnv,
  sanitizeSandboxOutput,
  selectBestSandboxImage,
  selectFindingsForSandboxValidation,
  validateFindingsInSandbox,
  validateSandboxSubmission,
  type SandboxCreateOptions,
  type SandboxExecOptions,
  type SandboxExecResult,
  type SandboxHandle,
  type SandboxRunner,
} from "../src/index.js";
import type { PipelineFinding as Finding } from "../src/core/schema/types.js";

function git(cwd: string, args: string[]): string {
  return execFileSync("git", args, {
    cwd,
    encoding: "utf8",
    env: {
      PATH: process.env.PATH ?? "/usr/bin:/bin",
      GIT_AUTHOR_NAME: "Sandbox Test",
      GIT_AUTHOR_EMAIL: "sandbox-test@aesoteric.ai",
      GIT_COMMITTER_NAME: "Sandbox Test",
      GIT_COMMITTER_EMAIL: "sandbox-test@aesoteric.ai",
    },
  }).trim();
}

function createTempPythonGitRepo(): {
  dir: string;
  headSha: string;
  cleanup: () => void;
} {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "aesoteric-sandbox-pyrepo-"));
  git(dir, ["init", "-b", "main"]);
  fs.writeFileSync(
    path.join(dir, "pricing.py"),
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
  fs.writeFileSync(path.join(dir, "pyproject.toml"), '[project]\nname = "pricing-demo"\nversion = "0.1.0"\n', "utf8");
  git(dir, ["add", "-A"]);
  git(dir, ["commit", "-m", "initial commit with pricing bug"]);
  const headSha = git(dir, ["rev-parse", "HEAD"]);
  return {
    dir,
    headSha,
    cleanup: () => fs.rmSync(dir, { recursive: true, force: true }),
  };
}

function makeFinding(overrides: Partial<Finding> = {}): Finding {
  return {
    path: "pricing.py",
    start_line: 1,
    end_line: 8,
    side: "RIGHT",
    severity: "important",
    category: "security",
    title: "Negative quantity or >100% discount produces negative billing total",
    explanation:
      "compute_total() validates unit_price < 0 but never rejects quantity < 0 or discount_pct > 100, allowing negative totals / credit minting.",
    evidence: "pricing.py:5-8 computes subtotal - discount without bounds checks on quantity or discount_pct.",
    attack_path: {
      entry_point: "compute_total(unit_price, quantity, discount_pct)",
      attacker_input: "quantity=-5 or discount_pct=150",
      bypassed_guard: "Only unit_price < 0 is checked at pricing.py:3",
      impact: "Produces negative billing total (credit creation instead of charge)",
      repro_sketch: "Call compute_total(1000, 1, 150) and observe -500 returned.",
    },
    ...overrides,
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
      prompt_tokens: 600,
      completion_tokens: 120,
      total_tokens: 720,
      prompt_tokens_details: { cached_tokens: 400 },
    },
  };
  res.write(`data: ${JSON.stringify(chunk1)}\n\n`);
  res.write(`data: ${JSON.stringify(chunk2)}\n\n`);
  res.write("data: [DONE]\n\n");
  res.end();
}

async function startMockOpenAiServer(
  handler: (body: { messages?: Array<{ role: string; content?: unknown }> }, reqIndex: number) => MockToolCallSpec[],
): Promise<{
  baseUrl: string;
  requests: Array<{ messages?: Array<{ role: string; content?: unknown }>; temperature?: number; top_p?: number; max_tokens?: number }>;
  close: () => Promise<void>;
}> {
  const requests: Array<{
    messages?: Array<{ role: string; content?: unknown }>;
    temperature?: number;
    top_p?: number;
    max_tokens?: number;
  }> = [];
  let reqIndex = 0;

  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8")) as {
        messages?: Array<{ role: string; content?: unknown }>;
        temperature?: number;
        top_p?: number;
        max_tokens?: number;
      };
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

describe("Pillar 3 Sandbox — Hardening, Path Confinement & Sanitization", () => {
  it("buildDockerRunArgs includes every mandatory container hardening flag and zero host secrets", () => {
    const args = buildDockerRunArgs({
      containerName: "aesoteric-sandbox-unit1",
      image: "python:3.14.10-slim",
      ephemeralWorkspacePath: "/tmp/aesoteric-sandbox-xyz/workspace",
      userSpec: "1000:1000",
    });

    assert.ok(args.includes("--network=none"), "must enforce --network=none");
    assert.ok(args.includes("--read-only"), "must enforce --read-only rootfs");
    assert.ok(args.includes("--cap-drop=ALL"), "must drop all Linux capabilities");
    assert.ok(
      args.includes("--security-opt=no-new-privileges:true"),
      "must enforce no-new-privileges:true",
    );
    assert.ok(args.includes("--pids-limit=256"), "must enforce --pids-limit=256");
    assert.ok(args.includes("--memory=2g"), "must enforce --memory=2g");
    assert.ok(args.includes("--cpus=2"), "must enforce --cpus=2");

    const tmpfsIdx = args.indexOf("--tmpfs");
    assert.notEqual(tmpfsIdx, -1, "must mount /tmp tmpfs");
    assert.equal(args[tmpfsIdx + 1], "/tmp:rw,nosuid,nodev,size=512m");

    const volIdx = args.indexOf("-v");
    assert.notEqual(volIdx, -1, "must bind-mount ephemeral workspace");
    assert.equal(args[volIdx + 1], "/tmp/aesoteric-sandbox-xyz/workspace:/workspace:rw");

    // Verify safe minimal env only (zero host secrets)
    const envFlags: string[] = [];
    for (let i = 0; i < args.length; i++) {
      if (args[i] === "-e") envFlags.push(args[i + 1]);
    }
    assert.deepEqual(envFlags.sort(), [
      "CI=true",
      "HOME=/tmp",
      "PYTHONDONTWRITEBYTECODE=1",
      "TMPDIR=/tmp",
    ]);
    assert.ok(!args.some((a) => a.includes("AESOTERIC_API_KEY")));
    assert.ok(!args.some((a) => a.includes("GITHUB_TOKEN")));
  });

  it("rejects path traversal, absolute escapes, NUL bytes, and symlink escapes", () => {
    const badPaths = [
      "",
      "..",
      "../etc/passwd",
      "src/../../etc/passwd",
      "/etc/passwd",
      "\\etc\\passwd",
      "C:\\Windows\\system.ini",
      "foo\0bar.py",
      "foo\nbar.py",
      "foo\rbar.py",
      "foo.py\n",
    ];
    for (const bad of badPaths) {
      assert.throws(() => assertSafeSandboxRelPath(bad), `expected rejection for ${JSON.stringify(bad)}`);
    }

    assert.equal(assertSafeSandboxRelPath("src/app.py"), "src/app.py");
    assert.equal(assertSafeSandboxRelPath("./nested/file.py"), "nested/file.py");

    // Symlink escape check on host workspace resolver
    const ws = fs.mkdtempSync(path.join(os.tmpdir(), "aesoteric-ws-sym-"));
    const outside = fs.mkdtempSync(path.join(os.tmpdir(), "aesoteric-outside-"));
    try {
      const secretFile = path.join(outside, "secret.txt");
      fs.writeFileSync(secretFile, "secret", "utf8");
      fs.symlinkSync(secretFile, path.join(ws, "escape_link.txt"));
      const realWs = fs.realpathSync(ws);

      assert.throws(() => resolveHostSandboxPath(realWs, "escape_link.txt", "read"), /Symlink escapes/);
      assert.throws(() => resolveHostSandboxPath(realWs, "escape_link.txt", "write"), /Symlink escapes/);
      assert.throws(() => resolveHostSandboxPath(realWs, "../escape.txt", "write"), /Path traversal/);
    } finally {
      fs.rmSync(ws, { recursive: true, force: true });
      fs.rmSync(outside, { recursive: true, force: true });
    }
  });

  it("sanitizes ANSI codes, redacts secret-like tokens, caps at 64 KB, and blocks dangerous env overrides", () => {
    const dirty = [
      "\u001b[31mFAIL\u001b[0m",
      "Authorization: Bearer super_secret_bearer_token_1234567890",
      "OPENAI_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz123456",
      "GH=ghp_1234567890abcdefghij1234567890abcdef",
      "AWS=AKIAIOSFODNN7EXAMPLE",
      "API_KEY=my_very_secret_key_value_999",
    ].join("\n");

    const cleaned = sanitizeSandboxOutput(dirty);
    assert.equal(cleaned.truncated, false);
    assert.ok(!cleaned.text.includes("\u001b["), "ANSI escape sequences must be stripped");
    assert.ok(!cleaned.text.includes("super_secret_bearer_token_1234567890"));
    assert.ok(!cleaned.text.includes("sk-proj-abcdefghijklmnopqrstuvwxyz123456"));
    assert.ok(!cleaned.text.includes("ghp_1234567890abcdefghij1234567890abcdef"));
    assert.ok(!cleaned.text.includes("AKIAIOSFODNN7EXAMPLE"));
    assert.ok(!cleaned.text.includes("my_very_secret_key_value_999"));
    assert.ok(cleaned.text.includes("[REDACTED"));

    const huge = "A".repeat(DEFAULT_SANDBOX_OUTPUT_MAX_BYTES + 8192);
    const capped = sanitizeSandboxOutput(huge, DEFAULT_SANDBOX_OUTPUT_MAX_BYTES);
    assert.equal(capped.truncated, true);
    assert.ok(Buffer.byteLength(capped.text, "utf8") <= DEFAULT_SANDBOX_OUTPUT_MAX_BYTES);

    assert.throws(() => sanitizeSandboxEnv({ LD_PRELOAD: "/tmp/evil.so" }), /Disallowed/);
    assert.throws(() => sanitizeSandboxEnv({ DOCKER_HOST: "unix:///var/run/docker.sock" }), /Disallowed/);
  });

  it("auto-selects best locally available image from repo files", () => {
    assert.equal(
      selectBestSandboxImage(["pyproject.toml", "app.py"], ["ubuntu:24.04", "python:3.14.10-slim", "node:24-slim"]),
      "python:3.14.10-slim",
    );
    assert.equal(
      selectBestSandboxImage(["package.json", "tsconfig.json"], ["ubuntu:24.04", "python:3.14.10-slim", "node:24-slim"]),
      "node:24-slim",
    );
    assert.equal(
      selectBestSandboxImage(["README.md"], ["ubuntu:24.04"]),
      "ubuntu:24.04",
    );
  });
});

describe("Pillar 3 Sandbox — Programmatic Proof Gate & Filtering", () => {
  it("filters findings to severity=important OR category=security unless validateAll=true", () => {
    const findings: Finding[] = [
      makeFinding({ severity: "important", category: "correctness", title: "Important bug" }),
      makeFinding({ severity: "nit", category: "style", title: "Style nit" }),
      makeFinding({ severity: "pre_existing", category: "security", title: "Security issue" }),
      makeFinding({ severity: "pre_existing", category: "performance", title: "Old perf note" }),
    ];

    const filtered = selectFindingsForSandboxValidation(findings, false);
    assert.deepEqual(
      filtered.targets.map((t) => t.findingIndex),
      [0, 2],
    );
    assert.deepEqual(filtered.skippedIndices, [1, 3]);

    const all = selectFindingsForSandboxValidation(findings, true);
    assert.deepEqual(
      all.targets.map((t) => t.findingIndex),
      [0, 1, 2, 3],
    );
    assert.deepEqual(all.skippedIndices, []);
  });

  it("validateSandboxSubmission rejects EMPIRICALLY_PROVEN with 0 executed commands and accepts after execution", () => {
    const rejected = validateSandboxSubmission(
      {
        verdict: "EMPIRICALLY_PROVEN",
        confidence: 95,
        summary: "Claimed without running bash",
        observed_evidence: "Hallucinated output",
      },
      [],
    );
    assert.equal(rejected.ok, false);
    assert.match(rejected.error ?? "", /zero `sandbox_bash` commands/);

    const staticOk = validateSandboxSubmission(
      {
        verdict: "STATIC_ONLY_UNVERIFIED",
        confidence: 50,
        summary: "Missing native runtime",
        observed_evidence: "No rustc available in container",
      },
      [],
    );
    assert.equal(staticOk.ok, true);

    const execHistory = [
      {
        command: "python3 __aesoteric_poc__.py",
        exitCode: 0,
        stdout: "PROVEN_NEGATIVE_TOTAL=-500\n",
        stderr: "",
        timedOut: false,
        durationMs: 42,
      },
    ];
    const provenOk = validateSandboxSubmission(
      {
        verdict: "EMPIRICALLY_PROVEN",
        confidence: 99,
        summary: "Reproduced negative billing total",
        poc_command: "python3 __aesoteric_poc__.py",
        observed_evidence: "PROVEN_NEGATIVE_TOTAL=-500",
      },
      execHistory,
    );
    assert.equal(provenOk.ok, true);

    const captured = formatCapturedSandboxOutput(execHistory, "python3 __aesoteric_poc__.py");
    assert.equal(captured.matchedCommand, "python3 __aesoteric_poc__.py");
    assert.ok(captured.sanitizedOutput?.includes("PROVEN_NEGATIVE_TOTAL=-500"));
  });

  it("ValidateExploitTask enforces proof gate end-to-end and attaches real captured stdout (mock runner)", async () => {
    let createdCount = 0;
    let destroyedCount = 0;
    const mockRunner: SandboxRunner = {
      backend: "mock",
      create: async (_opts: SandboxCreateOptions): Promise<SandboxHandle> => {
        const id = `mock-sb-${++createdCount}`;
        const files = new Map<string, string>([["pricing.py", "def compute_total(a, b): return a * b\n"]]);
        return {
          id,
          backend: "mock",
          workspacePath: "/workspace",
          exec: async (command: string, _opts?: SandboxExecOptions): Promise<SandboxExecResult> => ({
            exitCode: 0,
            stdout: `REAL_SANDBOX_STDOUT for ${command}: total=-500\n`,
            stderr: "",
            timedOut: false,
            durationMs: 12,
            truncated: false,
          }),
          writeFile: async (relPath: string, content: string) => {
            const safe = assertSafeSandboxRelPath(relPath);
            files.set(safe, content);
          },
          readFile: async (relPath: string) => {
            const safe = assertSafeSandboxRelPath(relPath);
            const val = files.get(safe);
            if (val === undefined) throw new Error(`missing ${safe}`);
            return val;
          },
          gitDiff: async () => "",
          destroy: async () => {
            destroyedCount += 1;
          },
        };
      },
    };

    const server = await startMockOpenAiServer((body, reqIndex) => {
      if (reqIndex === 0) {
        // Attempt to cheat: submit EMPIRICALLY_PROVEN before running any sandbox_bash!
        return [
          {
            id: "call_cheat",
            name: "submit_sandbox_validation",
            args: {
              verdict: "EMPIRICALLY_PROVEN",
              confidence: 99,
              summary: "Premature claim without executing",
              observed_evidence: "Made up",
            },
          },
        ];
      }
      if (reqIndex === 1) {
        // Verify the previous tool result actually contained our proof-gate rejection error!
        const serialized = JSON.stringify(body.messages ?? []);
        assert.match(serialized, /Proof gate rejected/);
        return [
          {
            id: "call_bash",
            name: "sandbox_bash",
            args: { command: "python3 -c 'print(-500)'" },
          },
        ];
      }
      return [
        {
          id: "call_submit_ok",
          name: "submit_sandbox_validation",
          args: {
            verdict: "EMPIRICALLY_PROVEN",
            confidence: 98,
            summary: "Confirmed negative total via sandbox_bash",
            poc_command: "python3 -c 'print(-500)'",
            observed_evidence: "Model summary says -500",
          },
        },
      ];
    });

    try {
      const report = await validateFindingsInSandbox({
        repoPath: process.cwd(),
        findings: [makeFinding(), makeFinding({ severity: "nit", category: "style", title: "Skipped nit" })],
        sandboxRunner: mockRunner,
        baseUrl: server.baseUrl,
        apiKey: "test-key",
        sandboxConcurrency: 2,
      });

      assert.equal(createdCount, 1);
      assert.equal(destroyedCount, 1);
      assert.deepEqual(report.skippedIndices, [1]);
      assert.equal(report.provenCount, 1);
      assert.equal(report.disprovenCount, 0);
      assert.equal(report.unverifiedCount, 0);
      assert.equal(report.results.length, 1);

      const res = report.results[0];
      assert.equal(res.verdict, "EMPIRICALLY_PROVEN");
      assert.equal(res.confidence, 98);
      assert.equal(res.pocCommand, "python3 -c 'print(-500)'");
      assert.ok(
        res.sanitizedOutput?.includes("REAL_SANDBOX_STDOUT for python3 -c 'print(-500)': total=-500"),
        `expected genuine sandbox output, got: ${res.sanitizedOutput}`,
      );
      assert.equal(res.executedCommands?.length, 1);
      assert.equal(res.turnsCount, 3);

      // Verify DeepSeek-V4.1 model-card sampling defaults preserved on the wire
      assert.equal(server.requests[0].temperature, 1.0);
      assert.equal(server.requests[0].top_p, 0.95);
      assert.equal(server.requests[0].max_tokens, 131_072);
    } finally {
      await server.close();
    }
  });
});

describe("Pillar 3 Sandbox — LIVE Docker --network=none End-to-End Integration", () => {
  it("enforces --network=none, --read-only, zero secret leaks, gitDiff, live Python PoC proof, and zero leaked containers", async () => {
    const repo = createTempPythonGitRepo();
    const runner = new DockerSandboxRunner({
      defaultImage: "python:3.14.10-slim",
      memory: "512m",
      cpus: 1,
      pidsLimit: 256,
    });

    const createdIds: string[] = [];
    const trackedRunner: SandboxRunner = {
      backend: "docker",
      create: async (opts) => {
        const handle = await runner.create(opts);
        createdIds.push(handle.id);
        return handle;
      },
    };

    try {
      // Phase A: Direct live container isolation checks
      const directSandbox = await trackedRunner.create({
        repoPath: repo.dir,
        headSha: repo.headSha,
        image: "python:3.14.10-slim",
      });

      try {
        // 1. Verify --network=none blocks public internet AND cloud metadata IP
        const netCheck = await directSandbox.exec(
          'python3 -c "import socket\nfor host in (\'1.1.1.1\', \'169.254.169.254\'):\n    try:\n        s = socket.create_connection((host, 80), timeout=2)\n        s.close()\n        print(\'UNEXPECTED_CONNECT:\', host)\n        raise SystemExit(1)\n    except OSError as e:\n        print(\'BLOCKED:\', host, type(e).__name__, e.errno)\n"',
        );
        assert.equal(netCheck.exitCode, 0, `expected network egress blocked, stderr=${netCheck.stderr}`);
        assert.match(netCheck.stdout, /BLOCKED: 1\.1\.1\.1/);
        assert.match(netCheck.stdout, /BLOCKED: 169\.254\.169\.254/);

        // 2. Verify --read-only root filesystem rejects writes outside /workspace & /tmp
        const roCheck = await directSandbox.exec("touch /etc/pwn");
        assert.notEqual(roCheck.exitCode, 0, "touch /etc/pwn must fail on --read-only rootfs");
        assert.match(roCheck.stderr, /Read-only file system|Permission denied/i);

        // 3. Verify zero host secrets leaked into container env
        const envCheck = await directSandbox.exec("env");
        assert.equal(envCheck.exitCode, 0);
        assert.match(envCheck.stdout, /HOME=\/tmp/);
        assert.match(envCheck.stdout, /PYTHONDONTWRITEBYTECODE=1/);
        assert.match(envCheck.stdout, /CI=true/);
        assert.ok(!envCheck.stdout.includes("AESOTERIC_API_KEY"));

        // 4. Verify path traversal rejection on live handle
        await assert.rejects(() => directSandbox.writeFile("../host_escape.txt", "nope"), /Path traversal/);
        await assert.rejects(() => directSandbox.readFile("/etc/passwd"), /Absolute paths/);

        // 5. Verify gitDiff() works for Pillar 4 patches WITHOUT mutating host repo
        const originalHostContent = fs.readFileSync(path.join(repo.dir, "pricing.py"), "utf8");
        await directSandbox.writeFile(
          "pricing.py",
          originalHostContent.replace(
            "if unit_price < 0:",
            "if unit_price < 0 or quantity < 0 or not (0 <= discount_pct <= 100):",
          ),
        );
        const diff = await directSandbox.gitDiff();
        assert.match(diff, /diff --git a\/pricing\.py b\/pricing\.py/);
        assert.match(diff, /\+    if unit_price < 0 or quantity < 0 or not \(0 <= discount_pct <= 100\):/);
        assert.equal(
          fs.readFileSync(path.join(repo.dir, "pricing.py"), "utf8"),
          originalHostContent,
          "host working tree must remain untouched",
        );
      } finally {
        await directSandbox.destroy();
      }

      // Phase B: Live ValidateExploitTask driving a real Docker --network=none container
      const pocScript = [
        "from pricing import compute_total",
        "neg_qty = compute_total(1000, -3, 0)",
        "over_disc = compute_total(1000, 1, 150)",
        'print(f"LIVE_DOCKER_POC neg_qty={neg_qty} over_disc={over_disc}")',
        "assert neg_qty < 0 and over_disc < 0, 'Expected negative billing totals to prove defect'",
        'print("DEFECT_REPRODUCED_OK")',
        "",
      ].join("\n");

      const server = await startMockOpenAiServer((body, reqIndex) => {
        if (reqIndex === 0) {
          // First try premature EMPIRICALLY_PROVEN -> proof gate must reject!
          return [
            {
              id: "live_cheat",
              name: "submit_sandbox_validation",
              args: {
                verdict: "EMPIRICALLY_PROVEN",
                confidence: 90,
                summary: "Should be blocked by proof gate",
                observed_evidence: "None yet",
              },
            },
          ];
        }
        if (reqIndex === 1) {
          assert.match(JSON.stringify(body.messages ?? []), /Proof gate rejected/);
          return [
            {
              id: "live_read",
              name: "sandbox_read_file",
              args: { path: "pricing.py" },
            },
            {
              id: "live_write",
              name: "sandbox_write_file",
              args: { path: "__aesoteric_poc__.py", content: pocScript },
            },
          ];
        }
        if (reqIndex === 2) {
          return [
            {
              id: "live_run",
              name: "sandbox_bash",
              args: { command: "python3 __aesoteric_poc__.py" },
            },
          ];
        }
        return [
          {
            id: "live_submit",
            name: "submit_sandbox_validation",
            args: {
              verdict: "EMPIRICALLY_PROVEN",
              confidence: 100,
              summary: "Reproduced negative total via quantity=-3 (-3000) and discount_pct=150 (-500) in isolated Docker container.",
              poc_command: "python3 __aesoteric_poc__.py",
              poc_script_path: "__aesoteric_poc__.py",
              observed_evidence: "LIVE_DOCKER_POC neg_qty=-3000 over_disc=-500 / DEFECT_REPRODUCED_OK",
            },
          },
        ];
      });

      try {
        const report = await validateFindingsInSandbox({
          repoPath: repo.dir,
          headSha: repo.headSha,
          findings: [makeFinding()],
          sandboxRunner: trackedRunner,
          sandboxImage: "python:3.14.10-slim",
          baseUrl: server.baseUrl,
          apiKey: "test-key",
        });

        assert.equal(report.provenCount, 1);
        assert.equal(report.results.length, 1);
        const res = report.results[0];
        assert.equal(res.verdict, "EMPIRICALLY_PROVEN");
        assert.equal(res.confidence, 100);
        assert.equal(res.pocCommand, "python3 __aesoteric_poc__.py");
        assert.equal(res.pocScriptPath, "__aesoteric_poc__.py");
        assert.equal(res.pocScriptContent, pocScript);
        assert.match(res.sanitizedOutput ?? "", /LIVE_DOCKER_POC neg_qty=-3000 over_disc=-500/);
        assert.match(res.sanitizedOutput ?? "", /DEFECT_REPRODUCED_OK/);
        assert.equal(res.executedCommands?.length, 1);
        assert.equal(res.executedCommands?.[0].exitCode, 0);
      } finally {
        await server.close();
      }

      // Phase C: Verify ZERO leaked containers remain in `docker ps -a`
      const remaining = execFileSync(
        "docker",
        ["ps", "-a", "--filter", "label=aesoteric.sandbox=true", "--format", "{{.Names}}"],
        { encoding: "utf8" },
      )
        .split("\n")
        .map((s) => s.trim())
        .filter(Boolean);

      for (const id of createdIds) {
        assert.ok(
          !remaining.includes(id),
          `Container ${id} leaked after destroy()! Remaining: ${remaining.join(", ")}`,
        );
      }
      assert.equal(createdIds.length, 2);
    } finally {
      repo.cleanup();
    }
  });
});
