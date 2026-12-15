import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import {
  computeWorkspaceDiffHash,
  detectTestWeakeningInDiff,
  filterUnifiedDiffExcludingPocFiles,
  isEphemeralPocPath,
  isTrivialNoOpCommand,
  remediateFindings,
  validateRemediationSubmission,
} from "../src/workflows/security/remediate.js";
import {
  DEFAULT_NON_ROOT_USER_SPEC,
  DockerSandboxRunner,
  HARDENED_GIT_CONFIG_FLAGS,
  INNER_TIMEOUT_HOST_BUFFER_MS,
  assertSafeSandboxRelPath,
  buildDockerReadFileScript,
  buildDockerRunArgs,
  buildDockerWriteFileScript,
  buildHardenedGitEnv,
  buildInnerTimeoutExecArgs,
  computeHostExecTimeoutMs,
  defaultHostUserSpec,
  isInnerTimeoutExit,
  resolveHostSandboxPath,
  stripUnsafeWorkspaceSymlinks,
  type SandboxExecOptions,
  type SandboxExecResult,
  type SandboxHandle,
  type SandboxRunner,
} from "../src/core/sandbox/index.js";
import type { PipelineFinding as Finding } from "../src/core/schema/types.js";

function git(cwd: string, args: string[]): string {
  return execFileSync("git", args, {
    cwd,
    encoding: "utf8",
    env: buildHardenedGitEnv({
      GIT_AUTHOR_NAME: "Hardening Test",
      GIT_AUTHOR_EMAIL: "hardening-test@aesoteric.ai",
      GIT_COMMITTER_NAME: "Hardening Test",
      GIT_COMMITTER_EMAIL: "hardening-test@aesoteric.ai",
    }),
  }).trim();
}

function makeFinding(overrides: Partial<Finding> = {}): Finding {
  return {
    path: "billing/pricing.py",
    start_line: 1,
    end_line: 8,
    side: "RIGHT",
    severity: "important",
    category: "security",
    title: "Negative quantity allows negative invoice total",
    explanation: "compute_total does not validate quantity >= 0.",
    evidence: "billing/pricing.py:5-8",
    attack_path: {
      entry_point: "compute_total",
      attacker_input: "quantity=-3",
      bypassed_guard: "only unit_price < 0 checked",
      impact: "negative billing total",
      repro_sketch: "compute_total(1000, -3)",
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
    usage: { prompt_tokens: 400, completion_tokens: 80, total_tokens: 480 },
  };
  res.write(`data: ${JSON.stringify(chunk1)}\n\n`);
  res.write(`data: ${JSON.stringify(chunk2)}\n\n`);
  res.write("data: [DONE]\n\n");
  res.end();
}

async function startMockOpenAiServer(
  handler: (body: { messages?: Array<{ role: string; content?: unknown }> }, reqIndex: number) => MockToolCallSpec[],
): Promise<{ baseUrl: string; close: () => Promise<void> }> {
  let reqIndex = 0;
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8")) as {
        messages?: Array<{ role: string; content?: unknown }>;
      };
      const calls = handler(parsed, reqIndex++);
      writeSseToolCallsResponse(res, calls);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  const addr = server.address();
  assert.ok(addr && typeof addr === "object");
  return {
    baseUrl: `http://127.0.0.1:${addr.port}/v1`,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

describe("P0-1 — Dangling Symlink & Host Escape Confinement (DockerSandboxRunner)", () => {
  it("resolveHostSandboxPath rejects dangling symlinks, live symlinks, and symlinked parents on write and read", () => {
    const ws = fs.mkdtempSync(path.join(os.tmpdir(), "aesoteric-p01-ws-"));
    const outside = fs.mkdtempSync(path.join(os.tmpdir(), "aesoteric-p01-out-"));
    try {
      const realWs = fs.realpathSync(ws);
      const nonExistentOutsideFile = path.join(outside, "pwned-by-dangling-symlink.txt");
      const existingOutsideFile = path.join(outside, "secret.txt");
      fs.writeFileSync(existingOutsideFile, "TOP_SECRET", "utf8");
      fs.writeFileSync(path.join(ws, "legit.txt"), "hello", "utf8");

      // 1. Dangling symlink pointing to non-existent file outside workspace
      fs.symlinkSync(nonExistentOutsideFile, path.join(ws, "dangling_target.py"));
      // 2. Dangling symlink used as parent directory
      fs.symlinkSync(path.join(outside, "nonexistent_dir"), path.join(ws, "dangling_dir"));
      // 3. Live symlink pointing to existing directory outside workspace
      fs.symlinkSync(outside, path.join(ws, "outside_dir"));
      // 4. Live internal symlink inside workspace (safe for read, MUST be rejected for write)
      fs.symlinkSync("legit.txt", path.join(ws, "internal_link.txt"));

      // Write mode unconditionally rejects EVERY symlink (dangling, outside, or internal)
      assert.throws(() => resolveHostSandboxPath(realWs, "dangling_target.py", "write"), /Symlink/);
      assert.throws(() => resolveHostSandboxPath(realWs, "dangling_dir/payload.py", "write"), /Symlink/);
      assert.throws(() => resolveHostSandboxPath(realWs, "outside_dir/payload.py", "write"), /Symlink/);
      assert.throws(() => resolveHostSandboxPath(realWs, "internal_link.txt", "write"), /Symlink/);
      assert.equal(fs.existsSync(nonExistentOutsideFile), false);

      // Read mode rejects dangling and outside symlinks, allows safe internal symlink, sets ENOENT for missing
      assert.throws(() => resolveHostSandboxPath(realWs, "dangling_target.py", "read"), /dangling symlink/i);
      assert.throws(() => resolveHostSandboxPath(realWs, "outside_dir/secret.txt", "read"), /Symlink escapes/);
      assert.equal(resolveHostSandboxPath(realWs, "internal_link.txt", "read"), path.join(realWs, "legit.txt"));

      try {
        resolveHostSandboxPath(realWs, "missing.txt", "read");
        assert.fail("expected missing file to throw");
      } catch (err) {
        assert.equal((err as NodeJS.ErrnoException).code, "ENOENT");
      }
    } finally {
      fs.rmSync(ws, { recursive: true, force: true });
      fs.rmSync(outside, { recursive: true, force: true });
    }
  });

  it("stripUnsafeWorkspaceSymlinks removes absolute, escaping, and dangling symlinks while keeping safe files", () => {
    const ws = fs.mkdtempSync(path.join(os.tmpdir(), "aesoteric-p01-strip-"));
    const outside = fs.mkdtempSync(path.join(os.tmpdir(), "aesoteric-p01-strip-out-"));
    try {
      fs.mkdirSync(path.join(ws, "sub"), { recursive: true });
      fs.writeFileSync(path.join(ws, "good.py"), "x = 1\n", "utf8");
      fs.writeFileSync(path.join(outside, "host.txt"), "host\n", "utf8");

      fs.symlinkSync("/etc/passwd", path.join(ws, "abs_link"));
      fs.symlinkSync(path.join(outside, "never_exists"), path.join(ws, "dangling_link"));
      fs.symlinkSync("../../../../etc/hosts", path.join(ws, "sub", "rel_escape"));
      fs.symlinkSync("../good.py", path.join(ws, "sub", "safe_internal"));

      const removed = stripUnsafeWorkspaceSymlinks(ws);
      assert.equal(removed.length, 3);
      assert.throws(() => fs.lstatSync(path.join(ws, "abs_link")));
      assert.throws(() => fs.lstatSync(path.join(ws, "dangling_link")));
      assert.throws(() => fs.lstatSync(path.join(ws, "sub", "rel_escape")));
      // Safe internal symlink and regular file remain intact
      assert.ok(fs.lstatSync(path.join(ws, "sub", "safe_internal")).isSymbolicLink());
      assert.equal(fs.readFileSync(path.join(ws, "good.py"), "utf8"), "x = 1\n");
    } finally {
      fs.rmSync(ws, { recursive: true, force: true });
      fs.rmSync(outside, { recursive: true, force: true });
    }
  });

  it("live Docker handle blocks container-created dangling symlink host write escape and strips repo symlinks", async () => {
    const repoDir = fs.mkdtempSync(path.join(os.tmpdir(), "aesoteric-p01-live-repo-"));
    const hostSentinelDir = fs.mkdtempSync(path.join(os.tmpdir(), "aesoteric-p01-sentinel-"));
    const hostSentinelTarget = path.join(hostSentinelDir, "MUST_NOT_EXIST.txt");

    try {
      git(repoDir, ["init", "-b", "main"]);
      fs.writeFileSync(path.join(repoDir, "app.py"), "print('ok')\n", "utf8");
      // Commit a dangling symlink inside the untrusted repo itself
      fs.symlinkSync(hostSentinelTarget, path.join(repoDir, "evil_committed_link.py"));
      git(repoDir, ["add", "-A"]);
      git(repoDir, ["commit", "-m", "add app and malicious dangling symlink"]);
      const headSha = git(repoDir, ["rev-parse", "HEAD"]);

      const runner = new DockerSandboxRunner({ defaultImage: "python:3.14.10-slim", memory: "256m", cpus: 1 });
      const handle = await runner.create({ repoPath: repoDir, headSha, image: "python:3.14.10-slim" });

      try {
        // Committed dangling symlink must have been stripped during exportDetachedWorkspace
        const lsCheck = await handle.exec("test ! -L evil_committed_link.py && echo STRIPPED");
        assert.equal(lsCheck.exitCode, 0);
        assert.match(lsCheck.stdout, /STRIPPED/);

        // Even if untrusted code inside the container creates a NEW dangling symlink pointing to host path,
        // in-container handle.writeFile() MUST reject it and NEVER create the host file!
        const lnRes = await handle.exec(`ln -s ${hostSentinelTarget} /workspace/runtime_dangling.py`);
        assert.equal(lnRes.exitCode, 0);

        await assert.rejects(
          () => handle.writeFile("runtime_dangling.py", "HOST_ESCAPED"),
          /Symlink/,
        );
        assert.equal(
          fs.existsSync(hostSentinelTarget),
          false,
          "dangling symlink write must NEVER create files outside /workspace on the host",
        );

        // Verify in-container writeFile & readFile work cleanly, reject escaping/dangling/internal symlinks,
        // return ENOENT for missing files, and enforce MAX_READ_FILE_BYTES.
        await handle.writeFile("nested/sub/hello.txt", "HELLO_IN_CONTAINER\nline2\n");
        const readBack = await handle.readFile("nested/sub/hello.txt");
        assert.equal(readBack, "HELLO_IN_CONTAINER\nline2\n");

        // Internal symlink: read succeeds, write is rejected
        const lnInternal = await handle.exec("ln -s nested/sub/hello.txt /workspace/internal_link.txt");
        assert.equal(lnInternal.exitCode, 0);
        assert.equal(await handle.readFile("internal_link.txt"), "HELLO_IN_CONTAINER\nline2\n");
        await assert.rejects(() => handle.writeFile("internal_link.txt", "NOPE"), /Symlink/);

        // Escaping symlink (e.g. /etc/passwd) rejected on read and write
        const lnEtc = await handle.exec("ln -s /etc/passwd /workspace/escape_passwd");
        assert.equal(lnEtc.exitCode, 0);
        await assert.rejects(() => handle.readFile("escape_passwd"), /Symlink/);
        await assert.rejects(() => handle.writeFile("escape_passwd", "NOPE"), /Symlink/);
        await assert.rejects(() => handle.readFile("runtime_dangling.py"), /dangling symlink|Symlink/i);

        // Missing file attaches err.code === "ENOENT"
        await assert.rejects(
          () => handle.readFile("does/not/exist.txt"),
          (err: unknown) => {
            assert.equal((err as NodeJS.ErrnoException)?.code, "ENOENT");
            return true;
          },
        );

        // Oversize file (> 512 KB) rejected on readFile
        const bigRes = await handle.exec(
          "python3 -c \"open('/workspace/oversize.txt','w').write('A' * (512 * 1024 + 64))\"",
        );
        assert.equal(bigRes.exitCode, 0);
        await assert.rejects(() => handle.readFile("oversize.txt"), /524288|exceeds/i);
      } finally {
        await handle.destroy();
      }
    } finally {
      fs.rmSync(repoDir, { recursive: true, force: true });
      fs.rmSync(hostSentinelDir, { recursive: true, force: true });
    }
  });

  it("DockerSandboxHandle.readFile/writeFile perform zero host-side fs.openSync/readFileSync/writeFileSync against /workspace", () => {
    const dockerSrc = fs.readFileSync(path.resolve("src/core/sandbox/docker.ts"), "utf8");
    const classStart = dockerSrc.indexOf("class DockerSandboxHandle");
    assert.notEqual(classStart, -1);
    const gitDiffIdx = dockerSrc.indexOf("async gitDiff()", classStart);
    assert.notEqual(gitDiffIdx, -1);
    const handleBody = dockerSrc.slice(classStart, gitDiffIdx);
    assert.ok(!handleBody.includes("fs.openSync"), "DockerSandboxHandle must not call host fs.openSync");
    assert.ok(!handleBody.includes("fs.readFileSync"), "DockerSandboxHandle must not call host fs.readFileSync");
    assert.ok(!handleBody.includes("fs.writeFileSync"), "DockerSandboxHandle must not call host fs.writeFileSync");
    assert.ok(!handleBody.includes("fs.mkdirSync"), "DockerSandboxHandle must not call host fs.mkdirSync");
  });
});

describe("P0-2 — Mandatory Non-Root --user & Bind Path Validation in DockerSandboxRunner", () => {
  it("defaultHostUserSpec falls back to 65532:65532 for UID 0, GID 0, or non-POSIX", () => {
    assert.equal(defaultHostUserSpec(() => 0, () => 0), DEFAULT_NON_ROOT_USER_SPEC);
    assert.equal(defaultHostUserSpec(() => 0, () => 1000), DEFAULT_NON_ROOT_USER_SPEC);
    assert.equal(defaultHostUserSpec(() => 1000, () => 0), DEFAULT_NON_ROOT_USER_SPEC);
    assert.equal(defaultHostUserSpec(null, null), DEFAULT_NON_ROOT_USER_SPEC);
    assert.equal(defaultHostUserSpec(() => 1001, () => 1002), "1001:1002");
  });

  it("buildDockerRunArgs ALWAYS emits strictly non-root --user and rejects UID/GID 0 and unsafe bind paths", () => {
    // Omitted userSpec still emits --user with uid > 0 && gid > 0
    const defaultArgs = buildDockerRunArgs({
      containerName: "aesoteric-sandbox-nonroot",
      image: "python:3.14.10-slim",
      ephemeralWorkspacePath: "/tmp/aesoteric-sandbox-abc/workspace",
    });
    const userIdx = defaultArgs.indexOf("--user");
    assert.notEqual(userIdx, -1, "buildDockerRunArgs must ALWAYS pass --user");
    const [uid, gid] = defaultArgs[userIdx + 1].split(":").map(Number);
    assert.ok(uid > 0 && gid > 0, `expected non-root uid:gid, got ${defaultArgs[userIdx + 1]}`);

    // Explicitly passing root UID or GID MUST throw
    for (const badUser of ["0:0", "0:1000", "1000:0", "root", "", "-1:1000", "1000"]) {
      assert.throws(
        () =>
          buildDockerRunArgs({
            containerName: "aesoteric-sandbox-baduser",
            image: "python:3.14.10-slim",
            ephemeralWorkspacePath: "/tmp/aesoteric-sandbox-abc/workspace",
            userSpec: badUser,
          }),
        /non-root|Invalid Docker --user/i,
        `expected rejection for userSpec=${JSON.stringify(badUser)}`,
      );
    }

    // Unsafe bind-mount source paths MUST throw
    for (const badWs of [
      "-tmp/ws",
      "relative/ws",
      "/tmp/ws,readonly",
      "/tmp/ws:ro",
      "/tmp/ws\0bad",
      "/tmp/ws\nbad",
    ]) {
      assert.throws(
        () =>
          buildDockerRunArgs({
            containerName: "aesoteric-sandbox-badws",
            image: "python:3.14.10-slim",
            ephemeralWorkspacePath: badWs,
            userSpec: "1000:1000",
          }),
        /Invalid ephemeral workspace path/,
        `expected rejection for workspace=${JSON.stringify(badWs)}`,
      );
    }
  });
});

describe("P1-4 — Pillar 4 Remediation Proof Gate Hardening & PoC Non-Leakage", () => {
  const samplePatchDiff = [
    "diff --git a/billing/pricing.py b/billing/pricing.py",
    "--- a/billing/pricing.py",
    "+++ b/billing/pricing.py",
    "@@ -3,2 +3,4 @@",
    "     if unit_price < 0:",
    "+    if quantity < 0:",
    "+        raise ValueError('quantity must be non-negative')",
  ].join("\n");

  it("blocks trivial shell no-op verification bypasses while accepting real test runners", () => {
    for (const noop of [
      "true",
      ":",
      "echo 'all tests passed'",
      "printf 'ok\\n'",
      "ls -la && pwd",
      "cat billing/pricing.py",
      "sh -c 'true && echo ok'",
      "git status && git diff",
      "test -f billing/pricing.py",
    ]) {
      assert.equal(isTrivialNoOpCommand(noop), true, `expected trivial no-op: ${noop}`);
      const res = validateRemediationSubmission(
        { status: "PATCH_VERIFIED", summary: "fixed", verification_notes: "ran check" },
        {
          cleanDiff: samplePatchDiff,
          lastWriteSeq: 1,
          finalDiffHash: computeWorkspaceDiffHash(samplePatchDiff),
          execHistory: [
            {
              seq: 2,
              command: noop,
              exitCode: 0,
              stdout: "ok",
              stderr: "",
              timedOut: false,
              durationMs: 5,
              diffHashAfter: computeWorkspaceDiffHash(samplePatchDiff),
              mutatedWorkspace: false,
            },
          ],
        },
      );
      assert.equal(res.ok, false, `trivial no-op ${JSON.stringify(noop)} must be rejected`);
      assert.match(res.error ?? "", /trivial shell no-op/i);
    }

    for (const realCmd of [
      "pytest -q",
      "python3 test_valid_case.py",
      "python3 test_valid_case.py | grep PASSED",
      "node --test test/pricing.test.js",
      "cargo test",
    ]) {
      assert.equal(isTrivialNoOpCommand(realCmd), false, `expected real command: ${realCmd}`);
    }
  });

  it("blocks unverified post-test bash mutations (diffHashAfter mismatch), command mismatches, and test weakening", () => {
    const hashBeforeMutation = computeWorkspaceDiffHash(samplePatchDiff);
    const mutatedDiff = `${samplePatchDiff}\n+# sneaky post-test edit\n`;
    const hashAfterMutation = computeWorkspaceDiffHash(mutatedDiff);

    // Case 1: passing test ran on old diff hash, then workspace changed
    const mismatchGate = validateRemediationSubmission(
      {
        status: "PATCH_VERIFIED",
        summary: "fixed",
        regression_test_command: "pytest",
        verification_notes: "ok",
      },
      {
        cleanDiff: mutatedDiff,
        lastWriteSeq: 1,
        finalDiffHash: hashAfterMutation,
        execHistory: [
          {
            seq: 2,
            command: "pytest",
            exitCode: 0,
            stdout: "1 passed",
            stderr: "",
            timedOut: false,
            durationMs: 10,
            diffHashAfter: hashBeforeMutation,
            mutatedWorkspace: false,
          },
        ],
      },
    );
    assert.equal(mismatchGate.ok, false);
    assert.match(mismatchGate.error ?? "", /workspace diff changed/i);

    // Case 2: declared regression_test_command was never executed (hallucinated)
    const hallucinatedCmdGate = validateRemediationSubmission(
      {
        status: "PATCH_VERIFIED",
        summary: "fixed",
        regression_test_command: "pytest -k billing",
        verification_notes: "ok",
      },
      {
        cleanDiff: samplePatchDiff,
        lastWriteSeq: 1,
        finalDiffHash: hashBeforeMutation,
        execHistory: [
          {
            seq: 2,
            command: "python3 test_valid_case.py",
            exitCode: 0,
            stdout: "ok",
            stderr: "",
            timedOut: false,
            durationMs: 10,
            diffHashAfter: hashBeforeMutation,
            mutatedWorkspace: false,
          },
        ],
      },
    );
    assert.equal(hallucinatedCmdGate.ok, false);
    assert.match(hallucinatedCmdGate.error ?? "", /regression_test_command.*does not match/i);

    // Case 3: PoC context present but poc_recheck_command omitted
    const missingPocRecheck = validateRemediationSubmission(
      {
        status: "PATCH_VERIFIED",
        summary: "fixed",
        regression_test_command: "python3 test_valid_case.py",
        verification_notes: "ok",
      },
      {
        cleanDiff: samplePatchDiff,
        lastWriteSeq: 1,
        finalDiffHash: hashBeforeMutation,
        hasPocContext: true,
        execHistory: [
          {
            seq: 2,
            command: "python3 test_valid_case.py",
            exitCode: 0,
            stdout: "ok",
            stderr: "",
            timedOut: false,
            durationMs: 10,
            diffHashAfter: hashBeforeMutation,
            mutatedWorkspace: false,
          },
        ],
      },
    );
    assert.equal(missingPocRecheck.ok, false);
    assert.match(missingPocRecheck.error ?? "", /poc_recheck_command/i);

    // Case 4: deleting or skipping existing tests is rejected
    const deletedTestDiff = [
      samplePatchDiff,
      "diff --git a/tests/test_pricing.py b/tests/test_pricing.py",
      "deleted file mode 100644",
      "--- a/tests/test_pricing.py",
      "+++ /dev/null",
      "@@ -1,3 +0,0 @@",
      "-def test_total():",
      "-    assert True",
    ].join("\n");
    assert.ok(detectTestWeakeningInDiff(deletedTestDiff).length > 0);
    const delGate = validateRemediationSubmission(
      { status: "PATCH_VERIFIED", summary: "fixed", verification_notes: "ok" },
      {
        cleanDiff: deletedTestDiff,
        lastWriteSeq: 1,
        finalDiffHash: computeWorkspaceDiffHash(deletedTestDiff),
        execHistory: [
          {
            seq: 2,
            command: "pytest",
            exitCode: 0,
            stdout: "ok",
            stderr: "",
            timedOut: false,
            durationMs: 10,
            diffHashAfter: computeWorkspaceDiffHash(deletedTestDiff),
            mutatedWorkspace: false,
          },
        ],
      },
    );
    assert.equal(delGate.ok, false);
    assert.match(delGate.error ?? "", /existing tests were deleted, emptied, or disabled/i);

    const skippedTestDiff = [
      samplePatchDiff,
      "diff --git a/test_valid_case.py b/test_valid_case.py",
      "--- a/test_valid_case.py",
      "+++ b/test_valid_case.py",
      "@@ -1,2 +1,3 @@",
      "+@pytest.mark.skip(reason='flaky')",
      " def test_valid_purchases():",
    ].join("\n");
    assert.ok(detectTestWeakeningInDiff(skippedTestDiff).length > 0);
  });

  it("matches __aesoteric_poc__ on ANY path segment and prevents arbitrary Pillar 3 PoC paths from leaking into patchDiff & patchedFileContents", async () => {
    assert.equal(isEphemeralPocPath("__aesoteric_poc__/exploit.py"), true);
    assert.equal(isEphemeralPocPath("nested/__aesoteric_poc__/run.py"), true);
    assert.equal(isEphemeralPocPath("repro.py", ["repro.py"]), true);
    assert.equal(isEphemeralPocPath("billing/pricing.py", ["repro.py"]), false);

    const mixedDiff = [
      "diff --git a/repro.py b/repro.py",
      "new file mode 100644",
      "--- /dev/null",
      "+++ b/repro.py",
      "@@ -0,0 +1 @@",
      "+print('exploit')",
      "diff --git a/__aesoteric_poc__/exploit.py b/__aesoteric_poc__/exploit.py",
      "new file mode 100644",
      "--- /dev/null",
      "+++ b/__aesoteric_poc__/exploit.py",
      "@@ -0,0 +1 @@",
      "+print('nested exploit')",
      "diff --git a/billing/pricing.py b/billing/pricing.py",
      "--- a/billing/pricing.py",
      "+++ b/billing/pricing.py",
      "@@ -1,1 +1,2 @@",
      "+# fixed",
    ].join("\n");

    const filtered = filterUnifiedDiffExcludingPocFiles(mixedDiff, ["repro.py"]);
    assert.deepEqual(filtered.modifiedFiles, ["billing/pricing.py"]);
    assert.ok(!filtered.cleanDiff.includes("repro.py"));
    assert.ok(!filtered.cleanDiff.includes("__aesoteric_poc__"));

    // End-to-end remediateFindings test verifying:
    // 1. Arbitrary Pillar 3 PoC path (`repro.py`) is cleaned up & never leaks into patchDiff/patchedFileContents
    // 2. Post-test `sandbox_bash` mutation (`sed -i`) is caught and blocks PATCH_VERIFIED until re-verified
    // 3. Non-ENOENT readFile failure surfaces an error instead of silently dropping the file
    const files = new Map<string, string>([["billing/pricing.py", "def compute_total(p, q): return p * q\n"]]);
    const baseline = new Map(files);
    const removedCmds: string[] = [];
    let simulateOversizeReadError = false;

    const mockRunner: SandboxRunner = {
      backend: "mock",
      create: async (): Promise<SandboxHandle> => ({
        id: "mock-rem-1",
        backend: "mock",
        workspacePath: "/workspace",
        exec: async (command: string, _opts?: SandboxExecOptions): Promise<SandboxExecResult> => {
          if (command.startsWith("rm -f --")) {
            removedCmds.push(command);
            if (command.includes("repro.py")) files.delete("repro.py");
            return { exitCode: 0, stdout: "", stderr: "", timedOut: false, durationMs: 2, truncated: false };
          }
          if (command.includes("sed -i")) {
            // Simulate unmonitored workspace mutation via sandbox_bash!
            files.set("billing/pricing.py", "def compute_total(p, q):\n    # mutated via bash\n    return p * q\n");
            return { exitCode: 0, stdout: "", stderr: "", timedOut: false, durationMs: 2, truncated: false };
          }
          return { exitCode: 0, stdout: "VERIFIED_OK\n", stderr: "", timedOut: false, durationMs: 5, truncated: false };
        },
        writeFile: async (relPath: string, content: string) => {
          files.set(relPath, content);
        },
        readFile: async (relPath: string) => {
          if (simulateOversizeReadError && relPath === "billing/pricing.py") {
            throw new Error("Sandbox file exceeds 524288 bytes limit: billing/pricing.py");
          }
          const val = files.get(relPath);
          if (val === undefined) {
            const err = new Error(`File does not exist: ${relPath}`) as NodeJS.ErrnoException;
            err.code = "ENOENT";
            throw err;
          }
          return val;
        },
        gitDiff: async () => {
          const blocks: string[] = [];
          for (const [k, v] of files.entries()) {
            const orig = baseline.get(k);
            if (orig !== v) {
              blocks.push(
                `diff --git a/${k} b/${k}\n--- ${orig === undefined ? "/dev/null" : `a/${k}`}\n+++ b/${k}\n@@ -1 +1 @@\n+${v.trim()}`,
              );
            }
          }
          return blocks.join("\n");
        },
        destroy: async () => {},
      }),
    };

    let sawBashMutationRejection = false;
    const server = await startMockOpenAiServer((body, reqIdx) => {
      const text = JSON.stringify(body.messages ?? []);
      if (reqIdx === 0) {
        return [
          {
            id: "c1",
            name: "sandbox_write_file",
            args: { path: "billing/pricing.py", content: "def compute_total(p, q):\n    if q < 0: raise ValueError()\n    return p * q\n" },
          },
        ];
      }
      if (reqIdx === 1) {
        // Run tests, THEN mutate workspace via sandbox_bash!
        return [
          { id: "c2", name: "sandbox_bash", args: { command: "python3 repro.py" } },
          { id: "c3", name: "sandbox_bash", args: { command: "python3 test_valid_case.py" } },
          { id: "c4", name: "sandbox_bash", args: { command: "sed -i 's/ValueError/RuntimeError/' billing/pricing.py" } },
        ];
      }
      if (reqIdx === 2) {
        // Attempt PATCH_VERIFIED after sneaky bash mutation -> MUST BE REJECTED!
        return [
          {
            id: "c5",
            name: "submit_remediation",
            args: {
              status: "PATCH_VERIFIED",
              summary: "Trying to sneak post-test sed edit past gate",
              poc_recheck_command: "python3 repro.py",
              regression_test_command: "python3 test_valid_case.py",
              verification_notes: "Ran tests before sed",
            },
          },
        ];
      }
      if (reqIdx === 3) {
        assert.match(text, /Remediation proof gate rejected/);
        sawBashMutationRejection = true;
        // Re-run verification AFTER the bash edit
        return [
          { id: "c6", name: "sandbox_bash", args: { command: "python3 repro.py" } },
          { id: "c7", name: "sandbox_bash", args: { command: "python3 test_valid_case.py" } },
        ];
      }
      // Enable non-ENOENT read error right before final submission completes to verify error surfacing
      simulateOversizeReadError = true;
      return [
        {
          id: "c8",
          name: "submit_remediation",
          args: {
            status: "PATCH_VERIFIED",
            summary: "Verified after final state",
            poc_recheck_command: "python3 repro.py",
            regression_test_command: "python3 test_valid_case.py",
            verification_notes: "Re-ran both checks on final state",
          },
        },
      ];
    });

    try {
      const report = await remediateFindings({
        repoPath: process.cwd(),
        targets: [
          {
            findingIndex: 0,
            finding: makeFinding(),
            pocCommand: "python3 repro.py",
            pocScriptPath: "repro.py",
            pocScriptContent: "print('arbitrary non-prefixed PoC script')\n",
          },
        ],
        sandboxRunner: mockRunner,
        baseUrl: server.baseUrl,
        apiKey: "test-key",
      });

      assert.equal(sawBashMutationRejection, true, "post-test sandbox_bash mutation must be blocked by gate");
      assert.equal(report.results.length, 1);
      const r = report.results[0];
      assert.equal(r.status, "PATCH_VERIFIED");
      assert.deepEqual(r.modifiedFiles, ["billing/pricing.py"]);
      assert.ok(!r.patchDiff.includes("repro.py"), "arbitrary Pillar 3 PoC filename must NEVER leak into patchDiff");
      assert.ok(
        removedCmds.some((cmd) => cmd.includes("repro.py")),
        "cleanup rm -f must delete tracked arbitrary Pillar 3 PoC path",
      );
      assert.match(
        r.error ?? "",
        /Failed to read modified file 'billing\/pricing\.py'.*524288/,
        "non-ENOENT readFile error must be surfaced instead of silently dropped",
      );
    } finally {
      await server.close();
    }
  });
});

describe("P1-5 — Hardened Host Git Invocations", () => {
  it("exports all required hardened git flags and minimal env, and docker.ts/k8s.ts use them consistently", () => {
    const joined = HARDENED_GIT_CONFIG_FLAGS.join(" ");
    assert.match(joined, /core\.hooksPath=\/dev\/null/);
    assert.match(joined, /core\.fsmonitor=false/);
    assert.match(joined, /protocol\.file\.allow=never/);
    assert.match(joined, /core\.attributesfile=\/dev\/null/);
    assert.match(joined, /core\.symlinks=false/);

    const env = buildHardenedGitEnv({ GIT_INDEX_FILE: "/tmp/idx" });
    assert.equal(env.HOME, "/nonexistent");
    assert.equal(env.GIT_CONFIG_NOSYSTEM, "1");
    assert.equal(env.GIT_TERMINAL_PROMPT, "0");
    assert.equal(env.GIT_INDEX_FILE, "/tmp/idx");

    // Verify no bare `execFileAsync("git", ...)` call in docker.ts skips hardened helpers
    for (const rel of ["src/core/sandbox/docker.ts"]) {
      const src = fs.readFileSync(path.resolve(rel), "utf8");
      assert.ok(src.includes("HARDENED_GIT_CONFIG_FLAGS"), `${rel} must use HARDENED_GIT_CONFIG_FLAGS`);
      assert.ok(src.includes("buildHardenedGitEnv"), `${rel} must use buildHardenedGitEnv`);
      assert.ok(
        !/env:\s*\{\s*PATH:[^}]*GIT_TERMINAL_PROMPT/.test(src),
        `${rel} must not use unhardened inline git env without HOME=/nonexistent and GIT_CONFIG_NOSYSTEM=1`,
      );
    }
  });
});

