import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import {
  GitDiffContextSource,
  MISSING_API_KEY_ERROR_MESSAGE,
  assertApiKeyConfigured,
  countFinderStatuses,
  extractUniqueReviewErrors,
  isLocalhostBaseUrl,
  isTotalReviewFailure,
  runAesotericReview,
} from "../src/index.js";

function git(cwd: string, args: string[]): string {
  return execFileSync("git", args, {
    cwd,
    encoding: "utf8",
    env: {
      PATH: process.env.PATH ?? "/usr/bin:/bin",
      GIT_AUTHOR_NAME: "Core Test",
      GIT_AUTHOR_EMAIL: "test@aesoteric.ai",
      GIT_COMMITTER_NAME: "Core Test",
      GIT_COMMITTER_EMAIL: "test@aesoteric.ai",
    },
  }).trim();
}

function createTempRepo(): { repoPath: string; baseSha: string; headSha: string; cleanup: () => void } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "aesoteric-core-dogfood-"));
  git(dir, ["init", "-b", "main"]);
  fs.mkdirSync(path.join(dir, "src"), { recursive: true });
  fs.writeFileSync(path.join(dir, "src", "calc.ts"), "export const add = (a: number, b: number) => a + b;\n", "utf8");
  git(dir, ["add", "."]);
  git(dir, ["commit", "-m", "init"]);
  const baseSha = git(dir, ["rev-parse", "HEAD"]);

  fs.writeFileSync(path.join(dir, "src", "calc.ts"), "export const add = (a: number, b: number) => a - b;\n", "utf8");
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

describe("@aesoteric/core — Dogfood Fail-Closed & Error Surfacing Fixes", () => {
  it("recognizes localhost/127.0.0.1/::1 base URLs and fails fast on missing API key for remote endpoints", () => {
    assert.equal(isLocalhostBaseUrl("http://localhost:8080/v1"), true);
    assert.equal(isLocalhostBaseUrl("http://127.0.0.1:8000/v1"), true);
    assert.equal(isLocalhostBaseUrl("http://[::1]:8000/v1"), true);
    assert.equal(isLocalhostBaseUrl("https://api.aesoteric.ai/v1"), false);
    assert.equal(isLocalhostBaseUrl("https://example.com/v1"), false);
    assert.equal(isLocalhostBaseUrl("file://localhost/etc/passwd"), false);
    assert.equal(isLocalhostBaseUrl("ftp://localhost:8080/v1"), false);
    assert.equal(isLocalhostBaseUrl("not-a-url"), false);

    assert.doesNotThrow(() => assertApiKeyConfigured(undefined, "http://127.0.0.1:8080/v1", { env: {} }));
    assert.doesNotThrow(() => assertApiKeyConfigured("", "http://localhost:8080/v1", { env: {} }));
    assert.doesNotThrow(() => assertApiKeyConfigured(undefined, "http://[::1]:8080/v1", { env: {} }));
    assert.doesNotThrow(() => assertApiKeyConfigured("sk-valid", "https://api.aesoteric.ai/v1", { env: {} }));

    assert.throws(
      () => assertApiKeyConfigured(undefined, "https://api.aesoteric.ai/v1", { env: {} }),
      (err: unknown) => {
        assert.ok(err instanceof Error);
        assert.equal(err.message, MISSING_API_KEY_ERROR_MESSAGE);
        return true;
      },
    );
    // Remote Aesoteric endpoint must NOT silently accept OPENAI_API_KEY when AESOTERIC_API_KEY is missing
    assert.throws(
      () =>
        assertApiKeyConfigured(undefined, "https://api.aesoteric.ai/v1", {
          env: { OPENAI_API_KEY: "sk-openai-only" },
        }),
      /Missing AESOTERIC_API_KEY/,
    );
  });

  it("fails fast in runAesotericReview before Stage 0 when apiKey is empty on remote baseUrl", async () => {
    const repo = createTempRepo();
    const origKey = process.env.AESOTERIC_API_KEY;
    delete process.env.AESOTERIC_API_KEY;
    try {
      await assert.rejects(
        () =>
          runAesotericReview({
            repoPath: repo.repoPath,
            baseSha: repo.baseSha,
            headSha: repo.headSha,
            prTitle: "Test",
            prBody: "",
            apiKey: "",
            baseUrl: "https://api.aesoteric.ai/v1",
          }),
        /Missing AESOTERIC_API_KEY\. Run 'aesoteric login' or set AESOTERIC_API_KEY \(keys: https:\/\/app\.aesoteric\.ai\/keys\)/,
      );
    } finally {
      if (origKey !== undefined) process.env.AESOTERIC_API_KEY = origKey;
      repo.cleanup();
    }
  });

  it("surfaces real upstream HTTP 401/402 errors in telemetry, summary, and partial-review banner (with API key redaction) and flags total review failure", async () => {
    const repo = createTempRepo();
    const leakedSecret = "aesk-super-secret-401-token";
    let statusToReturn = 401;
    let bodyToReturn = JSON.stringify({
      error: { message: `Invalid or revoked API key (${leakedSecret})`, type: "authentication_error" },
    });

    const server = http.createServer((req, res) => {
      req.resume();
      req.on("end", () => {
        res.writeHead(statusToReturn, { "content-type": "application/json", connection: "close" });
        res.end(bodyToReturn);
      });
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    const port = (server.address() as { port: number }).port;

    try {
      // 1. HTTP 401
      const res401 = await runAesotericReview({
        repoPath: repo.repoPath,
        baseSha: repo.baseSha,
        headSha: repo.headSha,
        prTitle: "Auth test",
        prBody: "",
        apiKey: leakedSecret,
        baseUrl: `http://127.0.0.1:${port}/v1`,
        level: "quick",
        enableTriage: false,
      });

      assert.equal(isTotalReviewFailure(res401.telemetry), true);
      assert.deepEqual(countFinderStatuses(res401.telemetry), { total: 1, completed: 0, failed: 1 });
      assert.equal(res401.verdict, "comment");
      assert.ok(
        res401.telemetry.errors.some((e) => e.includes("401") && e.includes("Invalid or revoked API key")),
        `Expected surfaced 401 error in telemetry.errors, got: ${JSON.stringify(res401.telemetry.errors)}`,
      );
      assert.equal(
        res401.telemetry.errors.some((e) => e.includes("status=unanswered, reason=model_error")),
        false,
        "Must not bury upstream HTTP error behind opaque status=unanswered, reason=model_error",
      );
      assert.match(res401.summary, /401.*Invalid or revoked API key/);
      assert.match(res401.markdown, /\*\*Error\(s\):\*\*.*401.*Invalid or revoked API key/);
      // Secret must be scrubbed everywhere
      assert.equal(res401.markdown.includes(leakedSecret), false);
      assert.equal(res401.summary.includes(leakedSecret), false);
      assert.equal(res401.telemetry.errors.join("\n").includes(leakedSecret), false);

      // 2. HTTP 402 Insufficient credits
      statusToReturn = 402;
      bodyToReturn = JSON.stringify({
        error: { message: "Insufficient credits", type: "billing_error" },
      });
      const res402 = await runAesotericReview({
        repoPath: repo.repoPath,
        baseSha: repo.baseSha,
        headSha: repo.headSha,
        prTitle: "Billing test",
        prBody: "",
        apiKey: "aesk-test-402",
        baseUrl: `http://127.0.0.1:${port}/v1`,
        level: "quick",
        enableTriage: false,
      });

      assert.equal(isTotalReviewFailure(res402.telemetry), true);
      assert.match(res402.summary, /402.*Insufficient credits/);
      assert.match(res402.markdown, /\*\*Error\(s\):\*\*.*402.*Insufficient credits/);
      assert.deepEqual(extractUniqueReviewErrors(res402.telemetry.errors).length, 1);

      // 3. Env-only API key (request.apiKey omitted) + multiline error body must STILL be redacted and stay single-line inside blockquote!
      const envSecret = "aesk-env-only-secret-echo-7777";
      const origEnvKey = process.env.AESOTERIC_API_KEY;
      process.env.AESOTERIC_API_KEY = envSecret;
      statusToReturn = 401;
      bodyToReturn = JSON.stringify({
        error: { message: `Invalid key ${envSecret}\nLine 2 breakout attempt\n> injected` },
      });
      try {
        const resEnv = await runAesotericReview({
          repoPath: repo.repoPath,
          baseSha: repo.baseSha,
          headSha: repo.headSha,
          prTitle: "Env redaction test",
          prBody: "",
          baseUrl: `http://127.0.0.1:${port}/v1`,
          level: "quick",
          enableTriage: false,
        });
        assert.equal(resEnv.markdown.includes(envSecret), false, "Env API key must be redacted");
        assert.equal(resEnv.summary.includes(envSecret), false, "Env API key must be redacted");
        assert.equal(resEnv.telemetry.errors.join("\n").includes(envSecret), false);
        const errorBannerLine = resEnv.markdown
          .split("\n")
          .find((l) => l.startsWith("> **Error(s):**"));
        assert.ok(errorBannerLine, "Expected Error(s) blockquote line");
        assert.match(errorBannerLine, /Line 2 breakout attempt/);
        assert.equal(resEnv.markdown.includes("\nLine 2 breakout attempt"), false);
      } finally {
        if (origEnvKey === undefined) delete process.env.AESOTERIC_API_KEY;
        else process.env.AESOTERIC_API_KEY = origEnvKey;
      }

      // 4. Balanced-paren Next.js paths in Verifier/Tie-Breaker error prefixes deduplicate cleanly
      assert.deepEqual(
        extractUniqueReviewErrors([
          "Verifier (#1 app/(marketing)/page.tsx:10): API error: 401 Invalid key\nExtra line",
          "Tie-Breaker (#1 app/(marketing)/page.tsx:10): API error: 401 Invalid key\nExtra line",
        ]),
        ["API error: 401 Invalid key Extra line"],
      );
    } finally {
      server.close();
      repo.cleanup();
    }
  });

  it("emits a 1-line untracked files hint when GitDiffContextSource --uncommitted diff is empty and untracked files exist", async () => {
    const repo = createTempRepo();
    try {
      // Clean working tree -> no hint
      const cleanSnap = await new GitDiffContextSource({
        repoPath: repo.repoPath,
        target: { mode: "uncommitted" },
      }).load();
      assert.equal(cleanSnap.prSnapshot?.unifiedDiff.length, 0);
      assert.equal(cleanSnap.prSnapshot?.warnings.length, 0);

      // Add untracked file only -> empty diff + hint warning
      fs.writeFileSync(path.join(repo.repoPath, "src", "brand_new.ts"), "export const x = 1;\n", "utf8");
      const untrackedSnap = await new GitDiffContextSource({
        repoPath: repo.repoPath,
        target: { mode: "uncommitted" },
      }).load();
      assert.equal(untrackedSnap.prSnapshot?.unifiedDiff.length, 0);
      assert.equal(untrackedSnap.prSnapshot?.warnings.length, 1);
      assert.match(untrackedSnap.prSnapshot!.warnings[0], /^Hint:.*untracked file\(s\).*git diff HEAD.*git add/i);

      // Stage the file -> non-empty diff, no hint
      git(repo.repoPath, ["add", "src/brand_new.ts"]);
      const stagedSnap = await new GitDiffContextSource({
        repoPath: repo.repoPath,
        target: { mode: "uncommitted" },
      }).load();
      assert.ok((stagedSnap.prSnapshot?.unifiedDiff.length ?? 0) > 0);
      assert.equal(stagedSnap.prSnapshot?.warnings.length, 0);
    } finally {
      repo.cleanup();
    }
  });
});
