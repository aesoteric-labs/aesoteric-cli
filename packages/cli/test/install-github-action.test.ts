import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import {
  DEFAULT_INSTALL_BRANCH,
  DEFAULT_WORKFLOW_PATH,
  DeviceAuthError,
  EXIT_ERROR,
  EXIT_OK,
  buildInstallPrBody,
  defaultExecCommand,
  formatCanSpendWarning,
  generateAesotericWorkflowYaml,
  isSafeBrowserUrl,
  loadCliConfig,
  parseGitHubRemoteUrl,
  resolveSafeWorkflowPath,
  runBrowserDeviceAuth,
  runCli,
  runInstallGitHubActionCommand,
  saveCliConfig,
  validateBranchName,
  validateGitHubRepoSlug,
  type CommandResult,
  type ExecCommandFn,
  type ExecCommandOptions,
} from "../src/index.js";

function git(cwd: string, args: string[]): string {
  return execFileSync("git", args, {
    cwd,
    encoding: "utf8",
    env: {
      PATH: process.env.PATH ?? "/usr/bin:/bin",
      GIT_AUTHOR_NAME: "Installer Test",
      GIT_AUTHOR_EMAIL: "installer-test@aesoteric.ai",
      GIT_COMMITTER_NAME: "Installer Test",
      GIT_COMMITTER_EMAIL: "installer-test@aesoteric.ai",
    },
  }).trim();
}

function createTempGitRepo(remoteUrl = "git@github.com:acme/demo-app.git"): {
  repoPath: string;
  cleanup: () => void;
} {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "aesoteric-install-repo-"));
  git(dir, ["init", "-b", "main"]);
  git(dir, ["config", "user.name", "Installer Test"]);
  git(dir, ["config", "user.email", "installer-test@aesoteric.ai"]);
  git(dir, ["remote", "add", "origin", remoteUrl]);
  fs.writeFileSync(path.join(dir, "README.md"), "# Demo\n", "utf8");
  git(dir, ["add", "."]);
  git(dir, ["commit", "-m", "initial commit"]);
  return {
    repoPath: dir,
    cleanup: () => fs.rmSync(dir, { recursive: true, force: true }),
  };
}

function jsonResponse(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}

function makeAccountFetch(options: {
  expectedKey?: string;
  canSpend?: boolean;
  spendBlockedReason?: string | null;
  stakedAikek?: number;
  status?: number;
} = {}): typeof fetch {
  return async (input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    const auth = new Headers(init?.headers).get("authorization") ?? "";

    if (options.status === 401 || (options.expectedKey && auth !== `Bearer ${options.expectedKey}`)) {
      return jsonResponse(401, {
        error: { message: "Invalid or missing API key." },
      });
    }

    if (url.endsWith("/v1/account")) {
      const canSpend = options.canSpend ?? true;
      const staked = options.stakedAikek ?? (canSpend ? 25 : 0);
      return jsonResponse(200, {
        data: {
          account: { slug: "acme-owner", type: "wallet", suspended: false, is_free_tier: !canSpend },
          key: { label: "ci-key", key_hint: "9999" },
          staking: {
            wallet: "0x111122223333444455556666777788889999AaBb",
            staked_aikek: staked,
            usd_per_aikek_per_day: 1,
            daily_allowance_usd: staked,
            allowance_remaining_usd: canSpend ? staked : 0,
            allowance_used_usd: 0,
            indexed_through: "2026-12-30T00:00:00Z",
          },
          billing: {
            can_spend: canSpend,
            spend_blocked_reason: canSpend ? null : (options.spendBlockedReason ?? "no_stake"),
            remaining_usd: canSpend ? staked : 0,
            credit_usd: 0,
            pay_as_you_go: false,
          },
        },
      });
    }

    return jsonResponse(404, { error: { message: "Not found" } });
  };
}

describe("@aesoteric/cli — install-github-action helpers & validation", () => {
  it("parses SSH (including leading slash) and HTTPS GitHub remotes and rejects non-GitHub or malformed remotes", () => {
    assert.equal(parseGitHubRemoteUrl("git@github.com:aesoteric-labs/aesoteric-cli.git"), "aesoteric-labs/aesoteric-cli");
    assert.equal(parseGitHubRemoteUrl("git@github.com:aesoteric-labs/aesoteric-cli"), "aesoteric-labs/aesoteric-cli");
    assert.equal(parseGitHubRemoteUrl("git@github.com:/aesoteric-labs/aesoteric-cli.git"), "aesoteric-labs/aesoteric-cli");
    assert.equal(parseGitHubRemoteUrl("ssh://git@github.com/acme/my_repo.v2.git"), "acme/my_repo.v2");
    assert.equal(parseGitHubRemoteUrl("ssh://git@github.com:22/acme/repo.git"), "acme/repo");
    assert.equal(parseGitHubRemoteUrl("https://github.com/acme/repo.git"), "acme/repo");
    assert.equal(parseGitHubRemoteUrl("https://github.com/acme/repo/"), "acme/repo");
    assert.equal(parseGitHubRemoteUrl("https://x-access-token:tok@github.com/acme/repo.git"), "acme/repo");

    // Rejected remotes
    assert.equal(parseGitHubRemoteUrl("https://gitlab.com/acme/repo.git"), undefined);
    assert.equal(parseGitHubRemoteUrl("git@bitbucket.org:acme/repo.git"), undefined);
    assert.equal(parseGitHubRemoteUrl("https://github.com/acme/repo/tree/main"), undefined);
    assert.equal(parseGitHubRemoteUrl("https://github.com/acme/repo?foo=bar"), undefined);
    assert.equal(parseGitHubRemoteUrl("https://github.com/acme/repo;whoami"), undefined);
    assert.equal(parseGitHubRemoteUrl("git@github.com:../escape"), undefined);
    assert.equal(parseGitHubRemoteUrl("not a url"), undefined);
  });

  it("strictly validates owner/repo slugs and branch names (aligned with validatePushBranch)", () => {
    assert.equal(validateGitHubRepoSlug("acme/demo_app-1.0"), "acme/demo_app-1.0");
    assert.throws(() => validateGitHubRepoSlug("acme/demo;rm -rf /"));
    assert.throws(() => validateGitHubRepoSlug("acme/demo/extra"));
    assert.throws(() => validateGitHubRepoSlug("-evil/repo"));
    assert.throws(() => validateGitHubRepoSlug("acme/-evil"));
    assert.throws(() => validateGitHubRepoSlug("../repo"));
    assert.throws(() => validateGitHubRepoSlug("acme/.."));
    assert.throws(() => validateGitHubRepoSlug("just-owner"));

    assert.equal(validateBranchName(DEFAULT_INSTALL_BRANCH), DEFAULT_INSTALL_BRANCH);
    assert.equal(validateBranchName("ci/add-review_v1"), "ci/add-review_v1");
    assert.throws(() => validateBranchName("main"));
    assert.throws(() => validateBranchName("MAIN"));
    assert.throws(() => validateBranchName("master"));
    assert.throws(() => validateBranchName("Master"));
    assert.throws(() => validateBranchName("HEAD"));
    assert.throws(() => validateBranchName("head"));
    assert.throws(() => validateBranchName("refs/heads/feat"));
    assert.throws(() => validateBranchName("REFS/tags/v1"));
    assert.throws(() => validateBranchName("-flag-injection"));
    assert.throws(() => validateBranchName("feat/.hidden"));
    assert.throws(() => validateBranchName("feat/a.lock/b"));
    assert.throws(() => validateBranchName("feat/a..b"));
    assert.throws(() => validateBranchName("feat/a b"));
    assert.throws(() => validateBranchName("feat/branch.lock"));
  });

  it("confines --workflow-path strictly to .github/workflows/*.yml|.yaml and rejects traversal, arbitrary paths, and symlinks", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "aesoteric-path-guard-"));
    const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), "aesoteric-outside-"));
    try {
      const ok = resolveSafeWorkflowPath(tmpDir, DEFAULT_WORKFLOW_PATH);
      assert.equal(ok.relativePath, ".github/workflows/aesoteric-review.yml");
      const okYaml = resolveSafeWorkflowPath(tmpDir, ".github/workflows/custom.yaml");
      assert.equal(okYaml.relativePath, ".github/workflows/custom.yaml");

      // Traversal, absolute, .git, arbitrary repo paths, nested subdirs, non-YAML
      assert.throws(() => resolveSafeWorkflowPath(tmpDir, "../escape.yml"), /path traversal/);
      assert.throws(() => resolveSafeWorkflowPath(tmpDir, ".github/workflows/../../escape.yml"), /path traversal/);
      assert.throws(() => resolveSafeWorkflowPath(tmpDir, "/tmp/escape.yml"), /relative path/);
      assert.throws(() => resolveSafeWorkflowPath(tmpDir, ".git/hooks/review.yml"), /\.git/);
      assert.throws(() => resolveSafeWorkflowPath(tmpDir, "docker-compose.yml"), /\.github\/workflows\//);
      assert.throws(() => resolveSafeWorkflowPath(tmpDir, ".github/workflows/nested/review.yml"), /\.github\/workflows\//);
      assert.throws(() => resolveSafeWorkflowPath(tmpDir, ".github/workflows/evil.sh"), /\.yml or \.yaml/);

      // Symlink directory escape
      fs.mkdirSync(path.join(tmpDir, ".github"), { recursive: true });
      fs.symlinkSync(outsideDir, path.join(tmpDir, ".github", "workflows"));
      assert.throws(
        () => resolveSafeWorkflowPath(tmpDir, ".github/workflows/aesoteric-review.yml"),
        /symlink/i,
      );

      // Symlink target file escape
      fs.rmSync(path.join(tmpDir, ".github", "workflows"));
      fs.mkdirSync(path.join(tmpDir, ".github", "workflows"), { recursive: true });
      const outsideFile = path.join(outsideDir, "target.yml");
      fs.writeFileSync(outsideFile, "old\n", "utf8");
      fs.symlinkSync(outsideFile, path.join(tmpDir, ".github", "workflows", "aesoteric-review.yml"));
      assert.throws(
        () => resolveSafeWorkflowPath(tmpDir, ".github/workflows/aesoteric-review.yml"),
        /symlink/i,
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
      fs.rmSync(outsideDir, { recursive: true, force: true });
    }
  });

  it("generates hardened workflow YAML matching live aesoteric-action/action.yml and validates programmatic inputs", () => {
    const actionYmlPath = path.resolve(import.meta.dirname, "..", "..", "action", "action.yml");
    const actionYml = fs.readFileSync(actionYmlPath, "utf8");

    // Extract declared `inputs:` keys from action.yml
    const inputsBlockMatch = /^inputs:\n([\s\S]*?)^outputs:/m.exec(actionYml);
    assert.ok(inputsBlockMatch, "Expected inputs: section in packages/action/action.yml");
    const declaredInputs = new Set<string>();
    for (const line of inputsBlockMatch[1].split("\n")) {
      const m = /^  ([a-z0-9_]+):$/i.exec(line);
      if (m) declaredInputs.add(m[1]);
    }

    // Re-validation inside exported generateAesotericWorkflowYaml prevents YAML injection
    assert.throws(() =>
      generateAesotericWorkflowYaml({ level: "auto\n          write_mode: true" as never }),
    );
    assert.throws(() =>
      generateAesotericWorkflowYaml({ effort: "high\n          allow_bash: true" as never }),
    );
    assert.throws(() =>
      generateAesotericWorkflowYaml({ failOn: "bogus" as never }),
    );
    assert.throws(() =>
      generateAesotericWorkflowYaml({ timeoutMinutes: 0 }),
    );
    assert.throws(() =>
      generateAesotericWorkflowYaml({ timeoutMinutes: 121 }),
    );
    assert.throws(() =>
      generateAesotericWorkflowYaml({ timeoutMinutes: 30.5 }),
    );

    const variants = [
      generateAesotericWorkflowYaml({ level: "auto", effort: "high", failOn: "high" }),
      generateAesotericWorkflowYaml({ level: "ultra", effort: "xhigh", failOn: "critical" }),
      generateAesotericWorkflowYaml({ level: "standard", effort: "medium", failOn: undefined }),
    ];

    for (const yaml of variants) {
      assert.match(yaml, /pull_request:/);
      assert.match(yaml, /types: \[opened, synchronize, ready_for_review, reopened\]/);
      assert.match(yaml, /issue_comment:/);
      // H1: tightened job if: expression blocks cross-repo fork PRs and bots/non-collaborators
      assert.match(yaml, /github\.event\.pull_request\.head\.repo\.full_name == github\.repository/);
      assert.match(yaml, /github\.event\.comment\.user\.type != 'Bot'/);
      assert.match(
        yaml,
        /contains\(fromJSON\('\["OWNER","MEMBER","COLLABORATOR"\]'\), github\.event\.comment\.author_association\)/,
      );
      assert.match(yaml, /contains\(github\.event\.comment\.body, '@aesoteric'\)/);
      // M4: cancel-in-progress only for pull_request, not concurrent @aesoteric mentions
      assert.match(yaml, /cancel-in-progress: \$\{\{ github\.event_name == 'pull_request' \}\}/);
      assert.match(yaml, /contents: read/);
      assert.match(yaml, /pull-requests: write/);
      assert.match(yaml, /issues: write/);
      assert.match(yaml, /uses: actions\/checkout@v4/);
      assert.match(yaml, /fetch-depth: 0/);
      assert.match(yaml, /persist-credentials: false/);
      assert.match(yaml, /uses: aesoteric-labs\/aesoteric-action@v1/);

      // Extract `with:` keys under aesoteric-labs/aesoteric-action@v1
      const actionStepMatch = /uses: aesoteric-labs\/aesoteric-action@v1\n        with:\n([\s\S]*)$/.exec(yaml);
      assert.ok(actionStepMatch, "Expected with: block for aesoteric-action@v1");
      const usedInputs: string[] = [];
      for (const line of actionStepMatch[1].trimEnd().split("\n")) {
        const m = /^          ([a-z0-9_]+):/i.exec(line);
        assert.ok(m, `Unexpected line inside action with: block: ${line}`);
        usedInputs.push(m[1]);
        assert.ok(
          declaredInputs.has(m[1]),
          `Workflow input '${m[1]}' is not declared in aesoteric-action/action.yml`,
        );
      }
      assert.ok(usedInputs.includes("api_key"));
      assert.ok(usedInputs.includes("github_token"));
      assert.ok(usedInputs.includes("level"));
      assert.ok(usedInputs.includes("effort"));
      assert.ok(usedInputs.includes("timeout_minutes"));
    }

    assert.doesNotMatch(variants[2], /fail_on:/, "fail_on should be omitted when --fail-on none");
  });

  it("formats tailored 2-line plain-English warnings for no_stake, stake_unavailable, suspended, and key_budget_exhausted", () => {
    const noStake = formatCanSpendWarning({
      account: { slug: "test" },
      key: { isCapped: false },
      staking: {
        wallet: "0xabc",
        stakedAikek: 0,
        usdPerAikekPerDay: 1,
        dailyAllowanceUsd: 0,
        allowanceRemainingUsd: 0,
        allowanceUsedUsd: 0,
        indexedThrough: null,
      },
      billing: { canSpend: false, spendBlockedReason: "no_stake" },
    });
    assert.ok(noStake);
    assert.equal(noStake.split("\n").length, 2);
    assert.match(noStake, /https:\/\/app\.aesoteric\.ai\/staking/);
    assert.match(noStake, /https:\/\/app\.aesoteric\.ai\/billing/);

    const stakeUnavailable = formatCanSpendWarning({
      account: { slug: "test" },
      key: { isCapped: false },
      billing: { canSpend: false, spendBlockedReason: "stake_unavailable" },
    });
    assert.ok(stakeUnavailable);
    assert.equal(stakeUnavailable.split("\n").length, 2);
    assert.match(stakeUnavailable, /temporarily unavailable/i);
    assert.match(stakeUnavailable, /https:\/\/app\.aesoteric\.ai\/staking/);
    assert.match(stakeUnavailable, /https:\/\/app\.aesoteric\.ai\/billing/);

    const suspended = formatCanSpendWarning({
      account: { slug: "test", suspended: true },
      key: { isCapped: false },
      billing: { canSpend: false, spendBlockedReason: "suspended" },
    });
    assert.ok(suspended);
    assert.equal(suspended.split("\n").length, 2);
    assert.match(suspended, /suspended/i);
    assert.match(suspended, /https:\/\/app\.aesoteric\.ai\/billing/);
    assert.doesNotMatch(suspended, /app\.aesoteric\.ai\/staking/, "suspended accounts should not get staking CTA");

    const keyCapped = formatCanSpendWarning({
      account: {},
      key: { isCapped: true },
      billing: { canSpend: false, spendBlockedReason: "key_budget_exhausted" },
    });
    assert.ok(keyCapped);
    assert.equal(keyCapped.split("\n").length, 2);
    assert.match(keyCapped, /https:\/\/app\.aesoteric\.ai\/keys/);
    assert.doesNotMatch(keyCapped, /app\.aesoteric\.ai\/staking/, "key-capped accounts should not get staking CTA");

    assert.equal(
      formatCanSpendWarning({
        account: {},
        key: { isCapped: false },
        billing: { canSpend: true, spendBlockedReason: null },
      }),
      undefined,
    );
  });

  it("hardens isSafeBrowserUrl against userinfo, non-loopback http, and HTTPS downgrade", () => {
    assert.equal(isSafeBrowserUrl("https://app.aesoteric.ai/cli-auth?code=ABCD-EFGH"), true);
    assert.equal(isSafeBrowserUrl("https://user:pass@app.aesoteric.ai/cli-auth"), false);
    assert.equal(isSafeBrowserUrl("https://user@app.aesoteric.ai/cli-auth"), false);
    assert.equal(isSafeBrowserUrl("http://app.aesoteric.ai/cli-auth"), false);
    assert.equal(isSafeBrowserUrl("http://127.0.0.1:8080/cli-auth"), true);
    assert.equal(isSafeBrowserUrl("http://localhost:3000/cli-auth"), true);
    assert.equal(isSafeBrowserUrl("http://[::1]:3000/cli-auth"), true);
    assert.equal(isSafeBrowserUrl("http://127.0.0.1:8080/cli-auth", { requireHttps: true }), false);
    assert.equal(isSafeBrowserUrl("javascript:alert(1)"), false);
  });
});

describe("@aesoteric/cli — install-github-action end-to-end flows", () => {
  it("supports --dry-run without touching disk, git, browser login, or GitHub secrets, and resolves from subdirectory --cwd", async () => {
    const repo = createTempGitRepo("https://github.com/acme/widget.git");
    const subDir = path.join(repo.repoPath, "packages", "sub");
    fs.mkdirSync(subDir, { recursive: true });
    const cfgDir = fs.mkdtempSync(path.join(os.tmpdir(), "aesoteric-dry-cfg-"));
    const cfgPath = path.join(cfgDir, "config.json");
    const calls: Array<{ file: string; args: readonly string[] }> = [];

    const execMock: ExecCommandFn = async (file, args, opts) => {
      calls.push({ file, args });
      if (file === "git") return defaultExecCommand(file, args, opts);
      throw new Error(`Unexpected subprocess in --dry-run: ${file} ${args.join(" ")}`);
    };

    try {
      // Nonexistent --cwd fails upfront
      await assert.rejects(
        () =>
          runInstallGitHubActionCommand(
            ["--dry-run", "--cwd", path.join(repo.repoPath, "does-not-exist")],
            { stdout: () => {}, stderr: () => {} },
          ),
        /Working directory does not exist/,
      );

      let stdout = "";
      let stderr = "";
      const code = await runInstallGitHubActionCommand(
        ["--dry-run", "--pr", "--level", "ultra", "--effort", "xhigh", "--cwd", subDir, "--config", cfgPath],
        { stdout: (s) => (stdout += s), stderr: (s) => (stderr += s) },
        undefined,
        {
          env: { PATH: process.env.PATH ?? "/usr/bin:/bin" },
          execCommand: execMock,
          fetchImpl: async () => {
            throw new Error("fetch should not be called in --dry-run when no API key is configured");
          },
          openBrowserImpl: () => {
            throw new Error("browser should not open in --dry-run");
          },
          isTTY: false,
        },
      );

      assert.equal(code, EXIT_OK);
      assert.equal(stderr, "");
      assert.match(stdout, /\[dry-run\] Repository: acme\/widget/);
      assert.match(stdout, /\[dry-run\] Workflow: Would create \.github\/workflows\/aesoteric-review\.yml/);
      assert.match(stdout, /\[dry-run\] Secret: Would set AESOTERIC_API_KEY on acme\/widget/);
      assert.match(stdout, /level: ultra/);
      assert.match(stdout, /effort: xhigh/);
      assert.equal(
        fs.existsSync(path.join(repo.repoPath, ".github", "workflows", "aesoteric-review.yml")),
        false,
        "dry-run must not write workflow file",
      );
      assert.equal(
        calls.some((c) => c.file === "gh"),
        false,
        "dry-run must not invoke gh",
      );

      // Running for real from subdirectory writes to repoRoot/.github/workflows/ (not subDir/.github/workflows/)
      const key = "sk-subdir-test-key-1111";
      const realCode = await runInstallGitHubActionCommand(
        ["--yes", "--skip-secret", "--cwd", subDir, "--config", cfgPath],
        { stdout: () => {}, stderr: () => {} },
        undefined,
        {
          env: { PATH: process.env.PATH ?? "/usr/bin:/bin", AESOTERIC_API_KEY: key },
          execCommand: execMock,
          fetchImpl: makeAccountFetch({ expectedKey: key, canSpend: true }),
          isTTY: false,
        },
      );
      assert.equal(realCode, EXIT_OK);
      assert.equal(
        fs.existsSync(path.join(repo.repoPath, ".github", "workflows", "aesoteric-review.yml")),
        true,
        "workflow must be written at git repo root when invoked from subdirectory",
      );
      assert.equal(
        fs.existsSync(path.join(subDir, ".github", "workflows", "aesoteric-review.yml")),
        false,
      );
    } finally {
      repo.cleanup();
      fs.rmSync(cfgDir, { recursive: true, force: true });
    }
  });

  it("strips AESOTERIC_API_KEY and INPUT_API_KEY from all git/gh child process envs and pipes secret strictly via stdin", async () => {
    const repo = createTempGitRepo("git@github.com:acme/billing-svc.git");
    const cfgDir = fs.mkdtempSync(path.join(os.tmpdir(), "aesoteric-secret-cfg-"));
    const cfgPath = path.join(cfgDir, "config.json");
    const secretKey = "sk-aeso-super-secret-value-9999";
    const envSecret = "sk-env-secret-must-be-stripped-8888";
    const inputSecret = "sk-input-secret-must-be-stripped-7777";
    const seenChildEnvs: Array<{ file: string; env?: NodeJS.ProcessEnv }> = [];
    const ghCalls: Array<{ args: readonly string[]; stdin?: string }> = [];

    const execMock: ExecCommandFn = async (file, args, opts) => {
      seenChildEnvs.push({ file, env: opts?.env });
      if (file === "git") return defaultExecCommand(file, args, opts);
      if (file === "gh") {
        ghCalls.push({ args: [...args], stdin: opts?.stdin });
        if (args[0] === "auth" && args[1] === "status") {
          return { exitCode: 0, stdout: "Logged in to github.com", stderr: "" };
        }
        if (args[0] === "repo" && args[1] === "view") {
          return { exitCode: 0, stdout: '{"nameWithOwner":"acme/billing-svc"}', stderr: "" };
        }
        if (args[0] === "secret" && args[1] === "set") {
          return { exitCode: 0, stdout: "", stderr: "" };
        }
      }
      return { exitCode: 1, stdout: "", stderr: `unexpected: ${file} ${args.join(" ")}` };
    };

    try {
      let stdout = "";
      let stderr = "";
      const code = await runInstallGitHubActionCommand(
        ["--yes", "--api-key", secretKey, "--config", cfgPath],
        { stdout: (s) => (stdout += s), stderr: (s) => (stderr += s) },
        undefined,
        {
          cwd: repo.repoPath,
          env: {
            PATH: process.env.PATH ?? "/usr/bin:/bin",
            AESOTERIC_API_KEY: envSecret,
            INPUT_API_KEY: inputSecret,
          },
          execCommand: execMock,
          fetchImpl: makeAccountFetch({
            expectedKey: secretKey,
            canSpend: false,
            spendBlockedReason: "no_stake",
          }),
          isTTY: false,
        },
      );

      assert.equal(code, EXIT_OK);
      // M1: EVERY git and gh subprocess MUST have AESOTERIC_API_KEY and INPUT_API_KEY stripped from env
      assert.ok(seenChildEnvs.length >= 4);
      for (const entry of seenChildEnvs) {
        assert.equal(entry.env?.AESOTERIC_API_KEY, undefined, `${entry.file} must not inherit AESOTERIC_API_KEY`);
        assert.equal(entry.env?.INPUT_API_KEY, undefined, `${entry.file} must not inherit INPUT_API_KEY`);
      }

      assert.match(stderr, /Passing --api-key on the command line may expose it/i);
      assert.match(stderr, /cannot run reviews yet/i);
      assert.match(stderr, /https:\/\/app\.aesoteric\.ai\/staking/);
      assert.match(stderr, /https:\/\/app\.aesoteric\.ai\/billing/);
      assert.doesNotMatch(stdout, new RegExp(secretKey));
      assert.doesNotMatch(stderr, new RegExp(secretKey));

      const wfPath = path.join(repo.repoPath, ".github", "workflows", "aesoteric-review.yml");
      assert.equal(fs.existsSync(wfPath), true);
      const wfContent = fs.readFileSync(wfPath, "utf8");
      assert.doesNotMatch(wfContent, new RegExp(secretKey));

      const secretCall = ghCalls.find((c) => c.args[0] === "secret" && c.args[1] === "set");
      assert.ok(secretCall, "Expected gh secret set call");
      assert.deepEqual(secretCall.args, ["secret", "set", "AESOTERIC_API_KEY", "--repo", "acme/billing-svc"]);
      assert.equal(secretCall.args.some((a) => a.includes(secretKey)), false);
      assert.equal(secretCall.stdin, secretKey, "API key must be piped strictly via stdin");

      // Re-running without --force must refuse to overwrite BEFORE calling fetch or browser auth
      let fetchCalled = false;
      await assert.rejects(
        () =>
          runInstallGitHubActionCommand(
            ["--yes", "--mint-key", "--config", cfgPath],
            { stdout: () => {}, stderr: () => {} },
            undefined,
            {
              cwd: repo.repoPath,
              env: { PATH: process.env.PATH ?? "/usr/bin:/bin", AESOTERIC_API_KEY: secretKey },
              execCommand: execMock,
              fetchImpl: async () => {
                fetchCalled = true;
                throw new Error("should not call fetch before overwrite guard");
              },
              isTTY: false,
            },
          ),
        /Refusing to overwrite existing workflow file/,
      );
      assert.equal(fetchCalled, false, "H2: overwrite guard must run before minting/verifying keys");

      // Re-running WITH --force succeeds and updates level
      let forceOut = "";
      const forceCode = await runInstallGitHubActionCommand(
        ["--yes", "--force", "--level", "deep", "--skip-secret", "--config", cfgPath],
        { stdout: (s) => (forceOut += s), stderr: () => {} },
        undefined,
        {
          cwd: repo.repoPath,
          env: { PATH: process.env.PATH ?? "/usr/bin:/bin", AESOTERIC_API_KEY: secretKey },
          execCommand: execMock,
          fetchImpl: makeAccountFetch({ expectedKey: secretKey, canSpend: true }),
          isTTY: false,
        },
      );
      assert.equal(forceCode, EXIT_OK);
      assert.match(fs.readFileSync(wfPath, "utf8"), /level: deep/);
      assert.match(forceOut, /https:\/\/github\.com\/acme\/billing-svc\/settings\/secrets\/actions\/new/);
    } finally {
      repo.cleanup();
      fs.rmSync(cfgDir, { recursive: true, force: true });
    }
  });

  it("verifies real subprocess stdin piping via defaultExecCommand without leaking secret in argv", async () => {
    const secret = "sk-real-pipe-secret-4242";
    const res = await defaultExecCommand(
      process.execPath,
      [
        "-e",
        "let d=''; process.stdin.on('data', c => d += c); process.stdin.on('end', () => process.stdout.write(JSON.stringify({ argv: process.argv.slice(1), len: d.length, ok: d === 'sk-real-pipe-secret-4242' })));",
        "secret",
        "set",
      ],
      { stdin: secret },
    );
    assert.equal(res.exitCode, 0);
    const parsed = JSON.parse(res.stdout) as { argv: string[]; len: number; ok: boolean };
    assert.deepEqual(parsed.argv, ["secret", "set"]);
    assert.equal(parsed.len, secret.length);
    assert.equal(parsed.ok, true);
  });

  it("falls back cleanly without aborting workflow generation when gh is missing, unauthenticated, or secret set fails", async () => {
    const scenarios: Array<{ name: string; ghResult: CommandResult }> = [
      {
        name: "missing gh (ENOENT)",
        ghResult: { exitCode: 127, stdout: "", stderr: "spawn gh ENOENT", errorCode: "ENOENT" },
      },
      {
        name: "unauthenticated gh",
        ghResult: { exitCode: 1, stdout: "", stderr: "You are not logged into any GitHub hosts." },
      },
    ];

    for (const scenario of scenarios) {
      const repo = createTempGitRepo("https://github.com/acme/fallback-test.git");
      const cfgDir = fs.mkdtempSync(path.join(os.tmpdir(), "aesoteric-fb-cfg-"));
      const cfgPath = path.join(cfgDir, "config.json");
      const key = "sk-fallback-secret-7777";
      try {
        let stdout = "";
        let stderr = "";
        const code = await runInstallGitHubActionCommand(
          ["--yes", "--config", cfgPath],
          { stdout: (s) => (stdout += s), stderr: (s) => (stderr += s) },
          undefined,
          {
            cwd: repo.repoPath,
            env: { PATH: process.env.PATH ?? "/usr/bin:/bin", AESOTERIC_API_KEY: key },
            execCommand: async (file, args, opts) => {
              if (file === "git") return defaultExecCommand(file, args, opts);
              return scenario.ghResult;
            },
            fetchImpl: makeAccountFetch({ expectedKey: key, canSpend: true }),
            isTTY: false,
          },
        );
        assert.equal(code, EXIT_OK, `Scenario '${scenario.name}' should not abort workflow generation`);
        assert.equal(
          fs.existsSync(path.join(repo.repoPath, ".github", "workflows", "aesoteric-review.yml")),
          true,
          `Workflow must be written even when ${scenario.name}`,
        );
        assert.match(stdout, /https:\/\/github\.com\/acme\/fallback-test\/settings\/secrets\/actions\/new/);
        assert.match(stdout, /gh secret set AESOTERIC_API_KEY --repo acme\/fallback-test/);
        assert.doesNotMatch(stdout, new RegExp(key));
        assert.doesNotMatch(stderr, new RegExp(key));
      } finally {
        repo.cleanup();
        fs.rmSync(cfgDir, { recursive: true, force: true });
      }
    }

    // Also test when gh secret set fails after minting an unsaved dedicated key (H2 revocation warning + secret redaction!)
    const repo = createTempGitRepo("https://github.com/acme/secret-err.git");
    const cfgDir = fs.mkdtempSync(path.join(os.tmpdir(), "aesoteric-fberr-cfg-"));
    const cfgPath = path.join(cfgDir, "config.json");
    saveCliConfig({ apiKey: "sk-existing-personal-0000" }, cfgPath);
    const mintedKey = "sk-redacted-stderr-secret-8888";
    try {
      // H2: --mint-key + --skip-secret with an existing saved key must fail BEFORE browser auth!
      let deviceAuthCalled = false;
      await assert.rejects(
        () =>
          runInstallGitHubActionCommand(
            ["--yes", "--mint-key", "--skip-secret", "--config", cfgPath],
            { stdout: () => {}, stderr: () => {} },
            undefined,
            {
              cwd: repo.repoPath,
              env: { PATH: process.env.PATH ?? "/usr/bin:/bin" },
              execCommand: async (file, args, opts) => {
                if (file === "git") return defaultExecCommand(file, args, opts);
                return { exitCode: 0, stdout: "ok", stderr: "" };
              },
              fetchImpl: async () => {
                deviceAuthCalled = true;
                return jsonResponse(200, {});
              },
              isTTY: false,
            },
          ),
        /Cannot mint a dedicated unsaved API key when --skip-secret or --no-gh/,
      );
      assert.equal(deviceAuthCalled, false);

      // H2: if gh secret set fails unexpectedly after minting an unsaved key, warn with keyName + revocation URL
      let stdout = "";
      let stderr = "";
      const code = await runInstallGitHubActionCommand(
        ["--yes", "--mint-key", "--config", cfgPath],
        { stdout: (s) => (stdout += s), stderr: (s) => (stderr += s) },
        undefined,
        {
          cwd: repo.repoPath,
          env: { PATH: process.env.PATH ?? "/usr/bin:/bin" },
          execCommand: async (file, args, opts) => {
            if (file === "git") return defaultExecCommand(file, args, opts);
            if (args[0] === "auth") return { exitCode: 0, stdout: "ok", stderr: "" };
            if (args[0] === "repo") return { exitCode: 0, stdout: "{}", stderr: "" };
            return { exitCode: 1, stdout: "", stderr: `HTTP 403 forbidden while setting ${mintedKey}` };
          },
          fetchImpl: async (input, init) => {
            const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
            if (url.endsWith("/auth/cli/device")) {
              return jsonResponse(200, {
                device_code: "dev-1",
                user_code: "QWER-TYUI",
                verification_uri: "https://app.aesoteric.ai/cli-auth",
                verification_uri_complete: "https://app.aesoteric.ai/cli-auth?code=QWER-TYUI",
                expires_in: 300,
                interval: 1,
              });
            }
            if (url.endsWith("/auth/cli/token")) {
              return jsonResponse(200, {
                api_key: mintedKey,
                key_name: "cli-setup-orphan-check",
                key_hint: "8888",
              });
            }
            return makeAccountFetch({ expectedKey: mintedKey, canSpend: true })(input, init);
          },
          openBrowserImpl: () => false,
          sleepImpl: async () => {},
          isTTY: false,
        },
      );
      assert.equal(code, EXIT_OK);
      assert.match(stdout, /https:\/\/github\.com\/acme\/secret-err\/settings\/secrets\/actions\/new/);
      assert.match(stdout, /\[REDACTED\]/);
      assert.doesNotMatch(stdout, new RegExp(mintedKey));
      assert.match(stderr, /cli-setup-orphan-check/);
      assert.match(stderr, /https:\/\/app\.aesoteric\.ai\/keys/);
      assert.doesNotMatch(stderr, new RegExp(mintedKey));
    } finally {
      repo.cleanup();
      fs.rmSync(cfgDir, { recursive: true, force: true });
    }
  });

  it("completes 1-click browser device-auth login (pending -> slow_down -> approved), clamps intervals, rejects origin mismatch/redirects, and saves config 0600", async () => {
    const repo = createTempGitRepo("https://github.com/acme/browser-auth.git");
    const cfgDir = fs.mkdtempSync(path.join(os.tmpdir(), "aesoteric-browser-cfg-"));
    const cfgPath = path.join(cfgDir, "config.json");
    const mintedKey = "sk-minted-device-key-5555";
    const sleepCalls: number[] = [];
    let openedUrl = "";
    let pollCount = 0;

    const fetchMock: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      if (url === "https://api.aesoteric.ai/auth/cli/device") {
        return jsonResponse(200, {
          device_code: "dev-code-xyz",
          user_code: "ABCD-EFGH",
          verification_uri: "https://app.aesoteric.ai/cli-auth",
          verification_uri_complete: "https://app.aesoteric.ai/cli-auth?code=ABCD-EFGH",
          expires_in: 600,
          interval: 2,
        });
      }
      if (url === "https://api.aesoteric.ai/auth/cli/token") {
        pollCount += 1;
        if (pollCount === 1) return jsonResponse(400, { error: "authorization_pending" });
        if (pollCount === 2) return jsonResponse(400, { error: "slow_down", interval: 8 });
        return jsonResponse(200, {
          api_key: mintedKey,
          key_name: "cli-setup-1",
          key_hint: "5555",
        });
      }
      return makeAccountFetch({ expectedKey: mintedKey, canSpend: true })(input, init);
    };

    try {
      let stdout = "";
      let pipedSecret = "";
      const code = await runInstallGitHubActionCommand(
        ["--mint-key", "--yes", "--config", cfgPath],
        { stdout: (s) => (stdout += s), stderr: () => {} },
        undefined,
        {
          cwd: repo.repoPath,
          env: { PATH: process.env.PATH ?? "/usr/bin:/bin" },
          execCommand: async (file, args, opts) => {
            if (file === "git") return defaultExecCommand(file, args, opts);
            if (args[0] === "secret" && args[1] === "set") {
              pipedSecret = opts?.stdin ?? "";
              return { exitCode: 0, stdout: "", stderr: "" };
            }
            return { exitCode: 0, stdout: "ok", stderr: "" };
          },
          fetchImpl: fetchMock,
          openBrowserImpl: (url) => {
            openedUrl = url;
            return true;
          },
          sleepImpl: async (ms) => {
            sleepCalls.push(ms);
          },
          isTTY: true,
        },
      );

      assert.equal(code, EXIT_OK);
      assert.equal(openedUrl, "https://app.aesoteric.ai/cli-auth?code=ABCD-EFGH");
      assert.deepEqual(sleepCalls, [2000, 2000, 8000]);
      assert.equal(pipedSecret, mintedKey);
      assert.match(stdout, /ABCD-EFGH/);
      assert.match(stdout, /Approved! Minted API key cli-setup-1/);
      assert.doesNotMatch(stdout, new RegExp(mintedKey));

      assert.equal(loadCliConfig(cfgPath).apiKey, mintedKey);
      if (process.platform !== "win32") {
        assert.equal(fs.statSync(cfgPath).mode & 0o777, 0o600);
      }

      // M2: Reject 3xx redirects
      await assert.rejects(
        () =>
          runBrowserDeviceAuth({
            apiOrigin: "https://api.aesoteric.ai",
            fetchImpl: async () => new Response(null, { status: 302, headers: { location: "https://evil.example" } }),
            stdout: () => {},
            stderr: () => {},
          }),
        (err: unknown) => err instanceof DeviceAuthError && err.code === "server_error",
      );

      // M2: Reject verification_uri_complete with mismatched origin
      await assert.rejects(
        () =>
          runBrowserDeviceAuth({
            apiOrigin: "https://api.aesoteric.ai",
            fetchImpl: async () =>
              jsonResponse(200, {
                device_code: "dev-1",
                user_code: "ABCD-EFGH",
                verification_uri: "https://app.aesoteric.ai/cli-auth",
                verification_uri_complete: "https://evil.example/cli-auth?code=ABCD-EFGH",
              }),
            stdout: () => {},
            stderr: () => {},
          }),
        /mismatched origin/i,
      );

      // M2: Reject http verification_uri when apiOrigin is https
      await assert.rejects(
        () =>
          runBrowserDeviceAuth({
            apiOrigin: "https://api.aesoteric.ai",
            fetchImpl: async () =>
              jsonResponse(200, {
                device_code: "dev-1",
                user_code: "ABCD-EFGH",
                verification_uri: "http://127.0.0.1:8080/cli-auth",
              }),
            stdout: () => {},
            stderr: () => {},
          }),
        /unsafe verification_uri/i,
      );

      // L1: Reject whitespace in returned api_key
      await assert.rejects(
        () =>
          runBrowserDeviceAuth({
            apiOrigin: "https://api.aesoteric.ai",
            fetchImpl: async (input) => {
              const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
              if (url.endsWith("/auth/cli/device")) {
                return jsonResponse(200, {
                  device_code: "dev-ws",
                  user_code: "ABCD-EFGH",
                  verification_uri: "https://app.aesoteric.ai/cli-auth",
                  interval: 1,
                });
              }
              return jsonResponse(200, { api_key: "sk-bad key with space", key_name: "k" });
            },
            openBrowserImpl: () => false,
            sleepImpl: async () => {},
            stdout: () => {},
            stderr: () => {},
          }),
        /did not return a valid API key/i,
      );
    } finally {
      repo.cleanup();
      fs.rmSync(cfgDir, { recursive: true, force: true });
    }
  });

  it("handles --pr full success, origin mismatch refusal, dirty/failed git status refusal, rollback on no-op diff & commit failure, and recovery hints on push/PR failure", async () => {
    const repo = createTempGitRepo("git@github.com:acme/pr-demo.git");
    const cfgDir = fs.mkdtempSync(path.join(os.tmpdir(), "aesoteric-pr-cfg-"));
    const cfgPath = path.join(cfgDir, "config.json");
    const key = "sk-pr-flow-secret-3333";
    saveCliConfig({ apiKey: key }, cfgPath);

    let failGitCommit = false;
    let failGitPush = false;
    let failGhPrCreate = false;
    let failGitStatus = false;
    const recordedCalls: Array<{ file: string; args: readonly string[]; opts?: ExecCommandOptions }> = [];

    const execMock: ExecCommandFn = async (file, args, opts) => {
      recordedCalls.push({ file, args: [...args], opts });
      if (file === "git") {
        if (failGitStatus && args[0] === "status") {
          return { exitCode: 128, stdout: "", stderr: "fatal: corrupt index" };
        }
        if (failGitCommit && args[0] === "commit") {
          return { exitCode: 1, stdout: "", stderr: "pre-commit hook rejected" };
        }
        if (args[0] === "push") {
          return failGitPush
            ? { exitCode: 1, stdout: "", stderr: "remote rejected push" }
            : { exitCode: 0, stdout: "", stderr: "" };
        }
        return defaultExecCommand(file, args, opts);
      }
      if (file === "gh") {
        if (args[0] === "auth") return { exitCode: 0, stdout: "ok", stderr: "" };
        if (args[0] === "repo") return { exitCode: 0, stdout: '{"nameWithOwner":"acme/pr-demo"}', stderr: "" };
        if (args[0] === "secret") return { exitCode: 0, stdout: "", stderr: "" };
        if (args[0] === "pr" && args[1] === "create") {
          return failGhPrCreate
            ? { exitCode: 1, stdout: "", stderr: "pull request create failed" }
            : { exitCode: 0, stdout: "https://github.com/acme/pr-demo/pull/7\n", stderr: "" };
        }
      }
      return { exitCode: 1, stdout: "", stderr: "unexpected command" };
    };

    try {
      // 1. Mismatched --repo vs origin must refuse --pr BEFORE writing file
      await assert.rejects(
        () =>
          runInstallGitHubActionCommand(
            ["--yes", "--pr", "--repo", "other/repo", "--config", cfgPath],
            { stdout: () => {}, stderr: () => {} },
            undefined,
            {
              cwd: repo.repoPath,
              env: { PATH: process.env.PATH ?? "/usr/bin:/bin" },
              execCommand: execMock,
              fetchImpl: makeAccountFetch({ expectedKey: key, canSpend: true }),
              isTTY: false,
            },
          ),
        /git remote 'origin' points to 'acme\/pr-demo' instead of 'other\/repo'/,
      );
      assert.equal(fs.existsSync(path.join(repo.repoPath, DEFAULT_WORKFLOW_PATH)), false);

      // 2. Fail-closed when git status --porcelain exits non-zero
      failGitStatus = true;
      await assert.rejects(
        () =>
          runInstallGitHubActionCommand(
            ["--yes", "--pr", "--config", cfgPath],
            { stdout: () => {}, stderr: () => {} },
            undefined,
            {
              cwd: repo.repoPath,
              env: { PATH: process.env.PATH ?? "/usr/bin:/bin" },
              execCommand: execMock,
              fetchImpl: makeAccountFetch({ expectedKey: key, canSpend: true }),
              isTTY: false,
            },
          ),
        /Cannot verify git working tree status/,
      );
      failGitStatus = false;

      // 3. Dirty working tree must refuse --pr before creating branch or writing file
      fs.writeFileSync(path.join(repo.repoPath, "README.md"), "# Modified\n", "utf8");
      await assert.rejects(
        () =>
          runInstallGitHubActionCommand(
            ["--yes", "--pr", "--config", cfgPath],
            { stdout: () => {}, stderr: () => {} },
            undefined,
            {
              cwd: repo.repoPath,
              env: { PATH: process.env.PATH ?? "/usr/bin:/bin" },
              execCommand: execMock,
              fetchImpl: makeAccountFetch({ expectedKey: key, canSpend: true }),
              isTTY: false,
            },
          ),
        /Working tree has uncommitted changes/,
      );
      git(repo.repoPath, ["checkout", "--", "README.md"]);

      // 4. H3: Rollback branch on git commit failure (restores original branch and deletes temp branch)
      failGitCommit = true;
      await assert.rejects(
        () =>
          runInstallGitHubActionCommand(
            ["--yes", "--pr", "--branch", "ci/rollback-commit", "--config", cfgPath],
            { stdout: () => {}, stderr: () => {} },
            undefined,
            {
              cwd: repo.repoPath,
              env: { PATH: process.env.PATH ?? "/usr/bin:/bin" },
              execCommand: execMock,
              fetchImpl: makeAccountFetch({ expectedKey: key, canSpend: true }),
              isTTY: false,
            },
          ),
        /Failed to commit/,
      );
      failGitCommit = false;
      assert.equal(git(repo.repoPath, ["rev-parse", "--abbrev-ref", "HEAD"]), "main");
      assert.equal(git(repo.repoPath, ["branch", "--list", "ci/rollback-commit"]), "");
      fs.rmSync(path.join(repo.repoPath, ".github"), { recursive: true, force: true });

      // 5. H3: Push failure prints exact recovery commands (push, compare URL, checkout origRef)
      failGitPush = true;
      await assert.rejects(
        () =>
          runInstallGitHubActionCommand(
            ["--yes", "--pr", "--branch", "ci/push-recover", "--config", cfgPath],
            { stdout: () => {}, stderr: () => {} },
            undefined,
            {
              cwd: repo.repoPath,
              env: { PATH: process.env.PATH ?? "/usr/bin:/bin" },
              execCommand: execMock,
              fetchImpl: makeAccountFetch({ expectedKey: key, canSpend: true }),
              isTTY: false,
            },
          ),
        (err: unknown) => {
          assert.ok(err instanceof Error);
          assert.match(err.message, /git push -u origin ci\/push-recover/);
          assert.match(err.message, /https:\/\/github\.com\/acme\/pr-demo\/compare\/ci\/push-recover\?expand=1/);
          assert.match(err.message, /git checkout main/);
          return true;
        },
      );
      failGitPush = false;
      git(repo.repoPath, ["checkout", "main"]);
      git(repo.repoPath, ["branch", "-D", "ci/push-recover"]);

      // 6. H3: gh pr create failure prints exact compare URL and return command
      failGhPrCreate = true;
      await assert.rejects(
        () =>
          runInstallGitHubActionCommand(
            ["--yes", "--pr", "--branch", "ci/pr-recover", "--config", cfgPath],
            { stdout: () => {}, stderr: () => {} },
            undefined,
            {
              cwd: repo.repoPath,
              env: { PATH: process.env.PATH ?? "/usr/bin:/bin" },
              execCommand: execMock,
              fetchImpl: makeAccountFetch({ expectedKey: key, canSpend: true }),
              isTTY: false,
            },
          ),
        (err: unknown) => {
          assert.ok(err instanceof Error);
          assert.match(err.message, /https:\/\/github\.com\/acme\/pr-demo\/compare\/ci\/pr-recover\?expand=1/);
          assert.match(err.message, /git checkout main/);
          return true;
        },
      );
      failGhPrCreate = false;
      git(repo.repoPath, ["checkout", "main"]);
      git(repo.repoPath, ["branch", "-D", "ci/pr-recover"]);

      // 7. Full happy path: creates branch, commits ONLY workflow file, pushes, and opens PR
      let stdout = "";
      const code = await runInstallGitHubActionCommand(
        ["--yes", "--pr", "--branch", "ci/install-aesoteric", "--config", cfgPath],
        { stdout: (s) => (stdout += s), stderr: () => {} },
        undefined,
        {
          cwd: repo.repoPath,
          env: { PATH: process.env.PATH ?? "/usr/bin:/bin" },
          execCommand: execMock,
          fetchImpl: makeAccountFetch({ expectedKey: key, canSpend: true }),
          isTTY: false,
        },
      );
      assert.equal(code, EXIT_OK);
      assert.match(stdout, /Created PR: https:\/\/github\.com\/acme\/pr-demo\/pull\/7/);
      assert.doesNotMatch(stdout, new RegExp(key));

      assert.equal(git(repo.repoPath, ["rev-parse", "--abbrev-ref", "HEAD"]), "ci/install-aesoteric");
      const committedFiles = git(repo.repoPath, ["show", "--name-only", "--pretty=format:", "HEAD"]);
      assert.equal(committedFiles, ".github/workflows/aesoteric-review.yml");
      const committedBlob = git(repo.repoPath, ["show", "HEAD:.github/workflows/aesoteric-review.yml"]);
      assert.doesNotMatch(committedBlob, new RegExp(key));
      assert.match(committedBlob, /uses: aesoteric-labs\/aesoteric-action@v1/);

      // 8. H3: Rollback branch on no-op diff (when identical workflow is already committed on HEAD)
      let noopOut = "";
      const noopCode = await runInstallGitHubActionCommand(
        ["--yes", "--force", "--pr", "--branch", "ci/noop-branch", "--config", cfgPath],
        { stdout: (s) => (noopOut += s), stderr: () => {} },
        undefined,
        {
          cwd: repo.repoPath,
          env: { PATH: process.env.PATH ?? "/usr/bin:/bin" },
          execCommand: execMock,
          fetchImpl: makeAccountFetch({ expectedKey: key, canSpend: true }),
          isTTY: false,
        },
      );
      assert.equal(noopCode, EXIT_OK);
      assert.match(noopOut, /No changes to commit/);
      assert.equal(git(repo.repoPath, ["rev-parse", "--abbrev-ref", "HEAD"]), "ci/install-aesoteric");
      assert.equal(git(repo.repoPath, ["branch", "--list", "ci/noop-branch"]), "");

      const prCall = recordedCalls.find((c) => c.file === "gh" && c.args[0] === "pr" && c.args[1] === "create");
      assert.ok(prCall, "Expected gh pr create call");
      const bodyIdx = prCall.args.indexOf("--body");
      assert.ok(bodyIdx >= 0);
      const prBody = prCall.args[bodyIdx + 1];
      assert.match(prBody, /@aesoteric/);
      assert.match(prBody, /https:\/\/docs\.aesoteric\.ai\/code-review/);
      assert.doesNotMatch(prBody, new RegExp(key));
    } finally {
      repo.cleanup();
      fs.rmSync(cfgDir, { recursive: true, force: true });
    }
  });

  it("aborts cleanly on 401 invalid API key without writing workflow or setting GitHub secret", async () => {
    const repo = createTempGitRepo("https://github.com/acme/bad-key.git");
    const cfgDir = fs.mkdtempSync(path.join(os.tmpdir(), "aesoteric-badkey-cfg-"));
    const cfgPath = path.join(cfgDir, "config.json");
    const badKey = "sk-revoked-key-1234";
    let ghCalled = false;

    try {
      await assert.rejects(
        () =>
          runInstallGitHubActionCommand(
            ["--yes", "--config", cfgPath],
            { stdout: () => {}, stderr: () => {} },
            undefined,
            {
              cwd: repo.repoPath,
              env: { PATH: process.env.PATH ?? "/usr/bin:/bin", AESOTERIC_API_KEY: badKey },
              execCommand: async (file, args, opts) => {
                if (file === "git") return defaultExecCommand(file, args, opts);
                ghCalled = true;
                return { exitCode: 0, stdout: "", stderr: "" };
              },
              fetchImpl: makeAccountFetch({ status: 401 }),
              isTTY: false,
            },
          ),
        /Invalid or revoked API key/,
      );
      assert.equal(ghCalled, false);
      assert.equal(
        fs.existsSync(path.join(repo.repoPath, ".github", "workflows", "aesoteric-review.yml")),
        false,
      );
    } finally {
      repo.cleanup();
      fs.rmSync(cfgDir, { recursive: true, force: true });
    }
  });

  it("routes `install-github-action` and `install-action` via runCli and rejects --pr with --no-gh", async () => {
    let helpOut = "";
    assert.equal(
      await runCli(["install-action", "--help"], {
        io: { stdout: (s) => (helpOut += s), stderr: () => {} },
      }),
      EXIT_OK,
    );
    assert.match(helpOut, /Usage: aesoteric install-github-action/);
    assert.match(helpOut, /aesoteric install-action/);

    let errOut = "";
    assert.equal(
      await runCli(["install-github-action", "--pr", "--no-gh"], {
        io: { stdout: () => {}, stderr: (s) => (errOut += s) },
      }),
      EXIT_ERROR,
    );
    assert.match(errOut, /--pr cannot be combined with --no-gh/);

    const prBodyNoSecret = buildInstallPrBody({
      repoSlug: "acme/demo",
      workflowPath: DEFAULT_WORKFLOW_PATH,
      secretConfigured: false,
    });
    assert.match(prBodyNoSecret, /https:\/\/github\.com\/acme\/demo\/settings\/secrets\/actions\/new/);
    assert.match(prBodyNoSecret, /https:\/\/docs\.aesoteric\.ai\/code-review/);
  });

  it("supports interactive prompts: mint dedicated key without clobbering saved config, and overwrite guard runs BEFORE key prompt", async () => {
    const repo = createTempGitRepo("git@github.com:acme/interactive-demo.git");
    const cfgDir = fs.mkdtempSync(path.join(os.tmpdir(), "aesoteric-int-cfg-"));
    const cfgPath = path.join(cfgDir, "config.json");
    const existingPersonalKey = "sk-personal-existing-1111";
    const mintedRepoKey = "sk-dedicated-repo-2222";
    saveCliConfig({ apiKey: existingPersonalKey }, cfgPath);

    const fetchMock: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      if (url === "https://api.aesoteric.ai/auth/cli/device") {
        return jsonResponse(200, {
          device_code: "dev-int-1",
          user_code: "WXYZ-2345",
          verification_uri: "https://app.aesoteric.ai/cli-auth",
          verification_uri_complete: "https://app.aesoteric.ai/cli-auth?code=WXYZ-2345",
          expires_in: 300,
          interval: 1,
        });
      }
      if (url === "https://api.aesoteric.ai/auth/cli/token") {
        return jsonResponse(200, {
          api_key: mintedRepoKey,
          key_name: "cli-setup-2",
          key_hint: "2222",
        });
      }
      return makeAccountFetch({ expectedKey: mintedRepoKey, canSpend: true })(input, init);
    };

    try {
      // 1. Choose 'm' (mint dedicated key) and 'n' (decline PR prompt)
      const answers = ["m", "n"];
      let pipedSecret = "";
      const code = await runInstallGitHubActionCommand(
        ["--config", cfgPath],
        { stdout: () => {}, stderr: () => {} },
        undefined,
        {
          cwd: repo.repoPath,
          env: { PATH: process.env.PATH ?? "/usr/bin:/bin" },
          execCommand: async (file, args, opts) => {
            if (file === "git") return defaultExecCommand(file, args, opts);
            if (args[0] === "secret" && args[1] === "set") {
              pipedSecret = opts?.stdin ?? "";
              return { exitCode: 0, stdout: "", stderr: "" };
            }
            return { exitCode: 0, stdout: "ok", stderr: "" };
          },
          fetchImpl: fetchMock,
          openBrowserImpl: () => false,
          sleepImpl: async () => {},
          promptImpl: async () => answers.shift() ?? "",
          isTTY: true,
        },
      );
      assert.equal(code, EXIT_OK);
      assert.equal(pipedSecret, mintedRepoKey);
      assert.equal(loadCliConfig(cfgPath).apiKey, existingPersonalKey);

      // 2. Re-run interactively when workflow exists and decline overwrite -> exits BEFORE key prompt, fetch, or gh!
      const wfPath = path.join(repo.repoPath, ".github", "workflows", "aesoteric-review.yml");
      fs.writeFileSync(wfPath, "# custom existing workflow\n", "utf8");
      const promptedQuestions: string[] = [];
      let declOut = "";
      const declCode = await runInstallGitHubActionCommand(
        ["--config", cfgPath],
        { stdout: (s) => (declOut += s), stderr: () => {} },
        undefined,
        {
          cwd: repo.repoPath,
          env: { PATH: process.env.PATH ?? "/usr/bin:/bin" },
          execCommand: async (file, args, opts) => {
            if (file === "git") return defaultExecCommand(file, args, opts);
            throw new Error("gh must not run when overwrite is declined");
          },
          fetchImpl: async () => {
            throw new Error("fetch must not run when overwrite is declined");
          },
          promptImpl: async (q) => {
            promptedQuestions.push(q);
            return "n";
          },
          isTTY: true,
        },
      );
      assert.equal(declCode, EXIT_OK);
      assert.equal(promptedQuestions.length, 1);
      assert.match(promptedQuestions[0], /already exists\. Overwrite/i);
      assert.match(declOut, /Kept existing \.github\/workflows\/aesoteric-review\.yml unchanged/);
      assert.equal(fs.readFileSync(wfPath, "utf8"), "# custom existing workflow\n");
    } finally {
      repo.cleanup();
      fs.rmSync(cfgDir, { recursive: true, force: true });
    }
  });

  it("writes workflow without a live API key when --skip-secret, --no-gh, or --no-verify is passed and prints manual secret + keys instructions", async () => {
    for (const flags of [
      ["--skip-secret", "--no-gh", "--yes"],
      ["--no-gh"],
      ["--skip-secret", "--yes"],
      ["--no-verify", "--yes"],
    ]) {
      const repo = createTempGitRepo("https://github.com/acme/offline-install.git");
      const cfgDir = fs.mkdtempSync(path.join(os.tmpdir(), "aesoteric-offline-cfg-"));
      const cfgPath = path.join(cfgDir, "config.json");
      let fetchCalled = false;
      let ghCalled = false;
      let browserCalled = false;
      let stdout = "";

      try {
        const code = await runInstallGitHubActionCommand(
          [...flags, "--config", cfgPath],
          { stdout: (s) => (stdout += s), stderr: () => {} },
          undefined,
          {
            cwd: repo.repoPath,
            env: { PATH: process.env.PATH ?? "/usr/bin:/bin" },
            execCommand: async (file, args, opts) => {
              if (file === "git") return defaultExecCommand(file, args, opts);
              ghCalled = true;
              return { exitCode: 0, stdout: "", stderr: "" };
            },
            fetchImpl: async () => {
              fetchCalled = true;
              return jsonResponse(500, { error: "must not call network" });
            },
            openBrowserImpl: () => {
              browserCalled = true;
              return true;
            },
            isTTY: true,
          },
        );

        assert.equal(code, EXIT_OK, `Expected EXIT_OK for flags [${flags.join(" ")}]`);
        assert.equal(fetchCalled, false, `Must skip network verification for [${flags.join(" ")}]`);
        assert.equal(ghCalled, false, `Must not call gh for [${flags.join(" ")}] without key`);
        assert.equal(browserCalled, false, `Must not launch browser for [${flags.join(" ")}]`);

        const wfPath = path.join(repo.repoPath, ".github", "workflows", "aesoteric-review.yml");
        assert.equal(fs.existsSync(wfPath), true, `Workflow must be written for [${flags.join(" ")}]`);
        assert.match(fs.readFileSync(wfPath, "utf8"), /aesoteric-labs\/aesoteric-action@v1/);
        assert.match(stdout, /gh secret set AESOTERIC_API_KEY --repo acme\/offline-install/);
        assert.match(stdout, /https:\/\/app\.aesoteric\.ai\/keys/);
      } finally {
        repo.cleanup();
        fs.rmSync(cfgDir, { recursive: true, force: true });
      }
    }

    // --no-verify with an existing API key (WITHOUT --skip-secret) skips live verification while STILL setting GitHub secret via stdin
    const repoWithKey = createTempGitRepo("https://github.com/acme/noverify-key.git");
    const cfgDir2 = fs.mkdtempSync(path.join(os.tmpdir(), "aesoteric-noverify-cfg-"));
    const cfgPath2 = path.join(cfgDir2, "config.json");
    let fetchCalledWithKey = false;
    let pipedNoVerifySecret = "";
    try {
      const code = await runInstallGitHubActionCommand(
        ["--no-verify", "--yes", "--config", cfgPath2],
        { stdout: () => {}, stderr: () => {} },
        undefined,
        {
          cwd: repoWithKey.repoPath,
          env: { PATH: process.env.PATH ?? "/usr/bin:/bin", AESOTERIC_API_KEY: "sk-unverified-key-9999" },
          execCommand: async (file, args, opts) => {
            if (file === "git") return defaultExecCommand(file, args, opts);
            if (file === "gh" && args[0] === "secret" && args[1] === "set") {
              pipedNoVerifySecret = opts?.stdin ?? "";
            }
            return { exitCode: 0, stdout: "ok", stderr: "" };
          },
          fetchImpl: async () => {
            fetchCalledWithKey = true;
            return jsonResponse(401, { error: "should not verify" });
          },
          isTTY: false,
        },
      );
      assert.equal(code, EXIT_OK);
      assert.equal(fetchCalledWithKey, false);
      assert.equal(pipedNoVerifySecret, "sk-unverified-key-9999");
      assert.equal(
        fs.existsSync(path.join(repoWithKey.repoPath, ".github", "workflows", "aesoteric-review.yml")),
        true,
      );

      // --no-verify --dry-run without an API key accurately reports skipping gh secret set
      let dryOut = "";
      const dryCode = await runInstallGitHubActionCommand(
        ["--no-verify", "--dry-run", "--config", cfgPath2],
        { stdout: (s) => (dryOut += s), stderr: () => {} },
        undefined,
        {
          cwd: repoWithKey.repoPath,
          env: { PATH: process.env.PATH ?? "/usr/bin:/bin" },
          execCommand: async (file, args, opts) => {
            if (file === "git") return defaultExecCommand(file, args, opts);
            throw new Error("gh must not run in dry-run");
          },
          fetchImpl: async () => {
            throw new Error("fetch must not run in dry-run with --no-verify");
          },
          isTTY: false,
        },
      );
      assert.equal(dryCode, EXIT_OK);
      assert.match(dryOut, /\[dry-run\] Secret: Would skip setting AESOTERIC_API_KEY via gh CLI \(no API key configured; --no-verify\)/);
    } finally {
      repoWithKey.cleanup();
      fs.rmSync(cfgDir2, { recursive: true, force: true });
    }
  });
});
