import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { createInterface } from "node:readline/promises";
import { parseArgs } from "node:util";
import {
  DEFAULT_AESOTERIC_BASE_URL,
  fetchAccountInfo,
  isFindingSeverity,
  redactApiKey,
  resolveAccountEndpoints,
  type AccountInfoResult,
  type AccountInfoSummary,
  type FindingSeverity,
  type ReasoningEffort,
  type ReviewLevelSetting,
} from "@aesoteric/core";
import {
  buildDeviceClientLabel,
  openBrowser,
  runBrowserDeviceAuth,
  type OpenBrowserOptions,
} from "../auth/device-auth.js";
import { loadCliConfig, saveCliConfig } from "../config/index.js";
import { EXIT_OK } from "../exit-codes.js";

export const DEFAULT_WORKFLOW_PATH = ".github/workflows/aesoteric-review.yml";
export const DEFAULT_INSTALL_BRANCH = "feat/add-aesoteric-code-review";
export const DEFAULT_INSTALL_LEVEL: ReviewLevelSetting = "auto";
export const DEFAULT_INSTALL_EFFORT: ReasoningEffort = "high";
export const DEFAULT_INSTALL_FAIL_ON: FindingSeverity = "high";
export const DEFAULT_INSTALL_TIMEOUT_MINUTES = 30;
export const GITHUB_REPO_SLUG_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;

const ALLOWED_LEVELS: readonly ReviewLevelSetting[] = ["auto", "quick", "standard", "deep", "ultra"];
const ALLOWED_EFFORTS: readonly ReasoningEffort[] = ["none", "low", "medium", "high", "xhigh", "max"];
const SAFE_BRANCH_RE = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/;
const PROTECTED_BRANCH_NAMES = new Set(["main", "master", "head"]);
const DEFAULT_SUBPROCESS_TIMEOUT_MS = 30_000;
const MIN_TIMEOUT_MINUTES = 1;
const MAX_TIMEOUT_MINUTES = 120;

export interface CommandResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  errorCode?: string;
}

export interface ExecCommandOptions {
  cwd?: string;
  stdin?: string;
  env?: NodeJS.ProcessEnv;
  timeoutMs?: number;
  abortSignal?: AbortSignal;
}

export type ExecCommandFn = (
  file: string,
  args: readonly string[],
  options?: ExecCommandOptions,
) => Promise<CommandResult>;

export interface InstallGitHubActionIo {
  stdout?: (chunk: string) => void;
  stderr?: (chunk: string) => void;
}

export interface InstallGitHubActionDeps {
  execCommand: ExecCommandFn;
  fetchImpl: typeof fetch;
  openBrowserImpl: (url: string, options?: OpenBrowserOptions) => Promise<boolean> | boolean;
  sleepImpl?: (ms: number, signal?: AbortSignal) => Promise<void>;
  nowImpl?: () => number;
  promptImpl?: (question: string) => Promise<string>;
  isTTY?: boolean;
  cwd?: string;
  env?: NodeJS.ProcessEnv;
  platform?: NodeJS.Platform;
}

export interface WorkflowTemplateOptions {
  level: ReviewLevelSetting;
  effort: ReasoningEffort;
  failOn?: FindingSeverity;
  timeoutMinutes?: number;
}

interface GhAccessCheck {
  ok: boolean;
  reason?: string;
  notInstalled?: boolean;
  notAuthenticated?: boolean;
}

function createSanitizedChildEnv(env: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const sanitized: NodeJS.ProcessEnv = { ...env };
  delete sanitized.AESOTERIC_API_KEY;
  delete sanitized.INPUT_API_KEY;
  return sanitized;
}

function writeFileNoFollow(filePath: string, content: string): void {
  const noFollow = typeof fs.constants.O_NOFOLLOW === "number" ? fs.constants.O_NOFOLLOW : 0;
  const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC | noFollow;
  const fd = fs.openSync(filePath, flags, 0o644);
  try {
    fs.writeFileSync(fd, content, "utf8");
  } finally {
    fs.closeSync(fd);
  }
}

export function validateGitHubRepoSlug(raw: string): string {
  const trimmed = raw.trim();
  if (!GITHUB_REPO_SLUG_RE.test(trimmed)) {
    throw new Error(
      `Invalid GitHub repository ${JSON.stringify(raw)} (expected owner/repo matching ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$).`,
    );
  }
  const [owner, repo] = trimmed.split("/");
  if (
    !owner ||
    !repo ||
    owner === "." ||
    owner === ".." ||
    repo === "." ||
    repo === ".." ||
    owner.startsWith("-") ||
    repo.startsWith("-")
  ) {
    throw new Error(`Invalid GitHub repository ${JSON.stringify(raw)}.`);
  }
  return trimmed;
}

/**
 * Parses SSH and HTTPS GitHub remote URLs into a validated `owner/repo` slug.
 * Returns `undefined` for non-GitHub or malformed remote URLs.
 */
export function parseGitHubRemoteUrl(remoteUrl: string): string | undefined {
  const trimmed = remoteUrl.trim();
  if (!trimmed || /[\x00-\x1f\x7f\s]/.test(trimmed)) {
    return undefined;
  }

  let repoPath: string | undefined;

  // SCP-like SSH syntax: git@github.com:owner/repo(.git) or git@github.com:/owner/repo(.git)
  const scpMatch = /^(?:[^@:/\s]+@)?github\.com:([^?#]+)$/i.exec(trimmed);
  if (scpMatch) {
    repoPath = scpMatch[1].replace(/^\/+/, "");
  } else {
    try {
      const parsed = new URL(trimmed);
      const proto = parsed.protocol.toLowerCase();
      if (
        (proto === "https:" || proto === "http:" || proto === "ssh:" || proto === "git:") &&
        parsed.hostname.toLowerCase() === "github.com" &&
        !parsed.search &&
        !parsed.hash
      ) {
        repoPath = parsed.pathname.replace(/^\/+/, "");
      }
    } catch {
      return undefined;
    }
  }

  if (!repoPath) return undefined;

  // Strip trailing slashes and a single trailing `.git` suffix
  const cleaned = repoPath.replace(/\/+$/, "").replace(/\.git$/i, "");
  if (!GITHUB_REPO_SLUG_RE.test(cleaned)) {
    return undefined;
  }
  try {
    return validateGitHubRepoSlug(cleaned);
  } catch {
    return undefined;
  }
}

export function validateBranchName(raw: string): string {
  const trimmed = raw.trim();
  const lower = trimmed.toLowerCase();
  if (
    !trimmed ||
    trimmed.length > 128 ||
    trimmed.startsWith("-") ||
    trimmed.startsWith("/") ||
    trimmed.endsWith("/") ||
    trimmed.endsWith(".") ||
    trimmed.includes("/.") ||
    trimmed.endsWith(".lock") ||
    trimmed.includes(".lock/") ||
    trimmed.includes("..") ||
    trimmed.includes("//") ||
    trimmed.includes("@{") ||
    lower.startsWith("refs/") ||
    !SAFE_BRANCH_RE.test(trimmed) ||
    PROTECTED_BRANCH_NAMES.has(lower)
  ) {
    throw new Error(
      `Invalid branch name ${JSON.stringify(raw)} (use a safe non-default branch name like '${DEFAULT_INSTALL_BRANCH}').`,
    );
  }
  return trimmed;
}

/**
 * Validates and confines a workflow path strictly to `.github/workflows/<file>.yml|.yaml`
 * inside `repoRoot`, rejecting traversal (`..`), absolute paths, `.git/`, arbitrary repo
 * paths, non-YAML files, and symlinks anywhere along the target path using `lstatSync`.
 */
export function resolveSafeWorkflowPath(
  repoRoot: string,
  workflowPath: string = DEFAULT_WORKFLOW_PATH,
): { relativePath: string; absolutePath: string } {
  const raw = workflowPath.trim();
  if (!raw || /[\x00-\x1f\x7f]/.test(raw)) {
    throw new Error("Invalid --workflow-path: path must not be empty or contain control characters.");
  }
  if (
    path.isAbsolute(raw) ||
    raw.startsWith("/") ||
    raw.startsWith("\\") ||
    /^[A-Za-z]:/.test(raw)
  ) {
    throw new Error(
      `Invalid --workflow-path ${JSON.stringify(workflowPath)}: must be a relative path inside '.github/workflows/'.`,
    );
  }

  const normalizedPosix = raw.replace(/\\/g, "/");
  const rawSegments = normalizedPosix.split("/").filter((s) => s.length > 0 && s !== ".");
  if (rawSegments.length === 0) {
    throw new Error(`Invalid --workflow-path ${JSON.stringify(workflowPath)}.`);
  }
  for (const seg of rawSegments) {
    if (seg === "..") {
      throw new Error(
        `Invalid --workflow-path ${JSON.stringify(workflowPath)}: path traversal ('..') is not allowed.`,
      );
    }
    if (seg.toLowerCase() === ".git") {
      throw new Error(
        `Invalid --workflow-path ${JSON.stringify(workflowPath)}: writing inside '.git/' is not allowed.`,
      );
    }
  }

  if (
    rawSegments.length !== 3 ||
    rawSegments[0] !== ".github" ||
    rawSegments[1] !== "workflows"
  ) {
    throw new Error(
      `Invalid --workflow-path ${JSON.stringify(workflowPath)}: workflow file must be placed directly inside '.github/workflows/' (e.g. '${DEFAULT_WORKFLOW_PATH}').`,
    );
  }

  const fileName = rawSegments[2];
  if (!/\.ya?ml$/i.test(fileName)) {
    throw new Error(
      `Invalid --workflow-path ${JSON.stringify(workflowPath)}: workflow files must end with .yml or .yaml.`,
    );
  }

  const resolvedRoot = fs.existsSync(repoRoot) ? fs.realpathSync(repoRoot) : path.resolve(repoRoot);
  const relativePath = rawSegments.join("/");
  const absolutePath = path.resolve(resolvedRoot, ...rawSegments);
  const relCheck = path.relative(resolvedRoot, absolutePath);
  if (!relCheck || relCheck.startsWith("..") || path.isAbsolute(relCheck)) {
    throw new Error(
      `Invalid --workflow-path ${JSON.stringify(workflowPath)}: resolves outside repository root.`,
    );
  }

  // Symlink confinement check along every existing path prefix using lstatSync
  let cursor = resolvedRoot;
  for (let i = 0; i < rawSegments.length; i++) {
    cursor = path.join(cursor, rawSegments[i]);
    let stat: fs.Stats | undefined;
    try {
      stat = fs.lstatSync(cursor);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException | undefined)?.code;
      if (code === "ENOENT") {
        // Remaining segments do not exist yet; safe to create
        break;
      }
      throw err;
    }
    if (stat.isSymbolicLink()) {
      throw new Error(
        `Refusing to write workflow through symlink at '${rawSegments.slice(0, i + 1).join("/")}'.`,
      );
    }
    const isLast = i === rawSegments.length - 1;
    if (!isLast && !stat.isDirectory()) {
      throw new Error(
        `Cannot create workflow at '${relativePath}': '${rawSegments.slice(0, i + 1).join("/")}' is not a directory.`,
      );
    }
    if (isLast && stat.isDirectory()) {
      throw new Error(
        `Invalid --workflow-path '${relativePath}': target path is an existing directory.`,
      );
    }
  }

  return { relativePath, absolutePath };
}

/**
 * Generates a production-ready `.github/workflows/aesoteric-review.yml` targeting
 * `aesoteric-labs/aesoteric-action@v1` with verified `action.yml` inputs.
 */
export function generateAesotericWorkflowYaml(
  options: Partial<WorkflowTemplateOptions> = {},
): string {
  const level = options.level ?? DEFAULT_INSTALL_LEVEL;
  if (!ALLOWED_LEVELS.includes(level)) {
    throw new Error(
      `Invalid workflow level: ${JSON.stringify(level)} (expected auto|quick|standard|deep|ultra).`,
    );
  }

  const effort = options.effort ?? DEFAULT_INSTALL_EFFORT;
  if (!ALLOWED_EFFORTS.includes(effort)) {
    throw new Error(
      `Invalid workflow effort: ${JSON.stringify(effort)} (expected none|low|medium|high|xhigh|max).`,
    );
  }

  const failOn = options.failOn;
  if (failOn !== undefined && !isFindingSeverity(failOn)) {
    throw new Error(
      `Invalid workflow fail_on severity: ${JSON.stringify(failOn)} (expected critical|high|medium|low|info).`,
    );
  }

  const timeoutMinutes = options.timeoutMinutes ?? DEFAULT_INSTALL_TIMEOUT_MINUTES;
  if (
    !Number.isFinite(timeoutMinutes) ||
    !Number.isInteger(timeoutMinutes) ||
    timeoutMinutes < MIN_TIMEOUT_MINUTES ||
    timeoutMinutes > MAX_TIMEOUT_MINUTES
  ) {
    throw new Error(
      `Invalid workflow timeout_minutes: ${JSON.stringify(timeoutMinutes)} (expected integer ${MIN_TIMEOUT_MINUTES}..${MAX_TIMEOUT_MINUTES}).`,
    );
  }

  const lines = [
    "name: Aesoteric Code Review",
    "",
    "on:",
    "  pull_request:",
    "    types: [opened, synchronize, ready_for_review, reopened]",
    "  issue_comment:",
    "    types: [created]",
    "",
    "permissions:",
    "  contents: read",
    "  pull-requests: write",
    "  issues: write",
    "",
    "jobs:",
    "  review:",
    "    if: >-",
    "      (",
    "        github.event_name == 'pull_request' &&",
    "        github.event.pull_request.head.repo.full_name == github.repository",
    "      ) ||",
    "      (",
    "        github.event_name == 'issue_comment' &&",
    "        github.event.issue.pull_request &&",
    "        github.event.comment.user.type != 'Bot' &&",
    "        contains(fromJSON('[\"OWNER\",\"MEMBER\",\"COLLABORATOR\"]'), github.event.comment.author_association) &&",
    "        contains(github.event.comment.body, '@aesoteric')",
    "      )",
    "    concurrency:",
    "      group: aesoteric-review-${{ github.event_name }}-${{ github.event.pull_request.number || github.event.issue.number || github.ref }}",
    "      cancel-in-progress: ${{ github.event_name == 'pull_request' }}",
    "    runs-on: ubuntu-latest",
    `    timeout-minutes: ${timeoutMinutes}`,
    "    steps:",
    "      - name: Checkout repository",
    "        uses: actions/checkout@v4",
    "        with:",
    "          fetch-depth: 0",
    "          persist-credentials: false",
    "",
    "      - name: Run Aesoteric Code Review",
    "        uses: aesoteric-labs/aesoteric-action@v1",
    "        with:",
    "          api_key: ${{ secrets.AESOTERIC_API_KEY }}",
    "          github_token: ${{ secrets.GITHUB_TOKEN }}",
    `          level: ${level}`,
    `          effort: ${effort}`,
    ...(failOn ? [`          fail_on: ${failOn}`] : []),
    `          timeout_minutes: ${timeoutMinutes}`,
  ];

  return lines.join("\n") + "\n";
}

/**
 * Formats a concise 2-line plain-English warning when `/v1/account` or `/v1/key`
 * reports `can_spend === false`, with reason-appropriate next steps.
 */
export function formatCanSpendWarning(summary: AccountInfoSummary): string | undefined {
  if (summary.billing.canSpend !== false) return undefined;

  switch (summary.billing.spendBlockedReason ?? "unknown") {
    case "no_stake": {
      const wallet = summary.staking?.wallet;
      const reasonLine = wallet
        ? `Warning: This Aesoteric API key cannot run reviews yet — no $AIKEK is staked on ${wallet} and no billing method is active.`
        : "Warning: This Aesoteric API key cannot run reviews yet — no $AIKEK is staked on this account and no billing method is active.";
      return `${reasonLine}\nStake $AIKEK at https://app.aesoteric.ai/staking or add a billing method at https://app.aesoteric.ai/billing before running your first review.`;
    }
    case "allowance_used":
      return [
        "Warning: This Aesoteric API key cannot run reviews right now — today's $AIKEK staking allowance is used up (resets at 00:00 UTC).",
        "Stake more $AIKEK at https://app.aesoteric.ai/staking or add a billing method at https://app.aesoteric.ai/billing.",
      ].join("\n");
    case "stake_unavailable":
      return [
        "Warning: This Aesoteric API key cannot run reviews right now — staking allowance verification is temporarily unavailable and no active billing balance is on file.",
        "Check your staking status at https://app.aesoteric.ai/staking or add a billing method at https://app.aesoteric.ai/billing.",
      ].join("\n");
    case "key_budget_exhausted":
      return [
        "Warning: This Aesoteric API key has reached its spend cap and cannot run reviews until its limit is raised.",
        "Raise this key's spend limit or create a new key at https://app.aesoteric.ai/keys.",
      ].join("\n");
    case "suspended":
      return [
        "Warning: This Aesoteric account is suspended and cannot run reviews until resolved.",
        "Review your account status or contact support at https://app.aesoteric.ai/billing before running reviews.",
      ].join("\n");
    case "monthly_budget_reached":
      return [
        "Warning: This Aesoteric account has reached its monthly spending budget and cannot run reviews right now.",
        "Raise your monthly spending budget at https://app.aesoteric.ai/billing or stake $AIKEK at https://app.aesoteric.ai/staking.",
      ].join("\n");
    case "no_balance":
    default:
      return [
        "Warning: This Aesoteric API key cannot run reviews yet — no staked $AIKEK allowance or billing balance is available.",
        "Stake $AIKEK at https://app.aesoteric.ai/staking or add a billing method at https://app.aesoteric.ai/billing before running your first review.",
      ].join("\n");
  }
}

export function buildInstallPrBody(options: {
  repoSlug: string;
  workflowPath: string;
  secretConfigured: boolean;
}): string {
  const secretUrl = `https://github.com/${options.repoSlug}/settings/secrets/actions/new`;
  const secretSection = options.secretConfigured
    ? "- `AESOTERIC_API_KEY` has been added to this repository's GitHub Actions secrets."
    : `- Add \`AESOTERIC_API_KEY\` as a repository secret before merging: ${secretUrl}`;

  return [
    "## Summary",
    "",
    `Adds \`${options.workflowPath}\` using [\`aesoteric-labs/aesoteric-action@v1\`](https://github.com/aesoteric-labs/aesoteric-action) for automated multi-agent PR code reviews and interactive \`@aesoteric\` mentions.`,
    "",
    "## Setup Status",
    "",
    secretSection,
    "",
    "## How to Test",
    "",
    "1. Merge this PR into your default branch.",
    "2. Open a new pull request (or push a commit to an existing one) to trigger an automatic review.",
    "3. Comment `@aesoteric` on any pull request to ask questions or request a focused follow-up review.",
    "",
    "Documentation: https://docs.aesoteric.ai/code-review",
  ].join("\n");
}

export function defaultExecCommand(
  file: string,
  args: readonly string[],
  options: ExecCommandOptions = {},
): Promise<CommandResult> {
  return new Promise((resolve) => {
    const child = spawn(file, args, {
      cwd: options.cwd,
      env: options.env ?? process.env,
      shell: false,
      stdio: ["pipe", "pipe", "pipe"],
    });

    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let settled = false;

    const finish = (result: CommandResult) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (onAbort && options.abortSignal) {
        options.abortSignal.removeEventListener("abort", onAbort);
      }
      resolve(result);
    };

    const timeoutMs = options.timeoutMs ?? DEFAULT_SUBPROCESS_TIMEOUT_MS;
    const timer =
      timeoutMs > 0
        ? setTimeout(() => {
            try {
              child.kill("SIGTERM");
            } catch {
              // ignore
            }
            finish({
              exitCode: 124,
              stdout: Buffer.concat(stdoutChunks).toString("utf8"),
              stderr:
                Buffer.concat(stderrChunks).toString("utf8") ||
                `Command '${file}' timed out after ${timeoutMs}ms`,
              errorCode: "ETIMEDOUT",
            });
          }, timeoutMs)
        : undefined;
    timer?.unref?.();

    const onAbort = options.abortSignal
      ? () => {
          try {
            child.kill("SIGTERM");
          } catch {
            // ignore
          }
          finish({
            exitCode: 130,
            stdout: Buffer.concat(stdoutChunks).toString("utf8"),
            stderr: "Aborted",
            errorCode: "ABORT_ERR",
          });
        }
      : undefined;

    if (options.abortSignal) {
      if (options.abortSignal.aborted) {
        onAbort?.();
        return;
      }
      options.abortSignal.addEventListener("abort", onAbort!, { once: true });
    }

    child.stdout?.on("data", (chunk: Buffer) => stdoutChunks.push(chunk));
    child.stderr?.on("data", (chunk: Buffer) => stderrChunks.push(chunk));

    child.on("error", (err: NodeJS.ErrnoException) => {
      finish({
        exitCode: 127,
        stdout: Buffer.concat(stdoutChunks).toString("utf8"),
        stderr: err.message,
        errorCode: err.code,
      });
    });

    child.on("close", (code) => {
      finish({
        exitCode: code ?? 1,
        stdout: Buffer.concat(stdoutChunks).toString("utf8"),
        stderr: Buffer.concat(stderrChunks).toString("utf8"),
      });
    });

    child.stdin?.on("error", () => {
      // Ignore EPIPE if child closes stdin early
    });
    if (options.stdin !== undefined) {
      child.stdin?.end(options.stdin, "utf8");
    } else {
      child.stdin?.end();
    }
  });
}

async function defaultPrompt(question: string): Promise<string> {
  const rl = createInterface({
    input: process.stdin,
    output: process.stderr,
  });
  try {
    return (await rl.question(question)).trim();
  } finally {
    rl.close();
  }
}

function parseLevelOption(raw: string | undefined): ReviewLevelSetting {
  if (!raw) return DEFAULT_INSTALL_LEVEL;
  const normalized = raw.trim().toLowerCase();
  if (!ALLOWED_LEVELS.includes(normalized as ReviewLevelSetting)) {
    throw new Error(
      `Invalid --level: ${JSON.stringify(raw)} (expected auto|quick|standard|deep|ultra).`,
    );
  }
  return normalized as ReviewLevelSetting;
}

function parseEffortOption(raw: string | undefined): ReasoningEffort {
  if (!raw) return DEFAULT_INSTALL_EFFORT;
  const normalized = raw.trim().toLowerCase();
  if (!ALLOWED_EFFORTS.includes(normalized as ReasoningEffort)) {
    throw new Error(
      `Invalid --effort: ${JSON.stringify(raw)} (expected none|low|medium|high|xhigh|max).`,
    );
  }
  return normalized as ReasoningEffort;
}

function parseFailOnOption(raw: string | undefined): FindingSeverity | undefined {
  if (raw === undefined) return DEFAULT_INSTALL_FAIL_ON;
  const normalized = raw.trim().toLowerCase();
  if (normalized === "" || normalized === "none" || normalized === "off") {
    return undefined;
  }
  if (!isFindingSeverity(normalized)) {
    throw new Error(
      `Invalid --fail-on: ${JSON.stringify(raw)} (expected critical|high|medium|low|info|none).`,
    );
  }
  return normalized;
}

function isAffirmative(answer: string, defaultYes: boolean): boolean {
  const lower = answer.trim().toLowerCase();
  if (!lower) return defaultYes;
  return lower === "y" || lower === "yes";
}

function formatInstallUsage(): string {
  return [
    "Usage: aesoteric install-github-action [options]",
    "       aesoteric install-action [options]   (alias)",
    "",
    "Installs the Aesoteric Code Review GitHub Action (aesoteric-labs/aesoteric-action@v1),",
    "configures AESOTERIC_API_KEY via gh CLI, and optionally opens a ready-to-merge PR.",
    "",
    "Options:",
    "  --repo <owner/repo>       GitHub repository (default: detected from git remote origin)",
    "  --cwd <path>              Local repository directory (default: current directory)",
    "  --api-key <key>           Aesoteric API key (prefer AESOTERIC_API_KEY or browser login)",
    `  --base-url <url>          Aesoteric API base URL (default: ${DEFAULT_AESOTERIC_BASE_URL})`,
    "  --config <path>           Custom CLI config path (default: ~/.config/aesoteric/config.json)",
    "  --mint-key                Mint a fresh dedicated API key via 1-click browser login",
    `  --level <mode>            Review depth: auto|quick|standard|deep|ultra (default: ${DEFAULT_INSTALL_LEVEL})`,
    `  --effort <lvl>            Reasoning effort: none|low|medium|high|xhigh|max (default: ${DEFAULT_INSTALL_EFFORT})`,
    `  --fail-on <sev|none>      Fail CI on findings >= critical|high|medium|low|info|none (default: ${DEFAULT_INSTALL_FAIL_ON})`,
    `  --workflow-path <path>    Workflow file inside .github/workflows/ (default: ${DEFAULT_WORKFLOW_PATH})`,
    "  --force                   Overwrite existing workflow file without prompting",
    "  --dry-run                 Print planned steps and workflow YAML without touching disk, git, or GitHub",
    "  --yes, -y                 Non-interactive mode (accept defaults without prompting)",
    "  --skip-secret             Skip setting AESOTERIC_API_KEY via gh CLI",
    "  --no-gh                   Do not invoke gh CLI (skip secret setup and PR creation)",
    "  --no-verify               Skip live API key verification (and key lookup when no key is set)",
    "  --pr                      Create a branch, commit the workflow, push, and open a PR via gh",
    `  --branch <name>           Branch name for --pr (default: ${DEFAULT_INSTALL_BRANCH})`,
    "  --help, -h                Show this help",
  ].join("\n");
}

function printManualSecretInstructions(out: (s: string) => void, repoSlug: string, reason: string): void {
  out(`\nSkipping automatic GitHub secret setup: ${reason}\n`);
  out("Get an API key at https://app.aesoteric.ai/keys (or run `aesoteric login`), then set AESOTERIC_API_KEY:\n");
  out(`  1. Browser: https://github.com/${repoSlug}/settings/secrets/actions/new\n`);
  out(`  2. CLI:     gh secret set AESOTERIC_API_KEY --repo ${repoSlug}\n`);
}

export function formatVerifiedAccountLine(result: AccountInfoResult): string {
  const { summary } = result;
  const parts: string[] = [];
  if (summary.account.slug) parts.push(`account=${summary.account.slug}`);
  if (summary.key.keyHint) {
    const hint = summary.key.keyHint.startsWith("...") || summary.key.keyHint.startsWith("sk-")
      ? summary.key.keyHint
      : `...${summary.key.keyHint}`;
    parts.push(`key=${summary.key.label ?? "unnamed"} (${hint})`);
  }
  if (summary.staking && summary.staking.stakedAikek > 0) {
    parts.push(
      `staked=${summary.staking.stakedAikek} AIKEK ($${summary.staking.allowanceRemainingUsd.toFixed(2)} remaining today)`,
    );
  } else if (
    summary.billing.remainingUsd !== null &&
    summary.billing.remainingUsd !== undefined &&
    summary.billing.canSpend === true
  ) {
    parts.push(`available=$${summary.billing.remainingUsd.toFixed(2)}`);
  }
  return parts.length > 0 ? `Verified Aesoteric API key (${parts.join(" | ")}).` : "Verified Aesoteric API key.";
}

export async function runInstallGitHubActionCommand(
  args: string[],
  io: InstallGitHubActionIo = {},
  abortSignal?: AbortSignal,
  customDeps: Partial<InstallGitHubActionDeps> = {},
): Promise<number> {
  const out = io.stdout ?? ((s: string) => process.stdout.write(s));
  const errOut = io.stderr ?? ((s: string) => process.stderr.write(s));

  const { values } = parseArgs({
    args,
    options: {
      repo: { type: "string" },
      cwd: { type: "string" },
      "api-key": { type: "string" },
      "base-url": { type: "string" },
      config: { type: "string" },
      "mint-key": { type: "boolean", default: false },
      level: { type: "string" },
      effort: { type: "string" },
      "fail-on": { type: "string" },
      "workflow-path": { type: "string" },
      force: { type: "boolean", default: false },
      "dry-run": { type: "boolean", default: false },
      yes: { type: "boolean", short: "y", default: false },
      "skip-secret": { type: "boolean", default: false },
      "no-gh": { type: "boolean", default: false },
      "no-verify": { type: "boolean", default: false },
      pr: { type: "boolean", default: false },
      branch: { type: "string" },
      help: { type: "boolean", short: "h", default: false },
    },
    strict: true,
  });

  if (values.help) {
    out(formatInstallUsage() + "\n");
    return EXIT_OK;
  }

  const execCommand = customDeps.execCommand ?? defaultExecCommand;
  const fetchImpl = customDeps.fetchImpl ?? globalThis.fetch;
  const openBrowserImpl = customDeps.openBrowserImpl ?? openBrowser;
  const env = customDeps.env ?? process.env;
  const childEnv = createSanitizedChildEnv(env);
  const platform = customDeps.platform ?? process.platform;
  const workDir = path.resolve(values.cwd ?? customDeps.cwd ?? process.cwd());
  const isTTY = customDeps.isTTY ?? Boolean(process.stdin.isTTY);
  const interactive = !values.yes && (Boolean(customDeps.promptImpl) || isTTY);
  const prompt = customDeps.promptImpl ?? defaultPrompt;

  // Validate --cwd exists and is a directory upfront
  let workDirStat: fs.Stats;
  try {
    workDirStat = fs.statSync(workDir);
  } catch {
    throw new Error(`Working directory does not exist: ${workDir}`);
  }
  if (!workDirStat.isDirectory()) {
    throw new Error(`Working directory path is not a directory: ${workDir}`);
  }

  if (values["api-key"] !== undefined && !values["api-key"].trim()) {
    throw new Error("Invalid --api-key: value must not be empty.");
  }
  if (values["base-url"] !== undefined && !values["base-url"].trim()) {
    throw new Error("Invalid --base-url: value must not be empty.");
  }
  if (values.pr && values["no-gh"]) {
    throw new Error("--pr cannot be combined with --no-gh because creating a PR requires the gh CLI.");
  }

  const level = parseLevelOption(values.level);
  const effort = parseEffortOption(values.effort);
  const failOn = parseFailOnOption(values["fail-on"]);
  const branchName = validateBranchName(values.branch ?? DEFAULT_INSTALL_BRANCH);
  const dryRun = values["dry-run"] ?? false;
  const skipSecret = (values["skip-secret"] ?? false) || (values["no-gh"] ?? false);
  const noGh = values["no-gh"] ?? false;
  const noVerify = values["no-verify"] ?? false;

  // Step 1 — Detect repository root & GitHub owner/repo
  const gitTop = await execCommand("git", ["rev-parse", "--show-toplevel"], {
    cwd: workDir,
    env: childEnv,
    abortSignal,
  });
  const isGitRepo = gitTop.exitCode === 0 && gitTop.stdout.trim().length > 0;
  const repoRoot = isGitRepo ? path.resolve(gitTop.stdout.trim()) : workDir;

  if (values.pr && !isGitRepo) {
    throw new Error("--pr requires running inside a git repository.");
  }

  let originSlug: string | undefined;
  if (isGitRepo) {
    const originRes = await execCommand("git", ["remote", "get-url", "origin"], {
      cwd: repoRoot,
      env: childEnv,
      abortSignal,
    });
    if (originRes.exitCode === 0) {
      originSlug = parseGitHubRemoteUrl(originRes.stdout.trim());
    }
  }

  let repoSlug: string;
  if (values.repo !== undefined) {
    repoSlug = validateGitHubRepoSlug(values.repo);
  } else if (originSlug) {
    repoSlug = originSlug;
  } else if (interactive && !dryRun) {
    const entered = await prompt("GitHub repository (owner/repo): ");
    repoSlug = validateGitHubRepoSlug(entered);
  } else {
    throw new Error(
      "Could not detect GitHub repository from git remote 'origin'. Pass --repo owner/repo.",
    );
  }

  const originMatchesRepo =
    Boolean(originSlug) && originSlug!.toLowerCase() === repoSlug.toLowerCase();

  // Validate workflow path safely inside repoRoot/.github/workflows/ (including symlink confinement)
  const { relativePath: workflowRelPath, absolutePath: workflowAbsPath } = resolveSafeWorkflowPath(
    repoRoot,
    values["workflow-path"] ?? DEFAULT_WORKFLOW_PATH,
  );
  const workflowExists = fs.existsSync(workflowAbsPath);

  // Check git working tree status BEFORE modifying anything on disk (fail-closed)
  let initialGitStatusDirty = false;
  let gitStatusCheckFailed = false;
  if (isGitRepo) {
    const statusRes = await execCommand("git", ["status", "--porcelain"], {
      cwd: repoRoot,
      env: childEnv,
      abortSignal,
    });
    if (statusRes.exitCode !== 0) {
      gitStatusCheckFailed = true;
      initialGitStatusDirty = true;
    } else {
      initialGitStatusDirty = statusRes.stdout.trim().length > 0;
    }
  }

  // Helper to check gh auth + repo access once and cache the result
  let cachedGhCheck: GhAccessCheck | undefined;
  const checkGhAccess = async (redactKey = ""): Promise<GhAccessCheck> => {
    if (cachedGhCheck) return cachedGhCheck;
    const authStatus = await execCommand("gh", ["auth", "status"], {
      cwd: repoRoot,
      env: childEnv,
      abortSignal,
    });
    if (authStatus.errorCode === "ENOENT") {
      cachedGhCheck = {
        ok: false,
        notInstalled: true,
        reason: "GitHub CLI (`gh`) is not installed (https://cli.github.com).",
      };
      return cachedGhCheck;
    }
    if (authStatus.exitCode !== 0) {
      cachedGhCheck = {
        ok: false,
        notAuthenticated: true,
        reason: "GitHub CLI (`gh`) is not authenticated. Run `gh auth login` first.",
      };
      return cachedGhCheck;
    }
    const repoCheck = await execCommand(
      "gh",
      ["repo", "view", repoSlug, "--json", "nameWithOwner"],
      { cwd: repoRoot, env: childEnv, abortSignal },
    );
    if (repoCheck.exitCode !== 0) {
      const safeErr = redactApiKey(repoCheck.stderr.trim() || "no repository access", redactKey);
      cachedGhCheck = {
        ok: false,
        reason: `could not access ${repoSlug} with gh CLI (${safeErr}).`,
      };
      return cachedGhCheck;
    }
    cachedGhCheck = { ok: true };
    return cachedGhCheck;
  };

  // Pre-flight checks BEFORE minting any one-time API key or writing files!
  if (!dryRun) {
    // 1. Overwrite guard runs before browser auth so declining/failing never orphans a minted key
    if (workflowExists && !values.force) {
      if (interactive) {
        const answer = await prompt(
          `Workflow file '${workflowRelPath}' already exists. Overwrite? [y/N] `,
        );
        if (!isAffirmative(answer, false)) {
          out(`Kept existing ${workflowRelPath} unchanged.\n`);
          return EXIT_OK;
        }
      } else {
        throw new Error(
          `Refusing to overwrite existing workflow file '${workflowRelPath}'. Pass --force to overwrite.`,
        );
      }
    }

    // 2. --pr prerequisites run before browser auth / writing files
    if (values.pr) {
      if (gitStatusCheckFailed) {
        throw new Error(
          "Cannot verify git working tree status (`git status` failed). Fix repository state before using --pr.",
        );
      }
      if (initialGitStatusDirty) {
        throw new Error(
          "Working tree has uncommitted changes. Commit or stash them before using --pr.",
        );
      }
      if (!originMatchesRepo) {
        const originDetail = originSlug
          ? `git remote 'origin' points to '${originSlug}' instead of '${repoSlug}'`
          : `git remote 'origin' is missing or not a GitHub repository matching '${repoSlug}'`;
        throw new Error(`Cannot use --pr: ${originDetail}.`);
      }
      const branchExists = await execCommand(
        "git",
        ["rev-parse", "--verify", "--quiet", `refs/heads/${branchName}`],
        { cwd: repoRoot, env: childEnv, abortSignal },
      );
      if (branchExists.exitCode === 0) {
        throw new Error(
          `Branch '${branchName}' already exists. Pass --branch <name> to use a different branch.`,
        );
      }
      const ghAccess = await checkGhAccess();
      if (!ghAccess.ok) {
        throw new Error(`Cannot create PR: ${ghAccess.reason}`);
      }
    }
  }

  // Resolve base URL & saved config
  const savedConfig = loadCliConfig(values.config);
  const baseUrl =
    values["base-url"]?.trim() ||
    env.AESOTERIC_BASE_URL?.trim() ||
    savedConfig.baseUrl ||
    DEFAULT_AESOTERIC_BASE_URL;
  const endpoints = resolveAccountEndpoints(baseUrl);

  // Step 2 — Obtain & verify Aesoteric API key
  let apiKey: string | undefined;
  let apiKeySource: "flag" | "env" | "config" | "browser" | "none" = "none";
  let mintedUnsavedKeyName: string | undefined;

  if (values["api-key"]) {
    errOut(
      "Warning: Passing --api-key on the command line may expose it in shell history or process lists. Prefer AESOTERIC_API_KEY, saved CLI login, or browser login.\n",
    );
    apiKey = values["api-key"].trim();
    apiKeySource = "flag";
  } else if (!(skipSecret && noVerify && !values["mint-key"])) {
    if (!values["mint-key"] && env.AESOTERIC_API_KEY?.trim()) {
      apiKey = env.AESOTERIC_API_KEY.trim();
      apiKeySource = "env";
    } else if (!values["mint-key"] && savedConfig.apiKey) {
      if (interactive && !dryRun && !noVerify && !skipSecret) {
        const hint = savedConfig.apiKey.slice(-4);
        const choice = await prompt(
          `Found saved Aesoteric API key (sk-…${hint}). Use it for ${repoSlug}, or mint a dedicated key in your browser? [Y=use saved / m=mint dedicated]: `,
        );
        if (choice.trim().toLowerCase() === "m" || choice.trim().toLowerCase() === "mint") {
          apiKey = undefined;
        } else {
          apiKey = savedConfig.apiKey;
          apiKeySource = "config";
        }
      } else {
        apiKey = savedConfig.apiKey;
        apiKeySource = "config";
      }
    }
  }

  if (!apiKey) {
    if (dryRun) {
      apiKeySource = "none";
    } else if ((skipSecret || noVerify) && !values["mint-key"]) {
      apiKeySource = "none";
    } else if (!interactive && !values["mint-key"]) {
      throw new Error(
        "No Aesoteric API key configured. Set AESOTERIC_API_KEY, run 'aesoteric login --api-key <key>', or run interactively to sign in with your browser.",
      );
    } else {
      // Never mint an unsaved dedicated key when it cannot be stored in GitHub Secrets
      const willSaveMintedKey = !savedConfig.apiKey;
      if (!willSaveMintedKey) {
        if (skipSecret) {
          throw new Error(
            "Cannot mint a dedicated unsaved API key when --skip-secret or --no-gh is set while a saved CLI key already exists (the minted key would have nowhere to be saved). Remove --skip-secret/--no-gh or reuse your saved key.",
          );
        }
        const ghAccess = await checkGhAccess();
        if (!ghAccess.ok) {
          throw new Error(
            `Cannot mint a dedicated unsaved API key for ${repoSlug}: ${ghAccess.reason} Authenticate gh CLI first or reuse your saved key.`,
          );
        }
      }

      const authResult = await runBrowserDeviceAuth({
        apiOrigin: endpoints.originBase,
        fetchImpl,
        stdout: out,
        stderr: errOut,
        platform,
        env: childEnv,
        openBrowserImpl,
        sleepImpl: customDeps.sleepImpl,
        nowImpl: customDeps.nowImpl,
        signal: abortSignal,
        clientLabel: buildDeviceClientLabel({
          context: `aesoteric install-github-action (${repoSlug})`,
        }),
        commandHint: "aesoteric install-github-action",
      });
      apiKey = authResult.apiKey;
      apiKeySource = "browser";

      // Persist to local CLI config only if no saved key existed yet so we do not
      // overwrite an existing personal key when the user explicitly minted a repo key.
      if (willSaveMintedKey) {
        const savedPath = saveCliConfig(
          {
            apiKey,
            ...(values["base-url"] ? { baseUrl } : {}),
          },
          values.config,
        );
        out(`Saved API key to ${savedPath} (mode 0600).\n`);
      } else {
        mintedUnsavedKeyName = authResult.keyName;
      }
    }
  }

  // Verify the API key via GET /v1/account (with core /v1/key fallback) unless --no-verify
  let accountInfo: AccountInfoResult | undefined;
  if (apiKey && !noVerify) {
    try {
      accountInfo = await fetchAccountInfo({
        apiKey,
        baseUrl,
        abortSignal,
        fetchImpl,
      });
    } catch (err) {
      if (mintedUnsavedKeyName) {
        errOut(
          `Warning: Dedicated API key '${mintedUnsavedKeyName}' was minted in your browser before verification failed. Revoke it at https://app.aesoteric.ai/keys if unused.\n`,
        );
      }
      throw err;
    }
    out(`${formatVerifiedAccountLine(accountInfo)}\n`);
    const canSpendWarning = formatCanSpendWarning(accountInfo.summary);
    if (canSpendWarning) {
      errOut(`\n${canSpendWarning}\n\n`);
    }
  }

  // Step 3 — Generate workflow YAML
  const workflowYaml = generateAesotericWorkflowYaml({
    level,
    effort,
    failOn,
    timeoutMinutes: DEFAULT_INSTALL_TIMEOUT_MINUTES,
  });

  // Defense-in-depth: never allow raw API key inside generated workflow YAML
  if (apiKey && workflowYaml.includes(apiKey)) {
    throw new Error("Refusing to write workflow file: detected raw API key in generated YAML.");
  }

  if (dryRun) {
    out(`\n[dry-run] Repository: ${repoSlug}\n`);
    if (apiKeySource === "none") {
      if (skipSecret || noVerify) {
        out(
          `[dry-run] Auth: No API key configured — skipping key lookup and verification (${noVerify ? "--no-verify" : "--skip-secret / --no-gh"})\n`,
        );
      } else {
        out(
          `[dry-run] Auth: No API key found — would start 1-click browser login at ${endpoints.originBase}/auth/cli/device and verify via ${endpoints.accountUrl}\n`,
        );
      }
    } else if (noVerify) {
      out(
        `[dry-run] Auth: Using API key from ${apiKeySource} (live verification skipped via --no-verify)\n`,
      );
    } else {
      out(
        `[dry-run] Auth: Using API key from ${apiKeySource} (verified via ${accountInfo?.endpoint ?? endpoints.accountUrl})\n`,
      );
    }
    if (workflowExists && !values.force) {
      out(`[dry-run] Workflow: ${workflowRelPath} already exists (pass --force to overwrite)\n`);
    } else {
      out(
        `[dry-run] Workflow: Would ${workflowExists ? "overwrite" : "create"} ${workflowRelPath}\n`,
      );
    }
    if (skipSecret) {
      out(`[dry-run] Secret: Would skip setting AESOTERIC_API_KEY via gh CLI (--skip-secret / --no-gh)\n`);
    } else if (apiKeySource === "none" && noVerify) {
      out(`[dry-run] Secret: Would skip setting AESOTERIC_API_KEY via gh CLI (no API key configured; --no-verify)\n`);
    } else {
      out(
        `[dry-run] Secret: Would set AESOTERIC_API_KEY on ${repoSlug} via \`gh secret set AESOTERIC_API_KEY --repo ${repoSlug}\` (piped via stdin)\n`,
      );
    }
    if (values.pr) {
      out(
        `[dry-run] PR: Would create branch '${branchName}', commit '${workflowRelPath}', push to origin, and open a PR on ${repoSlug}\n`,
      );
    }
    out(`\n--- ${workflowRelPath} ---\n${workflowYaml}`);
    return EXIT_OK;
  }

  // Re-verify symlink safety immediately prior to creating directories and writing with O_NOFOLLOW
  const safeTarget = resolveSafeWorkflowPath(repoRoot, values["workflow-path"] ?? DEFAULT_WORKFLOW_PATH);
  fs.mkdirSync(path.dirname(safeTarget.absolutePath), { recursive: true });
  writeFileNoFollow(safeTarget.absolutePath, workflowYaml);
  out(`Wrote ${safeTarget.relativePath}\n`);

  // Step 4 — Set GitHub secret AESOTERIC_API_KEY via gh CLI (strictly via stdin) with clean fallback
  let secretConfigured = false;

  if (skipSecret) {
    printManualSecretInstructions(out, repoSlug, "disabled via --skip-secret / --no-gh.");
  } else if (!apiKey) {
    printManualSecretInstructions(out, repoSlug, "no API key configured (--no-verify).");
  } else {
    const ghAccess = await checkGhAccess(apiKey ?? "");
    if (!ghAccess.ok) {
      printManualSecretInstructions(out, repoSlug, ghAccess.reason ?? "gh CLI unavailable.");
    } else {
      // Pipe secret STRICTLY over stdin — NEVER pass key in CLI arguments or child env!
      const secretRes = await execCommand(
        "gh",
        ["secret", "set", "AESOTERIC_API_KEY", "--repo", repoSlug],
        {
          cwd: repoRoot,
          env: childEnv,
          stdin: apiKey,
          abortSignal,
        },
      );
      if (secretRes.exitCode === 0) {
        secretConfigured = true;
        out(`Set repository secret AESOTERIC_API_KEY on ${repoSlug}.\n`);
      } else {
        const safeErr = redactApiKey(
          secretRes.stderr.trim() || `exit code ${secretRes.exitCode}`,
          apiKey ?? "",
        );
        printManualSecretInstructions(out, repoSlug, `gh secret set failed (${safeErr}).`);
        if (mintedUnsavedKeyName) {
          errOut(
            `\nWarning: Dedicated API key '${mintedUnsavedKeyName}' was minted in your browser but could not be saved to GitHub Secrets. Revoke it at https://app.aesoteric.ai/keys if unused.\n`,
          );
        }
      }
    }
  }

  // Step 5 — Optional ready-to-merge PR (--pr or interactive prompt)
  let shouldCreatePr = values.pr ?? false;
  if (
    !shouldCreatePr &&
    interactive &&
    isGitRepo &&
    !noGh &&
    !initialGitStatusDirty &&
    !gitStatusCheckFailed &&
    originMatchesRepo
  ) {
    const branchExists = await execCommand(
      "git",
      ["rev-parse", "--verify", "--quiet", `refs/heads/${branchName}`],
      { cwd: repoRoot, env: childEnv, abortSignal },
    );
    if (branchExists.exitCode !== 0) {
      const ghAccess = await checkGhAccess(apiKey ?? "");
      if (ghAccess.ok) {
        const prAnswer = await prompt(
          `Create a ready-to-merge PR on branch '${branchName}'? [y/N] `,
        );
        shouldCreatePr = isAffirmative(prAnswer, false);
      }
    }
  }

  if (shouldCreatePr) {
    // Capture starting ref (branch name or detached commit SHA) before switching branches
    let origRef: string | undefined;
    const symRef = await execCommand("git", ["symbolic-ref", "--short", "HEAD"], {
      cwd: repoRoot,
      env: childEnv,
      abortSignal,
    });
    if (symRef.exitCode === 0 && symRef.stdout.trim()) {
      origRef = symRef.stdout.trim();
    } else {
      const headSha = await execCommand("git", ["rev-parse", "HEAD"], {
        cwd: repoRoot,
        env: childEnv,
        abortSignal,
      });
      if (headSha.exitCode === 0 && headSha.stdout.trim()) {
        origRef = headSha.stdout.trim();
      }
    }

    const rollbackBranch = async () => {
      await execCommand("git", ["reset"], { cwd: repoRoot, env: childEnv });
      if (origRef) {
        await execCommand("git", ["checkout", origRef], { cwd: repoRoot, env: childEnv });
      }
      await execCommand("git", ["branch", "-D", branchName], { cwd: repoRoot, env: childEnv });
    };

    const checkoutRes = await execCommand("git", ["checkout", "-b", branchName], {
      cwd: repoRoot,
      env: childEnv,
      abortSignal,
    });
    if (checkoutRes.exitCode !== 0) {
      throw new Error(
        `Failed to create branch '${branchName}': ${redactApiKey(checkoutRes.stderr.trim(), apiKey ?? "")}`,
      );
    }

    const addRes = await execCommand("git", ["add", "--", safeTarget.relativePath], {
      cwd: repoRoot,
      env: childEnv,
      abortSignal,
    });
    if (addRes.exitCode !== 0) {
      await rollbackBranch();
      throw new Error(
        `Failed to stage '${safeTarget.relativePath}': ${redactApiKey(addRes.stderr.trim(), apiKey ?? "")}`,
      );
    }

    const stagedDiff = await execCommand("git", ["diff", "--cached", "--quiet"], {
      cwd: repoRoot,
      env: childEnv,
      abortSignal,
    });
    if (stagedDiff.exitCode === 0) {
      await rollbackBranch();
      out(
        `No changes to commit for ${safeTarget.relativePath} (already identical on HEAD). Skipping PR creation.\n`,
      );
      return EXIT_OK;
    }

    const commitTitle = "ci: add Aesoteric Code Review GitHub Action";
    const commitRes = await execCommand("git", ["commit", "-m", commitTitle], {
      cwd: repoRoot,
      env: childEnv,
      abortSignal,
    });
    if (commitRes.exitCode !== 0) {
      await rollbackBranch();
      throw new Error(
        `Failed to commit '${safeTarget.relativePath}': ${redactApiKey(commitRes.stderr.trim(), apiKey ?? "")}`,
      );
    }

    const encodedBranchPath = branchName.split("/").map(encodeURIComponent).join("/");
    const compareUrl = `https://github.com/${repoSlug}/compare/${encodedBranchPath}?expand=1`;
    const returnHint = origRef ? `\n  Return to previous ref: git checkout ${origRef}` : "";

    const pushRes = await execCommand("git", ["push", "-u", "origin", branchName], {
      cwd: repoRoot,
      env: childEnv,
      abortSignal,
    });
    if (pushRes.exitCode !== 0) {
      const recovery = [
        `Committed on branch '${branchName}', but git push failed: ${redactApiKey(pushRes.stderr.trim(), apiKey ?? "")}`,
        "Recovery steps:",
        `  Push manually:          git push -u origin ${branchName}`,
        `  Open PR in browser:     ${compareUrl}${returnHint}`,
      ].join("\n");
      throw new Error(recovery);
    }

    const prBody = buildInstallPrBody({
      repoSlug,
      workflowPath: safeTarget.relativePath,
      secretConfigured,
    });
    const prRes = await execCommand(
      "gh",
      [
        "pr",
        "create",
        "--repo",
        repoSlug,
        "--head",
        branchName,
        "--title",
        commitTitle,
        "--body",
        prBody,
      ],
      { cwd: repoRoot, env: childEnv, abortSignal },
    );
    if (prRes.exitCode !== 0) {
      const recovery = [
        `Pushed branch '${branchName}', but \`gh pr create\` failed: ${redactApiKey(prRes.stderr.trim(), apiKey ?? "")}`,
        "Recovery steps:",
        `  Open PR in browser:     ${compareUrl}${returnHint}`,
      ].join("\n");
      throw new Error(recovery);
    }

    const prUrl = prRes.stdout.trim();
    out(`Created PR: ${prUrl || `(branch ${branchName})`}\n`);
  } else {
    out("\nNext steps:\n");
    out(`  1. Commit and push ${safeTarget.relativePath} to your default branch.\n`);
    if (!secretConfigured) {
      out(
        `  2. Get an API key at https://app.aesoteric.ai/keys and add AESOTERIC_API_KEY:\n` +
          `     gh secret set AESOTERIC_API_KEY --repo ${repoSlug}\n` +
          `     (or in browser: https://github.com/${repoSlug}/settings/secrets/actions/new)\n`,
      );
      out("  3. Open a pull request or comment `@aesoteric` on a PR to trigger a review.\n");
    } else {
      out("  2. Open a pull request or comment `@aesoteric` on a PR to trigger a review.\n");
    }
    out("  Docs: https://docs.aesoteric.ai/code-review\n");
  }

  return EXIT_OK;
}
