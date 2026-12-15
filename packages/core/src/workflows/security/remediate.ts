import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  AssistantEntry,
  ToolTask,
  configure,
  defineExtension,
  defineTask,
  defineTool,
  hook,
  section,
  type ConversationId,
  type Extension,
  type TaskId,
} from "@earendil-works/pi-durable";
import { int, obj, oneOf, opt, str } from "@earendil-works/pi-schema";
import {
  DEFAULT_EFFORT,
  DEFAULT_MAX_TOKENS,
  DEFAULT_PER_TURN_TIMEOUT_MS,
  DEFAULT_STREAM_TIMEOUT_MS,
  DEFAULT_TEMPERATURE,
  DEFAULT_TOP_P,
  createAesotericModels,
  mapEffortToThinkingLevel,
  readConversationTurnMetrics,
  readConversationUsage,
  withEphemeralHarness,
} from "../../core/runtime/models.js";
import { DockerSandboxRunner } from "../../core/sandbox/docker.js";
import {
  DEFAULT_SANDBOX_COMMAND_TIMEOUT_MS,
  DEFAULT_SANDBOX_CONCURRENCY,
  DEFAULT_SANDBOX_MAX_TURNS,
  DEFAULT_SANDBOX_OUTPUT_MAX_BYTES,
  assertSafeSandboxRelPath,
  createEmptyUsageSummary,
  sanitizeSandboxOutput,
  type SandboxExecRecord,
  type SandboxHandle,
  type SandboxRunner,
  type SandboxValidationReport,
  type SandboxValidationResult,
} from "../../core/sandbox/types.js";
import { formatCapturedSandboxOutput } from "./validate.js";
import type { PipelineFinding as Finding, ReasoningEffort, TokenUsageSummary } from "../../core/schema/types.js";

export const DEFAULT_REMEDIATE_MAX_TURNS = DEFAULT_SANDBOX_MAX_TURNS; // 500 (unconstrained)
export const DEFAULT_REMEDIATE_SOFT_WRAP_UP_TURN = 10;
export const DEFAULT_REMEDIATE_CONCURRENCY = DEFAULT_SANDBOX_CONCURRENCY; // 2
export const DEFAULT_REMEDIATE_MIN_CONFIDENCE = 80;

export type RemediationStatus = "PATCH_VERIFIED" | "PATCH_UNVERIFIED" | "FAILED";

export interface RemediationTarget {
  findingIndex: number;
  finding: Finding;
  pocCommand?: string;
  pocScriptPath?: string;
  pocScriptContent?: string;
  sandboxValidation?: SandboxValidationResult;
}

export interface RemediationExecRecord extends SandboxExecRecord {
  /** Monotonic per-conversation tool sequence number (used by post-edit verification gate). */
  seq: number;
  /** SHA-256 of clean workspace diff (excluding ephemeral PoC files) immediately before execution. */
  diffHashBefore?: string;
  /** SHA-256 of clean workspace diff (excluding ephemeral PoC files) immediately after execution. */
  diffHashAfter?: string;
  /** True when this `sandbox_bash` command mutated non-ephemeral workspace files. */
  mutatedWorkspace?: boolean;
}

export interface RemediationRequest {
  repoPath: string;
  headSha?: string;
  /** Findings to remediate when `targets` and `validationReport` are not explicitly supplied. */
  findings?: Finding[];
  /** Pillar 3 sandbox validation report — prefers `EMPIRICALLY_PROVEN` findings with their PoC script & command. */
  validationReport?: SandboxValidationReport;
  /** Optional explicit remediation targets (overrides `findings` / `validationReport`). */
  targets?: RemediationTarget[];
  /** When true, remediates all supplied findings instead of only EMPIRICALLY_PROVEN or high-confidence important/security findings. */
  remediateAll?: boolean;
  /** Minimum finding confidence when remediating without sandbox validation (default 80). */
  minConfidence?: number;
  /** Max concurrent remediation sandboxes (default 2). */
  sandboxConcurrency?: number;
  /** Custom SandboxRunner (defaults to DockerSandboxRunner). */
  sandboxRunner?: SandboxRunner;
  sandboxImage?: string;
  sandboxMemory?: string;
  sandboxCpus?: number;
  commandTimeoutMs?: number;
  /** Hard turn cap (default 500 — unconstrained, guided by softWrapUpTurn). */
  maxTurns?: number;
  /** Turn count at which a soft wrap-up steer reminder is injected (default 10). */
  softWrapUpTurn?: number;
  /** Optional directory where verified/non-empty unified `.patch` files are written. */
  outDir?: string;
  apiKey?: string;
  baseUrl?: string;
  modelId?: string;
  effort?: ReasoningEffort;
  maxTokensPerTurn?: number;
  temperature?: number;
  topP?: number;
  streamTimeoutMs?: number;
  perTurnTimeoutMs?: number;
  strictZdr?: boolean;
  abortSignal?: AbortSignal;
  verbose?: boolean;
}

export interface RemediationResult {
  findingIndex: number;
  finding: Finding;
  status: RemediationStatus;
  summary: string;
  patchDiff: string;
  modifiedFiles: string[];
  /** Updated file contents for each modified file (for clean Draft Fix PR creation via GitHub Git Data API). */
  patchedFileContents?: Record<string, string>;
  regressionTestCommand?: string;
  pocRecheckCommand?: string;
  pocRecheckOutput?: string;
  testOutput?: string;
  verificationNotes?: string;
  executedCommands: SandboxExecRecord[];
  patchFilePath?: string;
  durationMs: number;
  turnsCount: number;
  usage: TokenUsageSummary;
  error?: string;
}

export interface RemediationReport {
  results: RemediationResult[];
  skippedIndices: number[];
  verifiedCount: number;
  unverifiedCount: number;
  failedCount: number;
  totalDurationMs: number;
  totalUsage: TokenUsageSummary;
}

export const SubmitRemediationParams = obj({
  status: oneOf(["PATCH_VERIFIED", "PATCH_UNVERIFIED", "FAILED"] as const, {
    description:
      "Final remediation status: PATCH_VERIFIED (minimal fix applied, PoC & regression tests re-run after final edit with exit code 0), PATCH_UNVERIFIED (patch written but cannot fully verify in air-gapped sandbox), or FAILED (unable to produce a safe minimal fix).",
  }),
  summary: str({
    description: "Concise technical summary of the root-cause patch applied and what verification proved",
  }),
  regression_test_command: opt(
    str({
      description: "Exact sandbox_bash command used to run existing / regression tests after the final edit",
    }),
  ),
  poc_recheck_command: opt(
    str({
      description: "Exact sandbox_bash command used to re-run the PoC verification after the final edit",
    }),
  ),
  verification_notes: str({
    description: "Concrete observed post-edit test/PoC verification evidence (exit codes and key output lines)",
  }),
});

export interface RemediationSubmissionInput {
  status: RemediationStatus;
  summary: string;
  regression_test_command?: string;
  poc_recheck_command?: string;
  verification_notes: string;
}

export interface RemediationGateResult {
  ok: boolean;
  error?: string;
}

const EPHEMERAL_POC_SEGMENT_RE = /^__aesoteric_poc__/i;

function normalizeRelPathForPocMatch(filePath: string): string {
  return filePath.trim().replace(/\\/g, "/").replace(/^\.\//, "").replace(/\/+$/, "");
}

/**
 * Computes a deterministic SHA-256 digest of a normalized unified workspace diff string.
 */
export function computeWorkspaceDiffHash(diffText: string): string {
  return crypto.createHash("sha256").update(diffText, "utf8").digest("hex");
}

/**
 * Returns true if a workspace-relative path refers to an ephemeral verification/PoC helper file
 * (any path segment matching `__aesoteric_poc__*`, OR any explicitly tracked Pillar 3 PoC path)
 * that must be excluded from final remediation patches.
 */
export function isEphemeralPocPath(
  filePath: string,
  extraPocPaths?: ReadonlySet<string> | readonly string[],
): boolean {
  const normalized = normalizeRelPathForPocMatch(filePath);
  if (!normalized) return false;
  const segments = normalized.split("/");
  if (segments.some((seg) => EPHEMERAL_POC_SEGMENT_RE.test(seg))) {
    return true;
  }
  if (extraPocPaths) {
    for (const rawExtra of extraPocPaths) {
      const extra = normalizeRelPathForPocMatch(rawExtra);
      if (!extra) continue;
      if (normalized === extra || normalized.startsWith(`${extra}/`)) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Filters a unified git diff so any file hunk touching an ephemeral `__aesoteric_poc__*` file
 * (or any tracked `extraPocPaths` entry) is removed, and extracts the clean sorted list of
 * modified repository-relative file paths.
 */
export function filterUnifiedDiffExcludingPocFiles(
  diffText: string,
  extraPocPaths?: ReadonlySet<string> | readonly string[],
): {
  cleanDiff: string;
  modifiedFiles: string[];
} {
  const trimmed = diffText.trim();
  if (!trimmed) {
    return { cleanDiff: "", modifiedFiles: [] };
  }

  const lines = diffText.split("\n");
  const blocks: Array<{ filePath: string; lines: string[] }> = [];
  let current: { filePath: string; lines: string[] } | undefined;

  for (const line of lines) {
    const headerMatch =
      line.match(/^diff --git "a\/(.+?)" "b\/(.+)"$/) ??
      line.match(/^diff --git a\/(.+?) b\/(.+)$/);
    if (headerMatch) {
      if (current) blocks.push(current);
      current = { filePath: headerMatch[2].trim(), lines: [line] };
      continue;
    }
    if (current) {
      current.lines.push(line);
    }
  }
  if (current) blocks.push(current);

  // Fallback for non-git unified diffs lacking `diff --git` headers
  if (blocks.length === 0) {
    return { cleanDiff: trimmed, modifiedFiles: [] };
  }

  const keptBlocks: string[] = [];
  const modifiedSet = new Set<string>();
  for (const block of blocks) {
    if (isEphemeralPocPath(block.filePath, extraPocPaths)) {
      continue;
    }
    keptBlocks.push(block.lines.join("\n").replace(/\n+$/, ""));
    modifiedSet.add(block.filePath);
  }

  const cleanDiff = keptBlocks.length > 0 ? `${keptBlocks.join("\n")}\n` : "";
  return {
    cleanDiff,
    modifiedFiles: [...modifiedSet].sort(),
  };
}

const TRIVIAL_NOOP_COMMANDS = new Set([
  ":",
  "true",
  "exit",
  "return",
  "echo",
  "printf",
  "ls",
  "ll",
  "dir",
  "pwd",
  "id",
  "whoami",
  "uname",
  "hostname",
  "date",
  "env",
  "printenv",
  "cat",
  "head",
  "tail",
  "less",
  "more",
  "wc",
  "stat",
  "file",
  "tree",
  "sleep",
  "cd",
  "export",
  "unset",
  "set",
  "alias",
  "type",
  "which",
  "basename",
  "dirname",
  "realpath",
  "readlink",
  "seq",
  "yes",
  "tee",
  "grep",
  "egrep",
  "fgrep",
  "rg",
  "sed",
  "awk",
  "cut",
  "sort",
  "uniq",
  "tr",
  "diff",
  "cmp",
  "md5sum",
  "sha256sum",
  "cksum",
  "touch",
  "mkdir",
  "rm",
  "cp",
  "mv",
  "chmod",
  "chown",
  "ln",
  "test",
  "[",
  "[[",
]);

function splitShellClauses(command: string): string[] {
  const clauses: string[] = [];
  let cur = "";
  let inSingle = false;
  let inDouble = false;
  let escaped = false;

  for (let i = 0; i < command.length; i++) {
    const ch = command[i];
    if (escaped) {
      cur += ch;
      escaped = false;
      continue;
    }
    if (ch === "\\" && !inSingle) {
      cur += ch;
      escaped = true;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      cur += ch;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      cur += ch;
      continue;
    }
    if (!inSingle && !inDouble) {
      if (ch === "#" && (cur.length === 0 || /\s$/.test(cur))) {
        // Skip shell comment until newline
        while (i < command.length && command[i] !== "\n") i++;
        if (cur.trim()) clauses.push(cur.trim());
        cur = "";
        continue;
      }
      if (ch === ";" || ch === "\n") {
        if (cur.trim()) clauses.push(cur.trim());
        cur = "";
        continue;
      }
      if ((ch === "&" && command[i + 1] === "&") || (ch === "|" && command[i + 1] === "|")) {
        if (cur.trim()) clauses.push(cur.trim());
        cur = "";
        i++;
        continue;
      }
      if (ch === "|") {
        if (cur.trim()) clauses.push(cur.trim());
        cur = "";
        continue;
      }
    }
    cur += ch;
  }
  if (cur.trim()) clauses.push(cur.trim());
  return clauses;
}

function tokenizeSimpleShellWords(clause: string): string[] {
  const words: string[] = [];
  let cur = "";
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  let hasToken = false;

  for (let i = 0; i < clause.length; i++) {
    const ch = clause[i];
    if (escaped) {
      cur += ch;
      escaped = false;
      hasToken = true;
      continue;
    }
    if (ch === "\\" && !inSingle) {
      escaped = true;
      hasToken = true;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      hasToken = true;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      hasToken = true;
      continue;
    }
    if (!inSingle && !inDouble && /\s/.test(ch)) {
      if (hasToken) {
        words.push(cur);
        cur = "";
        hasToken = false;
      }
      continue;
    }
    cur += ch;
    hasToken = true;
  }
  if (hasToken) words.push(cur);
  return words;
}

function isTrivialSingleClause(clause: string, depth: number): boolean {
  if (depth > 4) return true;
  const trimmed = clause.trim();
  if (!trimmed) return true;

  // Unwrap parenthesized subshell `( ... )`
  if (trimmed.startsWith("(") && trimmed.endsWith(")")) {
    return isTrivialNoOpCommand(trimmed.slice(1, -1), depth + 1);
  }

  const words = tokenizeSimpleShellWords(trimmed);
  let idx = 0;
  while (idx < words.length) {
    const w = words[idx];
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(w)) {
      idx++;
      continue;
    }
    if (w === "!" || w === "time" || w === "command" || w === "builtin" || w === "exec" || w === "env") {
      idx++;
      continue;
    }
    break;
  }

  if (idx >= words.length) {
    // Only variable assignments / wrapper keywords
    return true;
  }

  const rawExe = words[idx];
  const exe = path.posix.basename(rawExe).toLowerCase();
  const rest = words.slice(idx + 1);

  if (TRIVIAL_NOOP_COMMANDS.has(exe)) {
    return true;
  }

  // Unwrap `sh -c "..."` / `bash -c "..."` / `dash -c "..."` / `zsh -c "..."`
  if (exe === "sh" || exe === "bash" || exe === "dash" || exe === "zsh") {
    const cIdx = rest.findIndex((a) => a === "-c" || /^-[a-zA-Z]*c$/.test(a));
    if (cIdx !== -1 && rest[cIdx + 1] !== undefined) {
      return isTrivialNoOpCommand(rest[cIdx + 1], depth + 1);
    }
  }

  // Read-only git inspection commands do not verify behavior
  if (exe === "git") {
    const sub = rest.find((a) => !a.startsWith("-"))?.toLowerCase();
    if (!sub || ["status", "diff", "log", "show", "branch", "rev-parse", "ls-files"].includes(sub)) {
      return true;
    }
  }

  // `find` without `-exec` / `-execdir` is just a file listing
  if (exe === "find") {
    if (!rest.some((a) => a === "-exec" || a === "-execdir" || a === "-ok")) {
      return true;
    }
  }

  return false;
}

/**
 * Returns true if a shell command consists solely of trivial no-op / inspection utilities
 * (`true`, `:`, `echo`, `printf`, `ls`, `pwd`, `cat`, `git status`, `sh -c "true"`, etc.)
 * that cannot genuinely verify a code patch.
 */
export function isTrivialNoOpCommand(command: string, depth = 0): boolean {
  const clauses = splitShellClauses(command.trim());
  if (clauses.length === 0) return true;
  return clauses.every((clause) => isTrivialSingleClause(clause, depth));
}

const TEST_FILE_PATH_RE = /(?:^|\/)(?:tests?|__tests__|spec|specs)\//i;
const TEST_FILE_BASENAME_RE = /(?:^test_|\.(?:test|spec)\.[^.]+$|_test\.[^.]+$)/i;
const TEST_SKIP_DIRECTIVE_RE =
  /(?:@pytest\.mark\.skip|pytest\.skip\s*\(|@unittest\.skip|unittest\.skip\s*\(|@pytest\.mark\.xfail|\b(?:it|test|describe|suite)\.skip\s*\(|\bx(?:it|test|describe)\s*\(|\bt\.Skip\s*\(|#\[ignore\]|\bskip\s*:\s*true\b)/;

function isTestFilePath(filePath: string): boolean {
  const norm = normalizeRelPathForPocMatch(filePath);
  const base = path.posix.basename(norm);
  return TEST_FILE_PATH_RE.test(norm) || TEST_FILE_BASENAME_RE.test(base);
}

function isSubstantiveCodeLine(content: string): boolean {
  const trimmed = content.trim();
  if (!trimmed) return false;
  if (
    trimmed.startsWith("#") ||
    trimmed.startsWith("//") ||
    trimmed.startsWith("/*") ||
    trimmed.startsWith("*") ||
    trimmed === "pass"
  ) {
    return false;
  }
  return true;
}

/**
 * Inspects a clean unified diff for test deletion, test emptying, or test-skipping directives
 * added to existing test files. Returns a list of human-readable violation strings (empty if clean).
 */
export function detectTestWeakeningInDiff(cleanDiff: string): string[] {
  if (!cleanDiff.trim()) return [];
  const violations: string[] = [];
  const lines = cleanDiff.split("\n");
  const blocks: Array<{ filePath: string; lines: string[] }> = [];
  let current: { filePath: string; lines: string[] } | undefined;

  for (const line of lines) {
    const headerMatch =
      line.match(/^diff --git "a\/(.+?)" "b\/(.+)"$/) ??
      line.match(/^diff --git a\/(.+?) b\/(.+)$/);
    if (headerMatch) {
      if (current) blocks.push(current);
      current = { filePath: headerMatch[2].trim(), lines: [line] };
      continue;
    }
    if (current) current.lines.push(line);
  }
  if (current) blocks.push(current);

  for (const block of blocks) {
    if (!isTestFilePath(block.filePath)) continue;

    const isDeleted = block.lines.some(
      (l) => l.startsWith("deleted file mode ") || l.trim() === "+++ /dev/null",
    );
    if (isDeleted) {
      violations.push(`Deleted existing test file '${block.filePath}'`);
      continue;
    }

    let removedCodeLines = 0;
    let addedCodeLines = 0;
    let addedSkipDirective = false;

    for (const line of block.lines) {
      if (line.startsWith("+++") || line.startsWith("---")) continue;
      if (line.startsWith("+")) {
        const body = line.slice(1);
        if (TEST_SKIP_DIRECTIVE_RE.test(body)) {
          addedSkipDirective = true;
        }
        if (isSubstantiveCodeLine(body)) {
          addedCodeLines++;
        }
      } else if (line.startsWith("-")) {
        const body = line.slice(1);
        if (isSubstantiveCodeLine(body)) {
          removedCodeLines++;
        }
      }
    }

    if (addedSkipDirective) {
      violations.push(`Added test skip/disable directive in '${block.filePath}'`);
    }
    if (removedCodeLines > 0 && addedCodeLines === 0) {
      violations.push(`Removed/emptied existing test code in '${block.filePath}' without replacement`);
    }
  }

  return violations;
}

function isFileNotFoundError(err: unknown): boolean {
  if (!err || typeof err !== "object") return false;
  if ((err as NodeJS.ErrnoException).code === "ENOENT") return true;
  const msg = err instanceof Error ? err.message : String(err);
  return /\bENOENT\b|does not exist|No such file/i.test(msg);
}

/**
 * Programmatic Verification Gate for `submit_remediation`:
 * - Requires non-empty `summary` and `verification_notes`.
 * - Rejects `status === "PATCH_VERIFIED"` unless:
 *   1. Clean `gitDiff` (excluding ephemeral PoC files) is non-empty, AND
 *   2. Existing test files were NOT deleted, emptied, or disabled/skipped in the diff, AND
 *   3. At least one non-trivial `sandbox_bash` verification command ran AFTER the last edit
 *      (`cmd.seq > lastWriteSeq`, `!cmd.mutatedWorkspace`), exited `0` without timing out, AND
 *      its `diffHashAfter` matches the final workspace diff hash, AND
 *   4. Any declared `regression_test_command` and `poc_recheck_command` (mandatory when a PoC
 *      context was supplied) match verified passing entries in `execHistory` on the final state.
 */
export function validateRemediationSubmission(
  submission: RemediationSubmissionInput,
  state: {
    cleanDiff: string;
    execHistory: readonly RemediationExecRecord[];
    lastWriteSeq: number;
    finalDiffHash?: string;
    hasPocContext?: boolean;
  },
): RemediationGateResult {
  if (!submission.summary || submission.summary.trim().length === 0) {
    return {
      ok: false,
      error: "Remediation rejected: `summary` must be a non-empty explanation of the patch.",
    };
  }
  if (!submission.verification_notes || submission.verification_notes.trim().length === 0) {
    return {
      ok: false,
      error: "Remediation rejected: `verification_notes` must be non-empty.",
    };
  }

  if (submission.status === "PATCH_VERIFIED") {
    if (state.cleanDiff.trim().length === 0) {
      return {
        ok: false,
        error:
          "Remediation proof gate rejected status='PATCH_VERIFIED': clean `git diff` (excluding temporary `__aesoteric_poc__*` files) is empty. " +
          "You MUST apply a minimal code fix via `sandbox_write_file` before claiming PATCH_VERIFIED, or submit `FAILED` if no safe patch is possible.",
      };
    }

    if (state.lastWriteSeq <= 0) {
      return {
        ok: false,
        error:
          "Remediation proof gate rejected status='PATCH_VERIFIED': no file edit via `sandbox_write_file` was recorded in this session.",
      };
    }

    const testWeakening = detectTestWeakeningInDiff(state.cleanDiff);
    if (testWeakening.length > 0) {
      return {
        ok: false,
        error:
          `Remediation proof gate rejected status='PATCH_VERIFIED': existing tests were deleted, emptied, or disabled (${testWeakening.join("; ")}). ` +
          "Fix the root cause without deleting or skipping existing tests.",
      };
    }

    const postEditPassingRuns = state.execHistory.filter(
      (cmd) =>
        cmd.seq > state.lastWriteSeq &&
        cmd.exitCode === 0 &&
        !cmd.timedOut &&
        !cmd.mutatedWorkspace,
    );
    if (postEditPassingRuns.length === 0) {
      return {
        ok: false,
        error:
          "Remediation proof gate rejected status='PATCH_VERIFIED': no passing (`exit_code=0`) `sandbox_bash` verification command " +
          "was executed AFTER your last `sandbox_write_file` call (or workspace-mutating shell edit). You MUST re-run your PoC check and regression test(s) via `sandbox_bash` " +
          "after the final file edit and observe exit code 0 before submitting PATCH_VERIFIED.",
      };
    }

    const expectedDiffHash = state.finalDiffHash ?? computeWorkspaceDiffHash(state.cleanDiff);
    const enforceDiffHash =
      state.finalDiffHash !== undefined ||
      state.execHistory.some((cmd) => cmd.diffHashAfter !== undefined);
    const hashMatchedRuns = enforceDiffHash
      ? postEditPassingRuns.filter((cmd) => cmd.diffHashAfter === expectedDiffHash)
      : postEditPassingRuns;

    if (hashMatchedRuns.length === 0) {
      return {
        ok: false,
        error:
          "Remediation proof gate rejected status='PATCH_VERIFIED': workspace diff changed after the last passing verification run. " +
          "Re-run your PoC check and regression tests via `sandbox_bash` on the final unmodified workspace state before submitting.",
      };
    }

    const verifiedRuns = hashMatchedRuns.filter((cmd) => !isTrivialNoOpCommand(cmd.command));
    if (verifiedRuns.length === 0) {
      return {
        ok: false,
        error:
          "Remediation proof gate rejected status='PATCH_VERIFIED': trivial shell no-op commands (e.g. `true`, `:`, `echo`, `ls`, `cat`, `pwd`) " +
          "cannot satisfy the verification gate. Execute a real test suite or executable PoC verification command via `sandbox_bash`.",
      };
    }

    const matchesVerifiedRun = (declaredCmd: string): boolean => {
      const needle = declaredCmd.trim();
      return verifiedRuns.some((cmd) => cmd.command.trim() === needle);
    };

    const declaredTestCmd = submission.regression_test_command?.trim();
    if (declaredTestCmd) {
      if (isTrivialNoOpCommand(declaredTestCmd)) {
        return {
          ok: false,
          error:
            `Remediation proof gate rejected status='PATCH_VERIFIED': \`regression_test_command\` (${JSON.stringify(declaredTestCmd)}) ` +
            "is a trivial shell no-op and cannot verify the patch.",
        };
      }
      if (!matchesVerifiedRun(declaredTestCmd)) {
        return {
          ok: false,
          error:
            `Remediation proof gate rejected status='PATCH_VERIFIED': declared \`regression_test_command\` (${JSON.stringify(declaredTestCmd)}) ` +
            "does not match any passing (`exit_code=0`) `sandbox_bash` verification run executed on the final workspace state.",
        };
      }
    }

    const declaredPocCmd = submission.poc_recheck_command?.trim();
    if (state.hasPocContext && !declaredPocCmd) {
      return {
        ok: false,
        error:
          "Remediation proof gate rejected status='PATCH_VERIFIED': a Pillar 3 PoC context is present, so you MUST execute a post-edit PoC re-check " +
          "via `sandbox_bash` and supply its exact command in `poc_recheck_command`.",
      };
    }
    if (declaredPocCmd) {
      if (isTrivialNoOpCommand(declaredPocCmd)) {
        return {
          ok: false,
          error:
            `Remediation proof gate rejected status='PATCH_VERIFIED': \`poc_recheck_command\` (${JSON.stringify(declaredPocCmd)}) ` +
            "is a trivial shell no-op and cannot verify the PoC is closed.",
        };
      }
      if (!matchesVerifiedRun(declaredPocCmd)) {
        return {
          ok: false,
          error:
            `Remediation proof gate rejected status='PATCH_VERIFIED': declared \`poc_recheck_command\` (${JSON.stringify(declaredPocCmd)}) ` +
            "does not match any passing (`exit_code=0`) `sandbox_bash` verification run executed on the final workspace state.",
        };
      }
    }
  }

  return { ok: true };
}

/**
 * Selects findings to remediate:
 * 1. Explicit `request.targets` if provided.
 * 2. If `validationReport` is provided: targets `EMPIRICALLY_PROVEN` findings (carrying their PoC script/command);
 *    when `remediateAll` is true, also includes `STATIC_ONLY_UNVERIFIED` findings (still skips `DISPROVEN_IN_SANDBOX`).
 * 3. Otherwise, selects high-confidence `important` or `security` findings from `request.findings` (or all if `remediateAll`).
 */
export function selectRemediationTargets(request: {
  findings?: readonly Finding[];
  validationReport?: SandboxValidationReport;
  targets?: readonly RemediationTarget[];
  remediateAll?: boolean;
  minConfidence?: number;
}): {
  targets: RemediationTarget[];
  skippedIndices: number[];
} {
  if (request.targets && request.targets.length > 0) {
    return {
      targets: [...request.targets].sort((a, b) => a.findingIndex - b.findingIndex),
      skippedIndices: [],
    };
  }

  const minConfidence = request.minConfidence ?? DEFAULT_REMEDIATE_MIN_CONFIDENCE;
  const remediateAll = request.remediateAll ?? false;
  const targets: RemediationTarget[] = [];
  const skippedIndices: number[] = [];

  if (request.validationReport) {
    const byIndex = new Map<number, SandboxValidationResult>();
    for (const r of request.validationReport.results) {
      byIndex.set(r.findingIndex, r);
    }

    if (request.findings && request.findings.length > 0) {
      request.findings.forEach((finding, findingIndex) => {
        const val = byIndex.get(findingIndex);
        if (val?.verdict === "DISPROVEN_IN_SANDBOX") {
          skippedIndices.push(findingIndex);
          return;
        }
        if (val?.verdict === "EMPIRICALLY_PROVEN") {
          targets.push({
            findingIndex,
            finding,
            pocCommand: val.pocCommand,
            pocScriptPath: val.pocScriptPath,
            pocScriptContent: val.pocScriptContent,
            sandboxValidation: val,
          });
          return;
        }
        const highSignal =
          (finding.severity === "important" || finding.category.trim().toLowerCase() === "security") &&
          (finding.confidence === undefined || finding.confidence >= minConfidence);
        if (remediateAll || (val === undefined && highSignal)) {
          targets.push({
            findingIndex,
            finding,
            ...(val?.pocCommand ? { pocCommand: val.pocCommand } : {}),
            ...(val?.pocScriptPath ? { pocScriptPath: val.pocScriptPath } : {}),
            ...(val?.pocScriptContent !== undefined ? { pocScriptContent: val.pocScriptContent } : {}),
            ...(val ? { sandboxValidation: val } : {}),
          });
        } else {
          skippedIndices.push(findingIndex);
        }
      });
    } else {
      for (const val of request.validationReport.results) {
        if (!val.finding) continue;
        if (val.verdict === "EMPIRICALLY_PROVEN" || (remediateAll && val.verdict !== "DISPROVEN_IN_SANDBOX")) {
          targets.push({
            findingIndex: val.findingIndex,
            finding: val.finding,
            pocCommand: val.pocCommand,
            pocScriptPath: val.pocScriptPath,
            pocScriptContent: val.pocScriptContent,
            sandboxValidation: val,
          });
        } else {
          skippedIndices.push(val.findingIndex);
        }
      }
      for (const idx of request.validationReport.skippedIndices) {
        if (!skippedIndices.includes(idx)) skippedIndices.push(idx);
      }
    }

    targets.sort((a, b) => a.findingIndex - b.findingIndex);
    skippedIndices.sort((a, b) => a - b);
    return { targets, skippedIndices };
  }

  const findings = request.findings ?? [];
  findings.forEach((finding, findingIndex) => {
    const isHighSignal =
      remediateAll ||
      ((finding.severity === "important" || finding.category.trim().toLowerCase() === "security") &&
        (finding.confidence === undefined || finding.confidence >= minConfidence));
    if (isHighSignal) {
      targets.push({ findingIndex, finding });
    } else {
      skippedIndices.push(findingIndex);
    }
  });

  return { targets, skippedIndices };
}

export const REMEDIATION_SYSTEM_PROMPT = [
  `You are a Defense Factory Automated Remediation Agent operating inside an isolated, air-gapped execution sandbox (\`--network=none\`, immutable root filesystem, disposable \`/workspace\` copy).`,
  ``,
  `### Mission`,
  `Produce the **smallest, cleanest, root-cause code patch** inside \`/workspace\` that closes the reported defect/vulnerability, then empirically verify BOTH:`,
  `1. The vulnerability / defect is CLOSED (PoC check confirms the fix blocks the bad behavior), AND`,
  `2. Existing unit/regression tests PASS with zero regressions.`,
  ``,
  `### Strict Rules`,
  `1. **Isolated Sandbox Only:** You only have sandbox tools (\`sandbox_read_file\`, \`sandbox_write_file\`, \`sandbox_bash\`, \`sandbox_git_diff\`, \`submit_remediation\`).`,
  `2. **Minimal Root-Cause Patch:** Modify ONLY the files strictly necessary to fix the root cause (plus focused regression tests if appropriate). Do NOT reformat unrelated code, do NOT refactor unrelated modules, and do NOT leave temporary \`__aesoteric_poc__*\` scripts in the patch (the harness automatically strips \`__aesoteric_poc__*\` files before extracting the final diff).`,
  `3. **Programmatic Verification Gate (Zero Guessing):** \`submit_remediation\` programmatically REJECTS \`status="PATCH_VERIFIED"\` unless:`,
  `   - \`sandbox_git_diff\` (excluding \`__aesoteric_poc__*\` files) is **non-empty**, AND`,
  `   - At least one \`sandbox_bash\` command ran **AFTER** your final \`sandbox_write_file\` edit and exited with code \`0\`.`,
  `4. **Before & After Discipline:**`,
  `   - First read the affected file(s) and any existing tests.`,
  `   - If a PoC script was pre-written in \`/workspace\`, run it first (optional baseline) or inspect how it tests the defect.`,
  `   - Apply your minimal fix via \`sandbox_write_file\`.`,
  `   - Re-run BOTH a PoC re-check verifying the defect is closed (exiting 0 on success) AND the repo's existing test suite via \`sandbox_bash\`.`,
  `   - Inspect \`sandbox_git_diff\` to confirm the patch is clean and minimal.`,
  `   - Call \`submit_remediation\` ONCE with \`PATCH_VERIFIED\` (or \`PATCH_UNVERIFIED\` / \`FAILED\` if full verification or patching is infeasible in this air-gapped sandbox).`,
].join("\n");

export function buildRemediationPrompt(target: RemediationTarget): string {
  const { finding, findingIndex } = target;
  const lines: string[] = [
    `## Finding #${findingIndex + 1} to Remediate & Verify in Sandbox`,
    ``,
    `- **File:** \`${finding.path}\` (lines ${finding.start_line}-${finding.end_line})`,
    `- **Severity:** \`${finding.severity}\``,
    `- **Category:** \`${finding.category}\``,
    `- **Title:** ${finding.title}`,
    ``,
    `### Root Cause Explanation`,
    finding.explanation,
    ``,
    `### Evidence`,
    finding.evidence,
  ];

  if (finding.suggested_fix) {
    lines.push(``, `### Suggested Fix Guidance`, finding.suggested_fix);
  }

  if (finding.attack_path) {
    lines.push(
      ``,
      `### Attack / Trigger Path`,
      `- **Entry point:** ${finding.attack_path.entry_point}`,
      `- **Input:** ${finding.attack_path.attacker_input}`,
      `- **Bypassed guard:** ${finding.attack_path.bypassed_guard}`,
      `- **Impact:** ${finding.attack_path.impact}`,
      `- **Repro sketch:** ${finding.attack_path.repro_sketch}`,
    );
  }

  if (target.pocScriptPath || target.pocCommand || target.sandboxValidation?.sanitizedOutput) {
    lines.push(``, `### Pillar 3 Empirical PoC Context`);
    if (target.pocScriptPath) {
      lines.push(
        `- **Pre-written PoC script in \`/workspace\`:** \`${target.pocScriptPath}\` (automatically cleaned up before final patch diff extraction)`,
      );
    }
    if (target.pocCommand) {
      lines.push(`- **Original reproducing command:** \`${target.pocCommand}\``);
    }
    if (target.sandboxValidation?.sanitizedOutput) {
      lines.push(
        `- **Observed pre-fix sandbox output:**`,
        "```text",
        target.sandboxValidation.sanitizedOutput.slice(0, 4000),
        "```",
      );
    }
  }

  lines.push(
    ``,
    `### Remediation Steps`,
    `1. Read \`${finding.path}\` and discover existing tests in \`/workspace\`.`,
    `2. Apply the minimal root-cause fix via \`sandbox_write_file\`.`,
    `3. AFTER your final \`sandbox_write_file\` edit, execute \`sandbox_bash\` to confirm:`,
    `   - The bug/exploit path is now blocked/rejected cleanly (exit code 0), AND`,
    `   - Existing tests pass with zero regressions (exit code 0).`,
    `4. Check \`sandbox_git_diff\` to confirm the patch is minimal and clean.`,
    `5. Call \`submit_remediation\` ONCE.`,
  );

  return lines.join("\n");
}

interface RecordedRemediationSubmission {
  status: RemediationStatus;
  summary: string;
  regressionTestCommand?: string;
  pocRecheckCommand?: string;
  verificationNotes: string;
}

interface ConversationRemediationState {
  handle: SandboxHandle;
  execHistory: RemediationExecRecord[];
  ephemeralPocFiles: Set<string>;
  hasPocContext: boolean;
  seqCounter: number;
  lastWriteSeq: number;
  toolRounds: number;
  wrapUpNotified: boolean;
  submission?: RecordedRemediationSubmission;
}

export interface RemediationExtensionBundle {
  extension: Extension;
  registerConversation: (
    conversationId: ConversationId,
    handle: SandboxHandle,
    initialPocPaths?: string[],
    opts?: { hasPocContext?: boolean },
  ) => void;
  getSubmission: (conversationId: ConversationId) => RecordedRemediationSubmission | undefined;
  getExecHistory: (conversationId: ConversationId) => RemediationExecRecord[];
  getEphemeralPocFiles: (conversationId: ConversationId) => string[];
}

export function createRemediationExtension(options?: {
  commandTimeoutMs?: number;
  softWrapUpTurn?: number;
  systemPrompt?: string;
}): RemediationExtensionBundle {
  const defaultCommandTimeoutMs = options?.commandTimeoutMs ?? DEFAULT_SANDBOX_COMMAND_TIMEOUT_MS;
  const softWrapUpTurn = Math.max(2, options?.softWrapUpTurn ?? DEFAULT_REMEDIATE_SOFT_WRAP_UP_TURN);
  const systemPrompt = options?.systemPrompt ?? REMEDIATION_SYSTEM_PROMPT;

  const states = new Map<ConversationId, ConversationRemediationState>();

  const registerConversation = (
    conversationId: ConversationId,
    handle: SandboxHandle,
    initialPocPaths: string[] = [],
    opts?: { hasPocContext?: boolean },
  ) => {
    const pocSet = new Set<string>();
    for (const p of initialPocPaths) {
      if (p && p.trim()) pocSet.add(normalizeRelPathForPocMatch(p));
    }
    states.set(conversationId, {
      handle,
      execHistory: [],
      ephemeralPocFiles: pocSet,
      hasPocContext: opts?.hasPocContext ?? pocSet.size > 0,
      seqCounter: 0,
      lastWriteSeq: 0,
      toolRounds: 0,
      wrapUpNotified: false,
    });
  };

  const getState = (conversationId: ConversationId): ConversationRemediationState => {
    const state = states.get(conversationId);
    if (!state) {
      throw new Error(`No remediation sandbox registered for conversation ${conversationId}`);
    }
    return state;
  };

  const captureCleanDiffSnapshot = async (
    state: ConversationRemediationState,
  ): Promise<{ cleanDiff: string; modifiedFiles: string[]; diffHash: string }> => {
    const rawDiff = await state.handle.gitDiff();
    const { cleanDiff, modifiedFiles } = filterUnifiedDiffExcludingPocFiles(
      rawDiff,
      state.ephemeralPocFiles,
    );
    return {
      cleanDiff,
      modifiedFiles,
      diffHash: computeWorkspaceDiffHash(cleanDiff),
    };
  };

  const sandboxBashTool = defineTool({
    name: "sandbox_bash",
    description:
      "Execute a shell command inside the air-gapped --network=none sandbox container (/workspace) to run tests or PoC re-checks.",
    parameters: obj({
      command: str({ description: "Shell command to execute inside the isolated sandbox" }),
      cwd: opt(str({ description: "Optional workspace-relative working directory (default '.')" })),
      timeout_ms: opt(
        int({
          minimum: 1_000,
          maximum: 180_000,
          description: `Optional timeout in milliseconds (default ${defaultCommandTimeoutMs})`,
        }),
      ),
    }),
    replay: "safe",
    execute: async (args, api) => {
      const state = getState(api.conversationId);
      const timeoutMs = args.timeout_ms ?? defaultCommandTimeoutMs;
      const before = await captureCleanDiffSnapshot(state);
      const seq = ++state.seqCounter;
      const res = await state.handle.exec(args.command, {
        cwd: args.cwd,
        timeoutMs,
      });
      const after = await captureCleanDiffSnapshot(state);
      const mutatedWorkspace = before.diffHash !== after.diffHash;
      if (mutatedWorkspace) {
        state.lastWriteSeq = seq;
      }

      const record: RemediationExecRecord = {
        seq,
        command: args.command,
        ...(args.cwd ? { cwd: args.cwd } : {}),
        exitCode: res.exitCode,
        stdout: res.stdout,
        stderr: res.stderr,
        timedOut: res.timedOut,
        durationMs: res.durationMs,
        diffHashBefore: before.diffHash,
        diffHashAfter: after.diffHash,
        mutatedWorkspace,
      };
      state.execHistory.push(record);

      const parts = [
        `exit_code: ${res.exitCode}`,
        `timed_out: ${res.timedOut}`,
        `duration_ms: ${res.durationMs}`,
        ...(res.truncated ? ["truncated: true"] : []),
      ];
      if (res.stdout.length > 0) {
        parts.push("", "--- stdout ---", res.stdout);
      }
      if (res.stderr.length > 0) {
        parts.push("", "--- stderr ---", res.stderr);
      }
      if (res.stdout.length === 0 && res.stderr.length === 0) {
        parts.push("", "(no stdout/stderr output)");
      }
      return { output: [{ type: "text", text: parts.join("\n") }] };
    },
  });

  const sandboxReadFileTool = defineTool({
    name: "sandbox_read_file",
    description:
      "Read a text file inside the disposable sandbox /workspace with 1-based line numbers (strictly confined to /workspace).",
    parameters: obj({
      path: str({ description: "Workspace-relative file path" }),
      start_line: opt(int({ minimum: 1, description: "1-based start line (default 1)" })),
      end_line: opt(int({ minimum: 1, description: "1-based end line (inclusive, max 500 lines per call)" })),
    }),
    replay: "safe",
    execute: async (args, api) => {
      const state = getState(api.conversationId);
      try {
        const content = await state.handle.readFile(args.path);
        const allLines = content.split("\n");
        const start = Math.max(1, args.start_line ?? 1);
        const requestedEnd = args.end_line ?? start + 499;
        const end = Math.min(allLines.length, Math.max(start, Math.min(requestedEnd, start + 499)));
        const numbered: string[] = [];
        for (let lineNo = start; lineNo <= end; lineNo++) {
          numbered.push(`${lineNo}: ${allLines[lineNo - 1]}`);
        }
        const header = `File: ${args.path} (lines ${start}-${end} of ${allLines.length})\n`;
        const { text } = sanitizeSandboxOutput(header + numbered.join("\n"), DEFAULT_SANDBOX_OUTPUT_MAX_BYTES);
        return { output: [{ type: "text", text }] };
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return { output: [{ type: "text", text: `sandbox_read_file error: ${msg}` }], isError: true };
      }
    },
  });

  const sandboxWriteFileTool = defineTool({
    name: "sandbox_write_file",
    description:
      "Write or overwrite a file inside the disposable sandbox /workspace to apply a minimal code fix or ephemeral verification script.",
    parameters: obj({
      path: str({ description: "Workspace-relative file path to write" }),
      content: str({ description: "Full UTF-8 file contents to write" }),
    }),
    replay: "safe",
    execute: async (args, api) => {
      const state = getState(api.conversationId);
      try {
        const safeRel = assertSafeSandboxRelPath(args.path);
        await state.handle.writeFile(safeRel, args.content);
        const seq = ++state.seqCounter;
        state.lastWriteSeq = seq;
        if (isEphemeralPocPath(safeRel)) {
          state.ephemeralPocFiles.add(safeRel);
        }
        return {
          output: [
            {
              type: "text",
              text: `Wrote ${Buffer.byteLength(args.content, "utf8")} bytes to /workspace/${safeRel}`,
            },
          ],
        };
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return { output: [{ type: "text", text: `sandbox_write_file error: ${msg}` }], isError: true };
      }
    },
  });

  const sandboxGitDiffTool = defineTool({
    name: "sandbox_git_diff",
    description:
      "Return the current unified git diff of changes inside /workspace (excluding temporary __aesoteric_poc__* scripts).",
    parameters: obj({}),
    replay: "safe",
    execute: async (_args, api) => {
      const state = getState(api.conversationId);
      try {
        const { cleanDiff, modifiedFiles } = await captureCleanDiffSnapshot(state);
        if (!cleanDiff) {
          return { output: [{ type: "text", text: "(no non-ephemeral patch changes in /workspace yet)" }] };
        }
        const header = `Modified files (${modifiedFiles.length}): ${modifiedFiles.join(", ")}\n\n`;
        const { text } = sanitizeSandboxOutput(header + cleanDiff, DEFAULT_SANDBOX_OUTPUT_MAX_BYTES);
        return { output: [{ type: "text", text }] };
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return { output: [{ type: "text", text: `sandbox_git_diff error: ${msg}` }], isError: true };
      }
    },
  });

  const submitRemediationTool = defineTool({
    name: "submit_remediation",
    description:
      "Submit your final remediation status and verification evidence. Programmatically enforces non-empty diff and a passing post-edit sandbox_bash run for PATCH_VERIFIED.",
    parameters: SubmitRemediationParams,
    replay: "safe",
    execute: async (args, api) => {
      const state = getState(api.conversationId);
      const { cleanDiff, modifiedFiles, diffHash } = await captureCleanDiffSnapshot(state);

      const gate = validateRemediationSubmission(args, {
        cleanDiff,
        execHistory: state.execHistory,
        lastWriteSeq: state.lastWriteSeq,
        finalDiffHash: diffHash,
        hasPocContext: state.hasPocContext,
      });
      if (!gate.ok) {
        return {
          output: [{ type: "text", text: gate.error ?? "Remediation submission rejected." }],
          isError: true,
        };
      }

      state.submission = {
        status: args.status,
        summary: args.summary.trim(),
        ...(args.regression_test_command?.trim()
          ? { regressionTestCommand: args.regression_test_command.trim() }
          : {}),
        ...(args.poc_recheck_command?.trim() ? { pocRecheckCommand: args.poc_recheck_command.trim() } : {}),
        verificationNotes: args.verification_notes.trim(),
      };

      return {
        output: [
          {
            type: "text",
            text: `Recorded remediation status=${args.status} modifiedFiles=${modifiedFiles.length} commands_run=${state.execHistory.length}.`,
          },
        ],
        control: { terminate: true },
      };
    },
  });

  const extension = defineExtension({
    name: "aesoteric-remediation-agent",
    sections: [section("aesoteric-remediation-system", () => systemPrompt, { tag: false })],
    tools: [
      sandboxBashTool,
      sandboxReadFileTool,
      sandboxWriteFileTool,
      sandboxGitDiffTool,
      submitRemediationTool,
    ],
    hooks: [
      hook(ToolTask, {
        afterTool: (call, result, api) => {
          const state = states.get(api.conversationId);
          if (!state || call.name === "submit_remediation") {
            return undefined;
          }
          state.toolRounds += 1;
          if (state.toolRounds >= softWrapUpTurn && !state.wrapUpNotified) {
            state.wrapUpNotified = true;
            const steerNote =
              `\n\n[Remediation Steer] You have completed ${state.toolRounds} tool call(s). ` +
              `Finalize your minimal patch, run your post-edit PoC & regression test verification via \`sandbox_bash\`, ` +
              `and call \`submit_remediation\` promptly.`;
            const existingOutput = result.output ?? [];
            return {
              ...result,
              output: [...existingOutput, { type: "text", text: steerNote }],
            };
          }
          return undefined;
        },
      }),
    ],
  });

  return {
    extension,
    registerConversation,
    getSubmission: (conversationId) => states.get(conversationId)?.submission,
    getExecHistory: (conversationId) => [...(states.get(conversationId)?.execHistory ?? [])],
    getEphemeralPocFiles: (conversationId) => [...(states.get(conversationId)?.ephemeralPocFiles ?? [])],
  };
}

function shellQuotePosix(value: string): string {
  return `'${value.replace(/'/g, "'\\''")}'`;
}

function slugifyTitle(title: string): string {
  const slug = title
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 48);
  return slug || "finding";
}

function sumUsage(items: readonly TokenUsageSummary[]): TokenUsageSummary {
  let inputUncached = 0;
  let inputCached = 0;
  let output = 0;
  let costUsd = 0;
  let costFromProvider = false;
  for (const u of items) {
    inputUncached += u.inputUncached;
    inputCached += u.inputCached;
    output += u.output;
    costUsd += u.costUsd;
    if (u.costFromProvider) costFromProvider = true;
  }
  const totalInput = inputUncached + inputCached;
  const totalTokens = totalInput + output;
  const cacheHitRate = totalInput > 0 ? inputCached / totalInput : 0;
  return {
    inputUncached,
    inputCached,
    output,
    totalInput,
    totalTokens,
    cacheHitRate,
    costUsd,
    costFromProvider,
  };
}

interface RemediateTaskInput {
  target: RemediationTarget;
  repoPath: string;
  headSha?: string;
  sandboxImage?: string;
  sandboxMemory?: string;
  sandboxCpus?: number;
  thinkingLevel: ReturnType<typeof mapEffortToThinkingLevel>;
  maxTurns: number;
  requestId: string;
}

interface RemediateTaskOutput {
  findingIndex: number;
  finding: Finding;
  conversationId?: ConversationId;
  status: RemediationStatus;
  summary: string;
  patchDiff: string;
  modifiedFiles: string[];
  patchedFileContents?: Record<string, string>;
  regressionTestCommand?: string;
  pocRecheckCommand?: string;
  pocRecheckOutput?: string;
  testOutput?: string;
  verificationNotes?: string;
  executedCommands: SandboxExecRecord[];
  durationMs: number;
  error?: string;
}

interface DurableConversationRuntime {
  commit: <R>(fn: (tx: never) => Promise<R> | R, ctx: never) => Promise<void>;
  conversation: (id: ConversationId, ctx: never) => Promise<
    | {
        submit: (draft: { type: "input"; content: string; requestId: string }, ctx: never) => Promise<{
          wait: (ctx: never) => Promise<{ status: string; answer?: string; reason?: string }>;
        }>;
      }
    | undefined
  >;
}

async function runRemediationConversation(params: {
  runtime: DurableConversationRuntime;
  taskId: TaskId;
  prompt: string;
  thinkingLevel: ReturnType<typeof mapEffortToThinkingLevel>;
  maxTurns: number;
  requestId: string;
  handle: SandboxHandle;
  initialPocPaths: string[];
  hasPocContext: boolean;
  extBundle: RemediationExtensionBundle;
  context: never;
}): Promise<{
  conversationId?: ConversationId;
  submission?: RecordedRemediationSubmission;
  execHistory: RemediationExecRecord[];
  ephemeralPocFiles: string[];
  error?: string;
}> {
  let convId: ConversationId | undefined;

  await params.runtime.commit(async (tx: {
    scanConversations: (q: { ownerTaskId: TaskId }, limit: number) => Promise<{ items: { id: ConversationId }[] }>;
    createConversation: (opts: { ownership: { kind: "task"; taskId: TaskId } }) => Promise<{ id: ConversationId }>;
  }) => {
    const existing = (await tx.scanConversations({ ownerTaskId: params.taskId }, 1)).items[0];
    if (existing) {
      convId = existing.id;
      return undefined;
    }
    const created = await tx.createConversation({
      ownership: { kind: "task", taskId: params.taskId },
    });
    await configure(tx as never, created.id, {
      thinkingLevel: params.thinkingLevel,
      maxTurns: params.maxTurns,
    });
    convId = created.id;
    return undefined;
  }, params.context);

  if (convId === undefined) {
    return {
      execHistory: [],
      ephemeralPocFiles: [...params.initialPocPaths],
      error: "Failed to create remediation conversation",
    };
  }

  params.extBundle.registerConversation(convId, params.handle, params.initialPocPaths, {
    hasPocContext: params.hasPocContext,
  });

  const conv = await params.runtime.conversation(convId, params.context);
  if (!conv) {
    return {
      conversationId: convId,
      execHistory: [],
      ephemeralPocFiles: [...params.initialPocPaths],
      error: "Failed to open remediation conversation",
    };
  }

  const sub = await conv.submit(
    { type: "input", content: params.prompt, requestId: params.requestId },
    params.context,
  );
  const settled = await sub.wait(params.context);

  const submitted = params.extBundle.getSubmission(convId);
  if (submitted) {
    return {
      conversationId: convId,
      submission: submitted,
      execHistory: params.extBundle.getExecHistory(convId),
      ephemeralPocFiles: params.extBundle.getEphemeralPocFiles(convId),
    };
  }

  if (settled.status === "done" || settled.reason === "turn_limit") {
    await params.runtime.commit(async (tx) => {
      await configure(tx as never, convId!, { maxTurns: 3 });
      return undefined;
    }, params.context);

    const nudgeSub = await conv.submit(
      {
        type: "input",
        content:
          "Wrap up immediately and call `submit_remediation` NOW with your final remediation status and observed verification evidence.",
        requestId: `${params.requestId}:nudge`,
      },
      params.context,
    );
    await nudgeSub.wait(params.context);
    const afterNudge = params.extBundle.getSubmission(convId);
    if (afterNudge) {
      return {
        conversationId: convId,
        submission: afterNudge,
        execHistory: params.extBundle.getExecHistory(convId),
        ephemeralPocFiles: params.extBundle.getEphemeralPocFiles(convId),
      };
    }
  }

  void AssistantEntry;
  return {
    conversationId: convId,
    execHistory: params.extBundle.getExecHistory(convId),
    ephemeralPocFiles: params.extBundle.getEphemeralPocFiles(convId),
    error: `Remediation agent ended without calling submit_remediation (status=${settled.status}, reason=${settled.reason ?? "none"})`,
  };
}

/**
 * Pillar 4 — Defense Factory Automated Patch & Re-Verify:
 * - Spins up ONE fresh disposable sandbox per target finding
 * - Optionally pre-writes the Pillar 3 PoC script into `/workspace`
 * - Runs `RemediateFindingTask` with programmatic verification gate (non-empty patch + passing post-edit `sandbox_bash` run)
 * - Cleans up temporary `__aesoteric_poc__*` files before extracting the final clean unified `patchDiff`
 * - Unconditionally destroys every sandbox in `finally`
 */
export async function remediateFindings(request: RemediationRequest): Promise<RemediationReport> {
  const overallStart = Date.now();
  const { targets, skippedIndices } = selectRemediationTargets({
    findings: request.findings,
    validationReport: request.validationReport,
    targets: request.targets,
    remediateAll: request.remediateAll,
    minConfidence: request.minConfidence,
  });

  if (targets.length === 0) {
    return {
      results: [],
      skippedIndices,
      verifiedCount: 0,
      unverifiedCount: 0,
      failedCount: 0,
      totalDurationMs: Date.now() - overallStart,
      totalUsage: createEmptyUsageSummary(),
    };
  }

  const sandboxRunner: SandboxRunner =
    request.sandboxRunner ??
    new DockerSandboxRunner({
      defaultImage: request.sandboxImage,
      memory: request.sandboxMemory,
      cpus: request.sandboxCpus,
    });

  const concurrency = Math.max(1, request.sandboxConcurrency ?? DEFAULT_REMEDIATE_CONCURRENCY);
  const maxTurns = request.maxTurns ?? DEFAULT_REMEDIATE_MAX_TURNS;
  const softWrapUpTurn = request.softWrapUpTurn ?? DEFAULT_REMEDIATE_SOFT_WRAP_UP_TURN;
  const commandTimeoutMs = request.commandTimeoutMs ?? DEFAULT_SANDBOX_COMMAND_TIMEOUT_MS;
  const effort: ReasoningEffort = request.effort ?? DEFAULT_EFFORT;
  const thinkingLevel = mapEffortToThinkingLevel(effort);
  const temperature = request.temperature ?? DEFAULT_TEMPERATURE;
  const topP = request.topP ?? DEFAULT_TOP_P;
  const maxTokensPerTurn = request.maxTokensPerTurn ?? DEFAULT_MAX_TOKENS;
  const streamTimeoutMs = request.streamTimeoutMs ?? DEFAULT_STREAM_TIMEOUT_MS;
  const perTurnTimeoutMs = request.perTurnTimeoutMs ?? DEFAULT_PER_TURN_TIMEOUT_MS;

  const log = (msg: string) => {
    if (request.verbose) {
      console.error(`[aesoteric-remediate +${((Date.now() - overallStart) / 1000).toFixed(1)}s] ${msg}`);
    }
  };

  const { models, providerId, modelId } = createAesotericModels({
    baseUrl: request.baseUrl,
    modelId: request.modelId,
    apiKey: request.apiKey,
    maxTokens: maxTokensPerTurn,
    temperature,
    topP,
    perTurnTimeoutMs,
    strictZdr: request.strictZdr,
    abortSignal: request.abortSignal,
  });

  const extBundle = createRemediationExtension({
    commandTimeoutMs,
    softWrapUpTurn,
  });

  const RemediateFindingTask = defineTask<
    RemediateTaskInput,
    { phase: "run" },
    RemediateTaskOutput
  >({
    name: "aesoteric.remediate-finding",
    version: 1,
    initial: () => ({ phase: "run" }),
    phases: {
      run: async (task, runtime, context) => {
        const startedAt = Date.now();
        const { target } = task.input;
        const { findingIndex, finding } = target;
        log(`Remediation started for finding #${findingIndex + 1} (${finding.path}:${finding.start_line})`);

        let handle: SandboxHandle | undefined;
        let output: RemediateTaskOutput;

        try {
          handle = await sandboxRunner.create({
            repoPath: task.input.repoPath,
            headSha: task.input.headSha,
            image: task.input.sandboxImage,
            memory: task.input.sandboxMemory,
            cpus: task.input.sandboxCpus,
          });

          // Pre-write Pillar 3 PoC script if supplied so the remediation agent can run it before & after patching.
          // Always track `safePocPath` unconditionally in `initialPocPaths` (regardless of basename!)
          // so arbitrary Pillar 3 PoC filenames (e.g. `repro.py` or `__aesoteric_poc__/exploit.py`)
          // are ALWAYS cleaned up and excluded from the final patchDiff & Draft Fix PR.
          const initialPocPaths: string[] = [];
          if (target.pocScriptPath && target.pocScriptContent !== undefined) {
            const safePocPath = assertSafeSandboxRelPath(target.pocScriptPath);
            await handle.writeFile(safePocPath, target.pocScriptContent);
            initialPocPaths.push(safePocPath);
          } else if (target.pocScriptPath) {
            initialPocPaths.push(assertSafeSandboxRelPath(target.pocScriptPath));
          }

          const hasPocContext = Boolean(target.pocScriptPath || target.pocCommand);

          const runRes = await runRemediationConversation({
            runtime: runtime as never,
            taskId: task.id,
            prompt: buildRemediationPrompt(target),
            thinkingLevel: task.input.thinkingLevel,
            maxTurns: task.input.maxTurns,
            requestId: task.input.requestId,
            handle,
            initialPocPaths,
            hasPocContext,
            extBundle,
            context: context as never,
          });

          // Clean up ALL tracked PoC files (initial Pillar 3 PoC paths + any `__aesoteric_poc__*`
          // files written during remediation) before extracting the final diff.
          const trackedPocFiles = [...new Set([...initialPocPaths, ...runRes.ephemeralPocFiles])];
          if (trackedPocFiles.length > 0) {
            const quoted = trackedPocFiles.map((p) => shellQuotePosix(assertSafeSandboxRelPath(p))).join(" ");
            try {
              await handle.exec(`rm -f -- ${quoted}`, { timeoutMs: 10_000 });
            } catch {
              // Defense-in-depth diff filter below also removes any tracked/ephemeral PoC hunks
            }
          }

          const rawFinalDiff = await handle.gitDiff();
          const { cleanDiff, modifiedFiles } = filterUnifiedDiffExcludingPocFiles(
            rawFinalDiff,
            trackedPocFiles,
          );

          const patchedFileContents: Record<string, string> = {};
          const fileReadErrors: string[] = [];
          for (const modFile of modifiedFiles) {
            try {
              patchedFileContents[modFile] = await handle.readFile(modFile);
            } catch (err) {
              if (isFileNotFoundError(err)) {
                // File was genuinely deleted in the patch
                continue;
              }
              const msg = err instanceof Error ? err.message : String(err);
              fileReadErrors.push(`Failed to read modified file '${modFile}': ${msg}`);
              log(`Warning: failed to read modified file '${modFile}' for finding #${findingIndex + 1}: ${msg}`);
            }
          }

          const plainExecHistory: SandboxExecRecord[] = runRes.execHistory.map(
            ({
              seq: _seq,
              diffHashBefore: _diffBefore,
              diffHashAfter: _diffAfter,
              mutatedWorkspace: _mutated,
              ...rest
            }) => rest,
          );
          const durationMs = Date.now() - startedAt;
          const combinedError = [runRes.error, ...fileReadErrors].filter(Boolean).join("; ") || undefined;

          if (runRes.submission) {
            const pocCapture = runRes.submission.pocRecheckCommand
              ? formatCapturedSandboxOutput(plainExecHistory, runRes.submission.pocRecheckCommand)
              : target.pocCommand
                ? formatCapturedSandboxOutput(plainExecHistory, target.pocCommand)
                : {};
            const testCapture = runRes.submission.regressionTestCommand
              ? formatCapturedSandboxOutput(plainExecHistory, runRes.submission.regressionTestCommand)
              : formatCapturedSandboxOutput(plainExecHistory);

            output = {
              findingIndex,
              finding,
              conversationId: runRes.conversationId,
              status: runRes.submission.status,
              summary: runRes.submission.summary,
              patchDiff: cleanDiff,
              modifiedFiles,
              ...(Object.keys(patchedFileContents).length > 0 ? { patchedFileContents } : {}),
              ...(runRes.submission.regressionTestCommand
                ? { regressionTestCommand: runRes.submission.regressionTestCommand }
                : testCapture.matchedCommand
                  ? { regressionTestCommand: testCapture.matchedCommand }
                  : {}),
              ...(runRes.submission.pocRecheckCommand
                ? { pocRecheckCommand: runRes.submission.pocRecheckCommand }
                : {}),
              ...(pocCapture.sanitizedOutput !== undefined ? { pocRecheckOutput: pocCapture.sanitizedOutput } : {}),
              ...(testCapture.sanitizedOutput !== undefined ? { testOutput: testCapture.sanitizedOutput } : {}),
              verificationNotes: runRes.submission.verificationNotes,
              executedCommands: plainExecHistory,
              durationMs,
              ...(combinedError ? { error: combinedError } : {}),
            };
          } else {
            output = {
              findingIndex,
              finding,
              conversationId: runRes.conversationId,
              status: cleanDiff ? "PATCH_UNVERIFIED" : "FAILED",
              summary: runRes.error ?? "Remediation agent did not submit a remediation report.",
              patchDiff: cleanDiff,
              modifiedFiles,
              ...(Object.keys(patchedFileContents).length > 0 ? { patchedFileContents } : {}),
              executedCommands: plainExecHistory,
              durationMs,
              ...(combinedError ? { error: combinedError } : {}),
            };
          }
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          output = {
            findingIndex,
            finding,
            status: "FAILED",
            summary: `Remediation sandbox execution failed: ${msg}`,
            patchDiff: "",
            modifiedFiles: [],
            executedCommands: [],
            durationMs: Date.now() - startedAt,
            error: msg,
          };
        } finally {
          if (handle) {
            try {
              await handle.destroy();
            } catch {
              // Ensure teardown never masks result
            }
          }
        }

        log(
          `Remediation finished for finding #${findingIndex + 1}: status=${output.status} ` +
            `files=${output.modifiedFiles.length} commands=${output.executedCommands.length} (${(output.durationMs / 1000).toFixed(1)}s)`,
        );

        await runtime.commit(
          () => ({ status: "terminal", outcome: { status: "completed", result: output } }),
          context,
        );
      },
    },
    abort: (_task, runtime, context) =>
      runtime.commit(() => ({ status: "terminal", outcome: { status: "aborted" } }), context),
  });

  type BatchState = {
    phase: "run_batch";
    nextIndex: number;
    activeTaskIds: TaskId<RemediateTaskOutput>[];
    activeItemIndices: number[];
    completedOutputs: RemediateTaskOutput[];
  };

  interface BatchOrchestratorInput {
    items: RemediateTaskInput[];
    concurrency: number;
  }

  const RemediationBatchOrchestratorTask = defineTask<
    BatchOrchestratorInput,
    BatchState,
    RemediateTaskOutput[]
  >({
    name: "aesoteric.remediation-batch-orchestrator",
    version: 1,
    initial: () => ({
      phase: "run_batch",
      nextIndex: 0,
      activeTaskIds: [],
      activeItemIndices: [],
      completedOutputs: [],
    }),
    phases: {
      run_batch: async (task, runtime, context) => {
        const cp = task.state.checkpoint;
        const nextIndex = cp.nextIndex;
        const completedOutputs = [...cp.completedOutputs];

        if (cp.activeTaskIds.length > 0) {
          const outcomes = await runtime.outcomes(cp.activeTaskIds, context);
          for (let i = 0; i < outcomes.length; i++) {
            const outcome = outcomes[i];
            const item = task.input.items[cp.activeItemIndices[i]];
            if (outcome?.status === "completed") {
              completedOutputs.push(outcome.result);
            } else if (item) {
              completedOutputs.push({
                findingIndex: item.target.findingIndex,
                finding: item.target.finding,
                status: "FAILED",
                summary: `Remediation task outcome: ${outcome?.status ?? "missing"}`,
                patchDiff: "",
                modifiedFiles: [],
                executedCommands: [],
                durationMs: 0,
                error: `Task outcome: ${outcome?.status ?? "missing"}`,
              });
            }
          }
        }

        if (nextIndex >= task.input.items.length) {
          completedOutputs.sort((a, b) => a.findingIndex - b.findingIndex);
          await runtime.commit(
            () => ({ status: "terminal", outcome: { status: "completed", result: completedOutputs } }),
            context,
          );
          return;
        }

        const batchEnd = Math.min(nextIndex + task.input.concurrency, task.input.items.length);
        await runtime.commit(async (tx) => {
          const activeTaskIds: TaskId<RemediateTaskOutput>[] = [];
          const activeItemIndices: number[] = [];
          for (let idx = nextIndex; idx < batchEnd; idx++) {
            const item = task.input.items[idx];
            const id = await tx.createTask(RemediateFindingTask, item, {
              ownership: { kind: "task", taskId: task.id },
            });
            activeTaskIds.push(id);
            activeItemIndices.push(idx);
          }
          return {
            status: "waiting" as const,
            checkpoint: {
              phase: "run_batch" as const,
              nextIndex: batchEnd,
              activeTaskIds,
              activeItemIndices,
              completedOutputs,
            },
            on: activeTaskIds,
            policy: "allSettled" as const,
          };
        }, context);
      },
    },
    abort: (_task, runtime, context) =>
      runtime.commit(() => ({ status: "terminal", outcome: { status: "aborted" } }), context),
  });

  const tasksExtension: Extension = defineExtension({
    name: "aesoteric-remediation-tasks",
    tasks: [RemediateFindingTask, RemediationBatchOrchestratorTask],
  });

  const batchItems: RemediateTaskInput[] = targets.map((target) => ({
    target,
    repoPath: request.repoPath,
    headSha: request.headSha,
    sandboxImage: request.sandboxImage,
    sandboxMemory: request.sandboxMemory,
    sandboxCpus: request.sandboxCpus,
    thinkingLevel,
    maxTurns,
    requestId: `remediate-${target.findingIndex}-${Date.now()}`,
  }));

  return await withEphemeralHarness(
    {
      models,
      providerId,
      modelId,
      extensions: [extBundle.extension, tasksExtension],
      streamTimeoutMs,
    },
    async ({ harness, root, context }) => {
      const orchestratorId = await root.commit(
        (tx) =>
          tx.createTask(
            RemediationBatchOrchestratorTask,
            { items: batchItems, concurrency },
            { ownership: { kind: "conversation" } },
          ),
        context,
      );

      const onExternalAbort = () => {
        void harness.abortTask(orchestratorId, context).catch(() => {});
      };
      if (request.abortSignal) {
        if (request.abortSignal.aborted) {
          onExternalAbort();
        } else {
          request.abortSignal.addEventListener("abort", onExternalAbort, { once: true });
        }
      }

      let settled;
      try {
        settled = await harness.waitForTask(orchestratorId, context);
      } finally {
        request.abortSignal?.removeEventListener("abort", onExternalAbort);
      }

      const rawOutputs: RemediateTaskOutput[] =
        settled.state.status === "terminal" && settled.state.outcome.status === "completed"
          ? settled.state.outcome.result
          : [];

      const results: RemediationResult[] = [];
      if (request.outDir) {
        fs.mkdirSync(path.resolve(request.outDir), { recursive: true });
      }

      for (const out of rawOutputs) {
        const usage = out.conversationId
          ? await readConversationUsage(harness, out.conversationId, context)
          : createEmptyUsageSummary();
        const turnMetrics = out.conversationId
          ? await readConversationTurnMetrics(harness, out.conversationId, context)
          : {};

        let patchFilePath: string | undefined;
        if (request.outDir && out.patchDiff.trim().length > 0) {
          const filename = `fix-${out.findingIndex + 1}-${slugifyTitle(out.finding.title)}.patch`;
          patchFilePath = path.resolve(request.outDir, filename);
          fs.writeFileSync(patchFilePath, out.patchDiff, "utf8");
        }

        results.push({
          findingIndex: out.findingIndex,
          finding: out.finding,
          status: out.status,
          summary: out.summary,
          patchDiff: out.patchDiff,
          modifiedFiles: out.modifiedFiles,
          ...(out.patchedFileContents ? { patchedFileContents: out.patchedFileContents } : {}),
          ...(out.regressionTestCommand ? { regressionTestCommand: out.regressionTestCommand } : {}),
          ...(out.pocRecheckCommand ? { pocRecheckCommand: out.pocRecheckCommand } : {}),
          ...(out.pocRecheckOutput !== undefined ? { pocRecheckOutput: out.pocRecheckOutput } : {}),
          ...(out.testOutput !== undefined ? { testOutput: out.testOutput } : {}),
          ...(out.verificationNotes ? { verificationNotes: out.verificationNotes } : {}),
          executedCommands: out.executedCommands,
          ...(patchFilePath ? { patchFilePath } : {}),
          durationMs: out.durationMs,
          turnsCount: turnMetrics.turnsCount ?? 0,
          usage,
          ...(out.error ? { error: out.error } : {}),
        });
      }

      results.sort((a, b) => a.findingIndex - b.findingIndex);

      let verifiedCount = 0;
      let unverifiedCount = 0;
      let failedCount = 0;
      for (const r of results) {
        if (r.status === "PATCH_VERIFIED") verifiedCount += 1;
        else if (r.status === "PATCH_UNVERIFIED") unverifiedCount += 1;
        else failedCount += 1;
      }

      return {
        results,
        skippedIndices,
        verifiedCount,
        unverifiedCount,
        failedCount,
        totalDurationMs: Date.now() - overallStart,
        totalUsage: sumUsage(results.map((r) => r.usage)),
      };
    },
  );
}
