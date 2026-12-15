import path from "node:path";
import type { PipelineFinding, ReasoningEffort, TokenUsageSummary } from "../schema/types.js";

export const DEFAULT_SANDBOX_OUTPUT_MAX_BYTES = 64 * 1024;
export const DEFAULT_SANDBOX_COMMAND_TIMEOUT_MS = 60_000;
export const DEFAULT_SANDBOX_CONCURRENCY = 2;
export const DEFAULT_SANDBOX_MAX_TURNS = 500;
export const DEFAULT_SANDBOX_SOFT_WRAP_UP_TURN = 8;
export const DEFAULT_SANDBOX_MEMORY = "2g";
export const DEFAULT_SANDBOX_CPUS = 2;
export const DEFAULT_SANDBOX_PIDS_LIMIT = 256;
export const DEFAULT_SANDBOX_TMPFS_SIZE = "512m";
export const SANDBOX_WORKSPACE_DIR = "/workspace";
export const MAX_SANDBOX_READ_FILE_BYTES = 512 * 1024;
/**
 * Outer host timeout grace buffer (ms) added on top of `timeoutSec * 1000` so the in-sandbox
 * `timeout -k 2 <sec>` wrapper always completes its 2-second SIGTERM -> SIGKILL escalation
 * before the host kills the `docker exec` / `kubectl exec` client.
 */
export const INNER_TIMEOUT_HOST_BUFFER_MS = 3_500;

export type SandboxBackend = "docker" | (string & {});

export interface SandboxExecOptions {
  /** Optional relative working directory strictly confined inside `/workspace`. */
  cwd?: string;
  /** Per-command timeout in milliseconds (default 60_000). */
  timeoutMs?: number;
  /** Additional validated environment variables (never populated from host env). */
  env?: Record<string, string>;
}

export interface SandboxExecResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  durationMs: number;
  truncated: boolean;
}

export interface SandboxHandle {
  readonly id: string;
  readonly backend: SandboxBackend;
  readonly workspacePath: string;
  exec(command: string, opts?: SandboxExecOptions): Promise<SandboxExecResult>;
  /** Strictly confined inside ephemeral `/workspace` — rejects `..` and absolute paths. */
  writeFile(relPath: string, content: string): Promise<void>;
  /** Strictly confined inside ephemeral `/workspace` — rejects `..` and absolute paths. */
  readFile(relPath: string): Promise<string>;
  /** Returns unified git diff of changes inside `/workspace` (for Pillar 4 remediation patches). */
  gitDiff(): Promise<string>;
  /** Unconditional container/pod + ephemeral workspace teardown (idempotent). */
  destroy(): Promise<void>;
}

export interface SandboxCreateOptions {
  repoPath: string;
  /** Commit SHA or ref to export cleanly (defaults to HEAD when git repo). */
  headSha?: string;
  /** Explicit container image override (auto-detected from repo + local images if omitted). */
  image?: string;
  /** Container memory limit (default "2g"). */
  memory?: string;
  /** Container CPU limit (default 2). */
  cpus?: number | string;
  /** Container PIDs limit (default 256). */
  pidsLimit?: number;
  /** `/tmp` tmpfs size limit (default "512m"). */
  tmpfsSize?: string;
  /** Optional startup/setup timeout in milliseconds. */
  timeoutMs?: number;
}

export interface SandboxRunner {
  readonly backend: SandboxBackend;
  create(options: SandboxCreateOptions): Promise<SandboxHandle>;
}

export type SandboxValidationVerdict =
  | "EMPIRICALLY_PROVEN"
  | "DISPROVEN_IN_SANDBOX"
  | "STATIC_ONLY_UNVERIFIED";

export interface SandboxExecRecord {
  command: string;
  cwd?: string;
  exitCode: number;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  durationMs: number;
}

export interface SandboxValidationResult {
  findingIndex: number;
  finding?: PipelineFinding;
  verdict: SandboxValidationVerdict;
  confidence: number;
  summary: string;
  pocCommand?: string;
  pocScriptPath?: string;
  pocScriptContent?: string;
  sanitizedOutput?: string;
  executedCommands?: SandboxExecRecord[];
  durationMs: number;
  turnsCount: number;
  usage: TokenUsageSummary;
  error?: string;
}

export interface SandboxValidationRequest {
  repoPath: string;
  headSha?: string;
  findings: PipelineFinding[];
  /** When false (default), validates only `severity === "important"` OR `category === "security"`. */
  validateAll?: boolean;
  /** Max concurrent sandboxes running in parallel (default 2). */
  sandboxConcurrency?: number;
  /** Custom SandboxRunner (defaults to DockerSandboxRunner). */
  sandboxRunner?: SandboxRunner;
  sandboxImage?: string;
  sandboxMemory?: string;
  sandboxCpus?: number;
  commandTimeoutMs?: number;
  /** Hard turn budget (default 500 — unconstrained, guided by softWrapUpTurn). */
  maxTurns?: number;
  /** Turn count at which a soft wrap-up steer reminder is injected (default 8). */
  softWrapUpTurn?: number;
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

export interface SandboxValidationReport {
  results: SandboxValidationResult[];
  skippedIndices: number[];
  provenCount: number;
  disprovenCount: number;
  unverifiedCount: number;
  totalDurationMs: number;
  totalUsage: TokenUsageSummary;
}

// ANSI CSI / OSC / single-char escape sequences
const ANSI_ESCAPE_RE =
  // eslint-disable-next-line no-control-regex
  /\u001b(?:\][^\u0007\u001b]*(?:\u0007|\u001b\\)|\[[0-9;?]*[ -/]*[@-~]|[@-Z\\-_])/g;

const SECRET_REDACTION_PATTERNS: ReadonlyArray<{ pattern: RegExp; replacement: string }> = [
  {
    pattern: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    replacement: "[REDACTED_PRIVATE_KEY]",
  },
  {
    pattern: /\b(Bearer\s+)[A-Za-z0-9._~+/=-]{16,}\b/gi,
    replacement: "$1[REDACTED_TOKEN]",
  },
  {
    pattern: /\b(?:sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{16,})\b/g,
    replacement: "[REDACTED_API_KEY]",
  },
  {
    pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g,
    replacement: "[REDACTED_GH_TOKEN]",
  },
  {
    pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    replacement: "[REDACTED_AWS_KEY]",
  },
  {
    pattern: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
    replacement: "[REDACTED_SLACK_TOKEN]",
  },
  {
    pattern:
      /\b((?:[A-Z0-9_]*?(?:API_KEY|ACCESS_TOKEN|AUTH_TOKEN|SECRET_KEY|CLIENT_SECRET|PRIVATE_KEY|SIGNING_SECRET|WEBHOOK_SECRET|PASSWORD|PASSWD))\s*[:=]\s*["']?)([^\s"'`;]{8,})(["']?)/gi,
    replacement: "$1[REDACTED]$3",
  },
];

/**
 * Strips ANSI escape codes, redacts accidental token/secret-like strings, and truncates safely
 * to `maxBytes` (default 64 KB UTF-8).
 */
export function sanitizeSandboxOutput(
  raw: string,
  maxBytes: number = DEFAULT_SANDBOX_OUTPUT_MAX_BYTES,
): { text: string; truncated: boolean } {
  let cleaned = raw.replace(ANSI_ESCAPE_RE, "").replace(/\r\n/g, "\n");
  for (const { pattern, replacement } of SECRET_REDACTION_PATTERNS) {
    cleaned = cleaned.replace(pattern, replacement);
  }

  const limit = Math.max(0, Math.floor(maxBytes));
  const buf = Buffer.from(cleaned, "utf8");
  if (buf.byteLength <= limit) {
    return { text: cleaned, truncated: false };
  }

  const suffix = `\n[... output truncated at ${limit} bytes ...]`;
  const suffixBytes = Buffer.byteLength(suffix, "utf8");
  const keepBytes = Math.max(0, limit - suffixBytes);
  const sliced = buf.subarray(0, keepBytes).toString("utf8");
  return {
    text: `${sliced}${suffix}`,
    truncated: true,
  };
}

/**
 * Validates and normalizes a workspace-relative POSIX path strictly confined inside `/workspace`.
 * Rejects empty paths, NUL/CR/LF bytes, absolute paths, Windows drive letters, and any `..` traversal.
 */
export function assertSafeSandboxRelPath(relPath: string, opts?: { allowDot?: boolean }): string {
  if (relPath.includes("\0") || relPath.includes("\r") || relPath.includes("\n")) {
    throw new Error(
      `Invalid sandbox path containing NUL/CR/LF control character: ${JSON.stringify(relPath)}`,
    );
  }
  const raw = relPath.trim();
  if (!raw) {
    if (opts?.allowDot) return ".";
    throw new Error("Sandbox path must be non-empty");
  }
  if (raw.startsWith("/") || raw.startsWith("\\") || /^[a-zA-Z]:/.test(raw)) {
    throw new Error(`Absolute paths are not permitted in sandbox: ${relPath}`);
  }
  const slashNormalized = raw.replace(/\\/g, "/");
  const segments = slashNormalized.split("/");
  for (const seg of segments) {
    if (seg === "..") {
      throw new Error(`Path traversal ('..') is not permitted in sandbox: ${relPath}`);
    }
  }
  const normalized = path.posix.normalize(slashNormalized);
  if (normalized === ".." || normalized.startsWith("../") || path.posix.isAbsolute(normalized)) {
    throw new Error(`Path escapes sandbox workspace: ${relPath}`);
  }
  if (normalized === "." && !opts?.allowDot) {
    throw new Error(`Sandbox file path cannot be workspace root '.': ${relPath}`);
  }
  return normalized;
}

const BLOCKED_SANDBOX_ENV_KEYS = new Set([
  "LD_PRELOAD",
  "LD_LIBRARY_PATH",
  "DYLD_INSERT_LIBRARIES",
  "DYLD_LIBRARY_PATH",
  "DOCKER_HOST",
  "KUBECONFIG",
]);

/**
 * Filters caller-provided container env vars, blocking dangerous loader/daemon overrides and
 * invalid variable names. Host `process.env` is NEVER merged.
 */
export function sanitizeSandboxEnv(env?: Record<string, string>): Record<string, string> {
  const safe: Record<string, string> = {
    HOME: "/tmp",
    PYTHONDONTWRITEBYTECODE: "1",
    CI: "true",
    TMPDIR: "/tmp",
  };
  if (!env) return safe;

  for (const [key, value] of Object.entries(env)) {
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) {
      throw new Error(`Invalid sandbox environment variable name: ${key}`);
    }
    if (BLOCKED_SANDBOX_ENV_KEYS.has(key.toUpperCase())) {
      throw new Error(`Disallowed sandbox environment variable: ${key}`);
    }
    if (typeof value !== "string" || value.includes("\0")) {
      throw new Error(`Invalid sandbox environment variable value for ${key}`);
    }
    safe[key] = value;
  }
  return safe;
}

export function createEmptyUsageSummary(): TokenUsageSummary {
  return {
    inputUncached: 0,
    inputCached: 0,
    output: 0,
    totalInput: 0,
    totalTokens: 0,
    cacheHitRate: 0,
    costUsd: 0,
    costFromProvider: false,
  };
}

/**
 * Hardened `git` configuration flags for every host-side git invocation operating on
 * untrusted repositories or container-writable workspaces.
 */
export const HARDENED_GIT_CONFIG_FLAGS: readonly string[] = [
  "-c",
  "core.hooksPath=/dev/null",
  "-c",
  "core.fsmonitor=false",
  "-c",
  "protocol.file.allow=never",
  "-c",
  "core.attributesfile=/dev/null",
  "-c",
  "core.symlinks=false",
];

/**
 * Returns a minimal, hardened environment for host-side `git` invocations:
 * disables user/system gitconfig (`HOME=/nonexistent`, `GIT_CONFIG_NOSYSTEM=1`) and prompts.
 */
export function buildHardenedGitEnv(extra?: Record<string, string>): Record<string, string> {
  return {
    PATH: process.env.PATH ?? "/usr/bin:/bin",
    HOME: "/nonexistent",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_TERMINAL_PROMPT: "0",
    ...(extra ?? {}),
  };
}

/**
 * Builds an argv tuple for executing `command` inside a sandbox container/pod with an in-sandbox
 * `timeout -k 2 <sec>` guard (when `timeout` is available) so timed-out inner processes and their
 * process groups are actually terminated instead of leaking zombies.
 */
export function buildInnerTimeoutExecArgs(
  command: string,
  timeoutMs: number,
): [string, string, string, string, string] {
  const timeoutSec = Math.max(1, Math.ceil(timeoutMs / 1000));
  const wrapper =
    `if command -v timeout >/dev/null 2>&1; then ` +
    `exec timeout -k 2 ${timeoutSec} sh -c 'trap "exit 143" TERM; __c=$1; shift; eval "$__c"' aesoteric-exec "$1"; ` +
    `else exec sh -c "$1"; fi`;
  return ["sh", "-c", wrapper, "aesoteric-exec", command];
}

/**
 * Computes both the integer inner `timeout -k 2 <sec>` duration and the outer host client
 * timeout (`>= timeoutSec * 1000 + 3_500` ms) so inner SIGTERM -> SIGKILL escalation finishes
 * before the host kills `docker exec` / `kubectl exec`.
 */
export function computeHostExecTimeoutMs(timeoutMs: number): {
  timeoutSec: number;
  hostTimeoutMs: number;
} {
  const timeoutSec = Math.max(1, Math.ceil(timeoutMs / 1000));
  const hostTimeoutMs = Math.max(
    timeoutMs + INNER_TIMEOUT_HOST_BUFFER_MS,
    timeoutSec * 1000 + INNER_TIMEOUT_HOST_BUFFER_MS,
  );
  return { timeoutSec, hostTimeoutMs };
}

/**
 * Returns true when an exec exit code reflects in-sandbox `timeout -k 2 <sec>` expiry:
 * - `124`: `timeout` terminated the command via SIGTERM
 * - `137`: `timeout -k 2` escalated to SIGKILL (128 + 9) after the 2s grace period
 */
export function isInnerTimeoutExit(
  exitCode: number | null,
  durationMs: number,
  timeoutSec: number,
): boolean {
  if (exitCode !== 124 && exitCode !== 137) return false;
  return durationMs >= timeoutSec * 1000 - 250;
}

/**
 * Strictly POSIX single-quotes an arbitrary string so shell metacharacters (`$(...)`, backticks,
 * `$VAR`, quotes, globbing, etc.) are never interpreted by `sh`.
 */
export function shellSingleQuote(value: string): string {
  return `'${value.replace(/'/g, "'\"'\"'")}'`;
}

/**
 * Builds a POSIX `sh` script that reads a workspace-relative file strictly inside a container/pod:
 * - Never interpolates user/file paths inside double quotes (100% `shellSingleQuote`).
 * - Verifies every path segment stays inside `workspaceDir` (rejecting escaping & dangling symlinks).
 * - Checks canonical `realpath` stays strictly under `workspaceDir`.
 * - Exits `2` on `ENOENT`, `3` on symlink escape/dangling symlink, `5` on non-regular file,
 *   and `6` when file size exceeds `maxBytes`.
 * - Streams raw file bytes on stdout.
 */
export function buildSandboxReadFileScript(
  relPath: string,
  workspaceDir: string = SANDBOX_WORKSPACE_DIR,
  maxBytes: number = MAX_SANDBOX_READ_FILE_BYTES,
): string {
  const normalized = assertSafeSandboxRelPath(relPath);
  const quotedWs = shellSingleQuote(workspaceDir);
  const segments = normalized.split("/");
  const limit = Math.max(1, Math.floor(maxBytes));

  const lines: string[] = [
    "set -eu",
    `WS=$(cd -- ${quotedWs} && pwd -P)`,
    "resolve_real() {",
    "  if command -v realpath >/dev/null 2>&1; then",
    '    realpath -- "$1" 2>/dev/null || realpath "$1"',
    "  elif command -v readlink >/dev/null 2>&1; then",
    '    readlink -f -- "$1" 2>/dev/null || readlink -f "$1"',
    "  elif command -v python3 >/dev/null 2>&1; then",
    '    python3 -c \'import os,sys; print(os.path.realpath(sys.argv[1]))\' "$1"',
    "  else",
    "    return 127",
    "  fi",
    "}",
  ];

  let relAccum = "";
  for (let i = 0; i < segments.length; i++) {
    relAccum = relAccum ? `${relAccum}/${segments[i]}` : segments[i];
    const segExpr = `"$WS/"${shellSingleQuote(relAccum)}`;
    lines.push(
      `if [ ! -e ${segExpr} ] && [ ! -L ${segExpr} ]; then`,
      `  printf '%s\\n' ${shellSingleQuote(`ENOENT: File does not exist in sandbox workspace: ${normalized}`)} >&2`,
      "  exit 2",
      "fi",
      `if [ -L ${segExpr} ] && [ ! -e ${segExpr} ]; then`,
      `  printf '%s\\n' ${shellSingleQuote(`Symlink escapes sandbox workspace (dangling symlink): ${normalized}`)} >&2`,
      "  exit 3",
      "fi",
      `if [ -L ${segExpr} ]; then`,
      `  if ! SEG_REAL=$(resolve_real ${segExpr}); then`,
      `    printf '%s\\n' ${shellSingleQuote(`Symlink escapes sandbox workspace: ${normalized}`)} >&2`,
      "    exit 3",
      "  fi",
      '  case "$SEG_REAL" in',
      i < segments.length - 1 ? '    "$WS"|"$WS"/*) ;;' : '    "$WS"/*) ;;',
      "    *)",
      `      printf '%s\\n' ${shellSingleQuote(`Symlink escapes sandbox workspace: ${normalized}`)} >&2`,
      "      exit 3",
      "      ;;",
      "  esac",
      "fi",
    );
  }

  const targetExpr = `"$WS/"${shellSingleQuote(normalized)}`;
  lines.push(
    `TARGET=${targetExpr}`,
    'if ! REAL=$(resolve_real "$TARGET"); then',
    `  printf '%s\\n' ${shellSingleQuote(`Cannot resolve canonical path inside sandbox: ${normalized}`)} >&2`,
    "  exit 4",
    "fi",
    'case "$REAL" in',
    '  "$WS"/*) ;;',
    "  *)",
    `    printf '%s\\n' ${shellSingleQuote(`Symlink escapes sandbox workspace: ${normalized}`)} >&2`,
    "    exit 3",
    "    ;;",
    "esac",
    'if [ ! -f "$REAL" ]; then',
    `  printf '%s\\n' ${shellSingleQuote(`Sandbox path is not a regular file: ${normalized}`)} >&2`,
    "  exit 5",
    "fi",
    'SIZE=$(($(wc -c < "$REAL")))',
    `if [ "$SIZE" -gt ${limit} ]; then`,
    `  printf '%s\\n' ${shellSingleQuote(`Sandbox file exceeds ${limit} bytes limit: ${normalized}`)} >&2`,
    "  exit 6",
    "fi",
    'cat -- "$REAL"',
  );

  return lines.join("\n");
}

/**
 * Builds a POSIX `sh` script that writes stdin to a workspace-relative file strictly inside a
 * container/pod:
 * - Never interpolates user/file paths inside double quotes (100% `shellSingleQuote`).
 * - Rejects ANY existing symlink along the path or at the final target (`[ -L ]` -> exit 3).
 * - Creates missing parent directories cleanly and verifies canonical parent stays inside `workspaceDir`.
 * - Re-checks `[ -L "$TARGET" ]` and regular-file status before and after `cat > "$TARGET"`.
 */
export function buildSandboxWriteFileScript(
  relPath: string,
  workspaceDir: string = SANDBOX_WORKSPACE_DIR,
): string {
  const normalized = assertSafeSandboxRelPath(relPath);
  const quotedWs = shellSingleQuote(workspaceDir);
  const segments = normalized.split("/");

  const lines: string[] = [
    "set -eu",
    `WS=$(cd -- ${quotedWs} && pwd -P)`,
  ];

  let relAccum = "";
  for (let i = 0; i < segments.length; i++) {
    relAccum = relAccum ? `${relAccum}/${segments[i]}` : segments[i];
    const segExpr = `"$WS/"${shellSingleQuote(relAccum)}`;
    lines.push(
      `if [ -L ${segExpr} ]; then`,
      `  printf '%s\\n' ${shellSingleQuote(`Symlink escapes or is not permitted in sandbox workspace write path: ${normalized}`)} >&2`,
      "  exit 3",
      "fi",
    );
    if (i < segments.length - 1) {
      lines.push(
        `if [ ! -e ${segExpr} ]; then`,
        `  mkdir -- ${segExpr}`,
        `elif [ ! -d ${segExpr} ]; then`,
        `  printf '%s\\n' ${shellSingleQuote(`Parent path is not a directory in sandbox workspace: ${normalized}`)} >&2`,
        "  exit 4",
        "fi",
      );
    }
  }

  const targetExpr = `"$WS/"${shellSingleQuote(normalized)}`;
  lines.push(
    `TARGET=${targetExpr}`,
    'PARENT=$(dirname -- "$TARGET")',
    "if command -v realpath >/dev/null 2>&1; then",
    '  REAL_PARENT=$(realpath -- "$PARENT" 2>/dev/null || realpath "$PARENT")',
    "elif command -v readlink >/dev/null 2>&1; then",
    '  REAL_PARENT=$(readlink -f -- "$PARENT" 2>/dev/null || readlink -f "$PARENT")',
    "elif command -v python3 >/dev/null 2>&1; then",
    '  REAL_PARENT=$(python3 -c \'import os,sys; print(os.path.realpath(sys.argv[1]))\' "$PARENT")',
    "else",
    '  REAL_PARENT=$(cd -- "$PARENT" && pwd -P)',
    "fi",
    'case "$REAL_PARENT" in',
    '  "$WS"|"$WS"/*) ;;',
    "  *)",
    `    printf '%s\\n' ${shellSingleQuote(`Parent directory escapes sandbox workspace: ${normalized}`)} >&2`,
    "    exit 3",
    "    ;;",
    "esac",
    'if [ -L "$TARGET" ]; then',
    `  printf '%s\\n' ${shellSingleQuote(`Symlink escapes or is not permitted in sandbox workspace write path: ${normalized}`)} >&2`,
    "  exit 3",
    "fi",
    'if [ -e "$TARGET" ] && [ ! -f "$TARGET" ]; then',
    `  printf '%s\\n' ${shellSingleQuote(`Sandbox path is not a regular file: ${normalized}`)} >&2`,
    "  exit 5",
    "fi",
    'cat > "$TARGET"',
    'if [ -L "$TARGET" ] || [ ! -f "$TARGET" ]; then',
    `  printf '%s\\n' ${shellSingleQuote(`Sandbox path is not a regular file: ${normalized}`)} >&2`,
    "  exit 5",
    "fi",
  );

  return lines.join("\n");
}

export type ExecOptions = SandboxExecOptions;
export type ExecResult = SandboxExecResult;
