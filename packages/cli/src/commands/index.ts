import fs from "node:fs";
import path from "node:path";
import { parseArgs } from "node:util";
import {
  AccountInfoError,
  DEFAULT_AESOTERIC_BASE_URL,
  DEFAULT_AESOTERIC_MODEL,
  DEFAULT_EFFORT,
  DEFAULT_FINDER_CONCURRENCY,
  DEFAULT_INLINE_DIFF_MAX_CHARS,
  DEFAULT_MAX_TOKENS,
  DEFAULT_MAX_TURNS_FINDER_BY_LEVEL,
  DEFAULT_MAX_TURNS_VERIFIER,
  DEFAULT_MIN_CONFIDENCE,
  DEFAULT_PER_TURN_TIMEOUT_MS,
  DEFAULT_PREWARM_FALLBACK_MS,
  DEFAULT_REVIEW_TIMEOUT_MS,
  DEFAULT_STREAM_TIMEOUT_MS,
  DEFAULT_TEMPERATURE,
  DEFAULT_TOP_P,
  DEFAULT_VERIFIER_CONCURRENCY,
  GitDiffContextSource,
  GitHubPrContextSource,
  LOCAL_TENANT_SCOPE,
  LocalSqliteStore,
  UltrareviewBundleContextSource,
  assertApiKeyConfigured,
  assertWriteAuthorized,
  buildFixFindingsPrompt,
  buildSharedUserPrPrefix,
  buildTrustedSystemPrompt,
  canonicalFindingToPipeline,
  countFinderStatuses,
  createLocalWriteAuthorization,
  extractUniqueReviewErrors,
  fetchAccountInfo,
  formatAccountInfo,
  formatAgentNdjsonEvent,
  formatSarifJson,
  formatStrippedPathsNotice,
  generateThreatModel,
  hasFindingsAtOrAboveSeverity,
  isFindingSeverity,
  isTotalReviewFailure,
  redactApiKey,
  remediateFindings,
  resolveAccountEndpoints,
  runAesotericReview,
  runAgentWorkflow,
  runReviewWorkflow,
  runUltrareviewWorkflow,
  scanRepository,
  triageExternalAlert,
  validateFindingsInSandbox,
  type Finding,
  type FindingSeverity,
  type PipelineFinding,
  type ReasoningEffort,
  type ReviewLevelSetting,
  type SandboxValidationReport,
  type SimpleJsonSchema,
  type WriteTargetKind,
} from "@aesoteric/core";
import { openBrowser, runBrowserDeviceAuth, type OpenBrowserOptions } from "../auth/device-auth.js";
import { loadCliConfig, resolveEffectiveSettings, saveCliConfig } from "../config/index.js";
import { EXIT_ERROR, EXIT_FAIL_ON, EXIT_OK, EXIT_SIGINT } from "../exit-codes.js";
import {
  formatCanSpendWarning,
  formatVerifiedAccountLine,
  runInstallGitHubActionCommand,
} from "./install-github-action.js";

export type CliSubcommand =
  | "version"
  | "login"
  | "account"
  | "whoami"
  | "install-github-action"
  | "install-action"
  | "review"
  | "ultrareview"
  | "agent"
  | "fix"
  | "security"
  | "threat-model"
  | "scan"
  | "validate"
  | "remediate"
  | "triage-alert";

export const CLI_SUBCOMMANDS: readonly CliSubcommand[] = [
  "version",
  "login",
  "account",
  "whoami",
  "install-github-action",
  "install-action",
  "review",
  "ultrareview",
  "agent",
  "fix",
  "security",
  "threat-model",
  "scan",
  "validate",
  "remediate",
  "triage-alert",
];

let cachedCliVersion: string | undefined;

export function getCliVersion(): string {
  if (cachedCliVersion !== undefined) return cachedCliVersion;
  try {
    const pkgUrl = new URL("../../package.json", import.meta.url);
    const raw = fs.readFileSync(pkgUrl, "utf8");
    const parsed = JSON.parse(raw) as { version?: unknown };
    if (typeof parsed.version === "string" && parsed.version.trim()) {
      cachedCliVersion = parsed.version.trim();
      return cachedCliVersion;
    }
  } catch {
    // Fallback if package.json cannot be read
  }
  cachedCliVersion = "0.0.0";
  return cachedCliVersion;
}

export interface CliIo {
  stdout?: (chunk: string) => void;
  stderr?: (chunk: string) => void;
}

export function resolveCliSubcommand(argv: readonly string[]): {
  subcommand: CliSubcommand;
  rest: string[];
  explicit: boolean;
} {
  const first = argv[0];
  if (first && (CLI_SUBCOMMANDS as readonly string[]).includes(first)) {
    return {
      subcommand: first as CliSubcommand,
      rest: argv.slice(1),
      explicit: true,
    };
  }
  return {
    subcommand: "review",
    rest: [...argv],
    explicit: false,
  };
}

export function parsePositiveIntFlag(
  name: string,
  raw: string | undefined,
  bounds?: { min?: number; max?: number },
): number | undefined {
  if (raw === undefined) return undefined;
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error(`Invalid ${name}: value must not be empty`);
  }
  const parsed = Number(trimmed);
  const min = bounds?.min ?? 1;
  const max = bounds?.max ?? Number.MAX_SAFE_INTEGER;
  if (!Number.isFinite(parsed) || !Number.isInteger(parsed) || parsed < min || parsed > max) {
    const rangeDesc = bounds?.max !== undefined ? `${min}..${max}` : `>= ${min}`;
    throw new Error(`Invalid ${name}: ${JSON.stringify(raw)} (expected finite integer in range ${rangeDesc})`);
  }
  return parsed;
}

function parseEffort(val: string | undefined, fallback: ReasoningEffort): ReasoningEffort {
  const chosen = val ?? fallback;
  const allowed: ReasoningEffort[] = ["none", "low", "medium", "high", "xhigh", "max"];
  if (!allowed.includes(chosen as ReasoningEffort)) {
    throw new Error(`Invalid reasoning effort: ${chosen}`);
  }
  return chosen as ReasoningEffort;
}

function parseLevel(val: string | undefined): ReviewLevelSetting {
  if (!val) return "auto";
  const normalized = val.trim().toLowerCase();
  const allowed: ReviewLevelSetting[] = ["auto", "quick", "standard", "deep", "ultra"];
  if (!allowed.includes(normalized as ReviewLevelSetting)) {
    throw new Error(`Invalid review level: ${val} (expected auto|quick|standard|deep|ultra)`);
  }
  return normalized as ReviewLevelSetting;
}

function parseFailOn(val: string | undefined): FindingSeverity | undefined {
  if (!val) return undefined;
  const lower = val.trim().toLowerCase();
  if (!isFindingSeverity(lower)) {
    throw new Error(`Invalid --fail-on severity: ${val} (expected critical|high|medium|low|info)`);
  }
  return lower;
}

function writeOutputFile(filePath: string, content: string): void {
  const resolved = path.resolve(filePath);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  fs.writeFileSync(resolved, content, "utf8");
}

export function formatUnifiedHelp(): string {
  return [
    "Aesoteric CLI — Open-Source Multi-Agent Code Review, Automation & Daybreak Security",
    "",
    "Usage:",
    "  aesoteric <command> [options]",
    "  aesoteric --version | -v | -V",
    "",
    "Commands:",
    "  version                            Print CLI version (--version, -v, -V)",
    "  login                              Sign in via 1-click browser login or save API key (~/.config/aesoteric/config.json)",
    "  account [--json] [--api-key <key>] [--base-url <url>]",
    "                                     Inspect active account, bound staking wallet, daily allowance, and billing status",
    "  whoami                             Alias for account",
    "  install-github-action [options]    1-click installer for aesoteric-labs/aesoteric-action@v1 workflow & GitHub secret",
    "  install-action                     Alias for install-github-action",
    "  review [options]                   Multi-agent code & security review (--uncommitted | --base | --commit | --pr | --base..--head)",
    "  ultrareview [options]              Deep multi-rollout review with secret-scanned bundle & optional sandbox PoC",
    "  agent --prompt <text> [options]    General read-only or write-authorized agent loop (--json-schema, --write)",
    "  fix --session <id> [options]       Apply & verify fixes for findings saved from a previous review session",
    "  security <subcommand> [options]    Daybreak security workflows: threat-model | scan | validate | remediate | triage-alert",
    "",
    "Exit Codes:",
    "  0    Success (no --fail-on threshold breached)",
    "  1    Runtime, argument, authorization, or configuration error",
    "  2    --fail-on <severity> threshold breached",
    "  130  Interrupted (SIGINT / SIGTERM)",
    "",
    `Sampling defaults: model=${DEFAULT_AESOTERIC_MODEL}, temp=${DEFAULT_TEMPERATURE}, top_p=${DEFAULT_TOP_P}, max_tokens=${DEFAULT_MAX_TOKENS}`,
  ].join("\n");
}

function reviewUsage(): string {
  return [
    "Usage: aesoteric review [options]",
    "",
    "Targets (choose one):",
    "  --uncommitted                Review uncommitted changes against HEAD",
    "  --base <ref>                 Review changes from <ref>..HEAD (or <ref>..--head when --head is given)",
    "  --commit <sha>               Review a single commit (<sha>~1..<sha>)",
    "  --pr <number>                Review a GitHub PR (uses local gh CLI into ephemeral worktree when --head omitted)",
    "  --repo <path>                Path to git repository (default: current directory)",
    "  --head <sha>                 Explicit head commit SHA/ref (with --base for range review)",
    "",
    "Output & Automation:",
    "  --json                       Print canonical ReviewReport JSON to stdout",
    "  --sarif                      Print deterministic SARIF 2.1.0 JSON to stdout",
    "  --agent                      Emit NDJSON progress + Finding events (clean stderr)",
    "  --prompt-only                Print assembled trusted system + untrusted snapshot prompt without calling LLM",
    "  --fail-on <severity>         Exit with code 2 if any finding >= critical|high|medium|low|info",
    "  --out-md <path>              Write Markdown review to file",
    "  --out-json <path>            Write full structured JSON result + telemetry to file",
    "  --out-sarif <path>           Write SARIF 2.1.0 report to file",
    "  --session <id>               Explicit session ID for LocalSqliteStore",
    "  --ephemeral                  Delete local checkpoints & session findings on exit",
    "  --fix                        Apply fixes after review (local targets only; refused on --pr unless --sandbox)",
    "  --sandbox                    Run --fix or PoC validation inside air-gapped DockerSandboxRunner (--network=none)",
    "",
    "Review & Model Options:",
    "  --title <text>               PR or review title",
    "  --body <text>                PR description text",
    "  --body-file <path>           Read PR description from a file",
    "  --prompt <text>              Optional extra trusted operator review instructions",
    "  --instructions <text>        Alias for --prompt (extra trusted operator review instructions)",
    `  --model <id>                 Model ID (default: ${DEFAULT_AESOTERIC_MODEL})`,
    `  --base-url <url>             API base URL (default: ${DEFAULT_AESOTERIC_BASE_URL})`,
    "  --level <mode>               auto|quick|standard|deep|ultra (default: auto; ultra aliases deep)",
    `  --effort <lvl>               Unified effort: none|low|medium|high|xhigh|max (default: ${DEFAULT_EFFORT})`,
    "  --finder-effort <lvl>        Override Finder effort",
    "  --verifier-effort <lvl>      Override Verifier effort",
    `  --min-confidence <0-100>     Minimum verifier confidence (default: ${DEFAULT_MIN_CONFIDENCE})`,
    `  --finder-concurrency <n>     Max concurrent Finders (default: ${DEFAULT_FINDER_CONCURRENCY})`,
    `  --verifier-concurrency <n>   Max concurrent Verifiers (default: ${DEFAULT_VERIFIER_CONCURRENCY})`,
    `  --max-tokens <n>             Max output tokens per turn (default: ${DEFAULT_MAX_TOKENS})`,
    `  --max-turns-finder <n>       Max turns per Finder (default: quick=${DEFAULT_MAX_TURNS_FINDER_BY_LEVEL.quick}, standard=${DEFAULT_MAX_TURNS_FINDER_BY_LEVEL.standard}, deep=${DEFAULT_MAX_TURNS_FINDER_BY_LEVEL.deep})`,
    `  --max-turns-verifier <n>     Max turns per Verifier (default: ${DEFAULT_MAX_TURNS_VERIFIER})`,
    `  --inline-diff-max-chars <n>  Diff inline threshold (default: ${DEFAULT_INLINE_DIFF_MAX_CHARS})`,
    `  --per-turn-timeout-ms <ms>   Per-turn timeout ms (default: ${DEFAULT_PER_TURN_TIMEOUT_MS})`,
    `  --stream-timeout-ms <ms>     Idle-chunk stream timeout ms (default: ${DEFAULT_STREAM_TIMEOUT_MS})`,
    `  --timeout-ms <ms>            Overall wall-clock timeout ms (default: ${DEFAULT_REVIEW_TIMEOUT_MS})`,
    `  --stagger-ms <ms>            Pre-warm fallback barrier ms (default: ${DEFAULT_PREWARM_FALLBACK_MS})`,
    "  --no-triage                  Disable Stage 0 dynamic Triage",
    "  --no-multi-rollout           Disable dual-rollout consensus",
    "  --no-tie-breaker             Disable Stage 2B Adversarial Tie-Breaker",
    "  --threat-model <path>        Override THREAT_MODEL.md path",
    "  --static-check               Run optional read-only static analyzers (e.g. ruff)",
    "  --validate-sandbox           Validate high-signal findings in air-gapped Docker sandbox",
    "  --remediate                  Generate sandbox-verified remediation patches",
    "  --sandbox-image <img:tag>    Explicit Docker sandbox image",
    "  --out-dir <dir>              Directory for generated .patch files",
    "  --strict-zdr                 Send x-prompt-cache-retention: none",
    "  --verbose                    Log verbose telemetry to stderr",
    "  --help, -h                   Show this help",
  ].join("\n");
}

export interface LoginCommandDeps {
  fetchImpl?: typeof fetch;
  openBrowserImpl?: (url: string, options?: OpenBrowserOptions) => Promise<boolean> | boolean;
  sleepImpl?: (ms: number, signal?: AbortSignal) => Promise<void>;
  nowImpl?: () => number;
  isTTY?: boolean;
  env?: NodeJS.ProcessEnv;
  platform?: NodeJS.Platform;
  accountCheckTimeoutMs?: number;
}

const UNSAFE_API_KEY_CHARS = /[\s\x00-\x1f\x7f]/;

function assertValidApiKeyValue(apiKey: string, sourceLabel: string): void {
  if (UNSAFE_API_KEY_CHARS.test(apiKey)) {
    throw new Error(
      `Invalid ${sourceLabel}: API key must not contain whitespace or control characters.`,
    );
  }
}

function createSanitizedBrowserEnv(env: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const sanitized: NodeJS.ProcessEnv = { ...env };
  delete sanitized.AESOTERIC_API_KEY;
  delete sanitized.INPUT_API_KEY;
  return sanitized;
}

function formatLoginUsage(): string {
  return [
    "Usage: aesoteric login [options]",
    "       aesoteric login --api-key <key> [--base-url <url>] [--model <id>] [--effort <lvl>]",
    "       aesoteric login --show",
    "",
    "Options:",
    "  --browser             Open browser for 1-click device-code login (default in interactive TTY when no API key is given)",
    "  --no-browser          Disable browser login (require --api-key, AESOTERIC_API_KEY, or config flags)",
    "  --api-key <key>       Save an existing Aesoteric API key directly",
    `  --base-url <url>      API base URL (default: ${DEFAULT_AESOTERIC_BASE_URL})`,
    `  --model <id>          Default model ID (default: ${DEFAULT_AESOTERIC_MODEL})`,
    `  --effort <lvl>        Default reasoning effort: none|low|medium|high|xhigh|max (default: ${DEFAULT_EFFORT})`,
    "  --config <path>       Custom config file path (default: ~/.config/aesoteric/config.json)",
    "  --show                Print saved configuration (API key masked)",
    "  --help, -h            Show this help",
  ].join("\n");
}

export async function runLoginCommand(
  args: string[],
  io: CliIo = {},
  abortSignal?: AbortSignal,
  customDeps: Partial<LoginCommandDeps> = {},
): Promise<number> {
  const out = io.stdout ?? ((s: string) => process.stdout.write(s));
  const errOut = io.stderr ?? ((s: string) => process.stderr.write(s));
  const { values } = parseArgs({
    args,
    options: {
      "api-key": { type: "string" },
      "base-url": { type: "string" },
      model: { type: "string" },
      effort: { type: "string" },
      config: { type: "string" },
      browser: { type: "boolean", default: false },
      "no-browser": { type: "boolean", default: false },
      show: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
    strict: true,
  });

  if (values.help) {
    out(formatLoginUsage() + "\n");
    return EXIT_OK;
  }

  if (values.show) {
    const cfg = loadCliConfig(values.config);
    const masked = {
      ...cfg,
      ...(cfg.apiKey ? { apiKey: `${cfg.apiKey.slice(0, 6)}...(${cfg.apiKey.length} chars)` } : {}),
    };
    out(JSON.stringify(masked, null, 2) + "\n");
    return EXIT_OK;
  }

  if (values.browser && values["no-browser"]) {
    throw new Error("Cannot combine --browser and --no-browser.");
  }
  if (values["api-key"] !== undefined && !values["api-key"].trim()) {
    throw new Error("Invalid --api-key: value must not be empty.");
  }
  if (values["base-url"] !== undefined && !values["base-url"].trim()) {
    throw new Error("Invalid --base-url: value must not be empty.");
  }
  if (values.model !== undefined && !values.model.trim()) {
    throw new Error("Invalid --model: value must not be empty.");
  }
  if (values.browser && values["api-key"]) {
    throw new Error(
      "Cannot combine --browser and --api-key. Use --browser for 1-click browser login or --api-key to save an existing key.",
    );
  }

  const parsedEffort =
    values.effort !== undefined ? parseEffort(values.effort, DEFAULT_EFFORT) : undefined;
  const trimmedBaseUrl = values["base-url"]?.trim();
  if (trimmedBaseUrl) {
    resolveAccountEndpoints(trimmedBaseUrl);
  }

  const env = customDeps.env ?? process.env;
  const platform = customDeps.platform ?? process.platform;
  const fetchImpl = customDeps.fetchImpl ?? globalThis.fetch;
  const openBrowserImpl = customDeps.openBrowserImpl ?? openBrowser;
  const isTTY = customDeps.isTTY ?? Boolean(process.stdin.isTTY);

  const flagApiKey = values["api-key"]?.trim();
  if (flagApiKey) {
    assertValidApiKeyValue(flagApiKey, "--api-key");
  }
  const envApiKey = env.AESOTERIC_API_KEY?.trim();
  const hasConfigUpdates = Boolean(trimmedBaseUrl || values.model?.trim() || parsedEffort);
  const existingConfig = loadCliConfig(values.config);

  // When an API key is already saved and the user passes only config-update flags
  // (without --browser or --api-key), update those settings directly without
  // re-running browser auth or clobbering the saved key with AESOTERIC_API_KEY env.
  if (!values.browser && !flagApiKey && hasConfigUpdates && existingConfig.apiKey) {
    const savedPath = saveCliConfig(
      {
        ...(trimmedBaseUrl ? { baseUrl: trimmedBaseUrl } : {}),
        ...(values.model?.trim() ? { model: values.model.trim() } : {}),
        ...(parsedEffort ? { effort: parsedEffort } : {}),
      },
      values.config,
    );
    out(`Saved Aesoteric configuration to ${savedPath} (mode 0600).\n`);
    return EXIT_OK;
  }

  const directApiKey = flagApiKey || envApiKey;
  const effectiveBaseUrl =
    trimmedBaseUrl ||
    env.AESOTERIC_BASE_URL?.trim() ||
    existingConfig.baseUrl ||
    DEFAULT_AESOTERIC_BASE_URL;

  const shouldUseBrowser =
    !values["no-browser"] && (values.browser || (!directApiKey && isTTY));

  if (shouldUseBrowser) {
    const endpoints = resolveAccountEndpoints(effectiveBaseUrl);
    const authResult = await runBrowserDeviceAuth({
      apiOrigin: endpoints.originBase,
      fetchImpl,
      stdout: out,
      stderr: errOut,
      platform,
      env: createSanitizedBrowserEnv(env),
      openBrowserImpl,
      sleepImpl: customDeps.sleepImpl,
      nowImpl: customDeps.nowImpl,
      signal: abortSignal,
      clientLabel: "aesoteric-cli",
      commandHint: "aesoteric login",
    });

    const savedPath = saveCliConfig(
      {
        apiKey: authResult.apiKey,
        ...(trimmedBaseUrl ? { baseUrl: trimmedBaseUrl } : {}),
        ...(values.model?.trim() ? { model: values.model.trim() } : {}),
        ...(parsedEffort ? { effort: parsedEffort } : {}),
      },
      values.config,
    );
    if (existingConfig.apiKey && existingConfig.apiKey !== authResult.apiKey) {
      out(`Replaced existing saved API key (...${existingConfig.apiKey.slice(-4)}).\n`);
    }
    out(`Saved Aesoteric configuration to ${savedPath} (mode 0600).\n`);

    try {
      const accountInfo = await fetchAccountInfo({
        apiKey: authResult.apiKey,
        baseUrl: effectiveBaseUrl,
        abortSignal,
        fetchImpl,
        ...(customDeps.accountCheckTimeoutMs !== undefined
          ? { timeoutMs: customDeps.accountCheckTimeoutMs }
          : {}),
      });
      out(`${formatVerifiedAccountLine(accountInfo)}\n`);
      const canSpendWarning = formatCanSpendWarning(accountInfo.summary);
      if (canSpendWarning) {
        errOut(`\n${canSpendWarning}\n`);
      }
    } catch (err) {
      if (abortSignal?.aborted) throw err;
      const msg = err instanceof Error ? err.message : String(err);
      errOut(
        `Warning: Saved minted API key, but account verification failed (${redactApiKey(msg, authResult.apiKey)}). Run \`aesoteric account\` to check status.\n`,
      );
    }

    return EXIT_OK;
  }

  if (!directApiKey) {
    if (values["no-browser"] && hasConfigUpdates) {
      const savedPath = saveCliConfig(
        {
          ...(trimmedBaseUrl ? { baseUrl: trimmedBaseUrl } : {}),
          ...(values.model?.trim() ? { model: values.model.trim() } : {}),
          ...(parsedEffort ? { effort: parsedEffort } : {}),
        },
        values.config,
      );
      out(`Saved Aesoteric configuration to ${savedPath} (mode 0600).\n`);
      return EXIT_OK;
    }
    if (values["no-browser"]) {
      throw new Error(
        "Browser login disabled (--no-browser). Provide --api-key <key>, set AESOTERIC_API_KEY, or re-run without --no-browser for 1-click browser login.",
      );
    }
    throw new Error(
      "Non-interactive terminal detected. Provide --api-key <key>, set AESOTERIC_API_KEY, or pass --browser to start 1-click browser login.",
    );
  }

  if (!flagApiKey && envApiKey) {
    assertValidApiKeyValue(envApiKey, "AESOTERIC_API_KEY");
    out("Using AESOTERIC_API_KEY from environment (pass --browser for 1-click browser login).\n");
  }

  const savedPath = saveCliConfig(
    {
      apiKey: directApiKey,
      ...(trimmedBaseUrl ? { baseUrl: trimmedBaseUrl } : {}),
      ...(values.model?.trim() ? { model: values.model.trim() } : {}),
      ...(parsedEffort ? { effort: parsedEffort } : {}),
    },
    values.config,
  );
  if (existingConfig.apiKey && existingConfig.apiKey !== directApiKey) {
    out(`Replaced existing saved API key (...${existingConfig.apiKey.slice(-4)}).\n`);
  }
  out(`Saved Aesoteric configuration to ${savedPath} (mode 0600).\n`);

  try {
    const accountInfo = await fetchAccountInfo({
      apiKey: directApiKey,
      baseUrl: effectiveBaseUrl,
      abortSignal,
      fetchImpl,
      timeoutMs: customDeps.accountCheckTimeoutMs ?? 5_000,
    });
    out(`${formatVerifiedAccountLine(accountInfo)}\n`);
    const canSpendWarning = formatCanSpendWarning(accountInfo.summary);
    if (canSpendWarning) {
      errOut(`\n${canSpendWarning}\n`);
    }
  } catch (err) {
    if (abortSignal?.aborted) throw err;
    if (err instanceof AccountInfoError && err.code === "unauthorized") {
      errOut(
        "Warning: Saved API key could not be verified (invalid or revoked API key). Manage keys at https://app.aesoteric.ai/keys or run `aesoteric account`.\n",
      );
    } else {
      const msg = err instanceof Error ? err.message : String(err);
      errOut(
        `Note: Saved API key locally; could not verify account status (${redactApiKey(msg, directApiKey)}). Run \`aesoteric account\` later to check.\n`,
      );
    }
  }

  return EXIT_OK;
}

async function runAccountCommand(
  args: string[],
  io: CliIo,
  abortSignal?: AbortSignal,
): Promise<number> {
  const out = io.stdout ?? ((s: string) => process.stdout.write(s));
  const { values } = parseArgs({
    args,
    options: {
      json: { type: "boolean", default: false },
      "api-key": { type: "string" },
      "base-url": { type: "string" },
      config: { type: "string" },
      help: { type: "boolean", short: "h", default: false },
    },
    strict: true,
  });

  if (values.help) {
    out(
      [
        "Usage: aesoteric account [--json] [--api-key <key>] [--base-url <url>]",
        "       aesoteric whoami  (alias for account)",
        "",
        "Options:",
        "  --json                Print clean JSON response with source ('account' | 'key') and data payload",
        "  --api-key <key>       API key override (default: AESOTERIC_API_KEY or ~/.config/aesoteric/config.json)",
        `  --base-url <url>      API base URL override (default: AESOTERIC_BASE_URL, config, or ${DEFAULT_AESOTERIC_BASE_URL})`,
        "  --config <path>       Custom config file path (default: ~/.config/aesoteric/config.json)",
        "  --help, -h            Show this help",
      ].join("\n") + "\n",
    );
    return EXIT_OK;
  }

  if (values["api-key"] !== undefined && !values["api-key"].trim()) {
    throw new Error("Invalid --api-key: value must not be empty.");
  }
  if (values["base-url"] !== undefined && !values["base-url"].trim()) {
    throw new Error("Invalid --base-url: value must not be empty.");
  }

  const effective = resolveEffectiveSettings(
    {
      apiKey: values["api-key"],
      baseUrl: values["base-url"],
    },
    values.config,
  );

  if (!effective.apiKey) {
    throw new Error(
      "No API key configured. Run 'aesoteric login --api-key <key>' or set AESOTERIC_API_KEY.",
    );
  }

  const result = await fetchAccountInfo({
    apiKey: effective.apiKey,
    baseUrl: effective.baseUrl,
    abortSignal,
  });

  if (values.json) {
    const payload = {
      source: result.source,
      endpoint: result.endpoint,
      ...(result.fallbackReason ? { fallback_reason: result.fallbackReason } : {}),
      data: result.data,
    };
    out(JSON.stringify(payload, null, 2) + "\n");
    return EXIT_OK;
  }

  out(formatAccountInfo(result) + "\n");
  return EXIT_OK;
}

async function runReviewCommand(
  args: string[],
  explicitSubcommand: boolean,
  io: CliIo,
  abortSignal?: AbortSignal,
): Promise<number> {
  const out = io.stdout ?? ((s: string) => process.stdout.write(s));
  const errOut = io.stderr ?? ((s: string) => process.stderr.write(s));

  if (!explicitSubcommand && (args.length === 0 || args.includes("--help") || args.includes("-h"))) {
    out(formatUnifiedHelp() + "\n");
    return EXIT_OK;
  }

  const { values } = parseArgs({
    args,
    options: {
      repo: { type: "string" },
      uncommitted: { type: "boolean", default: false },
      base: { type: "string" },
      head: { type: "string" },
      commit: { type: "string" },
      pr: { type: "string" },
      title: { type: "string" },
      body: { type: "string" },
      "body-file": { type: "string" },
      prompt: { type: "string" },
      instructions: { type: "string" },
      model: { type: "string" },
      "base-url": { type: "string" },
      level: { type: "string" },
      effort: { type: "string" },
      "finder-effort": { type: "string" },
      "verifier-effort": { type: "string" },
      "min-confidence": { type: "string" },
      "finder-concurrency": { type: "string" },
      "verifier-concurrency": { type: "string" },
      "max-tokens": { type: "string" },
      "max-turns-finder": { type: "string" },
      "max-turns-verifier": { type: "string" },
      "inline-diff-max-chars": { type: "string" },
      "per-turn-timeout-ms": { type: "string" },
      "stream-timeout-ms": { type: "string" },
      "timeout-ms": { type: "string" },
      "stagger-ms": { type: "string" },
      "no-triage": { type: "boolean", default: false },
      "no-multi-rollout": { type: "boolean", default: false },
      "no-tie-breaker": { type: "boolean", default: false },
      "threat-model": { type: "string" },
      "static-check": { type: "boolean", default: false },
      "validate-sandbox": { type: "boolean", default: false },
      remediate: { type: "boolean", default: false },
      fix: { type: "boolean", default: false },
      sandbox: { type: "boolean", default: false },
      "sandbox-image": { type: "string" },
      "out-dir": { type: "string" },
      "strict-zdr": { type: "boolean", default: false },
      json: { type: "boolean", default: false },
      sarif: { type: "boolean", default: false },
      agent: { type: "boolean", default: false },
      "prompt-only": { type: "boolean", default: false },
      "fail-on": { type: "string" },
      session: { type: "string" },
      ephemeral: { type: "boolean", default: false },
      "out-md": { type: "string" },
      "out-json": { type: "string" },
      "out-sarif": { type: "string" },
      verbose: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
    strict: true,
  });

  if (values.help) {
    out(reviewUsage() + "\n");
    return EXIT_OK;
  }

  const failOn = parseFailOn(values["fail-on"]);
  const prNumber = parsePositiveIntFlag("--pr", values.pr, { min: 1 });
  const repoPath = path.resolve(values.repo ?? process.cwd());
  const isRemotePrTarget = Boolean(prNumber && !values.head);

  // Enforce write-actor gate BEFORE running anything when --fix is requested.
  // Host working-tree edits via runAgentWorkflow are NEVER permitted on remote PR targets;
  // `--pr <n> --fix --sandbox` runs strictly inside air-gapped Docker remediation (emitting .patch files).
  if (values.fix) {
    const targetKind: WriteTargetKind = isRemotePrTarget
      ? "pr"
      : values.commit
        ? "commit"
        : values.base
          ? "base"
          : "uncommitted";
    if (isRemotePrTarget && !values.sandbox) {
      assertWriteAuthorized(
        createLocalWriteAuthorization({
          targetKind: "pr",
          sandboxed: false,
        }),
      );
    } else if (!isRemotePrTarget) {
      assertWriteAuthorized(
        createLocalWriteAuthorization({
          targetKind,
          sandboxed: false,
        }),
      );
    }
  }

  const prBody = values["body-file"]
    ? fs.readFileSync(path.resolve(values["body-file"]), "utf8")
    : (values.body ?? "");
  const extraInstructions =
    [values.prompt?.trim(), values.instructions?.trim()].filter(Boolean).join("\n\n") || undefined;

  // Build ContextSource
  const source =
    values.base && values.head
      ? new GitDiffContextSource({
          repoPath,
          target: { mode: "range", baseSha: values.base, headSha: values.head },
          title: values.title,
          body: prBody,
          prNumber,
          threatModelPath: values["threat-model"] ? path.resolve(values["threat-model"]) : undefined,
          staticCheck: values["static-check"] ?? false,
        })
      : isRemotePrTarget
        ? new GitHubPrContextSource({
            repoPath,
            prNumber: prNumber!,
            threatModelPath: values["threat-model"] ? path.resolve(values["threat-model"]) : undefined,
            staticCheck: values["static-check"] ?? false,
          })
        : values.commit
          ? new GitDiffContextSource({
              repoPath,
              target: { mode: "commit", commitSha: values.commit },
              title: values.title,
              body: prBody,
              prNumber,
              threatModelPath: values["threat-model"] ? path.resolve(values["threat-model"]) : undefined,
              staticCheck: values["static-check"] ?? false,
            })
          : values.base
            ? new GitDiffContextSource({
                repoPath,
                target: { mode: "base", baseRef: values.base },
                title: values.title,
                body: prBody,
                prNumber,
                threatModelPath: values["threat-model"] ? path.resolve(values["threat-model"]) : undefined,
                staticCheck: values["static-check"] ?? false,
              })
            : new GitDiffContextSource({
                repoPath,
                target: { mode: "uncommitted" },
                title: values.title,
                body: prBody,
                prNumber,
                threatModelPath: values["threat-model"] ? path.resolve(values["threat-model"]) : undefined,
                staticCheck: values["static-check"] ?? false,
              });

  if (values["prompt-only"]) {
    const snap = await source.load();
    try {
      if (!snap.prSnapshot) {
        throw new Error("Unable to build prompt snapshot for target.");
      }
      if (!values.agent && snap.prSnapshot.warnings.length > 0) {
        for (const warning of snap.prSnapshot.warnings) {
          errOut(`${warning}\n`);
        }
      }
      const inlineMax =
        parsePositiveIntFlag("--inline-diff-max-chars", values["inline-diff-max-chars"], { min: 0 }) ??
        DEFAULT_INLINE_DIFF_MAX_CHARS;
      const sys = buildTrustedSystemPrompt(snap.prSnapshot, extraInstructions);
      const user = buildSharedUserPrPrefix(snap.prSnapshot, inlineMax);
      out(`=== SYSTEM PROMPT ===\n${sys}\n\n=== SHARED USER SNAPSHOT ===\n${user}\n`);
      return EXIT_OK;
    } finally {
      if (snap.cleanup) await snap.cleanup();
    }
  }

  const effective = resolveEffectiveSettings({
    baseUrl: values["base-url"],
    model: values.model,
    effort: values.effort as ReasoningEffort | undefined,
  });
  const level = parseLevel(values.level);
  const unifiedEffort = parseEffort(values.effort, effective.effort);
  const finderEffort = parseEffort(values["finder-effort"], unifiedEffort);
  const verifierEffort = parseEffort(values["verifier-effort"], unifiedEffort);
  const minConfidence = parsePositiveIntFlag("--min-confidence", values["min-confidence"], { min: 0, max: 100 });
  const finderConcurrency = parsePositiveIntFlag("--finder-concurrency", values["finder-concurrency"], { min: 1, max: 64 });
  const verifierConcurrency = parsePositiveIntFlag("--verifier-concurrency", values["verifier-concurrency"], { min: 1, max: 64 });
  const maxTokensPerTurn = parsePositiveIntFlag("--max-tokens", values["max-tokens"], { min: 1 });
  const maxTurnsFinder = parsePositiveIntFlag("--max-turns-finder", values["max-turns-finder"], { min: 1, max: 5000 });
  const maxTurnsVerifier = parsePositiveIntFlag("--max-turns-verifier", values["max-turns-verifier"], { min: 1, max: 5000 });
  const inlineDiffMaxChars = parsePositiveIntFlag("--inline-diff-max-chars", values["inline-diff-max-chars"], { min: 0 });
  const perTurnTimeoutMs = parsePositiveIntFlag("--per-turn-timeout-ms", values["per-turn-timeout-ms"], { min: 1 });
  const streamTimeoutMs = parsePositiveIntFlag("--stream-timeout-ms", values["stream-timeout-ms"], { min: 1 });
  const reviewTimeoutMs = parsePositiveIntFlag("--timeout-ms", values["timeout-ms"], { min: 1 });
  const staggerMs = parsePositiveIntFlag("--stagger-ms", values["stagger-ms"], { min: 0 });
  const emitAgent = (ev: Parameters<typeof formatAgentNdjsonEvent>[0]) => {
    if (values.agent) out(formatAgentNdjsonEvent(ev));
  };
  try {
    assertApiKeyConfigured(effective.apiKey, effective.baseUrl);
  } catch (err) {
    if (values.agent) {
      const msg = err instanceof Error ? err.message : String(err);
      emitAgent({ type: "error", message: msg, code: "MISSING_API_KEY" });
      return EXIT_ERROR;
    }
    throw err;
  }

  const store = values.ephemeral ? undefined : new LocalSqliteStore();

  try {
    const sessionId = values.session?.trim() || `rev-${Date.now().toString(36)}`;
    emitAgent({
      type: "start",
      sessionId,
      mode: "review",
      timestamp: new Date().toISOString(),
    });

    const reviewOut = await runReviewWorkflow({
      source,
      stateStore: store,
      scope: LOCAL_TENANT_SCOPE,
      sessionId,
      ephemeral: values.ephemeral ?? false,
      ...(extraInstructions ? { extraInstructions } : {}),
      apiKey: effective.apiKey,
      modelId: effective.model,
      baseUrl: effective.baseUrl,
      level,
      effort: unifiedEffort,
      finderEffort,
      verifierEffort,
      minConfidence,
      finderConcurrency,
      verifierConcurrency,
      maxTokensPerTurn,
      maxTurnsFinder,
      maxTurnsVerifier,
      inlineDiffMaxChars,
      perTurnTimeoutMs,
      streamTimeoutMs,
      reviewTimeoutMs,
      staggerMs,
      enableTriage: !values["no-triage"],
      enableMultiRollout: !values["no-multi-rollout"],
      enableTieBreaker: !values["no-tie-breaker"],
      threatModelPath: values["threat-model"] ? path.resolve(values["threat-model"]) : undefined,
      staticCheck: values["static-check"] ?? false,
      strictZdr: values["strict-zdr"] ?? false,
      abortSignal,
      onProgress: (ev) => {
        if (ev.stage === "init" && ev.message.startsWith("Hint:")) {
          if (values.agent) {
            emitAgent({
              type: "progress",
              stage: ev.stage,
              message: ev.message,
              timestamp: new Date().toISOString(),
            });
          } else {
            errOut(`${ev.message}\n`);
          }
        }
      },
      verbose: values.verbose ?? false,
    });

    const resolvedHeadSha =
      reviewOut.snapshot.headSha === "WORKTREE" ? undefined : reviewOut.snapshot.headSha;

    let sandboxValidationReport: SandboxValidationReport | undefined;
    if (values["validate-sandbox"] && reviewOut.rawResult.findings.length > 0 && !abortSignal?.aborted) {
      sandboxValidationReport = await validateFindingsInSandbox({
        repoPath,
        headSha: resolvedHeadSha,
        findings: reviewOut.rawResult.findings,
        sandboxImage: values["sandbox-image"],
        apiKey: effective.apiKey,
        modelId: effective.model,
        baseUrl: effective.baseUrl,
        effort: unifiedEffort,
        strictZdr: values["strict-zdr"] ?? false,
        abortSignal,
        verbose: values.verbose ?? false,
      });
    }

    let remediationReport;
    if (values.remediate && reviewOut.rawResult.findings.length > 0 && !abortSignal?.aborted) {
      remediationReport = await remediateFindings({
        repoPath,
        headSha: resolvedHeadSha,
        findings: reviewOut.rawResult.findings,
        validationReport: sandboxValidationReport,
        sandboxImage: values["sandbox-image"],
        outDir: values["out-dir"],
        apiKey: effective.apiKey,
        modelId: effective.model,
        baseUrl: effective.baseUrl,
        effort: unifiedEffort,
        strictZdr: values["strict-zdr"] ?? false,
        abortSignal,
        verbose: values.verbose ?? false,
      });
    }

    if (values.fix && reviewOut.report.findings.length > 0 && !abortSignal?.aborted) {
      if (isRemotePrTarget) {
        if (!values.sandbox) {
          assertWriteAuthorized(
            createLocalWriteAuthorization({ targetKind: "pr", sandboxed: false }),
          );
        }
        // Genuine Docker --network=none sandboxed remediation (never touches host working tree)
        if (!remediationReport) {
          remediationReport = await remediateFindings({
            repoPath,
            headSha: reviewOut.snapshot.headSha === "WORKTREE" ? undefined : reviewOut.snapshot.headSha,
            findings: reviewOut.rawResult.findings,
            validationReport: sandboxValidationReport,
            sandboxImage: values["sandbox-image"],
            outDir: values["out-dir"],
            apiKey: effective.apiKey,
            modelId: effective.model,
            baseUrl: effective.baseUrl,
            effort: unifiedEffort,
            strictZdr: values["strict-zdr"] ?? false,
            abortSignal,
            verbose: values.verbose ?? false,
          });
        }
      } else {
        const targetKind: WriteTargetKind = values.commit
          ? "commit"
          : values.base
            ? "base"
            : "uncommitted";
        await runAgentWorkflow({
          repoPath,
          prompt: buildFixFindingsPrompt(reviewOut.report.findings),
          writeAuthorization: createLocalWriteAuthorization({
            targetKind,
            sandboxed: false,
          }),
          apiKey: effective.apiKey,
          modelId: effective.model,
          baseUrl: effective.baseUrl,
          effort: unifiedEffort,
          strictZdr: values["strict-zdr"] ?? false,
          abortSignal,
        });
      }
    }

    // Eval-harness compatible JSON payload: includes canonical findings (`canonicalFindings`, `report`)
    // AND preserves top-level `findings` / `telemetry` / `markdown` expected by `aesoteric-review-eval`.
    const outJsonPayload = {
      ...reviewOut.rawResult,
      sessionId: reviewOut.sessionId,
      report: reviewOut.report,
      ...(prNumber ? { prNumber } : {}),
      ...(sandboxValidationReport ? { sandboxValidationReport } : {}),
      ...(remediationReport ? { remediationReport } : {}),
    };

    if (values["out-json"]) {
      writeOutputFile(values["out-json"], JSON.stringify(outJsonPayload, null, 2) + "\n");
    }
    if (values["out-sarif"]) {
      writeOutputFile(values["out-sarif"], formatSarifJson(reviewOut.report.findings));
    }
    if (values["out-md"]) {
      writeOutputFile(values["out-md"], reviewOut.report.markdown);
    }

    if (values.agent) {
      for (const f of reviewOut.report.findings) {
        emitAgent({ type: "finding", finding: f });
      }
      emitAgent({ type: "result", report: reviewOut.report });
    } else if (values.sarif) {
      out(formatSarifJson(reviewOut.report.findings));
    } else if (values.json) {
      out(JSON.stringify(reviewOut.report, null, 2) + "\n");
    } else if (!values["out-md"]) {
      out(reviewOut.report.markdown + "\n");
    }

    if (!values.agent) {
      const u = reviewOut.report.telemetry.totalUsage;
      errOut(
        `[aesoteric] Done in ${(reviewOut.report.telemetry.totalDurationMs / 1000).toFixed(1)}s | ` +
          `session=${reviewOut.sessionId} level=${reviewOut.report.telemetry.reviewLevel} | ` +
          `findings=${reviewOut.report.findings.length} | ` +
          `cached=${(u.cacheHitRate * 100).toFixed(1)}% cost=$${u.costUsd.toFixed(4)}\n`,
      );
    }

    if (isTotalReviewFailure(reviewOut.report.telemetry)) {
      const counts = countFinderStatuses(reviewOut.report.telemetry);
      const uniqueErrors = extractUniqueReviewErrors(reviewOut.report.telemetry.errors);
      const failMsg =
        `Review failed: 0 of ${counts.total} Finder agent(s) completed` +
        (uniqueErrors.length > 0 ? ` (${uniqueErrors.slice(0, 3).join("; ")})` : "") +
        ".";
      if (values.agent) {
        emitAgent({ type: "error", message: failMsg, code: "REVIEW_FAILED" });
      } else {
        errOut(`Error: ${failMsg}\n`);
      }
      return EXIT_ERROR;
    }

    if (failOn && hasFindingsAtOrAboveSeverity(reviewOut.report.findings, failOn)) {
      return EXIT_FAIL_ON;
    }
    return EXIT_OK;
  } finally {
    if (store) await store.close();
  }
}

async function runUltrareviewCommand(
  args: string[],
  io: CliIo,
  abortSignal?: AbortSignal,
): Promise<number> {
  const out = io.stdout ?? ((s: string) => process.stdout.write(s));
  const errOut = io.stderr ?? ((s: string) => process.stderr.write(s));

  const { values } = parseArgs({
    args,
    options: {
      repo: { type: "string" },
      base: { type: "string" },
      note: { type: "string" },
      "validate-sandbox": { type: "boolean", default: false },
      "sandbox-image": { type: "string" },
      json: { type: "boolean", default: false },
      sarif: { type: "boolean", default: false },
      "fail-on": { type: "string" },
      "dry-run-bundle": { type: "boolean", default: false },
      model: { type: "string" },
      "base-url": { type: "string" },
      effort: { type: "string" },
      "strict-zdr": { type: "boolean", default: false },
      ephemeral: { type: "boolean", default: false },
      verbose: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
    strict: true,
  });

  if (values.help) {
    out(
      [
        "Usage: aesoteric ultrareview [--repo <path>] [--base <ref>] [--note <text>] [--validate-sandbox] [--json] [--sarif] [--fail-on <severity>]",
        "       aesoteric ultrareview --dry-run-bundle  (run secret scanner & bundle size check without calling LLM)",
      ].join("\n") + "\n",
    );
    return EXIT_OK;
  }

  const repoPath = path.resolve(values.repo ?? process.cwd());
  const source = new UltrareviewBundleContextSource({
    repoPath,
    baseRef: values.base,
    note: values.note,
  });

  if (values["dry-run-bundle"]) {
    const snap = await source.load();
    const notice = formatStrippedPathsNotice(snap.strippedPaths ?? []);
    if (notice) errOut(notice + "\n");
    out(
      JSON.stringify(
        {
          kind: snap.kind,
          bundleBytes: snap.bundleBytes ?? 0,
          strippedPaths: snap.strippedPaths ?? [],
          changedFiles: snap.prSnapshot?.changedFiles ?? [],
        },
        null,
        2,
      ) + "\n",
    );
    return EXIT_OK;
  }

  const failOn = parseFailOn(values["fail-on"]);
  const effective = resolveEffectiveSettings({
    baseUrl: values["base-url"],
    model: values.model,
    effort: values.effort as ReasoningEffort | undefined,
  });
  assertApiKeyConfigured(effective.apiKey, effective.baseUrl);
  const store = values.ephemeral ? undefined : new LocalSqliteStore();
  try {
    const ultraOut = await runUltrareviewWorkflow({
      source,
      stateStore: store,
      ephemeral: values.ephemeral ?? false,
      validateSandbox: values["validate-sandbox"] ?? false,
      sandboxImage: values["sandbox-image"],
      apiKey: effective.apiKey,
      modelId: effective.model,
      baseUrl: effective.baseUrl,
      effort: parseEffort(values.effort, effective.effort),
      strictZdr: values["strict-zdr"] ?? false,
      abortSignal,
      verbose: values.verbose ?? false,
    });

    const notice = formatStrippedPathsNotice(ultraOut.snapshot.strippedPaths ?? []);
    if (notice) errOut(notice + "\n");

    if (values.sarif) {
      out(formatSarifJson(ultraOut.report.findings));
    } else if (values.json) {
      out(JSON.stringify(ultraOut.report, null, 2) + "\n");
    } else {
      out(ultraOut.report.markdown + "\n");
    }

    if (isTotalReviewFailure(ultraOut.report.telemetry)) {
      const counts = countFinderStatuses(ultraOut.report.telemetry);
      const uniqueErrors = extractUniqueReviewErrors(ultraOut.report.telemetry.errors);
      const failMsg =
        `Review failed: 0 of ${counts.total} Finder agent(s) completed` +
        (uniqueErrors.length > 0 ? ` (${uniqueErrors.slice(0, 3).join("; ")})` : "") +
        ".";
      errOut(`Error: ${failMsg}\n`);
      return EXIT_ERROR;
    }

    if (failOn && hasFindingsAtOrAboveSeverity(ultraOut.report.findings, failOn)) {
      return EXIT_FAIL_ON;
    }
    return EXIT_OK;
  } finally {
    if (store) await store.close();
  }
}

async function runAgentCommand(
  args: string[],
  io: CliIo,
  abortSignal?: AbortSignal,
): Promise<number> {
  const out = io.stdout ?? ((s: string) => process.stdout.write(s));
  const { values } = parseArgs({
    args,
    options: {
      repo: { type: "string" },
      prompt: { type: "string" },
      write: { type: "boolean", default: false },
      "allow-bash": { type: "boolean", default: false },
      "json-schema": { type: "string" },
      model: { type: "string" },
      "base-url": { type: "string" },
      effort: { type: "string" },
      "strict-zdr": { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
    strict: true,
  });

  if (values.help) {
    out(
      "Usage: aesoteric agent --prompt <text> [--repo <path>] [--write] [--allow-bash] [--json-schema <json-or-file>]\n",
    );
    return EXIT_OK;
  }

  if (!values.prompt) {
    throw new Error("--prompt is required for `aesoteric agent`.");
  }

  let jsonSchema: SimpleJsonSchema | undefined;
  if (values["json-schema"]) {
    const raw = fs.existsSync(values["json-schema"])
      ? fs.readFileSync(path.resolve(values["json-schema"]), "utf8")
      : values["json-schema"];
    jsonSchema = JSON.parse(raw) as SimpleJsonSchema;
  }

  const effective = resolveEffectiveSettings({
    baseUrl: values["base-url"],
    model: values.model,
    effort: values.effort as ReasoningEffort | undefined,
  });
  assertApiKeyConfigured(effective.apiKey, effective.baseUrl);

  const result = await runAgentWorkflow({
    repoPath: path.resolve(values.repo ?? process.cwd()),
    prompt: values.prompt,
    writeAuthorization: values.write
      ? createLocalWriteAuthorization({ targetKind: "local_repo", sandboxed: false })
      : undefined,
    allowBash: values["allow-bash"] ?? false,
    jsonSchema,
    apiKey: effective.apiKey,
    modelId: effective.model,
    baseUrl: effective.baseUrl,
    effort: parseEffort(values.effort, effective.effort),
    strictZdr: values["strict-zdr"] ?? false,
    abortSignal,
  });

  out(JSON.stringify(result, null, 2) + "\n");
  return EXIT_OK;
}

async function runFixCommand(
  args: string[],
  io: CliIo,
  abortSignal?: AbortSignal,
): Promise<number> {
  const out = io.stdout ?? ((s: string) => process.stdout.write(s));
  const { values } = parseArgs({
    args,
    options: {
      repo: { type: "string" },
      session: { type: "string" },
      "state-db": { type: "string" },
      model: { type: "string" },
      "base-url": { type: "string" },
      effort: { type: "string" },
      help: { type: "boolean", short: "h", default: false },
    },
    strict: true,
  });

  if (values.help) {
    out("Usage: aesoteric fix --session <id> [--repo <path>]\n");
    return EXIT_OK;
  }

  if (!values.session) {
    throw new Error("--session <id> is required for `aesoteric fix`.");
  }

  const store = new LocalSqliteStore(values["state-db"] ? { dbPath: values["state-db"] } : {});
  try {
    const findings = await store.getFindings(LOCAL_TENANT_SCOPE, values.session);
    if (!findings || findings.length === 0) {
      throw new Error(`No saved findings found for session '${values.session}'.`);
    }

    // Enforce session target provenance (fail-closed if session came from a remote PR or lacks provenance)
    const sessionMeta = await store.getRecord<{
      targetKind?: WriteTargetKind;
      isRemoteUntrusted?: boolean;
    }>(LOCAL_TENANT_SCOPE, "session_meta", values.session);
    const provenanceTarget: WriteTargetKind =
      sessionMeta?.isRemoteUntrusted || !sessionMeta?.targetKind
        ? "pr"
        : sessionMeta.targetKind;
    const writeAuthorization = createLocalWriteAuthorization({
      targetKind: provenanceTarget,
      sandboxed: false,
    });
    assertWriteAuthorized(writeAuthorization);

    const effective = resolveEffectiveSettings({
      baseUrl: values["base-url"],
      model: values.model,
      effort: values.effort as ReasoningEffort | undefined,
    });
    assertApiKeyConfigured(effective.apiKey, effective.baseUrl);

    const res = await runAgentWorkflow({
      repoPath: path.resolve(values.repo ?? process.cwd()),
      prompt: buildFixFindingsPrompt(findings),
      writeAuthorization,
      apiKey: effective.apiKey,
      modelId: effective.model,
      baseUrl: effective.baseUrl,
      effort: parseEffort(values.effort, effective.effort),
      abortSignal,
    });

    out(JSON.stringify(res, null, 2) + "\n");
    return EXIT_OK;
  } finally {
    await store.close();
  }
}

async function runSecuritySubcommand(
  sub: "threat-model" | "scan" | "validate" | "remediate" | "triage-alert",
  args: string[],
  io: CliIo,
  abortSignal?: AbortSignal,
): Promise<number> {
  const out = io.stdout ?? ((s: string) => process.stdout.write(s));

  if (sub === "threat-model") {
    const { values } = parseArgs({
      args,
      options: {
        repo: { type: "string" },
        head: { type: "string" },
        update: { type: "boolean", default: false },
        since: { type: "string" },
        full: { type: "boolean", default: false },
        out: { type: "string" },
        "json-out": { type: "string" },
        effort: { type: "string" },
        model: { type: "string" },
        "base-url": { type: "string" },
        "strict-zdr": { type: "boolean", default: false },
        verbose: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      strict: true,
    });
    if (values.help) {
      out("Usage: aesoteric security threat-model --repo <path> [--update] [--out <path>]\n");
      return EXIT_OK;
    }
    const effective = resolveEffectiveSettings({ baseUrl: values["base-url"], model: values.model });
    assertApiKeyConfigured(effective.apiKey, effective.baseUrl);
    const result = await generateThreatModel({
      repoPath: path.resolve(values.repo ?? process.cwd()),
      headSha: values.head,
      mode: values.update ? "update" : "generate",
      sinceSha: values.since,
      full: values.full ?? false,
      outputPath: values.out ? path.resolve(values.out) : undefined,
      apiKey: effective.apiKey,
      effort: parseEffort(values.effort, effective.effort),
      modelId: effective.model,
      baseUrl: effective.baseUrl,
      strictZdr: values["strict-zdr"] ?? false,
      abortSignal,
      verbose: values.verbose ?? false,
    });
    if (values["json-out"]) writeOutputFile(values["json-out"], JSON.stringify(result, null, 2) + "\n");
    if (!values.out) out(result.markdown + "\n");
    return EXIT_OK;
  }

  if (sub === "scan") {
    const { values } = parseArgs({
      args,
      options: {
        repo: { type: "string" },
        head: { type: "string" },
        "threat-model": { type: "string" },
        "auto-threat-model": { type: "boolean", default: false },
        subsystem: { type: "string", multiple: true },
        "validate-sandbox": { type: "boolean", default: false },
        remediate: { type: "boolean", default: false },
        "sandbox-image": { type: "string" },
        "min-confidence": { type: "string" },
        out: { type: "string" },
        "json-out": { type: "string" },
        "out-dir": { type: "string" },
        effort: { type: "string" },
        model: { type: "string" },
        "base-url": { type: "string" },
        "strict-zdr": { type: "boolean", default: false },
        verbose: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      strict: true,
    });
    if (values.help) {
      out("Usage: aesoteric security scan --repo <path> [--validate-sandbox] [--remediate]\n");
      return EXIT_OK;
    }
    const effective = resolveEffectiveSettings({ baseUrl: values["base-url"], model: values.model });
    assertApiKeyConfigured(effective.apiKey, effective.baseUrl);
    const result = await scanRepository({
      repoPath: path.resolve(values.repo ?? process.cwd()),
      headSha: values.head,
      threatModelPath: values["threat-model"] ? path.resolve(values["threat-model"]) : undefined,
      autoGenerateThreatModel: values["auto-threat-model"] ?? false,
      subsystems: values.subsystem,
      validateSandbox: values["validate-sandbox"] ?? false,
      remediate: values.remediate ?? false,
      sandboxImage: values["sandbox-image"],
      minConfidence: parsePositiveIntFlag("--min-confidence", values["min-confidence"], { min: 0, max: 100 }),
      remediationOutDir: values["out-dir"] ? path.resolve(values["out-dir"]) : undefined,
      apiKey: effective.apiKey,
      effort: parseEffort(values.effort, effective.effort),
      modelId: effective.model,
      baseUrl: effective.baseUrl,
      strictZdr: values["strict-zdr"] ?? false,
      abortSignal,
      verbose: values.verbose ?? false,
    });
    if (values["json-out"]) writeOutputFile(values["json-out"], JSON.stringify(result, null, 2) + "\n");
    if (values.out) writeOutputFile(values.out, result.markdown);
    else out(result.markdown + "\n");
    return EXIT_OK;
  }

  if (sub === "validate") {
    const { values } = parseArgs({
      args,
      options: {
        repo: { type: "string" },
        head: { type: "string" },
        report: { type: "string" },
        "sandbox-image": { type: "string" },
        all: { type: "boolean", default: false },
        "json-out": { type: "string" },
        effort: { type: "string" },
        model: { type: "string" },
        "base-url": { type: "string" },
        "strict-zdr": { type: "boolean", default: false },
        verbose: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      strict: true,
    });
    if (values.help) {
      out("Usage: aesoteric security validate --repo <path> --report <json> [--sandbox-image <img:tag>]\n");
      return EXIT_OK;
    }
    if (!values.report) throw new Error("--report <json> is required for `validate`.");
    const parsed = JSON.parse(fs.readFileSync(path.resolve(values.report), "utf8")) as {
      findings?: Array<PipelineFinding | Finding>;
    };
    const pipelineFindings: PipelineFinding[] = (parsed.findings ?? []).map((f) =>
      "path" in f ? f : canonicalFindingToPipeline(f),
    );
    const effective = resolveEffectiveSettings({ baseUrl: values["base-url"], model: values.model });
    assertApiKeyConfigured(effective.apiKey, effective.baseUrl);
    const report = await validateFindingsInSandbox({
      repoPath: path.resolve(values.repo ?? process.cwd()),
      headSha: values.head,
      findings: pipelineFindings,
      validateAll: values.all ?? false,
      sandboxImage: values["sandbox-image"],
      apiKey: effective.apiKey,
      effort: parseEffort(values.effort, effective.effort),
      modelId: effective.model,
      baseUrl: effective.baseUrl,
      strictZdr: values["strict-zdr"] ?? false,
      abortSignal,
      verbose: values.verbose ?? false,
    });
    const json = JSON.stringify(report, null, 2) + "\n";
    if (values["json-out"]) writeOutputFile(values["json-out"], json);
    else out(json);
    return EXIT_OK;
  }

  if (sub === "remediate") {
    const { values } = parseArgs({
      args,
      options: {
        repo: { type: "string" },
        head: { type: "string" },
        report: { type: "string" },
        "sandbox-image": { type: "string" },
        "out-dir": { type: "string" },
        "json-out": { type: "string" },
        all: { type: "boolean", default: false },
        effort: { type: "string" },
        model: { type: "string" },
        "base-url": { type: "string" },
        "strict-zdr": { type: "boolean", default: false },
        verbose: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      strict: true,
    });
    if (values.help) {
      out("Usage: aesoteric security remediate --repo <path> --report <json> [--out-dir <dir>]\n");
      return EXIT_OK;
    }
    if (!values.report) throw new Error("--report <json> is required for `remediate`.");
    const parsed = JSON.parse(fs.readFileSync(path.resolve(values.report), "utf8")) as {
      findings?: Array<PipelineFinding | Finding>;
      sandboxValidationReport?: SandboxValidationReport;
      results?: SandboxValidationReport["results"];
      provenCount?: number;
    };
    const pipelineFindings: PipelineFinding[] | undefined = parsed.findings?.map((f) =>
      "path" in f ? f : canonicalFindingToPipeline(f),
    );
    const validationReport: SandboxValidationReport | undefined =
      parsed.sandboxValidationReport ??
      (Array.isArray(parsed.results) && typeof parsed.provenCount === "number"
        ? (parsed as unknown as SandboxValidationReport)
        : undefined);
    const effective = resolveEffectiveSettings({ baseUrl: values["base-url"], model: values.model });
    assertApiKeyConfigured(effective.apiKey, effective.baseUrl);
    const report = await remediateFindings({
      repoPath: path.resolve(values.repo ?? process.cwd()),
      headSha: values.head,
      findings: pipelineFindings,
      validationReport,
      remediateAll: values.all ?? false,
      sandboxImage: values["sandbox-image"],
      outDir: values["out-dir"] ? path.resolve(values["out-dir"]) : undefined,
      apiKey: effective.apiKey,
      effort: parseEffort(values.effort, effective.effort),
      modelId: effective.model,
      baseUrl: effective.baseUrl,
      strictZdr: values["strict-zdr"] ?? false,
      abortSignal,
      verbose: values.verbose ?? false,
    });
    const json = JSON.stringify(report, null, 2) + "\n";
    if (values["json-out"]) writeOutputFile(values["json-out"], json);
    else out(json);
    return EXIT_OK;
  }

  // triage-alert
  const { values } = parseArgs({
    args,
    options: {
      repo: { type: "string" },
      head: { type: "string" },
      alert: { type: "string" },
      "threat-model": { type: "string" },
      "validate-sandbox": { type: "boolean", default: false },
      remediate: { type: "boolean", default: false },
      "sandbox-image": { type: "string" },
      out: { type: "string" },
      "json-out": { type: "string" },
      "out-dir": { type: "string" },
      effort: { type: "string" },
      model: { type: "string" },
      "base-url": { type: "string" },
      "strict-zdr": { type: "boolean", default: false },
      verbose: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
    strict: true,
  });
  if (values.help) {
    out("Usage: aesoteric security triage-alert --repo <path> --alert <file>\n");
    return EXIT_OK;
  }
  if (!values.alert) throw new Error("--alert <file> is required for `triage-alert`.");
  const effective = resolveEffectiveSettings({ baseUrl: values["base-url"], model: values.model });
  assertApiKeyConfigured(effective.apiKey, effective.baseUrl);
  const report = await triageExternalAlert({
    repoPath: path.resolve(values.repo ?? process.cwd()),
    headSha: values.head,
    alertFilePath: path.resolve(values.alert),
    threatModelPath: values["threat-model"] ? path.resolve(values["threat-model"]) : undefined,
    validateSandbox: values["validate-sandbox"] ?? false,
    remediate: values.remediate ?? false,
    sandboxImage: values["sandbox-image"],
    remediationOutDir: values["out-dir"] ? path.resolve(values["out-dir"]) : undefined,
    apiKey: effective.apiKey,
    effort: parseEffort(values.effort, effective.effort),
    modelId: effective.model,
    baseUrl: effective.baseUrl,
    strictZdr: values["strict-zdr"] ?? false,
    abortSignal,
    verbose: values.verbose ?? false,
  });
  if (values["json-out"]) writeOutputFile(values["json-out"], JSON.stringify(report, null, 2) + "\n");
  if (values.out) writeOutputFile(values.out, report.markdown);
  else out(report.markdown + "\n");
  return EXIT_OK;
}

export async function runCli(
  argv: string[] = process.argv.slice(2),
  options?: { abortSignal?: AbortSignal; io?: CliIo; loginDeps?: Partial<LoginCommandDeps> },
): Promise<number> {
  const io: CliIo = options?.io ?? {};
  const errOut = io.stderr ?? ((s: string) => process.stderr.write(s));
  const out = io.stdout ?? ((s: string) => process.stdout.write(s));

  const { subcommand, rest, explicit } = resolveCliSubcommand(argv);
  const ac = new AbortController();
  let signalReceived: NodeJS.Signals | undefined;
  const onSignal = (sig: NodeJS.Signals) => {
    if (!ac.signal.aborted) {
      signalReceived = sig;
      ac.abort(new Error(`Interrupted by ${sig}`));
    }
  };
  const combinedSignal = options?.abortSignal
    ? AbortSignal.any([ac.signal, options.abortSignal])
    : ac.signal;

  process.on("SIGINT", onSignal);
  process.on("SIGTERM", onSignal);

  try {
    if (
      argv.length === 1 &&
      (argv[0] === "--version" || argv[0] === "-v" || argv[0] === "-V")
    ) {
      out(`${getCliVersion()}\n`);
      return EXIT_OK;
    }
    if (subcommand === "version") {
      const { values } = parseArgs({
        args: rest,
        options: { help: { type: "boolean", short: "h", default: false } },
        strict: true,
      });
      if (values.help) {
        out("Usage: aesoteric version\n       aesoteric --version | -v | -V\n");
        return EXIT_OK;
      }
      out(`${getCliVersion()}\n`);
      return EXIT_OK;
    }
    if (subcommand === "login") {
      return await runLoginCommand(rest, io, combinedSignal, options?.loginDeps);
    }
    if (subcommand === "account" || subcommand === "whoami") {
      return await runAccountCommand(rest, io, combinedSignal);
    }
    if (subcommand === "install-github-action" || subcommand === "install-action") {
      return await runInstallGitHubActionCommand(rest, io, combinedSignal);
    }
    if (subcommand === "review") return await runReviewCommand(rest, explicit, io, combinedSignal);
    if (subcommand === "ultrareview") return await runUltrareviewCommand(rest, io, combinedSignal);
    if (subcommand === "agent") return await runAgentCommand(rest, io, combinedSignal);
    if (subcommand === "fix") return await runFixCommand(rest, io, combinedSignal);
    if (subcommand === "security") {
      const nested = rest[0];
      if (!nested || nested === "--help" || nested === "-h") {
        out(
          "Usage: aesoteric security <threat-model|scan|validate|remediate|triage-alert> [options]\n",
        );
        return EXIT_OK;
      }
      if (
        nested !== "threat-model" &&
        nested !== "scan" &&
        nested !== "validate" &&
        nested !== "remediate" &&
        nested !== "triage-alert"
      ) {
        throw new Error(`Unknown security subcommand: ${nested}`);
      }
      return await runSecuritySubcommand(nested, rest.slice(1), io, combinedSignal);
    }
    return await runSecuritySubcommand(subcommand, rest, io, combinedSignal);
  } catch (err) {
    if (signalReceived) {
      return EXIT_SIGINT;
    }
    const msg = err instanceof Error ? err.message : String(err);
    errOut(`Error: ${msg}\n`);
    return EXIT_ERROR;
  } finally {
    process.off("SIGINT", onSignal);
    process.off("SIGTERM", onSignal);
  }
}

export { runAesotericReview };
export * from "./install-github-action.js";
export * from "../auth/device-auth.js";
