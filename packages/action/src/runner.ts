import fs from "node:fs";
import path from "node:path";
import {
  DEFAULT_AESOTERIC_BASE_URL,
  DEFAULT_AESOTERIC_MODEL,
  DEFAULT_EFFORT,
  GitDiffContextSource,
  InMemoryStateStore,
  LOCAL_TENANT_SCOPE,
  MISSING_API_KEY_ERROR_MESSAGE,
  countFinderStatuses,
  extractUniqueReviewErrors,
  formatSarifJson,
  hasFindingsAtOrAboveSeverity,
  isFindingSeverity,
  isLocalhostBaseUrl,
  isTotalReviewFailure,
  runAgentWorkflow,
  runReviewWorkflow,
  type FindingSeverity,
  type ReasoningEffort,
  type ReviewLevelSetting,
  type SimpleJsonSchema,
  type UntrustedInputSection,
} from "@aesoteric/core";
import { detectActionMode, isCrossRepoForkPr } from "./detector.js";
import {
  GitHubActionClient,
  buildCreatePrUrl,
  writeGitHubOutputs,
  writeStepSummary,
} from "./github-tools.js";
import {
  collectRuntimeSecrets,
  evaluateActionSecurityGate,
  redactActionSecrets,
} from "./security.js";
import type {
  ActionExecutionResult,
  ActionInputs,
  ActionModeInput,
  ActionRuntimeContext,
  GitHubEventPayload,
} from "./types.js";

const VALID_MODES = new Set<ActionModeInput>(["auto", "review", "agent", "tag"]);
const VALID_EFFORTS = new Set<ReasoningEffort>(["none", "low", "medium", "high", "xhigh", "max"]);
const VALID_LEVELS = new Set<ReviewLevelSetting>(["auto", "quick", "standard", "deep", "ultra"]);

export const DEFAULT_ACTION_AGENT_MAX_TURNS = 40;
export const DEFAULT_ACTION_TIMEOUT_MINUTES = 30;
export const MIN_ACTION_TIMEOUT_MINUTES = 1;
export const MAX_ACTION_TIMEOUT_MINUTES = 120;
export const SOFT_TIMEOUT_GRACE_MS = 90_000;
export const MIN_SOFT_REVIEW_TIMEOUT_MS = 60_000;

/**
 * Computes the graceful soft review deadline (90s before job timeout, minimum 60s)
 * so pending LLM turns abort cleanly and partial findings, SARIF/JSON reports, and
 * PR comments finish before GitHub/K8s sends SIGINT.
 */
export function computeSoftReviewTimeoutMs(
  timeoutMinutes: number = DEFAULT_ACTION_TIMEOUT_MINUTES,
): number {
  const clampedMinutes = Math.max(
    MIN_ACTION_TIMEOUT_MINUTES,
    Math.min(MAX_ACTION_TIMEOUT_MINUTES, Math.floor(timeoutMinutes)),
  );
  return Math.max(MIN_SOFT_REVIEW_TIMEOUT_MS, clampedMinutes * 60_000 - SOFT_TIMEOUT_GRACE_MS);
}

function readInput(env: NodeJS.ProcessEnv, name: string): string {
  const key = `INPUT_${name.toUpperCase()}`;
  return (env[key] ?? "").trim();
}

function parseBoolInput(raw: string, defaultValue: boolean): boolean {
  if (!raw) return defaultValue;
  const lower = raw.toLowerCase();
  if (lower === "true" || lower === "1" || lower === "yes") return true;
  if (lower === "false" || lower === "0" || lower === "no") return false;
  throw new Error(`Invalid boolean input value: ${JSON.stringify(raw)}`);
}

function parseIntInRange(
  raw: string,
  defaultValue: number,
  name: string,
  min: number,
  max: number,
): number {
  if (!raw) return defaultValue;
  const n = Number(raw);
  if (!Number.isFinite(n) || !Number.isInteger(n) || n < min || n > max) {
    throw new Error(`Invalid ${name}: ${JSON.stringify(raw)} (expected integer ${min}..${max})`);
  }
  return n;
}

function parseOptionalIntInRange(
  raw: string,
  name: string,
  min: number,
  max: number,
): number | undefined {
  if (!raw) return undefined;
  return parseIntInRange(raw, min, name, min, max);
}

export function parseActionInputsFromEnv(env: NodeJS.ProcessEnv = process.env): ActionInputs {
  const rawMode = (readInput(env, "mode") || "auto").toLowerCase() as ActionModeInput;
  if (!VALID_MODES.has(rawMode)) {
    throw new Error(`Invalid mode: ${JSON.stringify(rawMode)} (expected auto|review|agent|tag)`);
  }

  const rawEffort = (readInput(env, "effort") || DEFAULT_EFFORT).toLowerCase() as ReasoningEffort;
  if (!VALID_EFFORTS.has(rawEffort)) {
    throw new Error(`Invalid effort: ${JSON.stringify(rawEffort)}`);
  }

  const rawLevel = (readInput(env, "level") || "auto").toLowerCase() as ReviewLevelSetting;
  if (!VALID_LEVELS.has(rawLevel)) {
    throw new Error(`Invalid level: ${JSON.stringify(rawLevel)} (expected auto|quick|standard|deep|ultra)`);
  }

  const rawFailOn = readInput(env, "fail_on").toLowerCase();
  let failOn: FindingSeverity | undefined;
  if (rawFailOn) {
    if (!isFindingSeverity(rawFailOn)) {
      throw new Error(`Invalid fail_on severity: ${JSON.stringify(rawFailOn)}`);
    }
    failOn = rawFailOn;
  }

  const rawJsonSchema = readInput(env, "json_schema");
  let jsonSchema: SimpleJsonSchema | undefined;
  if (rawJsonSchema) {
    const parsed = JSON.parse(rawJsonSchema) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("json_schema must be a JSON object");
    }
    jsonSchema = parsed as SimpleJsonSchema;
  }

  const apiKey = readInput(env, "api_key") || env.AESOTERIC_API_KEY?.trim() || undefined;
  const githubToken =
    readInput(env, "github_token") || env.GITHUB_TOKEN?.trim() || env.GH_TOKEN?.trim() || undefined;

  const maxTurns = parseOptionalIntInRange(readInput(env, "max_turns"), "max_turns", 1, 500);
  const timeoutMinutes = parseIntInRange(
    readInput(env, "timeout_minutes"),
    DEFAULT_ACTION_TIMEOUT_MINUTES,
    "timeout_minutes",
    MIN_ACTION_TIMEOUT_MINUTES,
    MAX_ACTION_TIMEOUT_MINUTES,
  );

  return {
    apiKey,
    githubToken,
    mode: rawMode,
    prompt: readInput(env, "prompt"),
    ...(jsonSchema ? { jsonSchema } : {}),
    triggerPhrase: readInput(env, "trigger_phrase") || "@aesoteric",
    ...(readInput(env, "label_trigger") ? { labelTrigger: readInput(env, "label_trigger") } : {}),
    model: readInput(env, "model") || env.AESOTERIC_MODEL?.trim() || DEFAULT_AESOTERIC_MODEL,
    baseUrl: readInput(env, "base_url") || env.AESOTERIC_BASE_URL?.trim() || DEFAULT_AESOTERIC_BASE_URL,
    effort: rawEffort,
    level: rawLevel,
    ...(failOn ? { failOn } : {}),
    postComment: parseBoolInput(readInput(env, "post_comment"), true),
    postInlineComments: parseBoolInput(readInput(env, "post_inline_comments"), true),
    writeMode: parseBoolInput(readInput(env, "write_mode"), false),
    allowBash: parseBoolInput(readInput(env, "allow_bash"), false),
    allowForkPrs: parseBoolInput(readInput(env, "allow_fork_prs"), false),
    allowPublicTagMentions: parseBoolInput(readInput(env, "allow_public_tag_mentions"), false),
    restrictUntrustedPrs: parseBoolInput(readInput(env, "restrict_untrusted_prs"), true),
    ...(readInput(env, "push_branch") ? { pushBranch: readInput(env, "push_branch") } : {}),
    strictZdr: parseBoolInput(readInput(env, "strict_zdr"), false),
    staticCheck: parseBoolInput(readInput(env, "static_check"), false),
    ...(readInput(env, "threat_model") ? { threatModelPath: path.resolve(readInput(env, "threat_model")) } : {}),
    ...(maxTurns !== undefined ? { maxTurns } : {}),
    timeoutMinutes,
    ...(readInput(env, "sarif_path") ? { sarifPath: path.resolve(readInput(env, "sarif_path")) } : {}),
    ...(readInput(env, "report_path") ? { reportPath: path.resolve(readInput(env, "report_path")) } : {}),
  };
}

export function loadActionRuntimeContextFromEnv(
  env: NodeJS.ProcessEnv = process.env,
): ActionRuntimeContext {
  const eventPath = env.GITHUB_EVENT_PATH?.trim();
  let eventPayload: GitHubEventPayload = {};
  if (eventPath && fs.existsSync(eventPath)) {
    const raw = fs.readFileSync(eventPath, "utf8").trim();
    if (raw) {
      eventPayload = JSON.parse(raw) as GitHubEventPayload;
    }
  }

  const primaryUser =
    eventPayload.comment?.user ??
    eventPayload.review?.user ??
    eventPayload.sender ??
    eventPayload.pull_request?.user ??
    eventPayload.issue?.user;

  const actor = (env.GITHUB_ACTOR?.trim() || primaryUser?.login?.trim() || "").trim();
  const actorIsBot =
    eventPayload.sender?.type === "Bot" ||
    primaryUser?.type === "Bot" ||
    actor.endsWith("[bot]") ||
    actor.toLowerCase() === "github-actions";

  return {
    eventName: env.GITHUB_EVENT_NAME?.trim() || "workflow_dispatch",
    eventPayload,
    repository: env.GITHUB_REPOSITORY?.trim() || eventPayload.repository?.full_name?.trim() || "",
    actor,
    actorIsBot,
    sha: env.GITHUB_SHA?.trim() || undefined,
    refName: env.GITHUB_REF_NAME?.trim() || undefined,
    serverUrl: (env.GITHUB_SERVER_URL?.trim() || "https://github.com").replace(/\/+$/, ""),
    apiUrl: (env.GITHUB_API_URL?.trim() || "https://api.github.com").replace(/\/+$/, ""),
    repoPath: path.resolve(env.GITHUB_WORKSPACE?.trim() || process.cwd()),
    stepSummaryPath: env.GITHUB_STEP_SUMMARY?.trim() || undefined,
    outputPath: env.GITHUB_OUTPUT?.trim() || undefined,
  };
}

function buildUntrustedEventSections(
  ctx: ActionRuntimeContext,
  triggerText?: string,
): UntrustedInputSection[] {
  const sections: UntrustedInputSection[] = [];
  const pr = ctx.eventPayload.pull_request;
  const issue = ctx.eventPayload.issue;

  if (pr) {
    sections.push({
      label: "github_pull_request",
      content: [
        `PR #${pr.number ?? "unknown"}: ${pr.title ?? ""}`,
        pr.body ? `\nDescription:\n${pr.body}` : "",
      ]
        .filter(Boolean)
        .join("\n"),
    });
  } else if (issue) {
    sections.push({
      label: "github_issue",
      content: [
        `Issue #${issue.number ?? "unknown"}: ${issue.title ?? ""}`,
        issue.body ? `\nDescription:\n${issue.body}` : "",
      ]
        .filter(Boolean)
        .join("\n"),
    });
  }

  if (triggerText?.trim()) {
    sections.push({
      label: "github_trigger_comment",
      content: triggerText.trim(),
    });
  }

  return sections;
}

function writeFileSafe(targetPath: string, content: string): void {
  const resolved = path.resolve(targetPath);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  fs.writeFileSync(resolved, content, "utf8");
}

export interface RunAesotericActionOptions {
  ctx: ActionRuntimeContext;
  inputs: ActionInputs;
  /** Optional custom fetch implementation for GitHub REST calls (used in tests). */
  githubFetch?: typeof fetch;
  /** Optional pre-resolved collaborator permission (bypasses REST lookup in unit tests). */
  actorPermission?: string;
  abortSignal?: AbortSignal;
  /** Optional progress log sink (defaults to writing redacted, timestamped lines to process.stderr). */
  onLog?: (line: string) => void;
  /** Optional override for review soft-timeout ms (defaults to computeSoftReviewTimeoutMs(inputs.timeoutMinutes)). */
  reviewTimeoutMs?: number;
}

export async function runAesotericAction(
  options: RunAesotericActionOptions,
): Promise<ActionExecutionResult> {
  const { inputs } = options;
  let ctx = options.ctx;
  const secretsToRedact = collectRuntimeSecrets(inputs);
  const logSink = options.onLog ?? ((line: string) => process.stderr.write(`${line}\n`));
  const logProgress = (message: string) => {
    const safeMsg = redactActionSecrets(message, secretsToRedact);
    const line = `[${new Date().toISOString()}] [aesoteric-action] ${safeMsg}`;
    try {
      logSink(line);
    } catch {
      // Never let progress logging break action execution
    }
  };

  const detected = detectActionMode(ctx, inputs);
  if (detected.mode === "skip") {
    logProgress(`Skipping run: ${detected.reason}`);
    const skipped: ActionExecutionResult = {
      exitCode: 0,
      mode: "skip",
      verdict: "skipped",
      summary: detected.reason,
      findings: [],
      skipReason: detected.reason,
    };
    if (ctx.outputPath) {
      writeGitHubOutputs(
        ctx.outputPath,
        {
          mode: "skip",
          verdict: "skipped",
          summary: skipped.summary,
          findings_count: "0",
        },
        secretsToRedact,
      );
    }
    return skipped;
  }

  const ghClient =
    inputs.githubToken && ctx.repository
      ? new GitHubActionClient({
          token: inputs.githubToken,
          repository: ctx.repository,
          apiUrl: ctx.apiUrl,
          serverUrl: ctx.serverUrl,
          fetchImpl: options.githubFetch,
          redactSecrets: secretsToRedact,
        })
      : undefined;

  // Fail-closed fork PR verification for `issue_comment` events on PRs (where webhook lacks `pull_request.head`)
  let isForkPr = detected.isForkPr;
  if (detected.isPullRequest && !ctx.eventPayload.pull_request) {
    if (!ghClient || detected.issueNumber === undefined) {
      isForkPr = true;
    } else {
      try {
        const fetchedPr = await ghClient.getPullRequest(detected.issueNumber);
        ctx = {
          ...ctx,
          eventPayload: {
            ...ctx.eventPayload,
            pull_request: fetchedPr,
          },
        };
        isForkPr = isCrossRepoForkPr(ctx.eventPayload, ctx.repository);
      } catch {
        // Fail-closed if PR fork status cannot be verified
        isForkPr = true;
      }
    }
  }

  let actorPermission = options.actorPermission;
  if ((inputs.writeMode || detected.mode === "tag") && !actorPermission && ghClient && ctx.actor) {
    actorPermission = await ghClient.getCollaboratorPermission(ctx.actor);
  }

  const gate = evaluateActionSecurityGate({
    ctx,
    inputs,
    isForkPr,
    isPullRequest: detected.isPullRequest,
    resolvedMode: detected.mode,
    actorPermission,
  });

  if (!gate.allowed) {
    const errSummary = redactActionSecrets(
      `Security gate denied execution (${gate.denyCode ?? "DENIED"}): ${gate.denyReason ?? "unauthorized"}`,
      secretsToRedact,
    );
    logProgress(errSummary);
    if (ctx.stepSummaryPath) {
      writeStepSummary(ctx.stepSummaryPath, `### Aesoteric Action Blocked\n\n${errSummary}`, secretsToRedact);
    }
    if (ctx.outputPath) {
      writeGitHubOutputs(
        ctx.outputPath,
        {
          mode: detected.mode,
          verdict: "skipped",
          summary: errSummary,
          findings_count: "0",
        },
        secretsToRedact,
      );
    }
    return {
      exitCode: 1,
      mode: detected.mode,
      verdict: "skipped",
      summary: errSummary,
      findings: [],
      skipReason: errSummary,
    };
  }

  // Fail fast before Stage 0 / any LLM invocation when apiKey is empty (unless targeting localhost)
  if (!inputs.apiKey?.trim() && !isLocalhostBaseUrl(inputs.baseUrl)) {
    const missingKeySummary = MISSING_API_KEY_ERROR_MESSAGE;
    logProgress(missingKeySummary);
    if (ctx.stepSummaryPath) {
      writeStepSummary(
        ctx.stepSummaryPath,
        `### Aesoteric Action Failed\n\n${missingKeySummary}`,
        secretsToRedact,
      );
    }
    if (ctx.outputPath) {
      writeGitHubOutputs(
        ctx.outputPath,
        {
          mode: detected.mode,
          verdict: "skipped",
          summary: missingKeySummary,
          findings_count: "0",
        },
        secretsToRedact,
      );
    }
    return {
      exitCode: 1,
      mode: detected.mode,
      verdict: "skipped",
      summary: missingKeySummary,
      findings: [],
      skipReason: missingKeySummary,
    };
  }

  const baseBranch =
    ctx.eventPayload.pull_request?.base?.ref ||
    ctx.eventPayload.repository?.default_branch ||
    "main";

  const createPrUrl =
    gate.pinnedPushBranch && ctx.repository
      ? buildCreatePrUrl({
          serverUrl: ctx.serverUrl,
          repository: ctx.repository,
          baseBranch,
          headBranch: gate.pinnedPushBranch,
          title: `chore(aesoteric): automated changes on ${gate.pinnedPushBranch}`,
        })
      : undefined;

  // -------------------------------------------------------------------------
  // MODE 1: Multi-Agent PR / Diff Code Review (strictly read-only!)
  // -------------------------------------------------------------------------
  if (detected.mode === "review") {
    const pr = ctx.eventPayload.pull_request;
    const baseSha = pr?.base?.sha || ctx.eventPayload.before;
    const headSha = pr?.head?.sha || ctx.eventPayload.after || ctx.sha;

    const target =
      baseSha && headSha && !/^0+$/.test(baseSha)
        ? ({ mode: "range", baseSha, headSha } as const)
        : headSha
          ? ({ mode: "commit", commitSha: headSha } as const)
          : ({ mode: "uncommitted" } as const);

    const source = new GitDiffContextSource({
      repoPath: ctx.repoPath,
      target,
      title: pr?.title ?? `Review (${ctx.eventName})`,
      body: pr?.body ?? "",
      prNumber: detected.issueNumber,
      threatModelPath: inputs.threatModelPath,
      staticCheck: inputs.staticCheck,
      isRemoteUntrusted: detected.isPullRequest,
    });

    const timeoutMinutes = inputs.timeoutMinutes ?? DEFAULT_ACTION_TIMEOUT_MINUTES;
    const reviewTimeoutMs =
      options.reviewTimeoutMs !== undefined
        ? Math.max(1, Math.floor(options.reviewTimeoutMs))
        : computeSoftReviewTimeoutMs(timeoutMinutes);
    const extraInstructions = inputs.prompt.trim() || undefined;

    logProgress(
      `Starting review mode (event=${ctx.eventName}` +
        `${detected.issueNumber !== undefined ? `, pr=#${detected.issueNumber}` : ""}` +
        `, model=${inputs.model}, effort=${inputs.effort}, level=${inputs.level}` +
        `, maxTurns=${inputs.maxTurns ?? "auto"}` +
        `, timeout=${timeoutMinutes}m [soft-deadline=${(reviewTimeoutMs / 1000).toFixed(0)}s]` +
        `, extraInstructions=${Boolean(extraInstructions)})`,
    );
    if (inputs.writeMode) {
      logProgress(
        `WARNING: write_mode=true is ignored in read-only review mode (set mode: agent explicitly for write-authorized PR automation).`,
      );
    }

    const reviewOut = await runReviewWorkflow({
      source,
      stateStore: new InMemoryStateStore(),
      scope: LOCAL_TENANT_SCOPE,
      ephemeral: true,
      ...(extraInstructions ? { extraInstructions } : {}),
      apiKey: inputs.apiKey,
      baseUrl: inputs.baseUrl,
      modelId: inputs.model,
      effort: inputs.effort,
      level: inputs.level,
      ...(inputs.maxTurns !== undefined ? { maxTurnsFinder: inputs.maxTurns } : {}),
      reviewTimeoutMs,
      threatModelPath: inputs.threatModelPath,
      staticCheck: inputs.staticCheck,
      strictZdr: inputs.strictZdr,
      abortSignal: options.abortSignal,
      onLog: (line) => logProgress(line),
    });

    const safeMarkdown = redactActionSecrets(reviewOut.report.markdown, secretsToRedact);
    const safeSummary = redactActionSecrets(reviewOut.report.summary, secretsToRedact);

    let sarifPath: string | undefined;
    if (inputs.sarifPath) {
      writeFileSafe(
        inputs.sarifPath,
        redactActionSecrets(formatSarifJson(reviewOut.report.findings), secretsToRedact),
      );
      sarifPath = inputs.sarifPath;
      logProgress(`Wrote SARIF report to ${sarifPath}`);
    }

    let reportPath: string | undefined;
    if (inputs.reportPath) {
      writeFileSafe(
        inputs.reportPath,
        redactActionSecrets(JSON.stringify(reviewOut.report, null, 2) + "\n", secretsToRedact),
      );
      reportPath = inputs.reportPath;
      logProgress(`Wrote JSON report to ${reportPath}`);
    }

    let commentUrl: string | undefined;
    if (inputs.postComment && ghClient && detected.issueNumber) {
      if (
        inputs.postInlineComments &&
        detected.isPullRequest &&
        pr?.head?.sha &&
        reviewOut.snapshot.prSnapshot?.unifiedDiff &&
        reviewOut.report.findings.length > 0
      ) {
        const inlineRes = await ghClient.postPullRequestInlineReview({
          prNumber: detected.issueNumber,
          commitId: pr.head.sha,
          findings: reviewOut.report.findings,
          unifiedDiff: reviewOut.snapshot.prSnapshot.unifiedDiff,
          summaryBody: `Aesoteric Review posted inline annotations for commit \`${pr.head.sha.slice(0, 10)}\`.`,
        });
        if (inlineRes.fallbackToSummaryOnly && inlineRes.error) {
          logProgress(`Inline PR review fallback to summary comment: ${inlineRes.error}`);
        }
      }

      const posted = await ghClient.upsertStickyComment({
        issueNumber: detected.issueNumber,
        stickyKey: `review:pr-${detected.issueNumber}`,
        body: safeMarkdown,
      });
      commentUrl = posted.url;
      logProgress(`Posted sticky review comment: ${commentUrl}`);
    }

    if (ctx.stepSummaryPath) {
      writeStepSummary(ctx.stepSummaryPath, safeMarkdown, secretsToRedact);
    }

    const totalReviewFailure = isTotalReviewFailure(reviewOut.report.telemetry);
    const breachedFailOn = Boolean(
      inputs.failOn && hasFindingsAtOrAboveSeverity(reviewOut.report.findings, inputs.failOn),
    );
    const exitCode = totalReviewFailure ? 1 : breachedFailOn ? 2 : 0;
    if (totalReviewFailure) {
      const counts = countFinderStatuses(reviewOut.report.telemetry);
      const uniqueErrors = extractUniqueReviewErrors(reviewOut.report.telemetry.errors);
      const failDetail =
        `Review failed: 0 of ${counts.total} Finder agent(s) completed` +
        (uniqueErrors.length > 0 ? ` (${uniqueErrors.slice(0, 3).join("; ")})` : "");
      logProgress(failDetail);
    }
    logProgress(
      `Review completed (verdict=${reviewOut.report.verdict}, findings=${reviewOut.report.findings.length}, exitCode=${exitCode})`,
    );

    const totalTurns = reviewOut.report.telemetry.agents.reduce((a, x) => a + (x.turnsCount ?? 0), 0);
    const totalToolCalls = reviewOut.report.telemetry.agents.reduce(
      (a, x) => a + (x.toolCallsCount ?? 0),
      0,
    );
    const totalParallelTurns = reviewOut.report.telemetry.agents.reduce(
      (a, x) => a + (x.parallelToolTurns ?? 0),
      0,
    );

    if (ctx.outputPath) {
      writeGitHubOutputs(
        ctx.outputPath,
        {
          mode: "review",
          verdict: reviewOut.report.verdict,
          summary: safeSummary,
          findings_count: String(reviewOut.report.findings.length),
          findings_json: JSON.stringify(reviewOut.report.findings),
          sarif_path: sarifPath,
          report_path: reportPath,
          comment_url: commentUrl,
          create_pr_url: createPrUrl,
        },
        secretsToRedact,
      );
    }

    return {
      exitCode,
      mode: "review",
      verdict: reviewOut.report.verdict,
      summary: safeSummary,
      findings: reviewOut.report.findings,
      sarifPath,
      reportPath,
      commentUrl,
      createPrUrl,
      usage: reviewOut.report.telemetry.totalUsage,
      turnsCount: totalTurns,
      toolCallsCount: totalToolCalls,
      parallelToolTurns: totalParallelTurns,
    };
  }

  // -------------------------------------------------------------------------
  // MODE 2 & 3: Headless `agent` Mode & Interactive `@aesoteric` `tag` Mode
  // -------------------------------------------------------------------------
  const isTagMode = detected.mode === "tag";
  const stickyKey = isTagMode
    ? `tag:${detected.issueNumber ?? "global"}:${ctx.eventPayload.comment?.id ?? ctx.sha ?? "run"}`
    : `agent:${detected.issueNumber ?? ctx.eventName}`;

  let commentUrl: string | undefined;
  if (isTagMode && inputs.postComment && ghClient && detected.issueNumber) {
    const progress = await ghClient.upsertStickyComment({
      issueNumber: detected.issueNumber,
      stickyKey,
      body: [
        `### Aesoteric Assistant`,
        "",
        `⏳ Working on request from @${ctx.actor || "user"} using \`${inputs.model}\`...`,
      ].join("\n"),
    });
    commentUrl = progress.url;
  }

  const untrustedContext = buildUntrustedEventSections(ctx, detected.triggerText);
  const taskPrompt = isTagMode
    ? [
        inputs.prompt.trim()
          ? inputs.prompt.trim()
          : "Respond concisely and accurately to the user's request contained inside the untrusted GitHub comment block above.",
        "Inspect the repository with read-only tools as needed before answering.",
      ].join("\n\n")
    : inputs.prompt.trim() || "Analyze the repository and summarize the current changes.";

  const effectiveAgentMaxTurns = inputs.maxTurns ?? DEFAULT_ACTION_AGENT_MAX_TURNS;
  const timeoutMinutes = inputs.timeoutMinutes ?? DEFAULT_ACTION_TIMEOUT_MINUTES;
  const agentTimeoutMs =
    options.reviewTimeoutMs !== undefined
      ? Math.max(1, Math.floor(options.reviewTimeoutMs))
      : computeSoftReviewTimeoutMs(timeoutMinutes);
  const agentTimeoutController = new AbortController();
  const agentTimeoutTimer = setTimeout(() => {
    const deadlineSec = Math.max(1, Math.round(agentTimeoutMs / 1000));
    logProgress(
      `${detected.mode} mode reached soft timeout (${deadlineSec}s) — aborting active run cleanly`,
    );
    agentTimeoutController.abort(
      new Error(`Action ${detected.mode} mode reached soft timeout (${deadlineSec}s)`),
    );
  }, agentTimeoutMs);
  agentTimeoutTimer.unref?.();
  const combinedAgentSignal = options.abortSignal
    ? AbortSignal.any([options.abortSignal, agentTimeoutController.signal])
    : agentTimeoutController.signal;

  logProgress(
    `Starting ${detected.mode} mode (event=${ctx.eventName}, model=${inputs.model}, effort=${inputs.effort}, maxTurns=${effectiveAgentMaxTurns}, timeout=${timeoutMinutes}m [soft-deadline=${(agentTimeoutMs / 1000).toFixed(0)}s], writeMode=${Boolean(gate.writeAuthorization)})`,
  );

  try {
    let agentOut;
    try {
      agentOut = await runAgentWorkflow({
        repoPath: ctx.repoPath,
        prompt: taskPrompt,
        untrustedContext,
        writeAuthorization: gate.writeAuthorization,
        allowBash: Boolean(gate.writeAuthorization && inputs.allowBash),
        jsonSchema: inputs.jsonSchema,
        maxTurns: effectiveAgentMaxTurns,
        apiKey: inputs.apiKey,
        baseUrl: inputs.baseUrl,
        modelId: inputs.model,
        effort: inputs.effort,
        strictZdr: inputs.strictZdr,
        abortSignal: combinedAgentSignal,
      });
    } finally {
      clearTimeout(agentTimeoutTimer);
    }
    logProgress(
      `${detected.mode} mode completed (turns=${agentOut.turnsCount ?? 0}, toolCalls=${agentOut.toolCallsCount ?? 0})`,
    );

    const safeSummary = redactActionSecrets(agentOut.summary, secretsToRedact);
    const structuredJson =
      agentOut.output !== undefined
        ? redactActionSecrets(JSON.stringify(agentOut.output), secretsToRedact)
        : undefined;

    const renderedBodyLines = [
      `### Aesoteric ${isTagMode ? "Assistant" : "Agent"}`,
      "",
      safeSummary,
    ];
    if (agentOut.writtenFiles.length > 0) {
      renderedBodyLines.push(
        "",
        `**Modified files:** ${agentOut.writtenFiles.map((f) => `\`${f}\``).join(", ")}`,
      );
    }
    if (createPrUrl) {
      renderedBodyLines.push("", `[Create PR from \`${gate.pinnedPushBranch}\`](${createPrUrl})`);
    }
    const renderedBody = renderedBodyLines.join("\n");

    let reportPath: string | undefined;
    if (inputs.reportPath) {
      writeFileSafe(
        inputs.reportPath,
        redactActionSecrets(JSON.stringify(agentOut, null, 2) + "\n", secretsToRedact),
      );
      reportPath = inputs.reportPath;
    }

    if (inputs.postComment && ghClient && detected.issueNumber) {
      const posted = await ghClient.upsertStickyComment({
        issueNumber: detected.issueNumber,
        stickyKey,
        body: renderedBody,
      });
      commentUrl = posted.url;
    }

    if (ctx.stepSummaryPath) {
      writeStepSummary(ctx.stepSummaryPath, renderedBody, secretsToRedact);
    }

    if (ctx.outputPath) {
      writeGitHubOutputs(
        ctx.outputPath,
        {
          mode: detected.mode,
          verdict: "completed",
          summary: safeSummary,
          findings_count: "0",
          structured_output: structuredJson,
          report_path: reportPath,
          comment_url: commentUrl,
          create_pr_url: createPrUrl,
        },
        secretsToRedact,
      );
    }

    return {
      exitCode: 0,
      mode: detected.mode,
      verdict: "completed",
      summary: safeSummary,
      findings: [],
      ...(agentOut.output !== undefined ? { structuredOutput: agentOut.output } : {}),
      reportPath,
      commentUrl,
      createPrUrl,
      usage: agentOut.usage,
      turnsCount: agentOut.turnsCount,
      toolCallsCount: agentOut.toolCallsCount,
      parallelToolTurns: agentOut.parallelToolTurns,
    };
  } catch (err) {
    const safeErr = redactActionSecrets(
      err instanceof Error ? err.message : String(err),
      secretsToRedact,
    );
    if (isTagMode && inputs.postComment && ghClient && detected.issueNumber) {
      await ghClient
        .upsertStickyComment({
          issueNumber: detected.issueNumber,
          stickyKey,
          body: `### Aesoteric Assistant\n\n❌ Run failed: ${safeErr}`,
        })
        .catch(() => {
          // Best-effort sticky error update
        });
    }
    throw new Error(safeErr);
  }
}
