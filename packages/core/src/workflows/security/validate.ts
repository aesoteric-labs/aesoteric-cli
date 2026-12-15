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
import type { PipelineFinding as Finding, ReasoningEffort, TokenUsageSummary } from "../../core/schema/types.js";
import { DockerSandboxRunner } from "../../core/sandbox/docker.js";
import {
  DEFAULT_SANDBOX_COMMAND_TIMEOUT_MS,
  DEFAULT_SANDBOX_CONCURRENCY,
  DEFAULT_SANDBOX_MAX_TURNS,
  DEFAULT_SANDBOX_OUTPUT_MAX_BYTES,
  DEFAULT_SANDBOX_SOFT_WRAP_UP_TURN,
  createEmptyUsageSummary,
  sanitizeSandboxOutput,
  type SandboxExecRecord,
  type SandboxHandle,
  type SandboxRunner,
  type SandboxValidationReport,
  type SandboxValidationRequest,
  type SandboxValidationResult,
  type SandboxValidationVerdict,
} from "../../core/sandbox/types.js";

export const SubmitSandboxValidationParams = obj({
  verdict: oneOf(["EMPIRICALLY_PROVEN", "DISPROVEN_IN_SANDBOX", "STATIC_ONLY_UNVERIFIED"] as const, {
    description:
      "Empirical verification verdict: EMPIRICALLY_PROVEN (reproduced via real sandbox_bash execution), DISPROVEN_IN_SANDBOX (runtime check proved the reported defect does not occur / is guarded), or STATIC_ONLY_UNVERIFIED (cannot execute due to missing runtime/deps/external services).",
  }),
  confidence: int({
    minimum: 0,
    maximum: 100,
    description: "Calibrated 0-100 confidence score in the verification verdict",
  }),
  summary: str({
    description: "Concise technical summary of what was tested and what the runtime execution demonstrated",
  }),
  poc_command: opt(
    str({
      description: "Exact sandbox command used to reproduce or verify the finding (e.g. 'python3 __aesoteric_poc__.py')",
    }),
  ),
  poc_script_path: opt(
    str({
      description:
        "Optional workspace-relative path of the ephemeral verification script written via sandbox_write_file (e.g. '__aesoteric_poc__.py')",
    }),
  ),
  observed_evidence: str({
    description: "Exact observed runtime result (exit code, assertion/output snippet, or why execution was infeasible)",
  }),
});

export interface SandboxValidationSubmissionInput {
  verdict: SandboxValidationVerdict;
  confidence: number;
  summary: string;
  poc_command?: string;
  poc_script_path?: string;
  observed_evidence: string;
}

export interface RecordedSandboxValidation {
  verdict: SandboxValidationVerdict;
  confidence: number;
  summary: string;
  pocCommand?: string;
  pocScriptPath?: string;
  pocScriptContent?: string;
  observedEvidence: string;
  sanitizedOutput?: string;
  executedCommands: SandboxExecRecord[];
}

export interface SandboxSubmissionGateResult {
  ok: boolean;
  error?: string;
}

/**
 * Programmatic proof gate for `submit_sandbox_validation`:
 * - Rejects `EMPIRICALLY_PROVEN` unless at least one `sandbox_bash` command actually executed in the session.
 * - Requires non-empty `summary` and `observed_evidence`.
 */
export function validateSandboxSubmission(
  submission: SandboxValidationSubmissionInput,
  execHistory: readonly SandboxExecRecord[],
): SandboxSubmissionGateResult {
  if (!submission.summary || submission.summary.trim().length === 0) {
    return {
      ok: false,
      error: "Validation rejected: `summary` must be a non-empty explanation of what was verified.",
    };
  }
  if (!submission.observed_evidence || submission.observed_evidence.trim().length === 0) {
    return {
      ok: false,
      error: "Validation rejected: `observed_evidence` must be non-empty.",
    };
  }
  if (submission.verdict === "EMPIRICALLY_PROVEN" && execHistory.length === 0) {
    return {
      ok: false,
      error:
        "Proof gate rejected verdict='EMPIRICALLY_PROVEN': zero `sandbox_bash` commands have been executed in this session. " +
        "You MUST actually run a concrete verification command via `sandbox_bash` inside the isolated sandbox before claiming EMPIRICALLY_PROVEN, " +
        "or submit `STATIC_ONLY_UNVERIFIED` if runtime execution is not possible.",
    };
  }
  return { ok: true };
}

/**
 * Formats genuine captured `sandbox_bash` execution history into a clean, bounded evidence transcript
 * (100% real sandbox stdout/stderr, never model-hallucinated text).
 */
export function formatCapturedSandboxOutput(
  execHistory: readonly SandboxExecRecord[],
  preferredCommand?: string,
): { matchedCommand?: string; sanitizedOutput?: string } {
  if (execHistory.length === 0) {
    return {};
  }

  let selected: SandboxExecRecord = execHistory[execHistory.length - 1];
  if (preferredCommand && preferredCommand.trim().length > 0) {
    const trimmed = preferredCommand.trim();
    for (let i = execHistory.length - 1; i >= 0; i--) {
      if (execHistory[i].command.trim() === trimmed || execHistory[i].command.includes(trimmed)) {
        selected = execHistory[i];
        break;
      }
    }
  }

  const lines: string[] = [
    `$ ${selected.command}`,
    `exit_code=${selected.exitCode} timed_out=${selected.timedOut} duration_ms=${selected.durationMs}`,
  ];
  if (selected.stdout.trim().length > 0) {
    lines.push("--- stdout ---", selected.stdout.trimEnd());
  }
  if (selected.stderr.trim().length > 0) {
    lines.push("--- stderr ---", selected.stderr.trimEnd());
  }

  const { text } = sanitizeSandboxOutput(lines.join("\n"), DEFAULT_SANDBOX_OUTPUT_MAX_BYTES);
  return {
    matchedCommand: selected.command,
    sanitizedOutput: text,
  };
}

/**
 * Selects high-signal findings for empirical sandbox verification:
 * - When `validateAll === true`: validates every finding.
 * - Otherwise (default): validates findings with `severity === "important"` OR `category === "security"`.
 */
export function selectFindingsForSandboxValidation(
  findings: readonly Finding[],
  validateAll = false,
): {
  targets: Array<{ findingIndex: number; finding: Finding }>;
  skippedIndices: number[];
} {
  const targets: Array<{ findingIndex: number; finding: Finding }> = [];
  const skippedIndices: number[] = [];

  findings.forEach((finding, findingIndex) => {
    const isHighSignal =
      validateAll ||
      finding.severity === "important" ||
      finding.category.trim().toLowerCase() === "security";
    if (isHighSignal) {
      targets.push({ findingIndex, finding });
    } else {
      skippedIndices.push(findingIndex);
    }
  });

  return { targets, skippedIndices };
}

export const SANDBOX_VALIDATOR_SYSTEM_PROMPT = [
  `You are an Empirical Code-Review Verification Agent operating inside an isolated, air-gapped execution sandbox (\`--network=none\`, immutable root filesystem, ephemeral \`/workspace\` copy).`,
  ``,
  `### Mission`,
  `Independently verify whether a reported code-review finding (correctness defect, invariant violation, or security guard flaw) genuinely reproduces at runtime inside \`/workspace\`, or whether it is a false positive.`,
  ``,
  `### Rules & Safety`,
  `1. **Isolated Verification Only:** You only have sandbox tools (\`sandbox_read_file\`, \`sandbox_write_file\`, \`sandbox_bash\`, \`submit_sandbox_validation\`). There is no network access and no host access.`,
  `2. **Write Minimal, Clean Verification Scripts:** Prefer writing a tiny, self-contained ephemeral test script (e.g. \`__aesoteric_poc__.py\` or \`__aesoteric_poc__.mjs\`) that invokes the target function/module directly with a minimal triggering input and asserts/prints the concrete defect behavior, then run it with \`sandbox_bash\`.`,
  `3. **Zero Fabrication (Programmatic Proof Gate):** \`submit_sandbox_validation\` programmatically rejects \`verdict="EMPIRICALLY_PROVEN"\` unless you have genuinely executed at least one \`sandbox_bash\` command. The harness automatically attaches your real captured \`stdout\`/\`stderr\` from \`sandbox_bash\`.`,
  `4. **Honest Verdicts:**`,
  `   - \`EMPIRICALLY_PROVEN\`: A real \`sandbox_bash\` run reproduced the reported bug or bypassed guard cleanly.`,
  `   - \`DISPROVEN_IN_SANDBOX\`: A real \`sandbox_bash\` run demonstrated the code behaves safely / guards hold / bug does not trigger.`,
  `   - \`STATIC_ONLY_UNVERIFIED\`: Runtime verification cannot be executed in this air-gapped container (e.g. missing third-party dependencies, external database/API required, or unsupported toolchain).`,
  `5. **Converge Quickly:** Inspect the relevant file(s), write and execute your verification check, and call \`submit_sandbox_validation\` promptly once you have an answer.`,
].join("\n");

export function buildSandboxValidationPrompt(finding: Finding, findingIndex: number): string {
  const attackLines = finding.attack_path
    ? [
        `### Reported Attack / Trigger Path`,
        `- **Entry point:** ${finding.attack_path.entry_point}`,
        `- **Input:** ${finding.attack_path.attacker_input}`,
        `- **Bypassed guard:** ${finding.attack_path.bypassed_guard}`,
        `- **Impact:** ${finding.attack_path.impact}`,
        `- **Repro sketch:** ${finding.attack_path.repro_sketch}`,
      ].join("\n")
    : "";

  return [
    `## Finding #${findingIndex + 1} to Empirically Verify in Sandbox`,
    ``,
    `- **File:** \`${finding.path}\` (lines ${finding.start_line}-${finding.end_line}, side=${finding.side})`,
    `- **Severity:** \`${finding.severity}\``,
    `- **Category:** \`${finding.category}\``,
    `- **Title:** ${finding.title}`,
    ``,
    `### Reported Explanation`,
    finding.explanation,
    ``,
    `### Reported Evidence`,
    finding.evidence,
    ...(attackLines ? ["", attackLines] : []),
    ``,
    `### Verification Steps`,
    `1. Inspect \`${finding.path}\` (and any relevant callers/guards) with \`sandbox_read_file\`.`,
    `2. Write a minimal ephemeral verification script (e.g. \`__aesoteric_poc__.py\` or \`__aesoteric_poc__.mjs\`) with \`sandbox_write_file\` or run existing tests via \`sandbox_bash\`.`,
    `3. Execute it via \`sandbox_bash\` to confirm whether the reported defect reproduces or is disproven.`,
    `4. Call \`submit_sandbox_validation\` ONCE with your verdict, confidence (0-100), summary, command/script path, and observed evidence.`,
  ].join("\n");
}

interface ConversationSandboxState {
  handle: SandboxHandle;
  execHistory: SandboxExecRecord[];
  writtenFiles: Map<string, string>;
  toolRounds: number;
  wrapUpNotified: boolean;
  submission?: RecordedSandboxValidation;
}

export interface SandboxValidatorExtensionBundle {
  extension: Extension;
  registerConversation: (conversationId: ConversationId, handle: SandboxHandle) => void;
  getSubmission: (conversationId: ConversationId) => RecordedSandboxValidation | undefined;
  getExecHistory: (conversationId: ConversationId) => SandboxExecRecord[];
}

export function createSandboxValidatorExtension(options?: {
  commandTimeoutMs?: number;
  softWrapUpTurn?: number;
  systemPrompt?: string;
}): SandboxValidatorExtensionBundle {
  const defaultCommandTimeoutMs = options?.commandTimeoutMs ?? DEFAULT_SANDBOX_COMMAND_TIMEOUT_MS;
  const softWrapUpTurn = Math.max(2, options?.softWrapUpTurn ?? DEFAULT_SANDBOX_SOFT_WRAP_UP_TURN);
  const systemPrompt = options?.systemPrompt ?? SANDBOX_VALIDATOR_SYSTEM_PROMPT;

  const states = new Map<ConversationId, ConversationSandboxState>();

  const registerConversation = (conversationId: ConversationId, handle: SandboxHandle) => {
    states.set(conversationId, {
      handle,
      execHistory: [],
      writtenFiles: new Map(),
      toolRounds: 0,
      wrapUpNotified: false,
    });
  };

  const getState = (conversationId: ConversationId): ConversationSandboxState => {
    const state = states.get(conversationId);
    if (!state) {
      throw new Error(`No sandbox registered for conversation ${conversationId}`);
    }
    return state;
  };

  const sandboxBashTool = defineTool({
    name: "sandbox_bash",
    description:
      "Execute a shell command inside the air-gapped --network=none sandbox container (/workspace). Output is sanitized and capped at 64 KB.",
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
      const res = await state.handle.exec(args.command, {
        cwd: args.cwd,
        timeoutMs,
      });

      const record: SandboxExecRecord = {
        command: args.command,
        ...(args.cwd ? { cwd: args.cwd } : {}),
        exitCode: res.exitCode,
        stdout: res.stdout,
        stderr: res.stderr,
        timedOut: res.timedOut,
        durationMs: res.durationMs,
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
      "Write an ephemeral verification/PoC script inside the disposable sandbox /workspace (e.g. '__aesoteric_poc__.py' or '__aesoteric_poc__.mjs'). Strictly confined to /workspace.",
    parameters: obj({
      path: str({ description: "Workspace-relative file path to write" }),
      content: str({ description: "UTF-8 file contents to write" }),
    }),
    replay: "safe",
    execute: async (args, api) => {
      const state = getState(api.conversationId);
      try {
        await state.handle.writeFile(args.path, args.content);
        state.writtenFiles.set(args.path.trim(), args.content);
        return {
          output: [
            {
              type: "text",
              text: `Wrote ${Buffer.byteLength(args.content, "utf8")} bytes to /workspace/${args.path.trim()}`,
            },
          ],
        };
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return { output: [{ type: "text", text: `sandbox_write_file error: ${msg}` }], isError: true };
      }
    },
  });

  const submitSandboxValidationTool = defineTool({
    name: "submit_sandbox_validation",
    description:
      "Submit your final empirical sandbox verification verdict and terminate this validation session. Call ONCE when finished.",
    parameters: SubmitSandboxValidationParams,
    replay: "safe",
    execute: async (args, api) => {
      const state = getState(api.conversationId);
      const gate = validateSandboxSubmission(args, state.execHistory);
      if (!gate.ok) {
        return {
          output: [{ type: "text", text: gate.error ?? "Validation submission rejected." }],
          isError: true,
        };
      }

      const captured = formatCapturedSandboxOutput(state.execHistory, args.poc_command);
      const pocScriptPath = args.poc_script_path?.trim() || undefined;
      let pocScriptContent: string | undefined;
      if (pocScriptPath) {
        pocScriptContent = state.writtenFiles.get(pocScriptPath);
        if (pocScriptContent === undefined) {
          try {
            pocScriptContent = await state.handle.readFile(pocScriptPath);
          } catch {
            // Optional if agent deleted or referenced a non-existent file
          }
        }
      }

      const recorded: RecordedSandboxValidation = {
        verdict: args.verdict,
        confidence: Math.max(0, Math.min(100, Math.round(args.confidence))),
        summary: args.summary.trim(),
        ...(captured.matchedCommand || args.poc_command?.trim()
          ? { pocCommand: captured.matchedCommand ?? args.poc_command?.trim() }
          : {}),
        ...(pocScriptPath ? { pocScriptPath } : {}),
        ...(pocScriptContent !== undefined ? { pocScriptContent } : {}),
        observedEvidence: args.observed_evidence.trim(),
        ...(captured.sanitizedOutput !== undefined ? { sanitizedOutput: captured.sanitizedOutput } : {}),
        executedCommands: [...state.execHistory],
      };

      state.submission = recorded;

      return {
        output: [
          {
            type: "text",
            text: `Recorded sandbox validation verdict=${recorded.verdict} confidence=${recorded.confidence} (commands_run=${recorded.executedCommands.length}).`,
          },
        ],
        control: { terminate: true },
      };
    },
  });

  const extension = defineExtension({
    name: "aesoteric-sandbox-validator",
    sections: [section("aesoteric-sandbox-system", () => systemPrompt, { tag: false })],
    tools: [
      sandboxBashTool,
      sandboxReadFileTool,
      sandboxWriteFileTool,
      submitSandboxValidationTool,
    ],
    hooks: [
      hook(ToolTask, {
        afterTool: (call, result, api) => {
          const state = states.get(api.conversationId);
          if (!state || call.name === "submit_sandbox_validation") {
            return undefined;
          }
          state.toolRounds += 1;
          if (state.toolRounds >= softWrapUpTurn && !state.wrapUpNotified) {
            state.wrapUpNotified = true;
            const steerNote =
              `\n\n[Sandbox Validator Steer] You have completed ${state.toolRounds} tool call(s). ` +
              `Wrap up your verification promptly and call \`submit_sandbox_validation\` with your verdict ` +
              `(\`EMPIRICALLY_PROVEN\`, \`DISPROVEN_IN_SANDBOX\`, or \`STATIC_ONLY_UNVERIFIED\`).`;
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
  };
}

interface ValidateExploitTaskInput {
  findingIndex: number;
  finding: Finding;
  repoPath: string;
  headSha?: string;
  sandboxImage?: string;
  sandboxMemory?: string;
  sandboxCpus?: number;
  thinkingLevel: ReturnType<typeof mapEffortToThinkingLevel>;
  maxTurns: number;
  requestId: string;
}

interface ValidateExploitTaskOutput {
  findingIndex: number;
  finding: Finding;
  conversationId?: ConversationId;
  verdict: SandboxValidationVerdict;
  confidence: number;
  summary: string;
  pocCommand?: string;
  pocScriptPath?: string;
  pocScriptContent?: string;
  sanitizedOutput?: string;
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

async function runSandboxConversation(params: {
  runtime: DurableConversationRuntime;
  taskId: TaskId;
  prompt: string;
  thinkingLevel: ReturnType<typeof mapEffortToThinkingLevel>;
  maxTurns: number;
  requestId: string;
  handle: SandboxHandle;
  extBundle: SandboxValidatorExtensionBundle;
  context: never;
}): Promise<{
  conversationId?: ConversationId;
  submission?: RecordedSandboxValidation;
  execHistory: SandboxExecRecord[];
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
    return { execHistory: [], error: "Failed to create sandbox validator conversation" };
  }

  params.extBundle.registerConversation(convId, params.handle);

  const conv = await params.runtime.conversation(convId, params.context);
  if (!conv) {
    return {
      conversationId: convId,
      execHistory: [],
      error: "Failed to open sandbox validator conversation",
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
    };
  }

  // Nudge once cleanly if the model ended without calling submit_sandbox_validation
  if (settled.status === "done" || settled.reason === "turn_limit") {
    await params.runtime.commit(async (tx) => {
      await configure(tx as never, convId!, { maxTurns: 3 });
      return undefined;
    }, params.context);

    const nudgeSub = await conv.submit(
      {
        type: "input",
        content:
          "Wrap up immediately and call `submit_sandbox_validation` NOW with your verdict based on what you observed in the sandbox.",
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
      };
    }
  }

  // Also check if assistant entry exists just for error context
  void AssistantEntry;
  return {
    conversationId: convId,
    execHistory: params.extBundle.getExecHistory(convId),
    error: `Sandbox validator ended without calling submit_sandbox_validation (status=${settled.status}, reason=${settled.reason ?? "none"})`,
  };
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

/**
 * Orchestrates Pillar 3 empirical sandbox validation across filtered high-signal findings.
 * - Spins up ONE fresh disposable sandbox per finding (zero cross-contamination)
 * - Runs up to `sandboxConcurrency` (default 2) findings concurrently via `@earendil-works/pi-durable`
 * - Enforces programmatic proof gate & captures genuine sandbox stdout/stderr
 * - Unconditionally destroys every sandbox in `finally`
 */
export async function validateFindingsInSandbox(
  request: SandboxValidationRequest,
): Promise<SandboxValidationReport> {
  const overallStart = Date.now();
  const { targets, skippedIndices } = selectFindingsForSandboxValidation(
    request.findings,
    request.validateAll ?? false,
  );

  if (targets.length === 0) {
    return {
      results: [],
      skippedIndices,
      provenCount: 0,
      disprovenCount: 0,
      unverifiedCount: 0,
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

  const concurrency = Math.max(1, request.sandboxConcurrency ?? DEFAULT_SANDBOX_CONCURRENCY);
  const maxTurns = request.maxTurns ?? DEFAULT_SANDBOX_MAX_TURNS;
  const softWrapUpTurn = request.softWrapUpTurn ?? DEFAULT_SANDBOX_SOFT_WRAP_UP_TURN;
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
      console.error(`[aesoteric-sandbox +${((Date.now() - overallStart) / 1000).toFixed(1)}s] ${msg}`);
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

  const extBundle = createSandboxValidatorExtension({
    commandTimeoutMs,
    softWrapUpTurn,
  });

  const ValidateExploitTask = defineTask<
    ValidateExploitTaskInput,
    { phase: "run" },
    ValidateExploitTaskOutput
  >({
    name: "aesoteric.validate-exploit",
    version: 1,
    initial: () => ({ phase: "run" }),
    phases: {
      run: async (task, runtime, context) => {
        const startedAt = Date.now();
        const { findingIndex, finding } = task.input;
        log(`Sandbox validation started for finding #${findingIndex + 1} (${finding.path}:${finding.start_line})`);

        let handle: SandboxHandle | undefined;
        let output: ValidateExploitTaskOutput;

        try {
          handle = await sandboxRunner.create({
            repoPath: task.input.repoPath,
            headSha: task.input.headSha,
            image: task.input.sandboxImage,
            memory: task.input.sandboxMemory,
            cpus: task.input.sandboxCpus,
          });

          const runRes = await runSandboxConversation({
            runtime: runtime as never,
            taskId: task.id,
            prompt: buildSandboxValidationPrompt(finding, findingIndex),
            thinkingLevel: task.input.thinkingLevel,
            maxTurns: task.input.maxTurns,
            requestId: task.input.requestId,
            handle,
            extBundle,
            context: context as never,
          });

          const durationMs = Date.now() - startedAt;
          if (runRes.submission) {
            output = {
              findingIndex,
              finding,
              conversationId: runRes.conversationId,
              verdict: runRes.submission.verdict,
              confidence: runRes.submission.confidence,
              summary: runRes.submission.summary,
              ...(runRes.submission.pocCommand ? { pocCommand: runRes.submission.pocCommand } : {}),
              ...(runRes.submission.pocScriptPath ? { pocScriptPath: runRes.submission.pocScriptPath } : {}),
              ...(runRes.submission.pocScriptContent !== undefined
                ? { pocScriptContent: runRes.submission.pocScriptContent }
                : {}),
              ...(runRes.submission.sanitizedOutput !== undefined
                ? { sanitizedOutput: runRes.submission.sanitizedOutput }
                : {}),
              executedCommands: runRes.submission.executedCommands,
              durationMs,
            };
          } else {
            const captured = formatCapturedSandboxOutput(runRes.execHistory);
            output = {
              findingIndex,
              finding,
              conversationId: runRes.conversationId,
              verdict: "STATIC_ONLY_UNVERIFIED",
              confidence: 0,
              summary: runRes.error ?? "Sandbox validator did not submit a verification verdict.",
              ...(captured.matchedCommand ? { pocCommand: captured.matchedCommand } : {}),
              ...(captured.sanitizedOutput !== undefined ? { sanitizedOutput: captured.sanitizedOutput } : {}),
              executedCommands: runRes.execHistory,
              durationMs,
              error: runRes.error,
            };
          }
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          output = {
            findingIndex,
            finding,
            verdict: "STATIC_ONLY_UNVERIFIED",
            confidence: 0,
            summary: `Sandbox execution failed: ${msg}`,
            executedCommands: [],
            durationMs: Date.now() - startedAt,
            error: msg,
          };
        } finally {
          if (handle) {
            try {
              await handle.destroy();
            } catch {
              // Ensure teardown errors never mask validation result
            }
          }
        }

        log(
          `Sandbox validation finished for finding #${findingIndex + 1}: verdict=${output.verdict} ` +
            `confidence=${output.confidence} commands=${output.executedCommands.length} (${(output.durationMs / 1000).toFixed(1)}s)`,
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
    activeTaskIds: TaskId<ValidateExploitTaskOutput>[];
    activeItemIndices: number[];
    completedOutputs: ValidateExploitTaskOutput[];
  };

  interface BatchOrchestratorInput {
    items: ValidateExploitTaskInput[];
    concurrency: number;
  }

  const SandboxBatchOrchestratorTask = defineTask<
    BatchOrchestratorInput,
    BatchState,
    ValidateExploitTaskOutput[]
  >({
    name: "aesoteric.sandbox-batch-orchestrator",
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
        let nextIndex = cp.nextIndex;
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
                findingIndex: item.findingIndex,
                finding: item.finding,
                verdict: "STATIC_ONLY_UNVERIFIED",
                confidence: 0,
                summary: `Sandbox validation task outcome: ${outcome?.status ?? "missing"}`,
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
          const activeTaskIds: TaskId<ValidateExploitTaskOutput>[] = [];
          const activeItemIndices: number[] = [];
          for (let idx = nextIndex; idx < batchEnd; idx++) {
            const item = task.input.items[idx];
            const id = await tx.createTask(ValidateExploitTask, item, {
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
    name: "aesoteric-sandbox-tasks",
    tasks: [ValidateExploitTask, SandboxBatchOrchestratorTask],
  });

  const batchItems: ValidateExploitTaskInput[] = targets.map(({ findingIndex, finding }) => ({
    findingIndex,
    finding,
    repoPath: request.repoPath,
    headSha: request.headSha,
    sandboxImage: request.sandboxImage,
    sandboxMemory: request.sandboxMemory,
    sandboxCpus: request.sandboxCpus,
    thinkingLevel,
    maxTurns,
    requestId: `sandbox-validate-${findingIndex}-${Date.now()}`,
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
            SandboxBatchOrchestratorTask,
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

      const rawOutputs: ValidateExploitTaskOutput[] =
        settled.state.status === "terminal" && settled.state.outcome.status === "completed"
          ? settled.state.outcome.result
          : [];

      const results: SandboxValidationResult[] = [];
      for (const out of rawOutputs) {
        const usage = out.conversationId
          ? await readConversationUsage(harness, out.conversationId, context)
          : createEmptyUsageSummary();
        const turnMetrics = out.conversationId
          ? await readConversationTurnMetrics(harness, out.conversationId, context)
          : {};

        results.push({
          findingIndex: out.findingIndex,
          finding: out.finding,
          verdict: out.verdict,
          confidence: out.confidence,
          summary: out.summary,
          ...(out.pocCommand ? { pocCommand: out.pocCommand } : {}),
          ...(out.pocScriptPath ? { pocScriptPath: out.pocScriptPath } : {}),
          ...(out.pocScriptContent !== undefined ? { pocScriptContent: out.pocScriptContent } : {}),
          ...(out.sanitizedOutput !== undefined ? { sanitizedOutput: out.sanitizedOutput } : {}),
          executedCommands: out.executedCommands,
          durationMs: out.durationMs,
          turnsCount: turnMetrics.turnsCount ?? 0,
          usage,
          ...(out.error ? { error: out.error } : {}),
        });
      }

      results.sort((a, b) => a.findingIndex - b.findingIndex);

      let provenCount = 0;
      let disprovenCount = 0;
      let unverifiedCount = 0;
      for (const r of results) {
        if (r.verdict === "EMPIRICALLY_PROVEN") provenCount += 1;
        else if (r.verdict === "DISPROVEN_IN_SANDBOX") disprovenCount += 1;
        else unverifiedCount += 1;
      }

      return {
        results,
        skippedIndices,
        provenCount,
        disprovenCount,
        unverifiedCount,
        totalDurationMs: Date.now() - overallStart,
        totalUsage: sumUsage(results.map((r) => r.usage)),
      };
    },
  );
}
