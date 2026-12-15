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
import { arr, obj, opt, str } from "@earendil-works/pi-schema";
import {
  DEFAULT_THREAT_MODEL,
  loadBaseThreatModel,
  normalizeRepoPath,
  readHardenedWorkingTreeThreatModel,
  runReadOnlyGit,
} from "../../core/context/snapshot.js";
import {
  buildCandidateVerifierPrompt,
  buildTieBreakerPrompt,
  clusterCandidates,
  isContestedHighSignalDrop,
} from "../review/pipeline.js";
import { sortLegacyFindings as sortFindings } from "../../core/schema/formatters.js";
import {
  DEFAULT_EFFORT,
  DEFAULT_FINDER_CONCURRENCY,
  DEFAULT_MAX_TOKENS,
  DEFAULT_MAX_TURNS_FINDER,
  DEFAULT_MAX_TURNS_VERIFIER,
  DEFAULT_MIN_CONFIDENCE,
  DEFAULT_PER_TURN_TIMEOUT_MS,
  DEFAULT_STREAM_TIMEOUT_MS,
  DEFAULT_TEMPERATURE,
  DEFAULT_TOP_P,
  DEFAULT_VERIFIER_CONCURRENCY,
  createAesotericModels,
  mapEffortToThinkingLevel,
  readConversationTurnMetrics,
  readConversationUsage,
  withEphemeralHarness,
} from "../../core/runtime/models.js";
import {
  createEmptyUsageSummary,
  type SandboxRunner,
  type SandboxValidationReport,
  type SandboxValidationResult,
} from "../../core/sandbox/types.js";
import { validateFindingsInSandbox } from "./validate.js";
import {
  FindingSchema,
  SubmitVerificationParams,
  validateSecurityAttackPaths,
} from "../../core/tools/readonly.js";
import type {
  AgentRunStats,
  CandidateCluster,
  CandidateFinding,
  DroppedCandidate,
  PipelineFinding as Finding,
  ReasoningEffort,
  TokenUsageSummary,
  VerificationSubmission,
} from "../../core/schema/types.js";
import {
  remediateFindings,
  type RemediationReport,
} from "./remediate.js";
import { createReadOnlyRepoTools } from "./repo-tools.js";
import {
  buildRepoInventory,
  generateThreatModel,
  globToRegExp,
  renderThreatModelMarkdown,
  type RepoInventory,
  type ThreatModelSpec,
  type ThreatModelSubsystemSpec,
} from "./threat-model.js";

export const DEFAULT_SCAN_HUNTER_CONCURRENCY = DEFAULT_FINDER_CONCURRENCY; // 3
export const DEFAULT_SCAN_VERIFIER_CONCURRENCY = DEFAULT_VERIFIER_CONCURRENCY; // 3
export const DEFAULT_SCAN_MAX_TURNS_HUNTER = DEFAULT_MAX_TURNS_FINDER; // 500
export const DEFAULT_SCAN_MAX_TURNS_VERIFIER = DEFAULT_MAX_TURNS_VERIFIER; // 500
export const DEFAULT_SCAN_SOFT_WRAP_UP_TURN = 8;
export const DEFAULT_SCAN_MIN_CONFIDENCE = DEFAULT_MIN_CONFIDENCE; // 80

export interface ScanTarget {
  id: string;
  name: string;
  description: string;
  riskLevel: "critical" | "high" | "medium";
  files: string[];
  criticalFileGlobs: string[];
  subsystemSpec?: ThreatModelSubsystemSpec;
}

export interface ScanFinding extends Finding {
  subsystemId?: string;
  sandboxValidation?: SandboxValidationResult;
}

export interface RepoScanRequest {
  repoPath: string;
  headSha?: string;
  baseSha?: string;
  /** Optional pre-loaded structured ThreatModelSpec. */
  spec?: ThreatModelSpec;
  /** Optional path to THREAT_MODEL.md or ThreatModelSpec JSON file. */
  threatModelPath?: string;
  /** If true and no THREAT_MODEL.md is found, generate one on the fly via Pillar 1 `generateThreatModel()`. */
  autoGenerateThreatModel?: boolean;
  /** Optional list of subsystem IDs to scan (filters targets). */
  subsystems?: string[];
  /** Stage 1 Hunter concurrency (default 3). */
  hunterConcurrency?: number;
  /** Stage 2 Verifier / Tie-Breaker concurrency (default 3). */
  verifierConcurrency?: number;
  /** Minimum verifier confidence to keep findings (default 80). */
  minConfidence?: number;
  /** Enable Stage 2B Adversarial Tie-Breaker on contested high-signal drops (default true). */
  enableTieBreaker?: boolean;
  /** Stage 3: run Pillar 3 air-gapped sandbox PoC validation on surviving findings. */
  validateSandbox?: boolean;
  /** Stage 4: run Pillar 4 automated sandbox remediation on EMPIRICALLY_PROVEN / high-confidence findings. */
  remediate?: boolean;
  sandboxRunner?: SandboxRunner;
  sandboxImage?: string;
  sandboxMemory?: string;
  sandboxCpus?: number;
  sandboxConcurrency?: number;
  remediationOutDir?: string;
  maxTurnsHunter?: number;
  maxTurnsVerifier?: number;
  softWrapUpTurn?: number;
  apiKey?: string;
  baseUrl?: string;
  modelId?: string;
  effort?: ReasoningEffort;
  temperature?: number;
  topP?: number;
  maxTokensPerTurn?: number;
  streamTimeoutMs?: number;
  perTurnTimeoutMs?: number;
  strictZdr?: boolean;
  abortSignal?: AbortSignal;
  verbose?: boolean;
}

export interface RepoScanTelemetry {
  modelId: string;
  baseUrl: string;
  headSha: string;
  effort: ReasoningEffort;
  minConfidence: number;
  hunterConcurrency: number;
  verifierConcurrency: number;
  threatModelSource: "spec" | "file" | "repo_ref" | "generated" | "fallback";
  subsystemsScanned: string[];
  rawCandidatesCount: number;
  clustersCount: number;
  tieBreakersRun: number;
  tieBreakersOverturned: number;
  sandboxValidated: boolean;
  sandboxDisprovenDropped: number;
  remediated: boolean;
  totalDurationMs: number;
  stage1DurationMs: number;
  stage2DurationMs: number;
  stage3DurationMs: number;
  stage4DurationMs: number;
  agents: AgentRunStats[];
  totalUsage: TokenUsageSummary;
}

export interface RepoScanResult {
  repoPath: string;
  headSha: string;
  targets: ScanTarget[];
  findings: ScanFinding[];
  dropped: DroppedCandidate[];
  rawCandidates: CandidateFinding[];
  sandboxValidationReport?: SandboxValidationReport;
  remediationReport?: RemediationReport;
  markdown: string;
  telemetry: RepoScanTelemetry;
}

export const SubmitScanFindingsParams = obj({
  subsystem_id: opt(str({ description: "Subsystem ID this hunter audited" })),
  summary: opt(str({ description: "Concise summary of security surfaces inspected in this subsystem" })),
  findings: arr(FindingSchema, {
    description:
      "Concrete, code-verified security vulnerability candidates. EVERY finding MUST include a fully populated attack_path (entry_point, attacker_input, bypassed_guard, impact, repro_sketch). Empty array if none found.",
  }),
});

export interface ScanFindingsSubmissionInput {
  subsystem_id?: string;
  summary?: string;
  findings: Finding[];
}

const REQUIRED_ATTACK_PATH_FIELDS = [
  "entry_point",
  "attacker_input",
  "bypassed_guard",
  "impact",
  "repro_sketch",
] as const;

/**
 * Programmatic enforcement for `submit_scan_findings`:
 * Every candidate returned by a Full-Repo Security Hunter MUST include a fully populated `attack_path`
 * (`entry_point`, `attacker_input`, `bypassed_guard`, `impact`, `repro_sketch`), regardless of category.
 */
export function validateScanFindingsSubmission(findings: readonly Finding[]): string | undefined {
  const violations: string[] = [];
  findings.forEach((f, idx) => {
    if (!f.attack_path) {
      violations.push(
        `Finding #${idx + 1} (${JSON.stringify(f.title)}): full-repo scan findings MUST include a populated attack_path (${REQUIRED_ATTACK_PATH_FIELDS.join(", ")})`,
      );
      return;
    }
    const missing = REQUIRED_ATTACK_PATH_FIELDS.filter((field) => {
      const val = f.attack_path?.[field];
      return typeof val !== "string" || val.trim().length === 0;
    });
    if (missing.length > 0) {
      violations.push(
        `Finding #${idx + 1} (${JSON.stringify(f.title)}): attack_path is missing non-empty field(s): ${missing.join(", ")}`,
      );
    }
  });
  if (violations.length > 0) {
    return `Scan findings validation failed — ${violations.join("; ")}. Supply a complete concrete attack_path for every finding (or omit speculative items) and re-call submit_scan_findings.`;
  }
  return undefined;
}

function matchPatternsToFiles(patterns: readonly string[], allFiles: readonly string[]): string[] {
  const matched = new Set<string>();
  for (const rawPattern of patterns) {
    const cleaned = normalizeRepoPath(rawPattern).replace(/\/+$/, "");
    if (!cleaned) continue;
    const hasWildcard = /[*?[]/.test(cleaned);
    if (hasWildcard) {
      const re = globToRegExp(cleaned);
      for (const f of allFiles) {
        if (re.test(f)) matched.add(f);
      }
    } else {
      for (const f of allFiles) {
        if (f === cleaned || f.startsWith(`${cleaned}/`)) {
          matched.add(f);
        }
      }
    }
  }
  return [...matched].sort();
}

function parseCriticalGlobsFromMarkdown(markdown: string): string[] {
  const globs: string[] = [];
  const sectionMatch = markdown.match(/##\s+(?:\d+\.\s+)?Critical File Globs[\s\S]*?(?=\n##\s+|$)/i);
  if (!sectionMatch) return globs;
  const codeRe = /`([^`\n]+)`/g;
  let m: RegExpExecArray | null;
  while ((m = codeRe.exec(sectionMatch[0])) !== null) {
    const candidate = m[1].trim();
    if (candidate && !candidate.includes(" ")) {
      globs.push(candidate);
    }
  }
  return [...new Set(globs)];
}

function parseSubsystemsFromMarkdown(markdown: string, allFiles: readonly string[]): ScanTarget[] {
  const targets: ScanTarget[] = [];
  const headingRe = /^###\s+([^\n]+)$/gm;
  const matches: Array<{ title: string; start: number; end: number }> = [];
  let m: RegExpExecArray | null;
  while ((m = headingRe.exec(markdown)) !== null) {
    matches.push({ title: m[1].trim(), start: m.index, end: markdown.length });
  }
  for (let i = 0; i < matches.length; i++) {
    if (i + 1 < matches.length) {
      matches[i].end = matches[i + 1].start;
    }
  }

  for (const sec of matches) {
    const body = markdown.slice(sec.start, sec.end);
    // Extract slug from `(id)` or slugify heading
    const parenSlug = sec.title.match(/\(`?([a-z0-9][a-z0-9._-]+)`?\)/i)?.[1];
    const id = (
      parenSlug ??
      sec.title
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, "-")
        .replace(/^-+|-+$/g, "")
    ).slice(0, 48);
    if (!id) continue;

    // Extract file/path tokens inside backticks that match repo inventory
    const codeTokens: string[] = [];
    const backtickRe = /`([^`\n]+)`/g;
    let cm: RegExpExecArray | null;
    while ((cm = backtickRe.exec(body)) !== null) {
      const token = cm[1].trim().replace(/:\d+(?:-\d+)?$/, "");
      if (token && !token.includes(" ") && (token.includes("/") || token.includes("*") || token.includes("."))) {
        codeTokens.push(token);
      }
    }
    const matchedFiles = matchPatternsToFiles(codeTokens, allFiles);
    if (matchedFiles.length === 0) continue;

    const riskLevel: "critical" | "high" | "medium" = /\bcritical\b/i.test(body)
      ? "critical"
      : /\bhigh\b/i.test(body)
        ? "high"
        : "medium";

    targets.push({
      id,
      name: sec.title.replace(/\s*\(`?[^)]+`?\)\s*$/, "").trim(),
      description: body.split("\n").slice(1, 5).join(" ").trim().slice(0, 300),
      riskLevel,
      files: matchedFiles,
      criticalFileGlobs: codeTokens.filter((t) => /[*?]/.test(t)),
    });
  }

  return targets;
}

/**
 * Partitions a repository into focused security hunt targets using (in priority order):
 * 1. Structured `ThreatModelSpec.subsystems` + `criticalFileGlobs`,
 * 2. Parsed subsystem sections from `THREAT_MODEL.md`,
 * 3. Deterministic repository inventory grouping (security categories / top-level dirs).
 * Applies optional `subsystemFilter` (`--subsystem <id>`).
 */
export function buildScanTargets(params: {
  inventory: RepoInventory;
  spec?: ThreatModelSpec;
  threatModelMarkdown?: string;
  subsystemFilter?: string[];
}): ScanTarget[] {
  const { inventory, spec, threatModelMarkdown } = params;
  let targets: ScanTarget[] = [];

  if (spec && spec.subsystems.length > 0) {
    for (const sub of spec.subsystems) {
      const patterns = [...sub.paths, ...sub.criticalFileGlobs];
      const matched = matchPatternsToFiles(patterns, inventory.allFiles);
      targets.push({
        id: sub.id,
        name: sub.name,
        description: sub.description || sub.summary,
        riskLevel: sub.riskLevel,
        files: matched.length > 0 ? matched : inventory.allFiles.slice(0, 50),
        criticalFileGlobs: sub.criticalFileGlobs.length > 0 ? sub.criticalFileGlobs : sub.paths,
        subsystemSpec: sub,
      });
    }
  } else if (threatModelMarkdown) {
    const parsed = parseSubsystemsFromMarkdown(threatModelMarkdown, inventory.allFiles);
    if (parsed.length > 0) {
      targets = parsed;
    } else {
      const criticalGlobs = parseCriticalGlobsFromMarkdown(threatModelMarkdown);
      const matched = criticalGlobs.length > 0 ? matchPatternsToFiles(criticalGlobs, inventory.allFiles) : [];
      if (matched.length > 0) {
        targets.push({
          id: "critical-surface",
          name: "Threat Model Critical Surface",
          description: "Files matching critical_file_globs from THREAT_MODEL.md",
          riskLevel: "critical",
          files: matched,
          criticalFileGlobs: criticalGlobs,
        });
      }
    }
  }

  // Fallback heuristic partitioning by top-level directories / repo root
  if (targets.length === 0) {
    if (inventory.topLevelDirs.length > 1) {
      for (const dir of inventory.topLevelDirs.slice(0, 6)) {
        const files =
          dir.name === "."
            ? inventory.allFiles.filter((f) => !f.includes("/"))
            : inventory.allFiles.filter((f) => f === dir.name || f.startsWith(`${dir.name}/`));
        if (files.length === 0) continue;
        const id =
          dir.name === "."
            ? "repo-root"
            : dir.name
                .toLowerCase()
                .replace(/[^a-z0-9]+/g, "-")
                .replace(/^-+|-+$/g, "") || "module";
        targets.push({
          id,
          name: dir.name === "." ? "Repository Root" : `Directory: ${dir.name}`,
          description: `Full-repo security audit target for ${dir.name} (${files.length} files)`,
          riskLevel: "high",
          files,
          criticalFileGlobs: [dir.name === "." ? "*" : `${dir.name}/**`],
        });
      }
    }
    if (targets.length === 0) {
      targets.push({
        id: "core-repo",
        name: inventory.repoName || "Repository Core",
        description: `Full-repo security audit across ${inventory.allFiles.length} indexed files`,
        riskLevel: "high",
        files: [...inventory.allFiles],
        criticalFileGlobs: ["**/*"],
      });
    }
  }

  const filterList = (params.subsystemFilter ?? [])
    .flatMap((s) => s.split(","))
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);

  if (filterList.length > 0) {
    const filtered = targets.filter((t) => {
      const tid = t.id.toLowerCase();
      const tname = t.name.toLowerCase();
      return filterList.some((f) => tid === f || tid.includes(f) || tname.includes(f));
    });
    if (filtered.length === 0) {
      const available = targets.map((t) => t.id).join(", ");
      throw new Error(
        `No scan subsystems matched filter [${filterList.join(", ")}]. Available subsystems: ${available || "(none)"}`,
      );
    }
    return filtered;
  }

  return targets;
}

export const SECURITY_HUNTER_SYSTEM_PROMPT = [
  `You are a Principal Offensive Security Engineer executing a **Full-Repository Vulnerability Hunt** (Daybreak Pillar 2).`,
  ``,
  `### Mission`,
  `Audit your assigned subsystem deeply using read-only repository tools (\`read_file\`, \`grep_code\`, \`find_symbol\`, \`list_files\`, \`git_log\`, \`git_show\`, \`git_blame\`) to discover concrete, reachable, exploitable security vulnerabilities grounded in the repository's Threat Model.`,
  ``,
  `### Mandatory Attack-Path Discipline`,
  `1. **Concrete Exploitable Bugs Only:** Trace end-to-end reachability across files before reporting:`,
  `   **Entry point -> Attacker-controlled input -> Missing/bypassed guard -> Concrete impact -> Minimal repro sketch**`,
  `2. **Programmatic Schema Enforcement:** \`submit_scan_findings\` programmatically REJECTS any finding missing a complete \`attack_path\` (\`entry_point\`, \`attacker_input\`, \`bypassed_guard\`, \`impact\`, \`repro_sketch\`).`,
  `3. **Zero Checklist Filler / Already-Guarded Warnings:** Always check upstream middleware, validators, callers, and configs. If a guard already blocks the path, do NOT report it.`,
  `4. **Parallel Batching & Convergence:** Batch independent read-only tool calls together in a single turn. Once you have thoroughly audited your subsystem's attack surface and verified your findings, call \`submit_scan_findings\` immediately.`,
].join("\n");

export function buildScanSystemPrompt(threatModelMarkdown: string): string {
  const trimmedTm = threatModelMarkdown.slice(0, 24_000).trim();
  return [
    SECURITY_HUNTER_SYSTEM_PROMPT,
    ``,
    `### Verification & Tie-Breaker Rules`,
    `- Stage 1 Hunters call \`submit_scan_findings\` (never \`submit_verification\`).`,
    `- Stage 2 Skeptic Verifiers and Stage 2B Tie-Breakers call \`submit_verification\` (never \`submit_scan_findings\`).`,
    `- Ground all decisions in direct repository code evidence and the repository Threat Model below.`,
    ``,
    `<threat_model>`,
    trimmedTm,
    `</threat_model>`,
  ].join("\n");
}

export function buildSecurityHunterPrompt(target: ScanTarget, _threatModelMarkdown?: string): string {
  const fileSample = target.files.slice(0, 120);
  const extraFiles = target.files.length > fileSample.length ? `\n*(+${target.files.length - fileSample.length} more files; use \`list_files\` / \`grep_code\` to explore)*` : "";

  const specLines: string[] = [];
  if (target.subsystemSpec) {
    if (target.subsystemSpec.entryPoints.length > 0) {
      specLines.push(
        `### Threat Model Entry Points`,
        ...target.subsystemSpec.entryPoints.map(
          (ep) => `- **${ep.name}** (\`${ep.kind}\`) at \`${ep.path}:${ep.line}\` — auth: ${ep.auth}`,
        ),
      );
    }
    if (target.subsystemSpec.securityInvariants.length > 0) {
      specLines.push(
        ``,
        `### Security Invariants to Test for Violations`,
        ...target.subsystemSpec.securityInvariants.map(
          (inv) => `- [${inv.severity.toUpperCase()}] ${inv.statement} (paths: ${inv.paths.join(", ")})`,
        ),
      );
    }
  }

  return [
    `## Full-Repo Security Hunt Target: \`${target.id}\` — ${target.name}`,
    ``,
    `- **Risk Tier:** \`${target.riskLevel}\``,
    `- **Description:** ${target.description}`,
    `- **Critical File Globs:** ${target.criticalFileGlobs.map((g) => `\`${g}\``).join(", ") || "(none)"}`,
    ``,
    `### Target Files (${target.files.length})`,
    ...fileSample.map((f) => `- \`${f}\``),
    ...(extraFiles ? [extraFiles] : []),
    ...(specLines.length > 0 ? ["", ...specLines] : []),
    ``,
    `### Instructions`,
    `1. Ground your audit in the repository threat model provided in the system prompt, and inspect the target files and cross-file callers/middleware/guards in parallel batches using \`read_file\`, \`grep_code\`, \`find_symbol\`, and \`git_blame\`.`,
    `2. Hunt for concrete auth/tenant bypasses, injection/smuggling, billing/credit/quota logic bugs, SSRF/path traversal, privilege escalation, crypto/signature flaws, and secret/PII leakage.`,
    `3. Call \`submit_scan_findings\` ONCE with \`subsystem_id: "${target.id}"\` and all verified findings (every finding MUST set \`category: "security"\` and populate the full \`attack_path\`). If no concrete exploitable vulnerabilities exist, submit \`findings: []\`.`,
  ].join("\n");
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

interface ScanExtensionState {
  role: "hunter" | "verifier" | "tiebreaker";
  toolRounds: number;
  wrapUpNotified: boolean;
  hunterSubmission?: ScanFindingsSubmissionInput;
  verificationSubmission?: VerificationSubmission;
}

function createScanExtension(options: {
  repoRealPath: string;
  softWrapUpTurn: number;
  threatModelMarkdown: string;
}) {
  const states = new Map<ConversationId, ScanExtensionState>();

  const registerConversation = (conversationId: ConversationId, role: ScanExtensionState["role"]) => {
    states.set(conversationId, {
      role,
      toolRounds: 0,
      wrapUpNotified: false,
    });
  };

  const repoTools = createReadOnlyRepoTools(options.repoRealPath);

  const submitScanFindingsTool = defineTool({
    name: "submit_scan_findings",
    description:
      "Submit your full-repo security hunt candidate findings and terminate this hunter session. EVERY finding MUST include a fully populated attack_path.",
    parameters: SubmitScanFindingsParams,
    replay: "safe",
    execute: async (args, api) => {
      const state = states.get(api.conversationId);
      const validationErr = validateScanFindingsSubmission(args.findings);
      if (validationErr) {
        return {
          output: [{ type: "text", text: validationErr }],
          isError: true,
        };
      }
      const normalizedFindings: Finding[] = args.findings.map((f) => ({
        ...f,
        path: normalizeRepoPath(f.path),
        category: f.category.trim() ? f.category : "security",
      }));
      if (state) {
        state.hunterSubmission = {
          subsystem_id: args.subsystem_id,
          summary: args.summary,
          findings: normalizedFindings,
        };
      }
      return {
        output: [{ type: "text", text: `Recorded ${normalizedFindings.length} security scan candidate(s).` }],
        control: { terminate: true },
      };
    },
  });

  const submitVerificationTool = defineTool({
    name: "submit_verification",
    description:
      "Submit your per-candidate verification or tie-breaker ruling (`decision: keep|drop`, `confidence: 0-100`, `reason`, and refined `finding` when keeping).",
    parameters: SubmitVerificationParams,
    replay: "safe",
    execute: async (args, api) => {
      const state = states.get(api.conversationId);
      if (args.decision === "keep") {
        if (!args.finding) {
          return {
            output: [{ type: "text", text: "decision='keep' requires a refined `finding` object." }],
            isError: true,
          };
        }
        const secErr = validateSecurityAttackPaths([args.finding]);
        if (secErr) {
          return {
            output: [{ type: "text", text: secErr }],
            isError: true,
          };
        }
        const scanErr = validateScanFindingsSubmission([args.finding]);
        if (scanErr) {
          return {
            output: [{ type: "text", text: scanErr }],
            isError: true,
          };
        }
      }
      const submission: VerificationSubmission = {
        decision: args.decision,
        confidence: Math.max(0, Math.min(100, Math.round(args.confidence))),
        reason: args.reason.trim(),
        ...(args.finding ? { finding: { ...args.finding, path: normalizeRepoPath(args.finding.path) } } : {}),
      };
      if (state) {
        state.verificationSubmission = submission;
      }
      return {
        output: [
          {
            type: "text",
            text: `Recorded verification decision=${submission.decision} confidence=${submission.confidence}.`,
          },
        ],
        control: { terminate: true },
      };
    },
  });

  const systemPrompt = buildScanSystemPrompt(options.threatModelMarkdown);

  const extension = defineExtension({
    name: "aesoteric-daybreak-scan",
    sections: [section("aesoteric-scan-system", () => systemPrompt, { tag: false })],
    tools: [...repoTools, submitScanFindingsTool, submitVerificationTool],
    hooks: [
      hook(ToolTask, {
        afterTool: (call, result, api) => {
          const state = states.get(api.conversationId);
          if (!state || call.name === "submit_scan_findings" || call.name === "submit_verification") {
            return undefined;
          }
          state.toolRounds += 1;
          if (state.toolRounds >= options.softWrapUpTurn && !state.wrapUpNotified) {
            state.wrapUpNotified = true;
            const targetTool = state.role === "hunter" ? "submit_scan_findings" : "submit_verification";
            const steerNote =
              `\n\n[Scan Steer] You have completed ${state.toolRounds} tool call(s). ` +
              `Converge promptly on your verified evidence and call \`${targetTool}\` now.`;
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
    getHunterSubmission: (id: ConversationId) => states.get(id)?.hunterSubmission,
    getVerificationSubmission: (id: ConversationId) => states.get(id)?.verificationSubmission,
  };
}

interface DurableRuntimeLike {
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

async function runRoleConversation(params: {
  runtime: DurableRuntimeLike;
  taskId: TaskId;
  role: ScanExtensionState["role"];
  prompt: string;
  thinkingLevel: ReturnType<typeof mapEffortToThinkingLevel>;
  maxTurns: number;
  requestId: string;
  ext: ReturnType<typeof createScanExtension>;
  context: never;
}): Promise<{ conversationId?: ConversationId; error?: string }> {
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
    return { error: `Failed to create ${params.role} conversation` };
  }

  params.ext.registerConversation(convId, params.role);
  const conv = await params.runtime.conversation(convId, params.context);
  if (!conv) {
    return { conversationId: convId, error: `Failed to open ${params.role} conversation` };
  }

  const sub = await conv.submit(
    { type: "input", content: params.prompt, requestId: params.requestId },
    params.context,
  );
  const settled = await sub.wait(params.context);

  const hasSubmission =
    params.role === "hunter"
      ? Boolean(params.ext.getHunterSubmission(convId))
      : Boolean(params.ext.getVerificationSubmission(convId));

  if (!hasSubmission && (settled.status === "done" || settled.reason === "turn_limit")) {
    await params.runtime.commit(async (tx) => {
      await configure(tx as never, convId!, { maxTurns: 3 });
      return undefined;
    }, params.context);

    const targetTool = params.role === "hunter" ? "submit_scan_findings" : "submit_verification";
    const nudge = await conv.submit(
      {
        type: "input",
        content: `Wrap up immediately and call \`${targetTool}\` NOW based on your verified code evidence.`,
        requestId: `${params.requestId}:nudge`,
      },
      params.context,
    );
    await nudge.wait(params.context);
  }

  void AssistantEntry;
  return { conversationId: convId };
}

export function renderScanMarkdown(result: {
  repoPath: string;
  headSha: string;
  targets: ScanTarget[];
  findings: ScanFinding[];
  dropped: DroppedCandidate[];
  sandboxValidationReport?: SandboxValidationReport;
  remediationReport?: RemediationReport;
  telemetry: RepoScanTelemetry;
}): string {
  const lines: string[] = [
    `# Aesoteric Daybreak — Full-Repository Security Scan`,
    ``,
    `- **Head SHA:** \`${result.headSha}\``,
    `- **Subsystems Scanned (${result.targets.length}):** ${result.targets.map((t) => `\`${t.id}\``).join(", ")}`,
    `- **Verified Findings:** ${result.findings.length} (from ${result.telemetry.rawCandidatesCount} raw candidate(s), ${result.dropped.length} dropped)`,
  ];

  if (result.sandboxValidationReport) {
    lines.push(
      `- **Sandbox Validation:** ${result.sandboxValidationReport.provenCount} proven, ` +
        `${result.sandboxValidationReport.disprovenCount} disproven (auto-dropped), ` +
        `${result.sandboxValidationReport.unverifiedCount} static-only`,
    );
  }
  if (result.remediationReport) {
    lines.push(
      `- **Automated Remediation:** ${result.remediationReport.verifiedCount} PATCH_VERIFIED, ` +
        `${result.remediationReport.unverifiedCount} PATCH_UNVERIFIED, ` +
        `${result.remediationReport.failedCount} FAILED`,
    );
  }

  lines.push(``, `## Verified Security Findings`, ``);

  if (result.findings.length === 0) {
    lines.push(`No confirmed exploitable security vulnerabilities found across the scanned subsystems.`);
  } else {
    result.findings.forEach((f, idx) => {
      const badge =
        f.sandboxValidation?.verdict === "EMPIRICALLY_PROVEN"
          ? " [EMPIRICALLY PROVEN IN SANDBOX]"
          : f.confidence !== undefined
            ? ` [confidence: ${f.confidence}/100]`
            : "";
      lines.push(
        `### ${idx + 1}. [${f.severity.toUpperCase()}] ${f.title}${badge}`,
        `- **Location:** \`${f.path}:${f.start_line}-${f.end_line}\``,
        `- **Category:** \`${f.category}\`${f.subsystemId ? ` · **Subsystem:** \`${f.subsystemId}\`` : ""}`,
        ``,
        f.explanation,
        ``,
        `**Evidence:** ${f.evidence}`,
      );
      if (f.attack_path) {
        lines.push(
          ``,
          `**Attack Path:**`,
          `- Entry point: ${f.attack_path.entry_point}`,
          `- Attacker input: ${f.attack_path.attacker_input}`,
          `- Bypassed guard: ${f.attack_path.bypassed_guard}`,
          `- Impact: ${f.attack_path.impact}`,
          `- Repro sketch: ${f.attack_path.repro_sketch}`,
        );
      }
      if (f.sandboxValidation?.sanitizedOutput) {
        lines.push(
          ``,
          `**Empirical Sandbox Trace:**`,
          "```text",
          f.sandboxValidation.sanitizedOutput.slice(0, 3000),
          "```",
        );
      }
      if (f.suggested_fix) {
        lines.push(``, `**Suggested Fix:** ${f.suggested_fix}`);
      }
      lines.push(``);
    });
  }

  if (result.dropped.length > 0) {
    lines.push(`## Dropped / Disproven Candidates (${result.dropped.length})`, ``);
    for (const d of result.dropped) {
      lines.push(`- **${d.title}** (\`${d.path}\`): ${d.reason}`);
    }
    lines.push(``);
  }

  return lines.join("\n").trimEnd() + "\n";
}

export async function resolveThreatModelForScan(
  request: RepoScanRequest,
  repoRealPath: string,
  headSha: string,
): Promise<{
  spec?: ThreatModelSpec;
  markdown: string;
  source: RepoScanTelemetry["threatModelSource"];
}> {
  if (request.spec) {
    return {
      spec: request.spec,
      markdown: renderThreatModelMarkdown(request.spec),
      source: "spec",
    };
  }

  if (request.threatModelPath) {
    const absTm = path.resolve(request.threatModelPath);
    const raw = fs.readFileSync(absTm, "utf8");
    if (absTm.toLowerCase().endsWith(".json")) {
      const parsed = JSON.parse(raw) as ThreatModelSpec | { spec?: ThreatModelSpec };
      const spec = "subsystems" in parsed ? parsed : parsed.spec;
      if (spec) {
        return {
          spec,
          markdown: renderThreatModelMarkdown(spec),
          source: "file",
        };
      }
    }
    return {
      markdown: raw,
      source: "file",
    };
  }

  // Try loading THREAT_MODEL.md from baseSha/headSha
  try {
    const loaded = await loadBaseThreatModel(repoRealPath, request.baseSha ?? headSha);
    if (loaded.source !== "default" && loaded.content.trim().length > 0) {
      return {
        markdown: loaded.content,
        source: "repo_ref",
      };
    }
  } catch {
    // Non-git or ref unavailable; fall through
  }

  // Check working tree THREAT_MODEL.md directly with path confinement, symlink rejection, 150 KB cap & link checks
  for (const rel of ["THREAT_MODEL.md", "docs/THREAT_MODEL.md", ".github/THREAT_MODEL.md"]) {
    const content = readHardenedWorkingTreeThreatModel(repoRealPath, rel);
    if (content !== undefined) {
      return {
        markdown: content,
        source: "file",
      };
    }
  }

  if (request.autoGenerateThreatModel) {
    const tmResult = await generateThreatModel({
      repoPath: repoRealPath,
      headSha,
      apiKey: request.apiKey,
      baseUrl: request.baseUrl,
      modelId: request.modelId,
      effort: request.effort,
      temperature: request.temperature,
      topP: request.topP,
      maxTokensPerTurn: request.maxTokensPerTurn,
      streamTimeoutMs: request.streamTimeoutMs,
      perTurnTimeoutMs: request.perTurnTimeoutMs,
      strictZdr: request.strictZdr,
      abortSignal: request.abortSignal,
      verbose: request.verbose,
    });
    return {
      spec: tmResult.spec,
      markdown: tmResult.markdown,
      source: "generated",
    };
  }

  return {
    markdown: DEFAULT_THREAT_MODEL,
    source: "fallback",
  };
}

/**
 * Pillar 2 — Full-Repository Vulnerability Hunter:
 * - Loads or generates ThreatModelSpec / THREAT_MODEL.md
 * - Partitions repo into security hunt targets (filterable by `--subsystem`)
 * - Stage 1: Parallel `SecurityHunterTask`s (concurrency 3, maxTurns 500, soft steer after Turn 8, mandatory `attack_path`)
 * - Stage 2: Candidate clustering + parallel per-candidate Skeptic Verifiers + Adversarial Tie-Breaker
 * - Stage 3 (optional): Pillar 3 air-gapped sandbox PoC validation (auto-drops `DISPROVEN_IN_SANDBOX`)
 * - Stage 4 (optional): Pillar 4 automated sandbox remediation
 */
export async function scanRepository(request: RepoScanRequest): Promise<RepoScanResult> {
  const overallStart = Date.now();
  const repoRealPath = fs.realpathSync(path.resolve(request.repoPath));

  let resolvedHeadSha = request.headSha?.trim() || "HEAD";
  try {
    resolvedHeadSha = (await runReadOnlyGit(repoRealPath, ["rev-parse", resolvedHeadSha])).trim() || resolvedHeadSha;
  } catch {
    // Allow non-git directory scans cleanly
  }

  const inventory = await buildRepoInventory(repoRealPath, resolvedHeadSha);
  const tm = await resolveThreatModelForScan(request, repoRealPath, resolvedHeadSha);
  const targets = buildScanTargets({
    inventory,
    spec: tm.spec,
    threatModelMarkdown: tm.markdown,
    subsystemFilter: request.subsystems,
  });

  const hunterConcurrency = Math.max(1, request.hunterConcurrency ?? DEFAULT_SCAN_HUNTER_CONCURRENCY);
  const verifierConcurrency = Math.max(1, request.verifierConcurrency ?? DEFAULT_SCAN_VERIFIER_CONCURRENCY);
  const minConfidence = request.minConfidence ?? DEFAULT_SCAN_MIN_CONFIDENCE;
  const enableTieBreaker = request.enableTieBreaker ?? true;
  const maxTurnsHunter = request.maxTurnsHunter ?? DEFAULT_SCAN_MAX_TURNS_HUNTER;
  const maxTurnsVerifier = request.maxTurnsVerifier ?? DEFAULT_SCAN_MAX_TURNS_VERIFIER;
  const softWrapUpTurn = request.softWrapUpTurn ?? DEFAULT_SCAN_SOFT_WRAP_UP_TURN;
  const effort: ReasoningEffort = request.effort ?? DEFAULT_EFFORT;
  const thinkingLevel = mapEffortToThinkingLevel(effort);
  const temperature = request.temperature ?? DEFAULT_TEMPERATURE;
  const topP = request.topP ?? DEFAULT_TOP_P;
  const maxTokensPerTurn = request.maxTokensPerTurn ?? DEFAULT_MAX_TOKENS;
  const streamTimeoutMs = request.streamTimeoutMs ?? DEFAULT_STREAM_TIMEOUT_MS;
  const perTurnTimeoutMs = request.perTurnTimeoutMs ?? DEFAULT_PER_TURN_TIMEOUT_MS;

  const { models, providerId, modelId, baseUrl } = createAesotericModels({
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

  const ext = createScanExtension({
    repoRealPath,
    softWrapUpTurn,
    threatModelMarkdown: tm.markdown,
  });

  interface HunterTaskInput {
    target: ScanTarget;
    requestId: string;
  }
  interface HunterTaskOutput {
    subsystemId: string;
    conversationId?: ConversationId;
    findings: CandidateFinding[];
    durationMs: number;
    error?: string;
  }

  const SecurityHunterTask = defineTask<HunterTaskInput, { phase: "run" }, HunterTaskOutput>({
    name: "aesoteric.security-hunter",
    version: 1,
    initial: () => ({ phase: "run" }),
    phases: {
      run: async (task, runtime, context) => {
        const startedAt = Date.now();
        const { target } = task.input;
        const prompt = buildSecurityHunterPrompt(target);
        const res = await runRoleConversation({
          runtime: runtime as never,
          taskId: task.id,
          role: "hunter",
          prompt,
          thinkingLevel,
          maxTurns: maxTurnsHunter,
          requestId: task.input.requestId,
          ext,
          context: context as never,
        });
        const sub = res.conversationId ? ext.getHunterSubmission(res.conversationId) : undefined;
        const findings: CandidateFinding[] = (sub?.findings ?? []).map((f) => ({
          ...f,
          lens: `hunter:${target.id}`,
        }));
        const out: HunterTaskOutput = {
          subsystemId: target.id,
          conversationId: res.conversationId,
          findings,
          durationMs: Date.now() - startedAt,
          ...(res.error ? { error: res.error } : {}),
        };
        await runtime.commit(
          () => ({ status: "terminal", outcome: { status: "completed", result: out } }),
          context,
        );
      },
    },
    abort: (_task, runtime, context) =>
      runtime.commit(() => ({ status: "terminal", outcome: { status: "aborted" } }), context),
  });

  interface VerifierTaskInput {
    cluster: CandidateCluster;
    isTieBreaker: boolean;
    verifier1?: VerificationSubmission;
    requestId: string;
  }
  interface VerifierTaskOutput {
    clusterId: number;
    isTieBreaker: boolean;
    conversationId?: ConversationId;
    submission?: VerificationSubmission;
    durationMs: number;
    error?: string;
  }

  const ScanVerifierTask = defineTask<VerifierTaskInput, { phase: "run" }, VerifierTaskOutput>({
    name: "aesoteric.scan-verifier",
    version: 1,
    initial: () => ({ phase: "run" }),
    phases: {
      run: async (task, runtime, context) => {
        const startedAt = Date.now();
        const prompt =
          task.input.isTieBreaker && task.input.verifier1
            ? buildTieBreakerPrompt(task.input.cluster, task.input.verifier1, minConfidence)
            : buildCandidateVerifierPrompt(task.input.cluster, minConfidence);
        const res = await runRoleConversation({
          runtime: runtime as never,
          taskId: task.id,
          role: task.input.isTieBreaker ? "tiebreaker" : "verifier",
          prompt,
          thinkingLevel,
          maxTurns: maxTurnsVerifier,
          requestId: task.input.requestId,
          ext,
          context: context as never,
        });
        const sub = res.conversationId ? ext.getVerificationSubmission(res.conversationId) : undefined;
        const out: VerifierTaskOutput = {
          clusterId: task.input.cluster.clusterId,
          isTieBreaker: task.input.isTieBreaker,
          conversationId: res.conversationId,
          submission: sub,
          durationMs: Date.now() - startedAt,
          ...(res.error ? { error: res.error } : {}),
        };
        await runtime.commit(
          () => ({ status: "terminal", outcome: { status: "completed", result: out } }),
          context,
        );
      },
    },
    abort: (_task, runtime, context) =>
      runtime.commit(() => ({ status: "terminal", outcome: { status: "aborted" } }), context),
  });

  type BatchState<TOut> = {
    phase: "run_batch";
    nextIndex: number;
    activeTaskIds: TaskId<TOut>[];
    completedOutputs: TOut[];
  };

  const HunterBatchTask = defineTask<
    { items: HunterTaskInput[]; concurrency: number },
    BatchState<HunterTaskOutput>,
    HunterTaskOutput[]
  >({
    name: "aesoteric.scan-hunter-batch",
    version: 1,
    initial: () => ({ phase: "run_batch", nextIndex: 0, activeTaskIds: [], completedOutputs: [] }),
    phases: {
      run_batch: async (task, runtime, context) => {
        const cp = task.state.checkpoint;
        const completed = [...cp.completedOutputs];
        if (cp.activeTaskIds.length > 0) {
          const outcomes = await runtime.outcomes(cp.activeTaskIds, context);
          for (const o of outcomes) {
            if (o?.status === "completed") completed.push(o.result);
          }
        }
        if (cp.nextIndex >= task.input.items.length) {
          await runtime.commit(
            () => ({ status: "terminal", outcome: { status: "completed", result: completed } }),
            context,
          );
          return;
        }
        const batchEnd = Math.min(cp.nextIndex + task.input.concurrency, task.input.items.length);
        await runtime.commit(async (tx) => {
          const activeTaskIds: TaskId<HunterTaskOutput>[] = [];
          for (let i = cp.nextIndex; i < batchEnd; i++) {
            activeTaskIds.push(
              await tx.createTask(SecurityHunterTask, task.input.items[i], {
                ownership: { kind: "task", taskId: task.id },
              }),
            );
          }
          return {
            status: "waiting" as const,
            checkpoint: { phase: "run_batch" as const, nextIndex: batchEnd, activeTaskIds, completedOutputs: completed },
            on: activeTaskIds,
            policy: "allSettled" as const,
          };
        }, context);
      },
    },
    abort: (_task, runtime, context) =>
      runtime.commit(() => ({ status: "terminal", outcome: { status: "aborted" } }), context),
  });

  const VerifierBatchTask = defineTask<
    { items: VerifierTaskInput[]; concurrency: number },
    BatchState<VerifierTaskOutput>,
    VerifierTaskOutput[]
  >({
    name: "aesoteric.scan-verifier-batch",
    version: 1,
    initial: () => ({ phase: "run_batch", nextIndex: 0, activeTaskIds: [], completedOutputs: [] }),
    phases: {
      run_batch: async (task, runtime, context) => {
        const cp = task.state.checkpoint;
        const completed = [...cp.completedOutputs];
        if (cp.activeTaskIds.length > 0) {
          const outcomes = await runtime.outcomes(cp.activeTaskIds, context);
          for (const o of outcomes) {
            if (o?.status === "completed") completed.push(o.result);
          }
        }
        if (cp.nextIndex >= task.input.items.length) {
          await runtime.commit(
            () => ({ status: "terminal", outcome: { status: "completed", result: completed } }),
            context,
          );
          return;
        }
        const batchEnd = Math.min(cp.nextIndex + task.input.concurrency, task.input.items.length);
        await runtime.commit(async (tx) => {
          const activeTaskIds: TaskId<VerifierTaskOutput>[] = [];
          for (let i = cp.nextIndex; i < batchEnd; i++) {
            activeTaskIds.push(
              await tx.createTask(ScanVerifierTask, task.input.items[i], {
                ownership: { kind: "task", taskId: task.id },
              }),
            );
          }
          return {
            status: "waiting" as const,
            checkpoint: { phase: "run_batch" as const, nextIndex: batchEnd, activeTaskIds, completedOutputs: completed },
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
    name: "aesoteric-scan-tasks",
    tasks: [SecurityHunterTask, ScanVerifierTask, HunterBatchTask, VerifierBatchTask],
  });

  const agentStats: AgentRunStats[] = [];
  const rawCandidates: CandidateFinding[] = [];
  let clusters: CandidateCluster[] = [];
  const findings: ScanFinding[] = [];
  const dropped: DroppedCandidate[] = [];
  let stage1DurationMs = 0;
  let stage2DurationMs = 0;
  let tieBreakersRun = 0;
  let tieBreakersOverturned = 0;

  await withEphemeralHarness(
    {
      models,
      providerId,
      modelId,
      extensions: [ext.extension, tasksExtension],
      streamTimeoutMs,
    },
    async ({ harness, root, context }) => {
      let activeTaskId: TaskId<unknown> | undefined;
      let externallyAborted = false;
      const throwIfAborted = () => {
        if (externallyAborted || request.abortSignal?.aborted) {
          throw new Error(
            request.abortSignal?.reason instanceof Error
              ? request.abortSignal.reason.message
              : "Repository scan aborted by cancellation signal",
          );
        }
      };
      const onExternalAbort = () => {
        externallyAborted = true;
        if (activeTaskId !== undefined) {
          void harness.abortTask(activeTaskId as never, context).catch(() => {});
        }
      };
      if (request.abortSignal) {
        if (request.abortSignal.aborted) {
          externallyAborted = true;
        } else {
          request.abortSignal.addEventListener("abort", onExternalAbort, { once: true });
        }
      }

      try {
        throwIfAborted();

        // Stage 1: Parallel Security Hunters
        const stage1Start = Date.now();
        const hunterItems: HunterTaskInput[] = targets.map((target, idx) => ({
          target,
          requestId: `scan-hunter-${target.id}-${idx}-${Date.now()}`,
        }));
        const hunterBatchId = await root.commit(
          (tx) =>
            tx.createTask(
              HunterBatchTask,
              { items: hunterItems, concurrency: hunterConcurrency },
              { ownership: { kind: "conversation" } },
            ),
          context,
        );
        activeTaskId = hunterBatchId;
        if (request.abortSignal?.aborted) {
          onExternalAbort();
        }
        const hunterSettled = await harness.waitForTask(hunterBatchId, context);
        activeTaskId = undefined;
        throwIfAborted();
        const hunterOutputs: HunterTaskOutput[] =
          hunterSettled.state.status === "terminal" && hunterSettled.state.outcome.status === "completed"
            ? hunterSettled.state.outcome.result
            : [];
        stage1DurationMs = Date.now() - stage1Start;

        for (const out of hunterOutputs) {
          const usage = out.conversationId
            ? await readConversationUsage(harness, out.conversationId, context)
            : createEmptyUsageSummary();
          const turnMetrics = out.conversationId
            ? await readConversationTurnMetrics(harness, out.conversationId, context)
            : {};
          rawCandidates.push(...out.findings);
          agentStats.push({
            name: `hunter:${out.subsystemId}`,
            durationMs: out.durationMs,
            findingsCount: out.findings.length,
            usage,
            ...turnMetrics,
            status: out.error ? "failed" : "completed",
            ...(out.error ? { error: out.error } : {}),
          });
        }

        // Stage 2: Candidate clustering + Skeptic Verifiers + Tie-Breaker
        const stage2Start = Date.now();
        clusters = clusterCandidates(rawCandidates);
        if (clusters.length > 0) {
          throwIfAborted();
          const verifierItems: VerifierTaskInput[] = clusters.map((cluster) => ({
            cluster,
            isTieBreaker: false,
            requestId: `scan-verifier-c${cluster.clusterId}-${Date.now()}`,
          }));
          const verifierBatchId = await root.commit(
            (tx) =>
              tx.createTask(
                VerifierBatchTask,
                { items: verifierItems, concurrency: verifierConcurrency },
                { ownership: { kind: "conversation" } },
              ),
            context,
          );
          activeTaskId = verifierBatchId;
          if (request.abortSignal?.aborted) {
            onExternalAbort();
          }
          const verifierSettled = await harness.waitForTask(verifierBatchId, context);
          activeTaskId = undefined;
          throwIfAborted();
          const verifierOutputs: VerifierTaskOutput[] =
            verifierSettled.state.status === "terminal" && verifierSettled.state.outcome.status === "completed"
              ? verifierSettled.state.outcome.result
              : [];

          const verifierByCluster = new Map<number, VerifierTaskOutput>();
          for (const out of verifierOutputs) {
            verifierByCluster.set(out.clusterId, out);
            const usage = out.conversationId
              ? await readConversationUsage(harness, out.conversationId, context)
              : createEmptyUsageSummary();
            const turnMetrics = out.conversationId
              ? await readConversationTurnMetrics(harness, out.conversationId, context)
              : {};
            agentStats.push({
              name: `verifier:cluster-${out.clusterId}`,
              durationMs: out.durationMs,
              findingsCount: out.submission?.decision === "keep" ? 1 : 0,
              usage,
              ...turnMetrics,
              status: out.error ? "failed" : "completed",
              ...(out.error ? { error: out.error } : {}),
            });
          }

          // Stage 2B: Adversarial Tie-Breaker on contested high-signal drops
          const contested: Array<{ cluster: CandidateCluster; v1: VerificationSubmission }> = [];
          if (enableTieBreaker) {
            for (const cluster of clusters) {
              const vOut = verifierByCluster.get(cluster.clusterId);
              if (vOut?.submission && isContestedHighSignalDrop(cluster, vOut.submission, minConfidence)) {
                contested.push({ cluster, v1: vOut.submission });
              }
            }
          }

          const tieBreakerByCluster = new Map<number, VerifierTaskOutput>();
          if (contested.length > 0) {
            throwIfAborted();
            tieBreakersRun = contested.length;
            const tbItems: VerifierTaskInput[] = contested.map(({ cluster, v1 }) => ({
              cluster,
              isTieBreaker: true,
              verifier1: v1,
              requestId: `scan-tiebreaker-c${cluster.clusterId}-${Date.now()}`,
            }));
            const tbBatchId = await root.commit(
              (tx) =>
                tx.createTask(
                  VerifierBatchTask,
                  { items: tbItems, concurrency: verifierConcurrency },
                  { ownership: { kind: "conversation" } },
                ),
              context,
            );
            activeTaskId = tbBatchId;
            if (request.abortSignal?.aborted) {
              onExternalAbort();
            }
            const tbSettled = await harness.waitForTask(tbBatchId, context);
            activeTaskId = undefined;
            throwIfAborted();
            const tbOutputs: VerifierTaskOutput[] =
              tbSettled.state.status === "terminal" && tbSettled.state.outcome.status === "completed"
                ? tbSettled.state.outcome.result
                : [];

            for (const out of tbOutputs) {
              tieBreakerByCluster.set(out.clusterId, out);
              const usage = out.conversationId
                ? await readConversationUsage(harness, out.conversationId, context)
                : createEmptyUsageSummary();
              const turnMetrics = out.conversationId
                ? await readConversationTurnMetrics(harness, out.conversationId, context)
                : {};
              agentStats.push({
                name: `tie-breaker:cluster-${out.clusterId}`,
                durationMs: out.durationMs,
                findingsCount: out.submission?.decision === "keep" ? 1 : 0,
                usage,
                ...turnMetrics,
                status: out.error ? "failed" : "completed",
                ...(out.error ? { error: out.error } : {}),
              });
            }
          }

          // Merge final Stage 2 decisions
          for (const cluster of clusters) {
            const v1 = verifierByCluster.get(cluster.clusterId)?.submission;
            const tb = tieBreakerByCluster.get(cluster.clusterId)?.submission;
            const subsystemId = cluster.primary.lens.replace(/^hunter:/, "");

            const keptByV1 = Boolean(v1 && v1.decision === "keep" && v1.confidence >= minConfidence && v1.finding);
            const keptByTb = Boolean(tb && tb.decision === "keep" && tb.confidence >= minConfidence && tb.finding);

            if (keptByV1 && v1?.finding) {
              findings.push({
                ...v1.finding,
                candidate_ids: cluster.candidateIds,
                confidence: v1.confidence,
                consensus_lenses: cluster.lenses,
                subsystemId,
              });
            } else if (keptByTb && tb?.finding) {
              tieBreakersOverturned += 1;
              findings.push({
                ...tb.finding,
                candidate_ids: cluster.candidateIds,
                confidence: tb.confidence,
                consensus_lenses: cluster.lenses,
                tieBreakerNote: `Overturned Verifier #1 drop: ${tb.reason}`,
                subsystemId,
              });
            } else {
              dropped.push({
                candidate_ids: cluster.candidateIds,
                title: cluster.primary.title,
                path: cluster.path,
                reason: v1?.reason ?? "Verifier did not confirm candidate.",
                confidence: v1?.confidence,
                ...(tb ? { tieBreakerReason: tb.reason } : {}),
              });
            }
          }
        }
        stage2DurationMs = Date.now() - stage2Start;
      } finally {
        if (request.abortSignal) {
          request.abortSignal.removeEventListener("abort", onExternalAbort);
        }
      }
    },
  );

  // Sort surviving findings cleanly before Stage 3/4
  let survivingFindings: ScanFinding[] = sortFindings(findings) as ScanFinding[];

  // Stage 3 (Optional): Pillar 3 Air-Gapped Sandbox PoC Validation
  let stage3DurationMs = 0;
  let sandboxValidationReport: SandboxValidationReport | undefined;
  let sandboxDisprovenDropped = 0;

  if (request.validateSandbox && survivingFindings.length > 0) {
    const stage3Start = Date.now();
    sandboxValidationReport = await validateFindingsInSandbox({
      repoPath: repoRealPath,
      headSha: resolvedHeadSha,
      findings: survivingFindings,
      validateAll: true,
      sandboxRunner: request.sandboxRunner,
      sandboxImage: request.sandboxImage,
      sandboxMemory: request.sandboxMemory,
      sandboxCpus: request.sandboxCpus,
      sandboxConcurrency: request.sandboxConcurrency,
      apiKey: request.apiKey,
      baseUrl: request.baseUrl,
      modelId: request.modelId,
      effort,
      temperature,
      topP,
      maxTokensPerTurn,
      streamTimeoutMs,
      perTurnTimeoutMs,
      strictZdr: request.strictZdr,
      abortSignal: request.abortSignal,
      verbose: request.verbose,
    });
    stage3DurationMs = Date.now() - stage3Start;

    const valByIndex = new Map<number, SandboxValidationResult>();
    for (const r of sandboxValidationReport.results) {
      valByIndex.set(r.findingIndex, r);
    }

    const keptAfterSandbox: ScanFinding[] = [];
    survivingFindings.forEach((f, idx) => {
      const val = valByIndex.get(idx);
      if (val?.verdict === "DISPROVEN_IN_SANDBOX") {
        sandboxDisprovenDropped += 1;
        dropped.push({
          candidate_ids: f.candidate_ids,
          title: f.title,
          path: f.path,
          reason: `[DISPROVEN_IN_SANDBOX] ${val.summary}`,
          confidence: val.confidence,
        });
      } else {
        keptAfterSandbox.push(val ? { ...f, sandboxValidation: val } : f);
      }
    });
    survivingFindings = keptAfterSandbox;
  }

  // Stage 4 (Optional): Pillar 4 Defense Factory Automated Patch & Re-Verify
  let stage4DurationMs = 0;
  let remediationReport: RemediationReport | undefined;

  if (request.remediate && survivingFindings.length > 0) {
    const stage4Start = Date.now();
    const remediationTargets = survivingFindings
      .map((finding, idx) => {
        const val = finding.sandboxValidation;
        if (sandboxValidationReport && val?.verdict !== "EMPIRICALLY_PROVEN") {
          return undefined;
        }
        return {
          findingIndex: idx,
          finding,
          pocCommand: val?.pocCommand,
          pocScriptPath: val?.pocScriptPath,
          pocScriptContent: val?.pocScriptContent,
          sandboxValidation: val,
        };
      })
      .filter((t): t is NonNullable<typeof t> => t !== undefined);

    if (remediationTargets.length > 0) {
      remediationReport = await remediateFindings({
        repoPath: repoRealPath,
        headSha: resolvedHeadSha,
        targets: remediationTargets,
        sandboxRunner: request.sandboxRunner,
        sandboxImage: request.sandboxImage,
        sandboxMemory: request.sandboxMemory,
        sandboxCpus: request.sandboxCpus,
        sandboxConcurrency: request.sandboxConcurrency,
        outDir: request.remediationOutDir,
        apiKey: request.apiKey,
        baseUrl: request.baseUrl,
        modelId: request.modelId,
        effort,
        temperature,
        topP,
        maxTokensPerTurn,
        streamTimeoutMs,
        perTurnTimeoutMs,
        strictZdr: request.strictZdr,
        abortSignal: request.abortSignal,
        verbose: request.verbose,
      });
    }
    stage4DurationMs = Date.now() - stage4Start;
  }

  const allUsages: TokenUsageSummary[] = agentStats.map((a) => a.usage);
  if (sandboxValidationReport) allUsages.push(sandboxValidationReport.totalUsage);
  if (remediationReport) allUsages.push(remediationReport.totalUsage);

  const telemetry: RepoScanTelemetry = {
    modelId,
    baseUrl,
    headSha: resolvedHeadSha,
    effort,
    minConfidence,
    hunterConcurrency,
    verifierConcurrency,
    threatModelSource: tm.source,
    subsystemsScanned: targets.map((t) => t.id),
    rawCandidatesCount: rawCandidates.length,
    clustersCount: clusters.length,
    tieBreakersRun,
    tieBreakersOverturned,
    sandboxValidated: Boolean(request.validateSandbox),
    sandboxDisprovenDropped,
    remediated: Boolean(request.remediate),
    totalDurationMs: Date.now() - overallStart,
    stage1DurationMs,
    stage2DurationMs,
    stage3DurationMs,
    stage4DurationMs,
    agents: agentStats,
    totalUsage: sumUsage(allUsages),
  };

  const markdown = renderScanMarkdown({
    repoPath: repoRealPath,
    headSha: resolvedHeadSha,
    targets,
    findings: survivingFindings,
    dropped,
    sandboxValidationReport,
    remediationReport,
    telemetry,
  });

  return {
    repoPath: repoRealPath,
    headSha: resolvedHeadSha,
    targets,
    findings: survivingFindings,
    dropped,
    rawCandidates,
    ...(sandboxValidationReport ? { sandboxValidationReport } : {}),
    ...(remediationReport ? { remediationReport } : {}),
    markdown,
    telemetry,
  };
}
