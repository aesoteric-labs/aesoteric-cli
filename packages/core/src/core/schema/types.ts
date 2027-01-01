/**
 * Canonical `@aesoteric/core` schema types (canonical contracts).
 *
 * Separates ordered `FindingSeverity` (`critical > high > medium > low > info`)
 * from `FindingOrigin` (`introduced` vs `pre_existing`) and makes file/line
 * coordinates optional for repo-level / threat-model findings.
 */

export type FindingSeverity = "critical" | "high" | "medium" | "low" | "info";

export type FindingOrigin = "introduced" | "pre_existing";

export type FindingCategory =
  | "correctness"
  | "security"
  | "performance"
  | "maintainability"
  | "testing";

export type FindingSource = "review" | "security" | "static" | "poc" | "alert";

export type DiffSide = "RIGHT" | "LEFT";

export type ReasoningEffort = "none" | "low" | "medium" | "high" | "xhigh" | "max";

export type ReviewLevelSetting = "auto" | "quick" | "standard" | "deep" | "ultra";

export type ResolvedReviewLevel = "quick" | "standard" | "deep";

export const REVIEW_LEVEL_SETTINGS: readonly ReviewLevelSetting[] = [
  "auto",
  "quick",
  "standard",
  "deep",
  "ultra",
];

export function isReviewLevelSetting(value: string): value is ReviewLevelSetting {
  return (REVIEW_LEVEL_SETTINGS as readonly string[]).includes(value);
}

export function normalizeReviewLevelSetting(
  level: ReviewLevelSetting,
): "auto" | ResolvedReviewLevel {
  return level === "ultra" ? "deep" : level;
}

export type StaticFinderLensId =
  | "correctness-scope"
  | "ops-tests"
  | "security_auditor"
  | "architecture-contracts";

export type FinderLensId = StaticFinderLensId | (string & {});

export type ThreatModelSource = "base_ref" | "override" | "default";

/**
 * Legacy 3-level review severity used internally by multi-agent review prompts
 * and preserved for backward compatibility with existing evaluation scorers.
 */
export type LegacyReviewSeverity = "important" | "nit" | "pre_existing";

/** Structured end-to-end attack path (required for exploitable security findings). */
export interface AttackPath {
  entryPoint: string;
  attackerInput: string;
  bypassedGuard: string;
  impact: string;
  reproSketch: string;
}

/** Legacy snake_case attack path shape produced by tool-call schemas. */
export interface LegacyAttackPath {
  entry_point: string;
  attacker_input: string;
  bypassed_guard: string;
  impact: string;
  repro_sketch: string;
}

export type SandboxProofVerdict =
  | "EMPIRICALLY_PROVEN"
  | "DISPROVEN_IN_SANDBOX"
  | "STATIC_ONLY_UNVERIFIED";

/** Empirical sandbox verification evidence attached to a Finding. */
export interface SandboxProof {
  verdict: SandboxProofVerdict;
  confidence: number;
  summary: string;
  pocCommand?: string;
  pocScriptPath?: string;
  pocScriptContent?: string;
  sanitizedOutput?: string;
}

/**
 * Canonical Finding contract (`@aesoteric/core`).
 */
export interface Finding {
  id: string;
  file?: string;
  startLine?: number;
  endLine?: number;
  side?: DiffSide;
  severity: FindingSeverity;
  origin: FindingOrigin;
  category: FindingCategory;
  confidence: number; // 0-100 integer scale (default report gate >= 80)
  title: string;
  body: string;
  evidence?: string;
  source?: FindingSource;
  ruleId?: string;
  attackPath?: AttackPath;
  sandboxProof?: SandboxProof;
  suggestedPatch?: string;
  consensusLenses?: FinderLensId[];
  tieBreakerNote?: string;
}

/**
 * Pipeline tool-submission finding shape (used by Finder/Verifier tool calls).
 */
export interface PipelineFinding {
  path: string;
  start_line: number;
  end_line: number;
  side: DiffSide;
  severity: LegacyReviewSeverity;
  category: string;
  title: string;
  explanation: string;
  evidence: string;
  suggested_fix?: string;
  attack_path?: LegacyAttackPath;
  candidate_ids?: number[];
  confidence?: number;
  consensus_lenses?: FinderLensId[];
  tieBreakerNote?: string;
}

export interface CandidateFinding extends PipelineFinding {
  lens: FinderLensId;
}

export interface CandidateCluster {
  clusterId: number;
  candidateIds: number[];
  path: string;
  start_line: number;
  end_line: number;
  side: DiffSide;
  lenses: FinderLensId[];
  primary: CandidateFinding;
  members: CandidateFinding[];
}

export type VerificationDecision = "keep" | "drop";

export interface VerificationSubmission {
  decision: VerificationDecision;
  confidence: number;
  reason: string;
  finding?: PipelineFinding;
}

export interface DroppedCandidate {
  candidate_id?: number;
  candidate_ids?: number[];
  title: string;
  path: string;
  reason: string;
  confidence?: number;
  tieBreakerReason?: string;
}

export interface SubmissionPayload {
  verdict?: "approve" | "request_changes" | "comment";
  summary?: string;
  findings: PipelineFinding[];
  dropped?: DroppedCandidate[];
}

export interface TriageSpecialist {
  id: string;
  label: string;
  focus_files: string[];
  focus_prompt: string;
  is_security: boolean;
  rollouts: 1 | 2;
}

export interface TriageSubmission {
  review_level: ResolvedReviewLevel;
  is_high_risk: boolean;
  rationale: string;
  specialists: TriageSpecialist[];
}

export interface ChangedFileStat {
  path: string;
  added: number;
  deleted: number;
  binary: boolean;
  filtered: boolean;
  filterReason?: string;
  riskTier: number;
}

export interface StaticAnalysisHint {
  tool: string;
  path: string;
  line: number;
  endLine?: number;
  code: string;
  message: string;
}

export interface StaticAnalysisResult {
  enabled: boolean;
  toolsRun: string[];
  toolsUnavailable: string[];
  hints: StaticAnalysisHint[];
  truncated: boolean;
  error?: string;
}

export interface GitHubContextProvider {
  getPrComments: (params?: { limit?: number }) => Promise<string>;
  getLinkedIssues: (params?: { issueNumbers?: number[] }) => Promise<string>;
}

export interface IncrementalReviewContext {
  previousReviewedSha: string;
  deltaDiff?: string;
  openPriorThreadsSummary?: string;
}

export interface TokenUsageSummary {
  inputUncached: number;
  inputCached: number;
  output: number;
  totalInput: number;
  totalTokens: number;
  cacheHitRate: number; // 0..1
  costUsd: number;
  costFromProvider: boolean;
}

export interface TurnUsageSummary {
  inputUncached: number;
  inputCached: number;
  output: number;
  totalInput: number;
  cacheHitRate: number; // 0..1
}

export interface AgentRunStats {
  name: string;
  durationMs: number;
  findingsCount: number;
  usage: TokenUsageSummary;
  turnsCount?: number;
  toolCallsCount?: number;
  parallelToolTurns?: number;
  maxToolCallsPerTurn?: number;
  turn1Usage?: TurnUsageSummary;
  status: "completed" | "failed" | "aborted" | "fallback";
  error?: string;
}

export interface ReviewTelemetry {
  modelId: string;
  baseUrl: string;
  reviewLevel: ResolvedReviewLevel;
  reviewLevelReason: string;
  finderEffort: ReasoningEffort;
  verifierEffort: ReasoningEffort;
  finderConcurrency?: number;
  verifierConcurrency?: number;
  minConfidence: number;
  maxTokensPerTurn: number;
  temperature: number;
  topP: number;
  perTurnTimeoutMs: number;
  strictZdr: boolean;
  headMatchesWorkingTree: boolean;
  workingTreeHeadSha?: string;
  threatModelSource: ThreatModelSource;
  threatModelPath?: string;
  staticCheckEnabled: boolean;
  staticCheckFindingsCount: number;
  filteredLockfiles: string[];
  totalDurationMs: number;
  triageDurationMs: number;
  findersDurationMs: number;
  verifierDurationMs: number;
  tieBreakerDurationMs: number;
  triageEnabled: boolean;
  triageStatus: "completed" | "fallback" | "disabled";
  triageRationale?: string;
  specialistsCount: number;
  finderRunsCount: number;
  multiRolloutEnabled: boolean;
  tieBreakerEnabled: boolean;
  tieBreakersRun: number;
  tieBreakersOverturned: number;
  tieBreakersConfirmed: number;
  prefixChars: number;
  systemPromptChars: number;
  userPrPrefixChars: number;
  diffChars: number;
  diffInlined: boolean;
  inlineDiffMaxChars: number;
  diffTruncated: boolean;
  loadedInstructionFiles: string[];
  skippedInstructionFiles: string[];
  incompleteAgents: string[];
  errors: string[];
  agents: AgentRunStats[];
  totalUsage: TokenUsageSummary;
}

export interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

export interface LegacySeverityCounts {
  important: number;
  nit: number;
  pre_existing: number;
}

/**
 * Canonical ReviewReport emitted by `@aesoteric/core` review workflows.
 */
export interface ReviewReport {
  sessionId?: string;
  verdict: "approve" | "request_changes" | "comment";
  summary: string;
  findings: Finding[];
  dropped: DroppedCandidate[];
  severityCounts: SeverityCounts;
  legacySeverityCounts: LegacySeverityCounts;
  markdown: string;
  telemetry: ReviewTelemetry;
}

/** Ordered severity rank (higher = more severe, used by --fail-on & sorting). */
export const FINDING_SEVERITY_ORDER: Readonly<Record<FindingSeverity, number>> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

export const FINDING_SEVERITIES: readonly FindingSeverity[] = [
  "critical",
  "high",
  "medium",
  "low",
  "info",
];

export const FINDING_ORIGINS: readonly FindingOrigin[] = ["introduced", "pre_existing"];

export const FINDING_CATEGORIES: readonly FindingCategory[] = [
  "correctness",
  "security",
  "performance",
  "maintainability",
  "testing",
];

export function isFindingSeverity(value: string): value is FindingSeverity {
  return (FINDING_SEVERITIES as readonly string[]).includes(value);
}

export function compareFindingSeverity(a: FindingSeverity, b: FindingSeverity): number {
  return FINDING_SEVERITY_ORDER[b] - FINDING_SEVERITY_ORDER[a];
}

export function meetsSeverityThreshold(
  severity: FindingSeverity,
  threshold: FindingSeverity,
): boolean {
  return FINDING_SEVERITY_ORDER[severity] >= FINDING_SEVERITY_ORDER[threshold];
}

export function hasFindingsAtOrAboveSeverity(
  findings: readonly Finding[],
  threshold: FindingSeverity,
): boolean {
  return findings.some((f) => meetsSeverityThreshold(f.severity, threshold));
}

export function countCanonicalSeverities(findings: readonly Finding[]): SeverityCounts {
  const counts: SeverityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) {
    counts[f.severity] += 1;
  }
  return counts;
}

export function normalizeFindingCategory(rawCategory: string): FindingCategory {
  const lower = rawCategory.trim().toLowerCase();
  if (lower === "security" || lower === "privacy" || lower === "auth" || lower === "crypto") {
    return "security";
  }
  if (lower === "performance" || lower === "perf" || lower === "latency" || lower === "scalability") {
    return "performance";
  }
  if (lower === "testing" || lower === "tests" || lower === "test") {
    return "testing";
  }
  if (
    lower === "maintainability" ||
    lower === "architecture" ||
    lower === "scope" ||
    lower === "style" ||
    lower === "docs" ||
    lower === "clarity"
  ) {
    return "maintainability";
  }
  return "correctness";
}

export function mapLegacySeverityToCanonical(
  legacy: LegacyReviewSeverity,
  category: string,
  hasAttackPath = false,
): { severity: FindingSeverity; origin: FindingOrigin } {
  const normCategory = normalizeFindingCategory(category);
  if (legacy === "pre_existing") {
    return {
      severity: normCategory === "security" ? "high" : "medium",
      origin: "pre_existing",
    };
  }
  if (legacy === "nit") {
    return {
      severity: "low",
      origin: "introduced",
    };
  }
  // legacy === "important"
  return {
    severity: normCategory === "security" && hasAttackPath ? "critical" : "high",
    origin: "introduced",
  };
}

export function mapCanonicalToLegacySeverity(finding: Pick<Finding, "severity" | "origin">): LegacyReviewSeverity {
  if (finding.origin === "pre_existing") return "pre_existing";
  if (finding.severity === "critical" || finding.severity === "high" || finding.severity === "medium") {
    return "important";
  }
  return "nit";
}

export function toCanonicalAttackPath(legacy?: LegacyAttackPath): AttackPath | undefined {
  if (!legacy) return undefined;
  return {
    entryPoint: legacy.entry_point,
    attackerInput: legacy.attacker_input,
    bypassedGuard: legacy.bypassed_guard,
    impact: legacy.impact,
    reproSketch: legacy.repro_sketch,
  };
}

export function toLegacyAttackPath(ap?: AttackPath): LegacyAttackPath | undefined {
  if (!ap) return undefined;
  return {
    entry_point: ap.entryPoint,
    attacker_input: ap.attackerInput,
    bypassed_guard: ap.bypassedGuard,
    impact: ap.impact,
    repro_sketch: ap.reproSketch,
  };
}

/**
 * Deterministic canonical Finding ID derived from file, line, category, and title.
 */
export function computeDeterministicFindingId(input: {
  file?: string;
  startLine?: number;
  category: string;
  title: string;
  origin?: FindingOrigin;
}): string {
  const key = [
    (input.file ?? "repo").trim().replace(/\\/g, "/"),
    String(input.startLine ?? 0),
    input.category.trim().toLowerCase(),
    input.origin ?? "introduced",
    input.title.trim().toLowerCase().replace(/\s+/g, " "),
  ].join("|");
  // FNV-1a 64-bit deterministic hex digest (zero crypto overhead, stable across platforms)
  let h1 = 0x811c9dc5;
  let h2 = 0x811c9dc5;
  for (let i = 0; i < key.length; i++) {
    const ch = key.charCodeAt(i);
    h1 ^= ch;
    h1 = Math.imul(h1, 0x01000193);
    h2 ^= ch + ((i + 1) & 0xff);
    h2 = Math.imul(h2, 0x01000193);
  }
  const hex = `${(h1 >>> 0).toString(16).padStart(8, "0")}${(h2 >>> 0).toString(16).padStart(8, "0")}`;
  return `aeso-${hex}`;
}

export function pipelineFindingToCanonical(
  pf: PipelineFinding,
  options?: { source?: FindingSource; defaultConfidence?: number },
): Finding {
  const category = normalizeFindingCategory(pf.category);
  const { severity, origin } = mapLegacySeverityToCanonical(pf.severity, pf.category, Boolean(pf.attack_path));
  const file = pf.path?.trim() || undefined;
  const startLine = Number.isInteger(pf.start_line) && pf.start_line >= 1 ? pf.start_line : undefined;
  const endLine =
    startLine !== undefined && Number.isInteger(pf.end_line)
      ? Math.max(startLine, pf.end_line)
      : startLine;
  const confidence = Math.max(
    0,
    Math.min(100, Math.round(pf.confidence ?? options?.defaultConfidence ?? 85)),
  );
  const source: FindingSource =
    options?.source ?? (category === "security" ? "security" : "review");

  return {
    id: computeDeterministicFindingId({
      file,
      startLine,
      category,
      origin,
      title: pf.title,
    }),
    ...(file ? { file } : {}),
    ...(startLine !== undefined ? { startLine } : {}),
    ...(endLine !== undefined ? { endLine } : {}),
    side: pf.side,
    severity,
    origin,
    category,
    confidence,
    title: pf.title.trim(),
    body: pf.explanation.trim(),
    ...(pf.evidence?.trim() ? { evidence: pf.evidence.trim() } : {}),
    source,
    ruleId: `aesoteric/${category}`,
    ...(pf.attack_path ? { attackPath: toCanonicalAttackPath(pf.attack_path) } : {}),
    ...(pf.suggested_fix?.trim() ? { suggestedPatch: pf.suggested_fix.trim() } : {}),
    ...(pf.consensus_lenses && pf.consensus_lenses.length > 0
      ? { consensusLenses: [...pf.consensus_lenses] }
      : {}),
    ...(pf.tieBreakerNote ? { tieBreakerNote: pf.tieBreakerNote } : {}),
  };
}

export function canonicalFindingToPipeline(f: Finding): PipelineFinding {
  return {
    path: f.file ?? "",
    start_line: f.startLine ?? 1,
    end_line: f.endLine ?? f.startLine ?? 1,
    side: f.side ?? "RIGHT",
    severity: mapCanonicalToLegacySeverity(f),
    category: f.category,
    title: f.title,
    explanation: f.body,
    evidence: f.evidence ?? f.body,
    ...(f.suggestedPatch ? { suggested_fix: f.suggestedPatch } : {}),
    ...(f.attackPath ? { attack_path: toLegacyAttackPath(f.attackPath) } : {}),
    confidence: f.confidence,
    ...(f.consensusLenses ? { consensus_lenses: [...f.consensusLenses] } : {}),
    ...(f.tieBreakerNote ? { tieBreakerNote: f.tieBreakerNote } : {}),
  };
}

export function sortCanonicalFindings(findings: readonly Finding[]): Finding[] {
  return [...findings].sort((a, b) => {
    const sevDiff = compareFindingSeverity(a.severity, b.severity);
    if (sevDiff !== 0) return sevDiff;
    const confDiff = b.confidence - a.confidence;
    if (confDiff !== 0) return confDiff;
    const fileDiff = (a.file ?? "").localeCompare(b.file ?? "");
    if (fileDiff !== 0) return fileDiff;
    const lineDiff = (a.startLine ?? 0) - (b.startLine ?? 0);
    if (lineDiff !== 0) return lineDiff;
    return a.id.localeCompare(b.id);
  });
}

export function createEmptyTokenUsageSummary(): TokenUsageSummary {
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
 * Counts Finder agent completion states from `ReviewTelemetry`.
 */
export function countFinderStatuses(
  telemetry: Pick<ReviewTelemetry, "agents" | "finderRunsCount">,
): { total: number; completed: number; failed: number } {
  const finderAgents = telemetry.agents.filter((a) => a.name.startsWith("Finder ("));
  const total = Math.max(telemetry.finderRunsCount, finderAgents.length);
  let completed = 0;
  let failed = 0;
  for (const agent of finderAgents) {
    if (agent.status === "completed" || agent.status === "fallback") {
      completed += 1;
    } else {
      failed += 1;
    }
  }
  return { total, completed, failed };
}

/**
 * Returns true when ZERO Finder agents completed cleanly (e.g. auth/billing 401/402
 * failure, upstream outage, or every Finder erroring out), signaling a total review
 * failure that must exit non-zero (fail-closed) in CLI and GitHub Action runners.
 */
export function isTotalReviewFailure(
  telemetry: Pick<ReviewTelemetry, "agents" | "finderRunsCount">,
): boolean {
  return countFinderStatuses(telemetry).completed === 0;
}

const AGENT_ERROR_PREFIX_RE =
  /^(?:Triage \(Stage 0\)|(?:Finder|Verifier|Tie-Breaker) \((?:\([^()]*\)|[^()])+\)):\s*/;

/**
 * Deduplicates per-agent telemetry error strings (stripping leading agent-name prefixes
 * and normalizing embedded newlines) so banners and CLI/Action error summaries surface
 * the root upstream error cleanly once without breaking Markdown blockquotes.
 */
export function extractUniqueReviewErrors(errors: readonly string[]): string[] {
  const unique: string[] = [];
  const seen = new Set<string>();
  for (const raw of errors) {
    const cleaned = raw.replace(AGENT_ERROR_PREFIX_RE, "").replace(/\s+/g, " ").trim();
    if (!cleaned || seen.has(cleaned)) continue;
    seen.add(cleaned);
    unique.push(cleaned);
  }
  return unique;
}
