import { execFile } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { promisify } from "node:util";
import {
  AssistantEntry,
  GenerationTask,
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
import { arr, bool, int, obj, oneOf, opt, str } from "@earendil-works/pi-schema";
import {
  assertSafeGitRef,
  isFilteredGeneratedOrLockfile,
  normalizeRepoPath,
  runReadOnlyGit,
} from "../../core/context/snapshot.js";
import {
  DEFAULT_EFFORT,
  DEFAULT_MAX_TOKENS,
  DEFAULT_PER_TURN_TIMEOUT_MS,
  DEFAULT_REVIEW_TIMEOUT_MS,
  DEFAULT_STREAM_TIMEOUT_MS,
  DEFAULT_TEMPERATURE,
  DEFAULT_TOP_P,
  createAesotericModels,
  mapEffortToThinkingLevel,
  readConversationTurnMetrics,
  readConversationUsage,
  summarizeUsageState,
  withEphemeralHarness,
} from "../../core/runtime/models.js";
import {
  MAX_BLAME_BYTES,
  MAX_BLAME_LINES,
  MAX_GIT_BYTES,
  MAX_GREP_BYTES,
  MAX_READ_BYTES,
  MAX_READ_FILE_BYTES,
  MAX_READ_LINES,
  getSanitizedToolEnv,
  parseGitBlamePorcelain,
  resolveConfinedPath,
} from "../../core/tools/readonly.js";
import type { AgentRunStats, ReasoningEffort, TokenUsageSummary } from "../../core/schema/types.js";

const execFileAsync = promisify(execFile);

export const THREAT_MODEL_METADATA_VERSION = 1;
export const DEFAULT_SURVEY_CONCURRENCY = 3;
export const DEFAULT_MAX_TURNS_PARTITION = 4;
export const DEFAULT_MAX_TURNS_SURVEY = 500;
export const DEFAULT_MAX_TURNS_SYNTHESIZE = 6;
export const DEFAULT_SOFT_WRAP_UP_TURNS = 25;

const MAX_INVENTORY_DOC_BYTES = 24 * 1024;
const MAX_UPDATE_DIFF_CHARS = 30_000;

const SKIPPED_DIR_NAMES = new Set([
  ".git",
  "node_modules",
  "__pycache__",
  ".venv",
  "venv",
  "dist",
  "build",
  ".next",
  "coverage",
]);

const EXTRA_LOCKFILE_BASENAMES = new Set([
  "cargo.lock",
  "gemfile.lock",
  "composer.lock",
  "bun.lockb",
  "bun.lock",
  "flake.lock",
  "pipfile.lock",
  "shrinkwrap.json",
  "npm-shrinkwrap.json",
]);

const RG_EXCLUDED_GLOBS = [
  "--glob=!.git/**",
  "--glob=!node_modules/**",
  "--glob=!__pycache__/**",
  "--glob=!.venv/**",
  "--glob=!venv/**",
  "--glob=!dist/**",
  "--glob=!build/**",
  "--glob=!.next/**",
  "--glob=!coverage/**",
];

export type RepoLanguage =
  | "Python"
  | "TypeScript"
  | "JavaScript"
  | "Solidity"
  | "Go"
  | "Rust"
  | "K8s/YAML"
  | "GitHub Workflows"
  | "SQL Migrations"
  | "Dockerfiles"
  | "Terraform/HCL"
  | "Shell"
  | "Markdown/Docs"
  | "Config/JSON"
  | "Other";

export interface TopLevelDirSummary {
  name: string;
  fileCount: number;
  languages: Partial<Record<RepoLanguage, number>>;
  sampleFiles: string[];
}

export interface RepoSecurityCandidates {
  workflows: string[];
  k8sAndInfra: string[];
  authAndIdentity: string[];
  billingAndPayments: string[];
  apiAndRouting: string[];
  smartContractsAndCrypto: string[];
  databaseAndMigrations: string[];
  docsAndRules: string[];
}

export interface LoadedRepoDoc {
  path: string;
  content: string;
  truncated: boolean;
}

export interface RepoInventory {
  repoPath: string;
  repoName: string;
  headSha: string;
  totalFiles: number;
  skippedFilesCount: number;
  allFiles: string[];
  topLevelDirs: TopLevelDirSummary[];
  languageBreakdown: Partial<Record<RepoLanguage, number>>;
  candidates: RepoSecurityCandidates;
  loadedDocs: LoadedRepoDoc[];
}

export type ThreatModelMode = "generate" | "update";

export interface ThreatModelMetadata {
  headSha: string;
  generatedAt: string;
  subsystems: string[];
  version: number;
}

export interface HumanEditedSection {
  heading: string;
  body: string;
  reason: "custom_section" | "human_edited_marker";
}

export interface ThreatModelSubsystemPlan {
  id: string;
  name: string;
  description: string;
  paths: string[];
  focus_questions: string[];
  risk_level: "critical" | "high" | "medium";
  touched_by_diff?: boolean;
}

export interface ThreatModelPartitionSubmission {
  repo_summary: string;
  architecture_overview: string;
  subsystems: ThreatModelSubsystemPlan[];
  unchanged_subsystem_ids?: string[];
}

export type EntryPointKind =
  | "http"
  | "webhook"
  | "rpc"
  | "cli"
  | "cron"
  | "contract"
  | "queue"
  | "workflow"
  | "other";

export interface CitedEntryPoint {
  name: string;
  kind: EntryPointKind;
  path: string;
  line: number;
  symbol?: string;
  auth: string;
  notes?: string;
}

export interface TrustBoundary {
  name: string;
  from: string;
  to: string;
  enforcement: string;
  citations: string[];
}

export type AssetCategory =
  | "funds"
  | "tokens"
  | "credits"
  | "payments"
  | "credentials"
  | "pii"
  | "infra"
  | "data"
  | "other";

export interface HighValueAsset {
  name: string;
  category: AssetCategory;
  description: string;
  locations: string[];
}

export interface SecurityInvariant {
  id?: string;
  statement: string;
  enforcement_symbols: string[];
  paths: string[];
  severity: "critical" | "high" | "medium";
  attack_class?: string;
}

export interface SubsystemSurveySubmission {
  subsystem_id: string;
  subsystem_name: string;
  summary: string;
  entry_points: CitedEntryPoint[];
  trust_boundaries: TrustBoundary[];
  high_value_assets: HighValueAsset[];
  security_invariants: SecurityInvariant[];
  critical_file_globs: string[];
  attacker_profiles: string[];
  non_goals: string[];
}

export interface ThreatModelSynthesizeSubmission {
  repo_name: string;
  executive_summary: string;
  architecture_overview: string;
  subsystems: SubsystemSurveySubmission[];
  trust_boundaries: TrustBoundary[];
  high_value_assets: HighValueAsset[];
  security_invariants: SecurityInvariant[];
  critical_file_globs: string[];
  attacker_profiles: string[];
  non_goals: string[];
}

export interface ThreatModelSubsystemSpec {
  id: string;
  name: string;
  description: string;
  riskLevel: "critical" | "high" | "medium";
  paths: string[];
  summary: string;
  entryPoints: CitedEntryPoint[];
  trustBoundaries: TrustBoundary[];
  highValueAssets: HighValueAsset[];
  securityInvariants: SecurityInvariant[];
  criticalFileGlobs: string[];
  attackerProfiles: string[];
  nonGoals: string[];
}

export interface ThreatModelSpec {
  version: number;
  repoName: string;
  headSha: string;
  generatedAt: string;
  mode: ThreatModelMode;
  executiveSummary: string;
  architectureOverview: string;
  subsystems: ThreatModelSubsystemSpec[];
  trustBoundaries: TrustBoundary[];
  highValueAssets: HighValueAsset[];
  securityInvariants: SecurityInvariant[];
  criticalFileGlobs: string[];
  attackerProfiles: string[];
  nonGoals: string[];
  preservedHumanSections: HumanEditedSection[];
}

export interface HallucinatedPathRecord {
  path: string;
  location: string;
  action: "dropped_entry" | "dropped_citation" | "dropped_invariant" | "dropped_glob";
}

export interface ThreatModelValidationReport {
  validFileCount: number;
  verifiedCitationCount: number;
  droppedHallucinatedPaths: HallucinatedPathRecord[];
  warnings: string[];
}

export interface ThreatModelRequest {
  repoPath: string;
  headSha?: string;
  mode?: ThreatModelMode;
  full?: boolean;
  existingThreatModelPath?: string;
  existingThreatModelContent?: string;
  sinceSha?: string;
  outputPath?: string;
  repoName?: string;
  apiKey?: string;
  baseUrl?: string;
  modelId?: string;
  effort?: ReasoningEffort;
  temperature?: number;
  topP?: number;
  maxTokensPerTurn?: number;
  streamTimeoutMs?: number;
  perTurnTimeoutMs?: number;
  timeoutMs?: number;
  strictZdr?: boolean;
  surveyConcurrency?: number;
  maxTurnsPartition?: number;
  maxTurnsSurvey?: number;
  maxTurnsSynthesize?: number;
  softWrapUpTurns?: number;
  abortSignal?: AbortSignal;
  verbose?: boolean;
}

export interface ThreatModelTelemetry {
  modelId: string;
  baseUrl: string;
  mode: ThreatModelMode;
  effectiveMode: ThreatModelMode;
  fullSweep: boolean;
  effort: ReasoningEffort;
  temperature: number;
  topP: number;
  maxTokensPerTurn: number;
  surveyConcurrency: number;
  softWrapUpTurns: number;
  headSha: string;
  sinceSha?: string;
  changedFilesSinceCount: number;
  inventoryFilesCount: number;
  subsystemsPartitioned: number;
  subsystemsSurveyed: number;
  totalDurationMs: number;
  inventoryDurationMs: number;
  partitionDurationMs: number;
  surveyDurationMs: number;
  synthesizeDurationMs: number;
  agents: AgentRunStats[];
  totalUsage: TokenUsageSummary;
  warnings: string[];
  errors: string[];
}

export interface ThreatModelResult {
  markdown: string;
  metadata: ThreatModelMetadata;
  spec: ThreatModelSpec;
  inventory: RepoInventory;
  validation: ThreatModelValidationReport;
  telemetry: ThreatModelTelemetry;
  outputPath?: string;
}

export class ThreatModelAbortedError extends Error {
  constructor(message = "Threat model generation aborted") {
    super(message);
    this.name = "ThreatModelAbortedError";
  }
}

// ============================================================================
// Structured Pi-Schema Definitions for All 3 Stages
// ============================================================================

export const ThreatModelSubsystemPlanSchema = obj({
  id: str({
    description:
      "Unique lowercase kebab-case slug (e.g. 'auth-and-identity', 'billing-and-payments', 'api-and-proxy-egress')",
  }),
  name: str({ description: "Human-readable title for this security subsystem" }),
  description: str({ description: "Concise description of what this subsystem owns and its security relevance" }),
  paths: arr(str({ description: "Repository-relative directory prefix, file path, or glob owned by this subsystem" }), {
    minItems: 1,
    description: "Non-overlapping repo-relative paths belonging to this subsystem",
  }),
  focus_questions: arr(str({ description: "Concrete security question the Stage 2 surveyor must answer in code" }), {
    minItems: 1,
    description: "Specific attack-surface and invariant questions for the subsystem surveyor",
  }),
  risk_level: oneOf(["critical", "high", "medium"] as const, {
    description: "Security risk tier of this subsystem",
  }),
  touched_by_diff: opt(
    bool({
      description: "In incremental update mode, whether this subsystem was touched by sinceSha..headSha",
    }),
  ),
});

export const SubmitTmPartitionParams = obj({
  repo_summary: str({ description: "Concise 1-3 sentence description of the repository and its purpose" }),
  architecture_overview: str({
    description: "High-level architecture summary describing major services, data stores, and external integrations",
  }),
  subsystems: arr(ThreatModelSubsystemPlanSchema, {
    minItems: 0,
    maxItems: 6,
    description:
      "3-6 non-overlapping security subsystems for full generation (or 0-6 touched subsystems in incremental update mode)",
  }),
  unchanged_subsystem_ids: opt(
    arr(str({ description: "Existing subsystem IDs untouched by sinceSha..headSha in incremental update mode" }), {
      description: "Existing subsystem IDs skipped during incremental update",
    }),
  ),
});

export const CitedEntryPointSchema = obj({
  name: str({ description: "Route, RPC, CLI command, CronJob, webhook, or contract function signature" }),
  kind: oneOf(["http", "webhook", "rpc", "cli", "cron", "contract", "queue", "workflow", "other"] as const, {
    description: "Entry point transport/trigger kind",
  }),
  path: str({ description: "Verified repository-relative file path" }),
  line: int({ minimum: 1, description: "Verified 1-based line number in file" }),
  symbol: opt(str({ description: "Exact handler/function/class symbol name" })),
  auth: str({ description: "Authentication/authorization requirement (or 'Public / unauthenticated')" }),
  notes: opt(str({ description: "Optional short security note (rate limit, signature check, exposure)" })),
});

export const TrustBoundarySchema = obj({
  name: str({ description: "Concise name of the trust boundary transition" }),
  from: str({ description: "Caller or untrusted/source zone" }),
  to: str({ description: "Target service, datastore, chain, or privileged zone" }),
  enforcement: str({ description: "How identity, tenant isolation, validation, or authorization is enforced" }),
  citations: arr(str({ description: "Verified 'path:line' or 'path' citation(s)" }), {
    description: "Code citations proving this trust boundary",
  }),
});

export const HighValueAssetSchema = obj({
  name: str({ description: "Name of the protected asset (e.g. 'Stripe Webhook Secret', 'Staking Reward Reserve')" }),
  category: oneOf(["funds", "tokens", "credits", "payments", "credentials", "pii", "infra", "data", "other"] as const, {
    description: "Asset category",
  }),
  description: str({ description: "Why this asset is valuable and what compromise means" }),
  locations: arr(str({ description: "Verified 'path:line' or 'path' where this asset is handled or stored" }), {
    description: "Code/config locations referencing this asset",
  }),
});

export const SecurityInvariantSchema = obj({
  id: opt(str({ description: "Optional stable slug identifier for this invariant" })),
  statement: str({
    description: "Concrete MUST / MUST NOT security invariant grounded in actual code symbols",
  }),
  enforcement_symbols: arr(str({ description: "Symbol/citation e.g. 'src/billing.py:42 construct_event'" }), {
    description: "Exact code symbols and locations enforcing this invariant",
  }),
  paths: arr(str({ description: "Verified repository-relative file paths enforcing this invariant" }), {
    description: "Repository-relative file paths where this invariant is enforced",
  }),
  severity: oneOf(["critical", "high", "medium"] as const, {
    description: "Impact severity if this invariant is violated",
  }),
  attack_class: opt(str({ description: "Exploit class prevented (e.g. 'auth-bypass', 'ssrf', 'webhook-spoofing')" })),
});

export const SubmitSubsystemSurveyParams = obj({
  subsystem_id: str({ description: "Exact assigned subsystem ID slug" }),
  subsystem_name: str({ description: "Human-readable subsystem name" }),
  summary: str({ description: "Concise architectural & threat summary of this subsystem grounded in code" }),
  entry_points: arr(CitedEntryPointSchema, {
    description: "All verified public/internal entry points with exact path:line and auth requirement",
  }),
  trust_boundaries: arr(TrustBoundarySchema, {
    description: "Verified trust boundaries within or crossing this subsystem",
  }),
  high_value_assets: arr(HighValueAssetSchema, {
    description: "High-value assets handled by this subsystem",
  }),
  security_invariants: arr(SecurityInvariantSchema, {
    description: "Concrete MUST / MUST NOT security invariants grounded in verified symbols",
  }),
  critical_file_globs: arr(str({ description: "Exact repo-relative path or glob pattern for high-risk routing" }), {
    description: "Critical file paths/globs in this subsystem",
  }),
  attacker_profiles: arr(str({ description: "Realistic attacker persona targeting this subsystem" }), {
    description: "Relevant attacker profiles for this subsystem",
  }),
  non_goals: arr(str({ description: "Explicit out-of-scope items or intentional design choices" }), {
    description: "Non-goals / anti-noise exclusions for this subsystem",
  }),
});

export const SubmitThreatModelParams = obj({
  repo_name: str({ description: "Repository display name" }),
  executive_summary: str({ description: "Concise 2-4 sentence executive threat model overview" }),
  architecture_overview: str({ description: "Unified system architecture overview across all subsystems" }),
  subsystems: arr(SubmitSubsystemSurveyParams, {
    description: "Merged, deduplicated subsystem surveys (including unchanged subsystems in update mode)",
  }),
  trust_boundaries: arr(TrustBoundarySchema, {
    description: "Deduplicated top-level trust boundaries across the entire system",
  }),
  high_value_assets: arr(HighValueAssetSchema, {
    description: "Deduplicated high-value assets across the entire system",
  }),
  security_invariants: arr(SecurityInvariantSchema, {
    description: "Deduplicated, highest-signal MUST / MUST NOT security invariants across the entire system",
  }),
  critical_file_globs: arr(str({ description: "Deduplicated repo-relative path or glob patterns for high-risk files" }), {
    description: "Unified critical file globs for PR routing and full-repo scanning",
  }),
  attacker_profiles: arr(str({ description: "Deduplicated realistic attacker profiles" }), {
    description: "Unified attacker profiles",
  }),
  non_goals: arr(str({ description: "Deduplicated out-of-scope / non-goal items" }), {
    description: "Unified out-of-scope / non-goal rules",
  }),
});

// ============================================================================
// Stage 0: Deterministic Repo Inventory Pass (Zero LLM Waste)
// ============================================================================

function truncateOutput(text: string, maxBytes: number): { text: string; truncated: boolean } {
  const buf = Buffer.from(text, "utf8");
  if (buf.byteLength <= maxBytes) {
    return { text, truncated: false };
  }
  const sliced = buf.subarray(0, maxBytes).toString("utf8");
  return {
    text: `${sliced}\n\n[... output truncated at ${maxBytes} bytes ...]`,
    truncated: true,
  };
}

function escapeRegexLiteral(input: string): string {
  return input.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function shouldSkipInventoryPath(relPath: string): boolean {
  const normalized = normalizeRepoPath(relPath);
  if (!normalized) return true;
  const segments = normalized.split("/");
  for (let i = 0; i < segments.length - 1; i++) {
    if (SKIPPED_DIR_NAMES.has(segments[i])) {
      return true;
    }
  }
  const base = segments[segments.length - 1];
  if (SKIPPED_DIR_NAMES.has(base)) {
    return true;
  }
  if (isFilteredGeneratedOrLockfile(normalized)) {
    return true;
  }
  if (EXTRA_LOCKFILE_BASENAMES.has(base.toLowerCase())) {
    return true;
  }
  return false;
}

export function classifyFileLanguage(relPath: string): RepoLanguage {
  const normalized = normalizeRepoPath(relPath);
  const lower = normalized.toLowerCase();
  const base = path.posix.basename(lower);

  if (/^\.github\/workflows\/.+\.(?:ya?ml)$/.test(lower) || /^\.github\/actions\/.+\.(?:ya?ml)$/.test(lower)) {
    return "GitHub Workflows";
  }
  if (
    base === "dockerfile" ||
    base.startsWith("dockerfile.") ||
    base.endsWith(".dockerfile") ||
    /^docker-compose.*\.ya?ml$/.test(base)
  ) {
    return "Dockerfiles";
  }
  if (lower.endsWith(".sql")) {
    return "SQL Migrations";
  }
  if (lower.endsWith(".sol")) {
    return "Solidity";
  }
  if (lower.endsWith(".py") || lower.endsWith(".pyi")) {
    return "Python";
  }
  if (lower.endsWith(".ts") || lower.endsWith(".tsx") || lower.endsWith(".mts") || lower.endsWith(".cts")) {
    return "TypeScript";
  }
  if (lower.endsWith(".js") || lower.endsWith(".jsx") || lower.endsWith(".mjs") || lower.endsWith(".cjs")) {
    return "JavaScript";
  }
  if (lower.endsWith(".go")) {
    return "Go";
  }
  if (lower.endsWith(".rs")) {
    return "Rust";
  }
  if (lower.endsWith(".yaml") || lower.endsWith(".yml")) {
    return "K8s/YAML";
  }
  if (lower.endsWith(".tf") || lower.endsWith(".tfvars") || lower.endsWith(".hcl")) {
    return "Terraform/HCL";
  }
  if (lower.endsWith(".sh") || lower.endsWith(".bash") || lower.endsWith(".zsh")) {
    return "Shell";
  }
  if (lower.endsWith(".md") || lower.endsWith(".mdx") || lower.endsWith(".rst")) {
    return "Markdown/Docs";
  }
  if (lower.endsWith(".json") || lower.endsWith(".toml") || lower.endsWith(".ini") || lower.endsWith(".cfg")) {
    return "Config/JSON";
  }
  return "Other";
}

const WORKFLOW_RE = /^\.github\/(?:workflows|actions)\//i;
const K8S_INFRA_RE =
  /(?:^|\/)(?:k8s|helm|charts|infra|terraform|deploy|manifests)\/|(?:^|\/)(?:deploy|ingress|service|deployment|cronjob|rbac|podmonitoring|networkpolicy)[^/]*\.ya?ml$|(?:^|\/)(?:dockerfile(?:\.[^/]+)?|docker-compose[^/]*\.ya?ml|nginx[^/]*\.conf)$|\.tf$/i;
const AUTH_IDENTITY_RE =
  /(?:^|[\/._-])(auth|oauth|clerk|session|sessions|jwt|rbac|admin|acl|permission|guard|middleware|login|sso|csrf|origin|identity|api[_-]?key)(?:$|[\/._-])/i;
const BILLING_PAYMENTS_RE =
  /(?:^|[\/._-])(billing|stripe|payment|payments|checkout|postpaid|prepaid|settlement|reservation|reservations|credit|credits|invoice|subscription|price[_-]?book|card[_-]?fingerprint|metering|quota)(?:$|[\/._-])/i;
const API_ROUTING_RE =
  /(?:^|[\/._-])(router|routes|route|webhook|webhooks|proxy|gateway|controller|endpoints?|handler|handlers|graphql|rpc|ingress|server|app|main)(?:$|[\/._-])/i;
const SMART_CONTRACT_CRYPTO_RE =
  /\.sol$|(?:^|[\/._-])(staking|wallet|token|token[_-]?balances|vault|bridge|crypto|signer|signature|hmac|erc20|erc721|merkle|escrow|contracts?)(?:$|[\/._-])/i;
const DB_MIGRATIONS_RE =
  /\.sql$|(?:^|\/)(?:migrations?|alembic|prisma)\/|(?:^|[\/._-])(schema|models?|db|database|pool|repository|sql)(?:$|[\/._-])/i;
const DOCS_RULES_RE =
  /(?:^|\/)(?:AGENTS|REVIEW|CLAUDE|README|SECURITY|THREAT_MODEL)\.md$/i;
const TEST_FILE_RE =
  /(?:^|\/)(?:tests?|__tests__|spec|specs|fixtures?)\/|(?:^|\/)test_[^/]+$|\.(?:test|spec)\.[^./]+$|_test\.[^./]+$/i;

function walkFilesystemFiles(repoRealPath: string): { allFiles: string[]; skippedCount: number } {
  const files: string[] = [];
  let skippedCount = 0;

  const walk = (dir: string) => {
    const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (SKIPPED_DIR_NAMES.has(entry.name)) {
        skippedCount += 1;
        continue;
      }
      const full = path.join(dir, entry.name);
      if (entry.isSymbolicLink()) {
        try {
          const real = fs.realpathSync(full);
          if (real !== repoRealPath && !real.startsWith(repoRealPath + path.sep)) {
            skippedCount += 1;
            continue;
          }
        } catch {
          skippedCount += 1;
          continue;
        }
      }
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.isFile()) {
        const rel = normalizeRepoPath(path.relative(repoRealPath, full));
        if (shouldSkipInventoryPath(rel)) {
          skippedCount += 1;
        } else {
          files.push(rel);
        }
      }
    }
  };

  walk(repoRealPath);
  files.sort((a, b) => a.localeCompare(b));
  return { allFiles: files, skippedCount };
}

async function inferRepoName(repoRealPath: string): Promise<string> {
  try {
    const origin = (await runReadOnlyGit(repoRealPath, ["remote", "get-url", "origin"])).trim();
    const match = origin.match(/[:/]([^/:]+\/[^/]+?)(?:\.git)?$/);
    if (match?.[1]) {
      return match[1];
    }
  } catch {
    // No remote origin configured
  }
  const pkgPath = path.join(repoRealPath, "package.json");
  if (fs.existsSync(pkgPath)) {
    try {
      const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8")) as { name?: string };
      if (typeof pkg.name === "string" && pkg.name.trim()) {
        return pkg.name.trim();
      }
    } catch {
      // Ignore invalid package.json
    }
  }
  return path.basename(repoRealPath);
}

async function readRepoFileAtRef(
  repoRealPath: string,
  relPath: string,
  gitRef: string | undefined,
): Promise<string | undefined> {
  if (gitRef) {
    try {
      return await runReadOnlyGit(repoRealPath, ["show", `${gitRef}:${relPath}`], {
        maxBuffer: 2 * 1024 * 1024,
      });
    } catch {
      // Fallback to working tree below
    }
  }
  try {
    const full = resolveConfinedPath(repoRealPath, relPath);
    const st = fs.statSync(full);
    if (!st.isFile() || st.size > MAX_READ_FILE_BYTES) return undefined;
    return fs.readFileSync(full, "utf8");
  } catch {
    return undefined;
  }
}

export async function buildRepoInventory(
  repoPath: string,
  headSha = "HEAD",
  repoNameOverride?: string,
): Promise<RepoInventory> {
  const repoRealPath = fs.realpathSync(repoPath);
  const safeHead = assertSafeGitRef(headSha, "headSha");

  let resolvedHeadSha = safeHead;
  let gitRefForReads: string | undefined;
  let rawFiles: string[] | undefined;

  // Prefer deterministic git tree listing at headSha; fall back to git ls-files, then FS walk
  try {
    const commitSha = (await runReadOnlyGit(repoRealPath, ["rev-parse", `${safeHead}^{commit}`])).trim();
    if (commitSha) {
      resolvedHeadSha = commitSha;
      gitRefForReads = commitSha;
      const treeOut = await runReadOnlyGit(repoRealPath, ["ls-tree", "-r", "--name-only", "-z", commitSha], {
        maxBuffer: 32 * 1024 * 1024,
      });
      rawFiles = treeOut
        .split("\0")
        .map((p) => normalizeRepoPath(p))
        .filter(Boolean);
    }
  } catch {
    // Try git ls-files (e.g. unborn HEAD)
    try {
      const lsOut = await runReadOnlyGit(repoRealPath, ["ls-files", "-z"], {
        maxBuffer: 32 * 1024 * 1024,
      });
      const listed = lsOut
        .split("\0")
        .map((p) => normalizeRepoPath(p))
        .filter(Boolean);
      if (listed.length > 0) {
        rawFiles = listed;
      }
    } catch {
      // Non-git repo; fall back to FS walk
    }
  }

  let allFiles: string[];
  let skippedFilesCount = 0;

  if (rawFiles) {
    allFiles = [];
    for (const file of rawFiles) {
      if (shouldSkipInventoryPath(file)) {
        skippedFilesCount += 1;
      } else {
        allFiles.push(file);
      }
    }
    allFiles.sort((a, b) => a.localeCompare(b));
  } else {
    const walked = walkFilesystemFiles(repoRealPath);
    allFiles = walked.allFiles;
    skippedFilesCount = walked.skippedCount;
  }

  const languageBreakdown: Partial<Record<RepoLanguage, number>> = {};
  const dirMap = new Map<
    string,
    { fileCount: number; languages: Partial<Record<RepoLanguage, number>>; sampleFiles: string[] }
  >();

  const candidates: RepoSecurityCandidates = {
    workflows: [],
    k8sAndInfra: [],
    authAndIdentity: [],
    billingAndPayments: [],
    apiAndRouting: [],
    smartContractsAndCrypto: [],
    databaseAndMigrations: [],
    docsAndRules: [],
  };

  for (const file of allFiles) {
    const lang = classifyFileLanguage(file);
    languageBreakdown[lang] = (languageBreakdown[lang] ?? 0) + 1;

    const slashIdx = file.indexOf("/");
    const topDir = slashIdx === -1 ? "(root)" : file.slice(0, slashIdx);
    let dirEntry = dirMap.get(topDir);
    if (!dirEntry) {
      dirEntry = { fileCount: 0, languages: {}, sampleFiles: [] };
      dirMap.set(topDir, dirEntry);
    }
    dirEntry.fileCount += 1;
    dirEntry.languages[lang] = (dirEntry.languages[lang] ?? 0) + 1;
    if (dirEntry.sampleFiles.length < 8) {
      dirEntry.sampleFiles.push(file);
    }

    const isTest = TEST_FILE_RE.test(file);
    if (DOCS_RULES_RE.test(file)) {
      candidates.docsAndRules.push(file);
    }
    if (WORKFLOW_RE.test(file)) {
      candidates.workflows.push(file);
    }
    if (K8S_INFRA_RE.test(file) && !WORKFLOW_RE.test(file)) {
      candidates.k8sAndInfra.push(file);
    }
    if (!isTest) {
      if (AUTH_IDENTITY_RE.test(file)) candidates.authAndIdentity.push(file);
      if (BILLING_PAYMENTS_RE.test(file)) candidates.billingAndPayments.push(file);
      if (API_ROUTING_RE.test(file)) candidates.apiAndRouting.push(file);
      if (SMART_CONTRACT_CRYPTO_RE.test(file)) candidates.smartContractsAndCrypto.push(file);
      if (DB_MIGRATIONS_RE.test(file)) candidates.databaseAndMigrations.push(file);
    }
  }

  const topLevelDirs: TopLevelDirSummary[] = [...dirMap.entries()]
    .map(([name, entry]) => ({
      name,
      fileCount: entry.fileCount,
      languages: entry.languages,
      sampleFiles: entry.sampleFiles,
    }))
    .sort((a, b) => b.fileCount - a.fileCount || a.name.localeCompare(b.name));

  // Load key root governance docs (AGENTS.md, SECURITY.md, REVIEW.md, README.md) within a tight budget
  const preferredDocs = ["AGENTS.md", "SECURITY.md", "REVIEW.md", "CLAUDE.md", "README.md"];
  const docPathsToRead = preferredDocs.filter((p) => allFiles.includes(p));
  const loadedDocs: LoadedRepoDoc[] = [];
  let docBytesUsed = 0;

  for (const docPath of docPathsToRead) {
    if (docBytesUsed >= MAX_INVENTORY_DOC_BYTES) break;
    const raw = await readRepoFileAtRef(repoRealPath, docPath, gitRefForReads);
    if (!raw || !raw.trim()) continue;
    const remaining = MAX_INVENTORY_DOC_BYTES - docBytesUsed;
    const { text, truncated } = truncateOutput(raw.trim(), Math.min(remaining, 10 * 1024));
    docBytesUsed += Buffer.byteLength(text, "utf8");
    loadedDocs.push({ path: docPath, content: text, truncated });
  }

  const repoName = repoNameOverride?.trim() || (await inferRepoName(repoRealPath));

  return {
    repoPath: repoRealPath,
    repoName,
    headSha: resolvedHeadSha,
    totalFiles: allFiles.length,
    skippedFilesCount,
    allFiles,
    topLevelDirs,
    languageBreakdown,
    candidates,
    loadedDocs,
  };
}

function formatCandidateList(label: string, items: string[], limit = 30): string {
  if (items.length === 0) return `- **${label}:** (none)`;
  const shown = items.slice(0, limit).map((f) => `\`${f}\``);
  const extra = items.length > limit ? ` *(+${items.length - limit} more)*` : "";
  return `- **${label} (${items.length}):** ${shown.join(", ")}${extra}`;
}

export function formatRepoInventorySummary(inventory: RepoInventory): string {
  const langEntries = Object.entries(inventory.languageBreakdown)
    .filter(([, count]) => (count ?? 0) > 0)
    .sort((a, b) => (b[1] ?? 0) - (a[1] ?? 0));
  const langLine =
    langEntries.length > 0
      ? langEntries.map(([lang, count]) => `${lang}: ${count}`).join(", ")
      : "(none)";

  const dirLines = inventory.topLevelDirs.slice(0, 30).map((d) => {
    const langs = Object.entries(d.languages)
      .sort((a, b) => (b[1] ?? 0) - (a[1] ?? 0))
      .slice(0, 4)
      .map(([l, c]) => `${l}=${c}`)
      .join(", ");
    const samples = d.sampleFiles.slice(0, 4).map((f) => `\`${f}\``).join(", ");
    return `- \`${d.name}\` (${d.fileCount} files; ${langs}) — e.g. ${samples}`;
  });

  const parts = [
    `## Deterministic Repository Inventory`,
    `- **Repository:** \`${inventory.repoName}\``,
    `- **Head SHA:** \`${inventory.headSha}\``,
    `- **Indexed Files:** ${inventory.totalFiles} (skipped ${inventory.skippedFilesCount} build/vendor/lockfile entries)`,
    `- **Language Breakdown:** ${langLine}`,
    ``,
    `### Top-Level Directories & Services`,
    ...(dirLines.length > 0 ? dirLines : ["- (empty repository)"]),
    ``,
    `### Security-Relevant Entrypoints & Manifests`,
    formatCandidateList("GitHub Workflows & CI", inventory.candidates.workflows),
    formatCandidateList("K8s / Docker / Infra Manifests", inventory.candidates.k8sAndInfra),
    formatCandidateList("Auth / Identity / Admin", inventory.candidates.authAndIdentity),
    formatCandidateList("Billing / Payments / Settlement", inventory.candidates.billingAndPayments),
    formatCandidateList("API / Routing / Webhooks / Proxy", inventory.candidates.apiAndRouting),
    formatCandidateList("Smart Contracts / Crypto / Staking", inventory.candidates.smartContractsAndCrypto),
    formatCandidateList("Database / SQL Migrations", inventory.candidates.databaseAndMigrations),
    formatCandidateList("Docs & Governance (AGENTS/README/SECURITY)", inventory.candidates.docsAndRules),
  ];

  if (inventory.loadedDocs.length > 0) {
    parts.push(``, `### Repository Governance & Architecture Docs`);
    for (const doc of inventory.loadedDocs) {
      parts.push(`#### ${doc.path}`, doc.content);
    }
  }

  return parts.join("\n");
}

// ============================================================================
// Metadata Footer & Human-Edit Preservation Helpers
// ============================================================================

const METADATA_FOOTER_RE = /<!--\s*aesoteric-threat-model:\s*(\{[\s\S]*?\})\s*-->/g;
const HUMAN_EDITED_MARKER_RE = /<!--\s*human-edited(?::[a-z]+)?\s*-->/i;

const STANDARD_TM_SECTION_HEADING_RE =
  /^##\s+(?:(?:\d+\.\s+)?(?:System Architecture(?:\s*&\s*Trust Boundaries)?|Subsystems(?:\s*&\s*Entry Points)?|High-Value Assets|Critical Assets(?:\s*&\s*Security Invariants)?|Security Invariants|Critical File Globs|Attacker Profiles(?:\s*&\s*Non-Goals)?|Out-of-Scope(?:\s*\/\s*Non-Goals)?))\s*$/i;

export function formatThreatModelMetadataFooter(meta: ThreatModelMetadata): string {
  const payload: ThreatModelMetadata = {
    headSha: meta.headSha,
    generatedAt: meta.generatedAt,
    subsystems: meta.subsystems,
    version: meta.version,
  };
  return `<!-- aesoteric-threat-model: ${JSON.stringify(payload)} -->`;
}

export function parseThreatModelMetadata(markdown: string): ThreatModelMetadata | undefined {
  let lastMatch: RegExpExecArray | null = null;
  METADATA_FOOTER_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = METADATA_FOOTER_RE.exec(markdown)) !== null) {
    lastMatch = m;
  }
  if (!lastMatch?.[1]) return undefined;
  try {
    const parsed = JSON.parse(lastMatch[1]) as Partial<ThreatModelMetadata>;
    if (typeof parsed.headSha !== "string" || !parsed.headSha.trim()) return undefined;
    if (typeof parsed.generatedAt !== "string" || !parsed.generatedAt.trim()) return undefined;
    if (!Array.isArray(parsed.subsystems)) return undefined;
    const version = typeof parsed.version === "number" && Number.isInteger(parsed.version) ? parsed.version : 1;
    return {
      headSha: parsed.headSha.trim(),
      generatedAt: parsed.generatedAt.trim(),
      subsystems: parsed.subsystems.map((s) => String(s).trim()).filter(Boolean),
      version,
    };
  } catch {
    return undefined;
  }
}

export function extractHumanEditedSections(markdown: string): HumanEditedSection[] {
  const withoutFooter = markdown.replace(METADATA_FOOTER_RE, "").trimEnd();
  const lines = withoutFooter.split("\n");

  const sections: Array<{ heading: string; bodyLines: string[]; precededByHumanMarker: boolean }> = [];
  let current: { heading: string; bodyLines: string[]; precededByHumanMarker: boolean } | undefined;
  let inFence = false;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (/^\s*```/.test(line)) {
      inFence = !inFence;
    }
    if (!inFence && /^##\s+\S/.test(line)) {
      const prevLine = i > 0 ? lines[i - 1] : "";
      const prevPrevLine = i > 1 ? lines[i - 2] : "";
      const precededByHumanMarker =
        HUMAN_EDITED_MARKER_RE.test(prevLine) ||
        (prevLine.trim() === "" && HUMAN_EDITED_MARKER_RE.test(prevPrevLine));
      current = {
        heading: line.trim(),
        bodyLines: [],
        precededByHumanMarker,
      };
      sections.push(current);
      continue;
    }
    if (current) {
      current.bodyLines.push(line);
    }
  }

  const preserved: HumanEditedSection[] = [];
  for (const sec of sections) {
    // Strip trailing horizontal rules used purely as section separators
    const trimmedLines = [...sec.bodyLines];
    while (trimmedLines.length > 0 && (trimmedLines[trimmedLines.length - 1].trim() === "" || trimmedLines[trimmedLines.length - 1].trim() === "---")) {
      trimmedLines.pop();
    }
    while (trimmedLines.length > 0 && trimmedLines[0].trim() === "") {
      trimmedLines.shift();
    }
    const body = trimmedLines.join("\n").trim();
    const isStandard = STANDARD_TM_SECTION_HEADING_RE.test(sec.heading);
    const hasHumanMarker = sec.precededByHumanMarker || HUMAN_EDITED_MARKER_RE.test(body);

    if (!isStandard) {
      preserved.push({
        heading: sec.heading,
        body,
        reason: "custom_section",
      });
    } else if (hasHumanMarker) {
      preserved.push({
        heading: sec.heading,
        body,
        reason: "human_edited_marker",
      });
    }
  }

  return preserved;
}

// ============================================================================
// Programmatic Hallucinated Path Validation & Deduplication
// ============================================================================

export function globToRegExp(glob: string): RegExp {
  const normalized = normalizeRepoPath(glob).replace(/\/+$/, "");
  let re = "^";
  let i = 0;
  while (i < normalized.length) {
    const ch = normalized[i];
    if (ch === "*") {
      if (normalized[i + 1] === "*") {
        if (normalized[i + 2] === "/") {
          re += "(?:.*/)?";
          i += 3;
        } else {
          re += ".*";
          i += 2;
        }
      } else {
        re += "[^/]*";
        i += 1;
      }
    } else if (ch === "?") {
      re += "[^/]";
      i += 1;
    } else {
      re += escapeRegexLiteral(ch);
      i += 1;
    }
  }
  re += "$";
  return new RegExp(re);
}

function buildValidDirSet(allFiles: string[]): Set<string> {
  const dirs = new Set<string>();
  for (const file of allFiles) {
    let dir = path.posix.dirname(file);
    while (dir && dir !== "." && dir !== "/") {
      dirs.add(dir);
      const parent = path.posix.dirname(dir);
      if (parent === dir) break;
      dir = parent;
    }
  }
  return dirs;
}

const KNOWN_FILE_EXT_RE =
  /\.(?:ts|tsx|mts|cts|js|jsx|mjs|cjs|py|pyi|sol|go|rs|ya?ml|json|sql|md|mdx|sh|bash|tf|hcl|toml|ini|cfg|conf|env|dockerfile|html|css|scss|vue|svelte|java|kt|rb|php|c|cc|cpp|h|hpp|proto)$/i;

/**
 * Extracts a normalized repo-relative file path from a citation string such as:
 * - "src/auth.ts:42"
 * - "src/auth.ts:42-55 verifyToken"
 * - "`src/billing/pricing_callback.py:120`"
 * Returns `undefined` if the input is a bare symbol name (no slash, no file extension, no `:line`).
 */
export function extractCitedPath(raw: string, requirePathLike = false): string | undefined {
  let cleaned = raw.trim().replace(/^`+|`+$/g, "").trim();
  if (!cleaned) return undefined;

  // Take leading token before whitespace or parenthetical note
  const tokenMatch = cleaned.match(/^([^\s(]+)/);
  if (tokenMatch) {
    cleaned = tokenMatch[1];
  }
  cleaned = cleaned.replace(/^`+|`+$/g, "");

  // Strip trailing :line or :start-end or #Lline
  const hasLineRef = /:\d+(?:-\d+)?$/.test(cleaned) || /#L\d+(?:-L?\d+)?$/i.test(cleaned);
  cleaned = cleaned.replace(/:\d+(?:-\d+)?$/, "").replace(/#L\d+(?:-L?\d+)?$/i, "");
  cleaned = normalizeRepoPath(cleaned).replace(/\/+$/, "");
  if (!cleaned) return undefined;

  if (requirePathLike) {
    const looksLikePath =
      cleaned.includes("/") ||
      hasLineRef ||
      KNOWN_FILE_EXT_RE.test(cleaned) ||
      /^dockerfile$/i.test(cleaned) ||
      /^makefile$/i.test(cleaned);
    if (!looksLikePath) return undefined;
  }

  return cleaned;
}

function doesGlobOrPathMatchInventory(
  pattern: string,
  validFiles: Set<string>,
  validDirs: Set<string>,
  allFiles: string[],
): boolean {
  const cleaned = normalizeRepoPath(pattern).replace(/^`+|`+$/g, "").replace(/\/+$/, "");
  if (!cleaned) return false;

  const hasWildcard = /[*?[]/.test(cleaned);
  if (!hasWildcard) {
    return validFiles.has(cleaned) || validDirs.has(cleaned);
  }
  const re = globToRegExp(cleaned);
  return allFiles.some((f) => re.test(f));
}

function validateCitationList(
  citations: string[],
  validFiles: Set<string>,
  validDirs: Set<string>,
  location: string,
  dropped: HallucinatedPathRecord[],
  requirePathLike: boolean,
  verifiedCounter: { count: number },
): string[] {
  const kept: string[] = [];
  const seen = new Set<string>();
  for (const raw of citations) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    const candidatePath = extractCitedPath(trimmed, requirePathLike);
    if (!candidatePath) {
      // Bare symbol name (not a file path) when requirePathLike=true
      if (!seen.has(trimmed)) {
        seen.add(trimmed);
        kept.push(trimmed);
      }
      continue;
    }
    if (validFiles.has(candidatePath) || validDirs.has(candidatePath)) {
      verifiedCounter.count += 1;
      if (!seen.has(trimmed)) {
        seen.add(trimmed);
        kept.push(trimmed);
      }
    } else {
      dropped.push({
        path: candidatePath,
        location,
        action: "dropped_citation",
      });
    }
  }
  return kept;
}

function sanitizeEntryPoints(
  entryPoints: CitedEntryPoint[],
  validFiles: Set<string>,
  locationPrefix: string,
  dropped: HallucinatedPathRecord[],
  verifiedCounter: { count: number },
): CitedEntryPoint[] {
  const kept: CitedEntryPoint[] = [];
  const seen = new Set<string>();
  for (const ep of entryPoints) {
    const normPath = extractCitedPath(ep.path, false) ?? "";
    if (!normPath || !validFiles.has(normPath)) {
      dropped.push({
        path: normPath || ep.path,
        location: `${locationPrefix}entry_point:${ep.name}`,
        action: "dropped_entry",
      });
      continue;
    }
    verifiedCounter.count += 1;
    const line = Math.max(1, Math.round(ep.line));
    const dedupKey = `${normPath}:${line}:${ep.name.trim().toLowerCase()}`;
    if (seen.has(dedupKey)) continue;
    seen.add(dedupKey);
    kept.push({
      ...ep,
      name: ep.name.trim(),
      path: normPath,
      line,
      auth: ep.auth.trim(),
      ...(ep.symbol?.trim() ? { symbol: ep.symbol.trim() } : {}),
      ...(ep.notes?.trim() ? { notes: ep.notes.trim() } : {}),
    });
  }
  return kept;
}

function sanitizeTrustBoundaries(
  boundaries: TrustBoundary[],
  validFiles: Set<string>,
  validDirs: Set<string>,
  locationPrefix: string,
  dropped: HallucinatedPathRecord[],
  verifiedCounter: { count: number },
): TrustBoundary[] {
  const kept: TrustBoundary[] = [];
  const seen = new Set<string>();
  for (const tb of boundaries) {
    const key = `${tb.name.trim().toLowerCase()}|${tb.from.trim().toLowerCase()}|${tb.to.trim().toLowerCase()}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const validCitations = validateCitationList(
      tb.citations,
      validFiles,
      validDirs,
      `${locationPrefix}trust_boundary:${tb.name}`,
      dropped,
      false,
      verifiedCounter,
    );
    kept.push({
      name: tb.name.trim(),
      from: tb.from.trim(),
      to: tb.to.trim(),
      enforcement: tb.enforcement.trim(),
      citations: validCitations,
    });
  }
  return kept;
}

function sanitizeHighValueAssets(
  assets: HighValueAsset[],
  validFiles: Set<string>,
  validDirs: Set<string>,
  locationPrefix: string,
  dropped: HallucinatedPathRecord[],
  verifiedCounter: { count: number },
): HighValueAsset[] {
  const kept: HighValueAsset[] = [];
  const seen = new Set<string>();
  for (const asset of assets) {
    const key = `${asset.name.trim().toLowerCase()}|${asset.category}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const validLocations = validateCitationList(
      asset.locations,
      validFiles,
      validDirs,
      `${locationPrefix}asset:${asset.name}`,
      dropped,
      false,
      verifiedCounter,
    );
    kept.push({
      name: asset.name.trim(),
      category: asset.category,
      description: asset.description.trim(),
      locations: validLocations,
    });
  }
  return kept;
}

function sanitizeSecurityInvariants(
  invariants: SecurityInvariant[],
  validFiles: Set<string>,
  validDirs: Set<string>,
  locationPrefix: string,
  dropped: HallucinatedPathRecord[],
  verifiedCounter: { count: number },
): SecurityInvariant[] {
  const kept: SecurityInvariant[] = [];
  const seen = new Set<string>();

  for (const inv of invariants) {
    const stmt = inv.statement.trim();
    if (!stmt) continue;
    const dedupKey = stmt.toLowerCase().replace(/\s+/g, " ");
    if (seen.has(dedupKey)) continue;

    const rawPaths = inv.paths.map((p) => p.trim()).filter(Boolean);
    const validPaths: string[] = [];
    for (const p of rawPaths) {
      const candidatePath = extractCitedPath(p, false);
      if (candidatePath && (validFiles.has(candidatePath) || validDirs.has(candidatePath))) {
        verifiedCounter.count += 1;
        if (!validPaths.includes(candidatePath)) {
          validPaths.push(candidatePath);
        }
      } else {
        dropped.push({
          path: candidatePath || p,
          location: `${locationPrefix}invariant:${stmt.slice(0, 60)}`,
          action: "dropped_citation",
        });
      }
    }

    const validSymbols = validateCitationList(
      inv.enforcement_symbols,
      validFiles,
      validDirs,
      `${locationPrefix}invariant_symbol:${stmt.slice(0, 60)}`,
      dropped,
      true,
      verifiedCounter,
    );

    // If the invariant explicitly cited file paths and ALL of them were hallucinated, drop it as ungrounded
    if (rawPaths.length > 0 && validPaths.length === 0) {
      dropped.push({
        path: rawPaths.join(", "),
        location: `${locationPrefix}invariant:${stmt.slice(0, 60)}`,
        action: "dropped_invariant",
      });
      continue;
    }

    seen.add(dedupKey);
    kept.push({
      ...(inv.id?.trim() ? { id: inv.id.trim() } : {}),
      statement: stmt,
      enforcement_symbols: validSymbols,
      paths: validPaths,
      severity: inv.severity,
      ...(inv.attack_class?.trim() ? { attack_class: inv.attack_class.trim() } : {}),
    });
  }

  return kept;
}

function sanitizeCriticalGlobs(
  globs: string[],
  validFiles: Set<string>,
  validDirs: Set<string>,
  allFiles: string[],
  locationPrefix: string,
  dropped: HallucinatedPathRecord[],
  verifiedCounter: { count: number },
): string[] {
  const kept: string[] = [];
  const seen = new Set<string>();
  for (const raw of globs) {
    const cleaned = normalizeRepoPath(raw).replace(/^`+|`+$/g, "").trim();
    if (!cleaned || seen.has(cleaned)) continue;
    if (doesGlobOrPathMatchInventory(cleaned, validFiles, validDirs, allFiles)) {
      verifiedCounter.count += 1;
      seen.add(cleaned);
      kept.push(cleaned);
    } else {
      dropped.push({
        path: cleaned,
        location: `${locationPrefix}critical_file_glob`,
        action: "dropped_glob",
      });
    }
  }
  return kept;
}

function dedupeStrings(items: string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of items) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    const key = trimmed.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(trimmed);
  }
  return out;
}

export function validateAndSanitizeThreatModel(params: {
  synthesis: ThreatModelSynthesizeSubmission;
  partitionPlans: ThreatModelSubsystemPlan[];
  inventory: RepoInventory;
  mode: ThreatModelMode;
  generatedAt: string;
  preservedHumanSections: HumanEditedSection[];
}): {
  spec: ThreatModelSpec;
  validation: ThreatModelValidationReport;
} {
  const validFiles = new Set(params.inventory.allFiles);
  const validDirs = buildValidDirSet(params.inventory.allFiles);
  const droppedHallucinatedPaths: HallucinatedPathRecord[] = [];
  const verifiedCounter = { count: 0 };
  const warnings: string[] = [];

  const planById = new Map<string, ThreatModelSubsystemPlan>();
  for (const p of params.partitionPlans) {
    planById.set(p.id.trim().toLowerCase(), p);
  }

  const sanitizedSubsystems: ThreatModelSubsystemSpec[] = [];
  const seenSubsystemIds = new Set<string>();

  for (const sub of params.synthesis.subsystems) {
    const id = sub.subsystem_id.trim();
    if (!id) continue;
    const key = id.toLowerCase();
    if (seenSubsystemIds.has(key)) continue;
    seenSubsystemIds.add(key);

    const plan = planById.get(key);
    const prefix = `subsystem[${id}].`;

    const entryPoints = sanitizeEntryPoints(
      sub.entry_points,
      validFiles,
      prefix,
      droppedHallucinatedPaths,
      verifiedCounter,
    );
    const trustBoundaries = sanitizeTrustBoundaries(
      sub.trust_boundaries,
      validFiles,
      validDirs,
      prefix,
      droppedHallucinatedPaths,
      verifiedCounter,
    );
    const highValueAssets = sanitizeHighValueAssets(
      sub.high_value_assets,
      validFiles,
      validDirs,
      prefix,
      droppedHallucinatedPaths,
      verifiedCounter,
    );
    const securityInvariants = sanitizeSecurityInvariants(
      sub.security_invariants,
      validFiles,
      validDirs,
      prefix,
      droppedHallucinatedPaths,
      verifiedCounter,
    );
    const criticalFileGlobs = sanitizeCriticalGlobs(
      sub.critical_file_globs,
      validFiles,
      validDirs,
      params.inventory.allFiles,
      prefix,
      droppedHallucinatedPaths,
      verifiedCounter,
    );

    const rawPlanPaths = plan?.paths ?? [];
    const validPlanPaths = sanitizeCriticalGlobs(
      rawPlanPaths.length > 0 ? rawPlanPaths : criticalFileGlobs,
      validFiles,
      validDirs,
      params.inventory.allFiles,
      `${prefix}plan_path.`,
      droppedHallucinatedPaths,
      verifiedCounter,
    );

    sanitizedSubsystems.push({
      id,
      name: sub.subsystem_name.trim() || plan?.name || id,
      description: plan?.description || sub.summary.trim(),
      riskLevel: plan?.risk_level ?? "high",
      paths: validPlanPaths,
      summary: sub.summary.trim(),
      entryPoints,
      trustBoundaries,
      highValueAssets,
      securityInvariants,
      criticalFileGlobs,
      attackerProfiles: dedupeStrings(sub.attacker_profiles),
      nonGoals: dedupeStrings(sub.non_goals),
    });
  }

  const trustBoundaries = sanitizeTrustBoundaries(
    params.synthesis.trust_boundaries,
    validFiles,
    validDirs,
    "top.",
    droppedHallucinatedPaths,
    verifiedCounter,
  );
  const highValueAssets = sanitizeHighValueAssets(
    params.synthesis.high_value_assets,
    validFiles,
    validDirs,
    "top.",
    droppedHallucinatedPaths,
    verifiedCounter,
  );
  const securityInvariants = sanitizeSecurityInvariants(
    params.synthesis.security_invariants,
    validFiles,
    validDirs,
    "top.",
    droppedHallucinatedPaths,
    verifiedCounter,
  );
  const criticalFileGlobs = sanitizeCriticalGlobs(
    [
      ...params.synthesis.critical_file_globs,
      ...sanitizedSubsystems.flatMap((s) => s.criticalFileGlobs),
    ],
    validFiles,
    validDirs,
    params.inventory.allFiles,
    "top.",
    droppedHallucinatedPaths,
    verifiedCounter,
  );

  if (droppedHallucinatedPaths.length > 0) {
    warnings.push(
      `Programmatic citation validator dropped ${droppedHallucinatedPaths.length} hallucinated or non-existent path reference(s) at ${params.inventory.headSha.slice(0, 12)}.`,
    );
  }

  const spec: ThreatModelSpec = {
    version: THREAT_MODEL_METADATA_VERSION,
    repoName: params.synthesis.repo_name.trim() || params.inventory.repoName,
    headSha: params.inventory.headSha,
    generatedAt: params.generatedAt,
    mode: params.mode,
    executiveSummary: params.synthesis.executive_summary.trim(),
    architectureOverview: params.synthesis.architecture_overview.trim(),
    subsystems: sanitizedSubsystems,
    trustBoundaries,
    highValueAssets,
    securityInvariants,
    criticalFileGlobs,
    attackerProfiles: dedupeStrings([
      ...params.synthesis.attacker_profiles,
      ...sanitizedSubsystems.flatMap((s) => s.attackerProfiles),
    ]),
    nonGoals: dedupeStrings([
      ...params.synthesis.non_goals,
      ...sanitizedSubsystems.flatMap((s) => s.nonGoals),
    ]),
    preservedHumanSections: params.preservedHumanSections,
  };

  return {
    spec,
    validation: {
      validFileCount: params.inventory.allFiles.length,
      verifiedCitationCount: verifiedCounter.count,
      droppedHallucinatedPaths,
      warnings,
    },
  };
}

// ============================================================================
// Stage 3 Markdown Renderer
// ============================================================================

function escapeMdTableCell(text: string): string {
  return text.replace(/\|/g, "\\|").replace(/\r?\n/g, " ").trim();
}

export function renderThreatModelMarkdown(spec: ThreatModelSpec): string {
  const lines: string[] = [
    `# Threat Model — \`${spec.repoName}\``,
    ``,
    `> **Security Boundary:** In production reviews, this file is loaded strictly from the protected base branch (\`baseSha\`) so untrusted PRs cannot tamper with threat assumptions. Keep entries concrete and grounded in real components, routes, and invariants. Human-authored custom \`##\` sections and \`<!-- human-edited -->\` sections are preserved automatically across incremental updates.`,
    ``,
  ];

  if (spec.executiveSummary) {
    lines.push(spec.executiveSummary, ``);
  }

  const humanByHeading = new Map<string, HumanEditedSection>();
  const customSections: HumanEditedSection[] = [];
  for (const hs of spec.preservedHumanSections) {
    if (hs.reason === "human_edited_marker") {
      humanByHeading.set(hs.heading.trim().toLowerCase(), hs);
    } else {
      customSections.push(hs);
    }
  }

  const pushOrPreserveSection = (heading: string, renderBody: () => string[]) => {
    lines.push(`---`, ``);
    const preserved = humanByHeading.get(heading.trim().toLowerCase());
    if (preserved) {
      lines.push(preserved.heading, ``);
      if (preserved.body) {
        lines.push(preserved.body, ``);
      }
      return;
    }
    lines.push(heading, ``, ...renderBody(), ``);
  };

  // Section 1: System Architecture & Trust Boundaries
  pushOrPreserveSection(`## 1. System Architecture & Trust Boundaries`, () => {
    const body: string[] = [];
    if (spec.architectureOverview) {
      body.push(spec.architectureOverview, ``);
    }
    if (spec.trustBoundaries.length > 0) {
      body.push(`### Trust Boundaries`);
      for (const tb of spec.trustBoundaries) {
        const cites = tb.citations.length > 0 ? ` (${tb.citations.map((c) => `\`${c}\``).join(", ")})` : "";
        body.push(`- **${tb.name}** (\`${tb.from}\` -> \`${tb.to}\`): ${tb.enforcement}${cites}`);
      }
    } else {
      body.push(`*(No explicit cross-service trust boundaries recorded.)*`);
    }
    return body;
  });

  // Section 2: Subsystems & Entry Points
  pushOrPreserveSection(`## 2. Subsystems & Entry Points`, () => {
    const body: string[] = [];
    if (spec.subsystems.length === 0) {
      body.push(`*(No subsystems enumerated.)*`);
      return body;
    }
    for (const sub of spec.subsystems) {
      body.push(`### ${sub.name} (\`${sub.id}\` · risk: \`${sub.riskLevel}\`)`);
      if (sub.summary) {
        body.push(sub.summary);
      }
      if (sub.paths.length > 0) {
        body.push(`- **Scope Paths:** ${sub.paths.map((p) => `\`${p}\``).join(", ")}`);
      }
      if (sub.entryPoints.length > 0) {
        body.push(
          ``,
          `| Entry Point | Kind | Location | Auth / Guard | Notes |`,
          `| --- | --- | --- | --- | --- |`,
        );
        for (const ep of sub.entryPoints) {
          const loc = ep.symbol ? `\`${ep.path}:${ep.line}\` (\`${ep.symbol}\`)` : `\`${ep.path}:${ep.line}\``;
          body.push(
            `| ${escapeMdTableCell(ep.name)} | \`${ep.kind}\` | ${escapeMdTableCell(loc)} | ${escapeMdTableCell(ep.auth)} | ${escapeMdTableCell(ep.notes ?? "")} |`,
          );
        }
      }
      body.push(``);
    }
    while (body.length > 0 && body[body.length - 1] === "") body.pop();
    return body;
  });

  // Section 3: High-Value Assets
  pushOrPreserveSection(`## 3. High-Value Assets`, () => {
    if (spec.highValueAssets.length === 0) {
      return [`*(No high-value assets recorded.)*`];
    }
    return spec.highValueAssets.map((a) => {
      const locs = a.locations.length > 0 ? ` — ${a.locations.map((l) => `\`${l}\``).join(", ")}` : "";
      return `- **${a.name}** (\`${a.category}\`): ${a.description}${locs}`;
    });
  });

  // Section 4: Security Invariants
  pushOrPreserveSection(`## 4. Security Invariants`, () => {
    if (spec.securityInvariants.length === 0) {
      return [`*(No security invariants recorded.)*`];
    }
    const sevOrder: Record<SecurityInvariant["severity"], number> = { critical: 0, high: 1, medium: 2 };
    const sorted = [...spec.securityInvariants].sort((a, b) => sevOrder[a.severity] - sevOrder[b.severity]);
    return sorted.map((inv) => {
      const tag = inv.severity.toUpperCase();
      const cls = inv.attack_class ? ` [\`${inv.attack_class}\`]` : "";
      const syms =
        inv.enforcement_symbols.length > 0
          ? inv.enforcement_symbols.map((s) => `\`${s}\``).join(", ")
          : inv.paths.map((p) => `\`${p}\``).join(", ");
      const citeSuffix = syms ? ` — *Enforced in:* ${syms}` : "";
      return `- **[${tag}]**${cls} ${inv.statement}${citeSuffix}`;
    });
  });

  // Section 5: Critical File Globs
  pushOrPreserveSection(`## 5. Critical File Globs`, () => {
    if (spec.criticalFileGlobs.length === 0) {
      return [`*(No critical file globs recorded.)*`];
    }
    return spec.criticalFileGlobs.map((g) => `- \`${g}\``);
  });

  // Section 6: Attacker Profiles & Non-Goals
  pushOrPreserveSection(`## 6. Attacker Profiles & Non-Goals`, () => {
    const body: string[] = [];
    body.push(`### Attacker Profiles`);
    if (spec.attackerProfiles.length > 0) {
      for (const ap of spec.attackerProfiles) {
        body.push(`- ${ap}`);
      }
    } else {
      body.push(`- External unauthenticated attackers and authenticated multi-tenant users probing trust boundaries.`);
    }
    body.push(``, `### Out-of-Scope / Non-Goals`);
    if (spec.nonGoals.length > 0) {
      for (const ng of spec.nonGoals) {
        body.push(`- ${ng}`);
      }
    } else {
      body.push(
        `- Do NOT report generic best-practice checklists without a concrete, reachable vulnerability path in code.`,
      );
    }
    return body;
  });

  // Preserve custom human-authored sections (e.g. "## Custom Security Rules") verbatim
  for (const custom of customSections) {
    lines.push(`---`, ``, custom.heading, ``);
    if (custom.body) {
      lines.push(custom.body, ``);
    }
  }

  const metadata: ThreatModelMetadata = {
    headSha: spec.headSha,
    generatedAt: spec.generatedAt,
    subsystems: spec.subsystems.map((s) => s.id),
    version: spec.version,
  };
  lines.push(formatThreatModelMetadataFooter(metadata), ``);

  return lines.join("\n");
}

// ============================================================================
// Validation & Fallback Builders for Stage 1 / Stage 2 / Stage 3
// ============================================================================

export function validatePartitionSubmission(
  payload: ThreatModelPartitionSubmission,
  mode: ThreatModelMode,
  fullSweep: boolean,
): string | undefined {
  if (!payload.repo_summary.trim()) {
    return "Partition validation failed — `repo_summary` must be non-empty.";
  }
  if (!payload.architecture_overview.trim()) {
    return "Partition validation failed — `architecture_overview` must be non-empty.";
  }
  const minRequired = mode === "generate" || fullSweep ? 1 : 0;
  if (!Array.isArray(payload.subsystems) || payload.subsystems.length < minRequired || payload.subsystems.length > 6) {
    return `Partition validation failed — \`subsystems\` must have between ${minRequired} and 6 entries (got ${payload.subsystems?.length ?? 0}).`;
  }
  const seenIds = new Set<string>();
  const issues: string[] = [];
  payload.subsystems.forEach((sub, idx) => {
    const id = sub.id?.trim() ?? "";
    if (!id) {
      issues.push(`subsystems[${idx}].id must be non-empty`);
    } else {
      const key = id.toLowerCase();
      if (seenIds.has(key)) {
        issues.push(`duplicate subsystem id ${JSON.stringify(id)}`);
      }
      seenIds.add(key);
    }
    if (!sub.name?.trim()) {
      issues.push(`subsystems[${idx}].name must be non-empty`);
    }
    if (!Array.isArray(sub.paths) || sub.paths.filter((p) => p.trim()).length === 0) {
      issues.push(`subsystems[${idx}] (${id || "unnamed"}).paths must contain at least one repo path`);
    }
    if (!Array.isArray(sub.focus_questions) || sub.focus_questions.filter((q) => q.trim()).length === 0) {
      issues.push(`subsystems[${idx}] (${id || "unnamed"}).focus_questions must be non-empty`);
    }
  });
  if (issues.length > 0) {
    return `Partition validation failed — ${issues.join("; ")}. Fix and re-call submit_tm_partition.`;
  }
  return undefined;
}

function buildFallbackPartitionFromInventory(inventory: RepoInventory): ThreatModelPartitionSubmission {
  const subsystems: ThreatModelSubsystemPlan[] = [];
  const buckets: Array<{
    id: string;
    name: string;
    risk: "critical" | "high" | "medium";
    paths: string[];
    question: string;
  }> = [
    {
      id: "auth-and-identity",
      name: "Authentication & Identity",
      risk: "critical",
      paths: inventory.candidates.authAndIdentity.slice(0, 12),
      question: "Verify authentication, authorization, admin routes, CSRF/Origin checks, and session isolation.",
    },
    {
      id: "billing-and-payments",
      name: "Billing & Payments",
      risk: "critical",
      paths: inventory.candidates.billingAndPayments.slice(0, 12),
      question: "Verify billing metering, webhook signature verification, credit limits, and idempotency.",
    },
    {
      id: "api-and-routing",
      name: "API & Routing Surface",
      risk: "high",
      paths: inventory.candidates.apiAndRouting.slice(0, 12),
      question: "Verify input validation, SSRF protections, error handling, and egress boundaries.",
    },
    {
      id: "smart-contracts-and-crypto",
      name: "Smart Contracts & Cryptography",
      risk: "critical",
      paths: inventory.candidates.smartContractsAndCrypto.slice(0, 12),
      question: "Verify access control, custody accounting, signature verification, and precision invariants.",
    },
    {
      id: "infra-k8s-and-ci",
      name: "Infrastructure, K8s & CI",
      risk: "high",
      paths: [...inventory.candidates.workflows, ...inventory.candidates.k8sAndInfra].slice(0, 12),
      question: "Verify workflow injection hygiene, secret exposure, ingress exposure, and container security.",
    },
  ];

  for (const b of buckets) {
    if (b.paths.length > 0 && subsystems.length < 6) {
      subsystems.push({
        id: b.id,
        name: b.name,
        description: `Deterministic fallback partition for ${b.name}.`,
        paths: b.paths,
        focus_questions: [b.question],
        risk_level: b.risk,
      });
    }
  }

  if (subsystems.length === 0) {
    const fallbackPaths = inventory.topLevelDirs
      .filter((d) => d.name !== "(root)")
      .slice(0, 4)
      .map((d) => `${d.name}/`);
    subsystems.push({
      id: "core-application",
      name: "Core Application",
      description: "Primary application source code.",
      paths: fallbackPaths.length > 0 ? fallbackPaths : inventory.allFiles.slice(0, 10),
      focus_questions: ["Identify entry points, trust boundaries, high-value assets, and security invariants."],
      risk_level: "high",
    });
  }

  return {
    repo_summary: `Repository ${inventory.repoName} (${inventory.totalFiles} indexed files).`,
    architecture_overview: `Top-level components: ${inventory.topLevelDirs.slice(0, 8).map((d) => d.name).join(", ") || "root"}.`,
    subsystems,
  };
}

function buildFallbackSynthesisFromSurveys(
  inventory: RepoInventory,
  partition: ThreatModelPartitionSubmission,
  surveys: SubsystemSurveySubmission[],
): ThreatModelSynthesizeSubmission {
  return {
    repo_name: inventory.repoName,
    executive_summary: partition.repo_summary,
    architecture_overview: partition.architecture_overview,
    subsystems: surveys,
    trust_boundaries: surveys.flatMap((s) => s.trust_boundaries),
    high_value_assets: surveys.flatMap((s) => s.high_value_assets),
    security_invariants: surveys.flatMap((s) => s.security_invariants),
    critical_file_globs: surveys.flatMap((s) => s.critical_file_globs),
    attacker_profiles: surveys.flatMap((s) => s.attacker_profiles),
    non_goals: surveys.flatMap((s) => s.non_goals),
  };
}

// ============================================================================
// Prompts (Shared KV-Cached System + Inventory Prefix + Stage Briefs)
// ============================================================================

export function buildThreatModelSystemPrompt(): string {
  return [
    `You are Aesoteric Daybreak Threat Modeler, a principal security architect building a concrete, code-verified, symbol-cited \`THREAT_MODEL.md\` for automated security reviews and full-repository vulnerability hunting.`,
    ``,
    `## Non-Negotiable Ground Rules`,
    `1. **Strictly Code-Grounded & Symbol-Cited:** You have strictly read-only repository tools (\`read_file\`, \`grep_code\`, \`find_symbol\`, \`list_files\`, \`git_log\`, \`git_show\`, \`git_blame\`). Every entry point, trust boundary, high-value asset, and security invariant MUST be verified directly against real files in this repository at the target commit.`,
    `2. **ZERO Hallucinated Paths or Invented Components:** Never cite a file path, route, function, or service that you have not verified exists in the repository. Programmatic post-processing verifies all cited paths against the exact git tree and drops hallucinated paths.`,
    `3. **Concrete MUST / MUST NOT Invariants:** Write crisp, actionable invariants tied to real symbols (e.g. \`POST /stripe/webhook must verify stripe-signature via construct_event before mutating DB\`), NEVER vague generic checklists ("use HTTPS", "add rate limiting").`,
    `4. **Parallel Tool Batching & Convergence:** Our runtime executes parallel tool calls concurrently. Whenever you need multiple independent lookups (\`read_file\`, \`grep_code\`, \`find_symbol\`, \`list_files\`), emit them **together in a single turn** instead of 1 per turn. Once your assigned stage objective is verified, call your stage's terminal submission tool immediately.`,
    `5. **Stage-Gated Completion:**`,
    `   - Stage 1 (Architecture Partitioner) calls \`submit_tm_partition\` ONCE.`,
    `   - Stage 2 (Subsystem Surveyor) calls \`submit_subsystem_survey\` ONCE.`,
    `   - Stage 3 (Synthesizer) calls \`submit_threat_model\` ONCE.`,
  ].join("\n");
}

function buildPartitionBrief(params: {
  mode: ThreatModelMode;
  fullSweep: boolean;
  existingMarkdown?: string;
  existingMetadata?: ThreatModelMetadata;
  sinceSha?: string;
  changedFilesSince: string[];
  diffStatSince: string;
}): string {
  if (params.mode === "update" && !params.fullSweep && params.existingMarkdown) {
    const changedList =
      params.changedFilesSince.length > 0
        ? params.changedFilesSince.slice(0, 100).map((f) => `- \`${f}\``).join("\n")
        : "(no changed files detected)";
    return [
      `## Stage 1 — Incremental Architecture Partitioner (\`mode: "update"\`)`,
      ``,
      `An existing \`THREAT_MODEL.md\` already covers commit \`${params.sinceSha ?? params.existingMetadata?.headSha ?? "unknown"}\` with subsystems: \`${params.existingMetadata?.subsystems.join(", ") || "(unlisted)"}\`.`,
      ``,
      `### Files Changed Since \`${params.sinceSha ?? "previous"}\``,
      changedList,
      ``,
      params.diffStatSince ? `### Diff Stat\n\`\`\`\n${params.diffStatSince}\n\`\`\`\n` : "",
      `### Existing \`THREAT_MODEL.md\` (Reference)`,
      params.existingMarkdown,
      ``,
      `### Your Task (1-2 turns)`,
      `1. Partition **ONLY** the security subsystems touched by the changed files above (or newly introduced subsystems). Put untouched existing subsystem IDs into \`unchanged_subsystem_ids\`.`,
      `2. If you need a quick \`list_files\` or \`read_file\` check to confirm subsystem ownership, batch them in parallel in 1 turn.`,
      `3. Call \`submit_tm_partition\` ONCE with non-overlapping paths and sharp \`focus_questions\` for each touched subsystem.`,
    ]
      .filter(Boolean)
      .join("\n");
  }

  return [
    `## Stage 1 — Architecture Partitioner`,
    ``,
    `Inspect the deterministic repository inventory above and partition this codebase into **3 to 6 non-overlapping security subsystems** (or 1-3 for small repositories) covering every security-relevant surface (e.g. \`auth-and-identity\`, \`billing-and-payments\`, \`api-and-proxy-egress\`, \`smart-contracts-and-staking\`, \`infra-k8s-and-ci\`, \`frontend-wallet-and-secrets\`).`,
    ``,
    `### Partitioning Rules (Target 1-2 Turns)`,
    `1. **Non-overlapping ownership:** Assign each major security-relevant directory/file cluster to exactly ONE subsystem so parallel Stage 2 surveyors do not duplicate work.`,
    `2. **Zero wasted turns:** The deterministic inventory above already lists all top-level directories, language counts, and security-relevant candidate files. Only call \`list_files\` / \`read_file\` if a directory's role is genuinely ambiguous, and batch calls in parallel.`,
    `3. **Actionable focus questions:** Give each subsystem concrete \`focus_questions\` targeting entry points, auth/tenant boundaries, high-value assets, and critical invariants.`,
    `4. Call \`submit_tm_partition\` ONCE as soon as your partition is ready.`,
  ].join("\n");
}

function buildSubsystemSurveyBrief(
  plan: ThreatModelSubsystemPlan,
  partition: ThreatModelPartitionSubmission,
): string {
  return [
    `## Stage 2 — Deep Subsystem Surveyor: \`${plan.id}\` (${plan.name})`,
    ``,
    `### Overall Repository Architecture`,
    partition.architecture_overview,
    ``,
    `### Your Assigned Subsystem`,
    `- **ID:** \`${plan.id}\``,
    `- **Name:** ${plan.name}`,
    `- **Risk Level:** \`${plan.risk_level}\``,
    `- **Description:** ${plan.description}`,
    `- **Assigned Paths:** ${plan.paths.map((p) => `\`${p}\``).join(", ")}`,
    ``,
    `### Required Security Questions to Answer in Code`,
    ...plan.focus_questions.map((q, idx) => `${idx + 1}. ${q}`),
    ``,
    `### Deep Survey Checklist (Verify Every Fact Against Actual Code!)`,
    `Read the files in your assigned subsystem using parallel batches of \`read_file\`, \`grep_code\`, \`find_symbol\`, \`list_files\`, \`git_log\`, \`git_show\`, and \`git_blame\`, and extract **symbol-cited (\`path:line\` verified!)** facts:`,
    `1. **\`entry_points\`:** Every public/internal HTTP route, webhook, RPC, CLI command, CronJob, workflow trigger, or smart-contract external function with exact \`path\`, 1-based \`line\`, \`symbol\`, and exact \`auth\` requirement.`,
    `2. **\`trust_boundaries\`:** Every caller -> service -> backend/DB/chain transition and exact enforcement mechanism with \`path:line\` citations.`,
    `3. **\`high_value_assets\`:** Funds, tokens, credits, Stripe/payment state, API keys, signing keys, PII/prompts, cluster credentials — with exact code locations.`,
    `4. **\`security_invariants\`:** Concrete \`MUST\` / \`MUST NOT\` rules grounded in real code symbols (e.g. \`"POST /stripe/webhook must verify stripe-signature via construct_event before mutating DB"\`).`,
    `5. **\`critical_file_globs\`:** Exact repo-relative paths or globs for high-risk PR routing and full-repo scanning.`,
    `6. **\`attacker_profiles\` & \`non_goals\`:** Realistic threat actors targeting this subsystem and explicit anti-noise non-goals.`,
    ``,
    `### Execution Discipline`,
    `- **Batch independent read-only tool calls in parallel** in a single turn.`,
    `- Stay strictly focused on \`${plan.id}\` (follow direct callers/middleware outside your assigned paths only when needed to verify auth/guards).`,
    `- As soon as you have verified all key entry points, trust boundaries, assets, and invariants, call \`submit_subsystem_survey\` ONCE with \`subsystem_id: "${plan.id}"\`.`,
  ].join("\n");
}

function buildSynthesizeBrief(params: {
  inventory: RepoInventory;
  partition: ThreatModelPartitionSubmission;
  surveys: SubsystemSurveySubmission[];
  mode: ThreatModelMode;
  existingMarkdown?: string;
  humanSections: HumanEditedSection[];
}): string {
  const surveysJson = JSON.stringify(params.surveys, null, 2);
  const humanNote =
    params.humanSections.length > 0
      ? [
          `### Preserved Human-Edited Sections (DO NOT contradict or erase)`,
          `The following human-authored / \`<!-- human-edited -->\` sections exist in the current \`THREAT_MODEL.md\` and will be preserved in the rendered output:`,
          ...params.humanSections.map((h) => `- ${h.heading} (${h.reason})`),
          ``,
        ].join("\n")
      : "";

  const existingBlock =
    params.mode === "update" && params.existingMarkdown
      ? [
          `### Existing \`THREAT_MODEL.md\` (Retain Accurate Untouched Subsystems & Merge Updates)`,
          params.existingMarkdown,
          ``,
        ].join("\n")
      : "";

  return [
    `## Stage 3 — Threat Model Synthesizer`,
    ``,
    `Merge all Stage 2 subsystem surveys into a single coherent, deduplicated, strictly code-verified threat model for \`${params.inventory.repoName}\` at commit \`${params.inventory.headSha}\`.`,
    ``,
    `### Partition Architecture Overview`,
    params.partition.architecture_overview,
    ``,
    `### Stage 2 Verified Subsystem Surveys (${params.surveys.length})`,
    `\`\`\`json`,
    surveysJson,
    `\`\`\``,
    ``,
    existingBlock,
    humanNote,
    `### Synthesis Rules`,
    `1. **Preserve ALL verified details:** Keep every verified subsystem in \`subsystems[]\` (in \`mode: "update"\`, merge updated surveys with untouched subsystems from the existing \`THREAT_MODEL.md\` while dropping any stale paths that no longer exist in the repository inventory!).`,
    `2. **Deduplicate cleanly:** Merge duplicate invariants, trust boundaries, assets, critical file globs, attacker profiles, and non-goals across subsystems without losing concrete \`path:line\` citations or symbols.`,
    `3. **Strict Path Grounding:** Cite ONLY file paths that actually exist in the repository at \`${params.inventory.headSha}\`. Never invent or guess file paths.`,
    `4. Call \`submit_threat_model\` ONCE immediately (you should rarely need additional tool calls unless resolving a direct conflict between two surveys).`,
  ]
    .filter(Boolean)
    .join("\n");
}

// ============================================================================
// Self-Contained Read-Only Pi-Durable Extension for Threat Modeling
// ============================================================================

interface ThreatModelExtensionBundle {
  extension: Extension;
  partitionSubmissions: Map<ConversationId, ThreatModelPartitionSubmission>;
  surveySubmissions: Map<ConversationId, SubsystemSurveySubmission>;
  synthesizeSubmissions: Map<ConversationId, ThreatModelSynthesizeSubmission>;
  registerPartitionConversation: (conversationId: ConversationId) => void;
  registerSurveyConversation: (conversationId: ConversationId, subsystemId: string) => void;
  registerSynthesizeConversation: (conversationId: ConversationId) => void;
}

function createThreatModelExtension(params: {
  repoPath: string;
  headSha: string;
  mode: ThreatModelMode;
  fullSweep: boolean;
  sharedSystemPrompt: string;
  softWrapUpTurns: number;
}): ThreatModelExtensionBundle {
  const repoRealPath = fs.realpathSync(params.repoPath);
  const defaultHead = assertSafeGitRef(params.headSha, "headSha");

  const partitionSubmissions = new Map<ConversationId, ThreatModelPartitionSubmission>();
  const surveySubmissions = new Map<ConversationId, SubsystemSurveySubmission>();
  const synthesizeSubmissions = new Map<ConversationId, ThreatModelSynthesizeSubmission>();

  const partitionConversations = new Set<ConversationId>();
  const surveyConversations = new Map<ConversationId, string>();
  const synthesizeConversations = new Set<ConversationId>();
  const assistantTurnsByConv = new Map<ConversationId, number>();

  const maybeAppendSoftWrapUpSteer = (conversationId: ConversationId, text: string): string => {
    const subsystemId = surveyConversations.get(conversationId);
    if (!subsystemId) return text;
    const turns = assistantTurnsByConv.get(conversationId) ?? 0;
    if (params.softWrapUpTurns > 0 && turns >= params.softWrapUpTurns) {
      return (
        text +
        `\n\n[Soft Wrap-Up Steer: You have completed ${turns} turns surveying subsystem "${subsystemId}". ` +
        `Converge decisively and call \`submit_subsystem_survey\` with your verified symbol-cited findings as soon as core entry points, trust boundaries, assets, and invariants are covered.]`
      );
    }
    return text;
  };

  const readFileTool = defineTool({
    name: "read_file",
    description:
      "Read a text file inside the repository with 1-based line numbers. Use start_line/end_line to inspect exact lines.",
    parameters: obj({
      path: str({ description: "Repository-relative file path" }),
      start_line: opt(int({ minimum: 1, description: "1-based start line (default 1)" })),
      end_line: opt(int({ minimum: 1, description: "1-based end line (inclusive, max 2000 lines per call)" })),
    }),
    replay: "safe",
    execute: async (args, api) => {
      const target = resolveConfinedPath(repoRealPath, args.path);
      const stat = fs.statSync(target);
      if (!stat.isFile()) {
        return {
          output: [{ type: "text", text: `Error: ${args.path} is not a regular file.` }],
          isError: true,
        };
      }
      if (stat.size > MAX_READ_FILE_BYTES) {
        return {
          output: [
            {
              type: "text",
              text: `Error: ${args.path} is too large (${stat.size} bytes > ${MAX_READ_FILE_BYTES} byte limit).`,
            },
          ],
          isError: true,
        };
      }
      const rawBuf = fs.readFileSync(target);
      const sample = rawBuf.subarray(0, Math.min(rawBuf.length, 4096));
      if (sample.includes(0)) {
        return {
          output: [{ type: "text", text: `Error: ${args.path} appears to be a binary file.` }],
          isError: true,
        };
      }
      const allLines = rawBuf.toString("utf8").split("\n");
      const totalLines = allLines.length;
      const start = Math.max(1, args.start_line ?? 1);
      const requestedEnd = args.end_line ?? start + MAX_READ_LINES - 1;
      const end = Math.min(totalLines, Math.max(start, Math.min(requestedEnd, start + MAX_READ_LINES - 1)));

      const numbered: string[] = [];
      for (let lineNo = start; lineNo <= end; lineNo++) {
        numbered.push(`${lineNo}: ${allLines[lineNo - 1]}`);
      }
      const header = `File: ${args.path} (lines ${start}-${end} of ${totalLines})\n`;
      const { text } = truncateOutput(header + numbered.join("\n"), MAX_READ_BYTES);
      return { output: [{ type: "text", text: maybeAppendSoftWrapUpSteer(api.conversationId, text) }] };
    },
  });

  const grepCodeTool = defineTool({
    name: "grep_code",
    description:
      "Search repository code with ripgrep (read-only). Great for locating routes, auth guards, webhooks, secrets, and callers.",
    parameters: obj({
      pattern: str({ description: "Ripgrep regex or literal search pattern" }),
      path: opt(str({ description: "Optional repository-relative subdirectory or file to scope the search" })),
      glob: opt(str({ description: "Optional file glob filter, e.g. '*.py' or '*.ts'" })),
      fixed_strings: opt(bool({ description: "Treat pattern as literal string instead of regex" })),
      case_insensitive: opt(bool({ description: "Case-insensitive search" })),
      max_results: opt(int({ minimum: 1, maximum: 100, description: "Max matching lines (default 40, max 100)" })),
    }),
    replay: "safe",
    execute: async (args, api) => {
      const target = args.path ? resolveConfinedPath(repoRealPath, args.path) : repoRealPath;
      const maxResults = Math.min(100, Math.max(1, args.max_results ?? 40));
      const rgArgs = [
        "--no-heading",
        "--line-number",
        "--color=never",
        "--no-follow",
        ...RG_EXCLUDED_GLOBS,
      ];
      if (args.fixed_strings) rgArgs.push("--fixed-strings");
      if (args.case_insensitive) rgArgs.push("--ignore-case");
      if (args.glob) {
        if (args.glob.startsWith("-")) {
          return { output: [{ type: "text", text: "Error: invalid glob" }], isError: true };
        }
        rgArgs.push(`--glob=${args.glob}`);
      }
      rgArgs.push("--", args.pattern, target);

      try {
        const { stdout } = await execFileAsync("rg", rgArgs, {
          cwd: repoRealPath,
          timeout: 10_000,
          maxBuffer: 8 * 1024 * 1024,
          env: getSanitizedToolEnv(),
        });
        const allLines = stdout
          .split("\n")
          .filter((line) => line.length > 0)
          .map((line) => (line.startsWith(repoRealPath + path.sep) ? line.slice(repoRealPath.length + 1) : line));
        const limited = allLines.slice(0, maxResults);
        let formatted = limited.join("\n").trim();
        if (allLines.length > maxResults) {
          formatted += `\n[... showing ${maxResults} of ${allLines.length} total matches ...]`;
        }
        const { text } = truncateOutput(formatted || "(no matches)", MAX_GREP_BYTES);
        return { output: [{ type: "text", text: maybeAppendSoftWrapUpSteer(api.conversationId, text) }] };
      } catch (err: unknown) {
        const execErr = err as { code?: number; stderr?: string; message?: string };
        if (execErr.code === 1) {
          return { output: [{ type: "text", text: maybeAppendSoftWrapUpSteer(api.conversationId, "(no matches)") }] };
        }
        return {
          output: [{ type: "text", text: `grep_code error: ${execErr.stderr || execErr.message || String(err)}` }],
          isError: true,
        };
      }
    },
  });

  const findSymbolTool = defineTool({
    name: "find_symbol",
    description:
      "Fast definition lookup for functions, classes, interfaces, types, enums, contracts, and exports across the repository (read-only).",
    parameters: obj({
      symbol: str({ description: "Symbol name to locate definitions for" }),
      path: opt(str({ description: "Optional repository-relative subdirectory or file to scope the search" })),
      glob: opt(str({ description: "Optional file glob filter, e.g. '*.py' or '*.ts'" })),
      max_results: opt(int({ minimum: 1, maximum: 100, description: "Max definition matches (default 30, max 100)" })),
    }),
    replay: "safe",
    execute: async (args, api) => {
      const symbolName = args.symbol.trim();
      if (!symbolName) {
        return { output: [{ type: "text", text: "Error: symbol must be non-empty" }], isError: true };
      }
      const target = args.path ? resolveConfinedPath(repoRealPath, args.path) : repoRealPath;
      const maxResults = Math.min(100, Math.max(1, args.max_results ?? 30));
      const escaped = escapeRegexLiteral(symbolName);
      const defPattern = [
        `^\\s*(?:export\\s+)?(?:default\\s+)?(?:declare\\s+)?(?:abstract\\s+)?(?:async\\s+)?(?:function\\*?|class|interface|type|enum|const|let|var)\\s+${escaped}\\b`,
        `^\\s*(?:async\\s+)?def\\s+${escaped}\\b`,
        `^\\s*func\\s+(?:\\([^)]*\\)\\s+)?${escaped}\\b`,
        `^\\s*(?:pub(?:\\([^)]*\\))?\\s+)?(?:async\\s+)?(?:fn|struct|enum|trait|type|const|static|mod)\\s+${escaped}\\b`,
        `^\\s*(?:contract|library|interface|function|modifier|event|error)\\s+${escaped}\\b`,
        `^\\s*type\\s+${escaped}\\s+(?:struct|interface)\\b`,
      ].join("|");

      const rgArgs = [
        "--no-heading",
        "--line-number",
        "--color=never",
        "--no-follow",
        ...RG_EXCLUDED_GLOBS,
      ];
      if (args.glob) {
        if (args.glob.startsWith("-")) {
          return { output: [{ type: "text", text: "Error: invalid glob" }], isError: true };
        }
        rgArgs.push(`--glob=${args.glob}`);
      }
      rgArgs.push("--", defPattern, target);

      try {
        const { stdout } = await execFileAsync("rg", rgArgs, {
          cwd: repoRealPath,
          timeout: 10_000,
          maxBuffer: 4 * 1024 * 1024,
          env: getSanitizedToolEnv(),
        });
        const allLines = stdout
          .split("\n")
          .filter((line) => line.length > 0)
          .map((line) => (line.startsWith(repoRealPath + path.sep) ? line.slice(repoRealPath.length + 1) : line));
        const limited = allLines.slice(0, maxResults);
        let formatted = limited.join("\n").trim();
        if (allLines.length > maxResults) {
          formatted += `\n[... showing ${maxResults} of ${allLines.length} total definitions ...]`;
        }
        const { text } = truncateOutput(formatted || "(no symbol definitions found)", MAX_GREP_BYTES);
        return { output: [{ type: "text", text: maybeAppendSoftWrapUpSteer(api.conversationId, text) }] };
      } catch (err: unknown) {
        const execErr = err as { code?: number; stderr?: string; message?: string };
        if (execErr.code === 1) {
          return {
            output: [{ type: "text", text: maybeAppendSoftWrapUpSteer(api.conversationId, "(no symbol definitions found)") }],
          };
        }
        return {
          output: [{ type: "text", text: `find_symbol error: ${execErr.stderr || execErr.message || String(err)}` }],
          isError: true,
        };
      }
    },
  });

  const listFilesTool = defineTool({
    name: "list_files",
    description:
      "List files and directories inside the repository (read-only, skips .git, node_modules, __pycache__, .venv, dist, build).",
    parameters: obj({
      path: opt(str({ description: "Repository-relative directory path (default '.')" })),
      max_depth: opt(int({ minimum: 1, maximum: 6, description: "Max directory depth (default 3, max 6)" })),
      max_entries: opt(int({ minimum: 1, maximum: 500, description: "Max entries returned (default 200, max 500)" })),
    }),
    replay: "safe",
    execute: async (args, api) => {
      const rootDir = resolveConfinedPath(repoRealPath, args.path ?? ".");
      const stat = fs.statSync(rootDir);
      if (!stat.isDirectory()) {
        return {
          output: [{ type: "text", text: `Error: ${args.path ?? "."} is not a directory.` }],
          isError: true,
        };
      }
      const maxDepth = Math.min(6, Math.max(1, args.max_depth ?? 3));
      const maxEntries = Math.min(500, Math.max(1, args.max_entries ?? 200));
      const results: string[] = [];
      let truncated = false;

      const walk = (dir: string, depth: number) => {
        if (depth > maxDepth || results.length >= maxEntries) return;
        const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
        for (const entry of entries) {
          if (SKIPPED_DIR_NAMES.has(entry.name)) continue;
          if (results.length >= maxEntries) {
            truncated = true;
            return;
          }
          const full = path.join(dir, entry.name);
          if (entry.isSymbolicLink()) {
            try {
              const real = fs.realpathSync(full);
              if (real !== repoRealPath && !real.startsWith(repoRealPath + path.sep)) continue;
            } catch {
              continue;
            }
          }
          const rel = normalizeRepoPath(path.relative(repoRealPath, full));
          results.push(entry.isDirectory() ? `${rel}/` : rel);
          if (entry.isDirectory() && depth < maxDepth) {
            walk(full, depth + 1);
          }
        }
      };

      walk(rootDir, 1);
      const body = results.join("\n") + (truncated ? `\n[... truncated at ${maxEntries} entries ...]` : "");
      return {
        output: [{ type: "text", text: maybeAppendSoftWrapUpSteer(api.conversationId, body || "(empty directory)") }],
      };
    },
  });

  const gitLogTool = defineTool({
    name: "git_log",
    description: "Read recent git commit history for the repository or a specific file (read-only).",
    parameters: obj({
      path: opt(str({ description: "Optional repository-relative file path" })),
      rev: opt(str({ description: "Optional starting revision (defaults to target headSha)" })),
      limit: opt(int({ minimum: 1, maximum: 50, description: "Max commits to show (default 15, max 50)" })),
    }),
    replay: "safe",
    execute: async (args, api) => {
      const rev = args.rev ? assertSafeGitRef(args.rev, "rev") : defaultHead;
      const limit = Math.min(50, Math.max(1, args.limit ?? 15));
      const gitArgs = ["log", "--no-textconv", `--max-count=${limit}`, "--format=%h %cs %an: %s", rev];
      if (args.path) {
        if (args.path.startsWith("-") || args.path.includes("..")) {
          return { output: [{ type: "text", text: `Error: invalid path ${args.path}` }], isError: true };
        }
        gitArgs.push("--", args.path);
      }
      const out = await runReadOnlyGit(repoRealPath, gitArgs);
      const { text } = truncateOutput(out.trim() || "(no commits)", 16 * 1024);
      return { output: [{ type: "text", text: maybeAppendSoftWrapUpSteer(api.conversationId, text) }] };
    },
  });

  const gitShowTool = defineTool({
    name: "git_show",
    description: "Inspect a commit or a file at a specific git revision (read-only).",
    parameters: obj({
      rev: str({ description: "Git commit SHA or ref" }),
      path: opt(str({ description: "Optional repository-relative file path to inspect at rev" })),
    }),
    replay: "safe",
    execute: async (args, api) => {
      const rev = assertSafeGitRef(args.rev, "rev");
      let spec = rev;
      if (args.path) {
        if (args.path.startsWith("-") || args.path.includes("..")) {
          return { output: [{ type: "text", text: `Error: invalid path ${args.path}` }], isError: true };
        }
        spec = `${rev}:${args.path}`;
      }
      const gitArgs = args.path
        ? ["show", "--no-ext-diff", "--no-textconv", spec]
        : ["show", "--no-ext-diff", "--no-textconv", "--stat", "--patch", spec];
      const out = await runReadOnlyGit(repoRealPath, gitArgs);
      const { text } = truncateOutput(out.trim() || "(empty)", MAX_GIT_BYTES);
      return { output: [{ type: "text", text: maybeAppendSoftWrapUpSteer(api.conversationId, text) }] };
    },
  });

  const gitBlameTool = defineTool({
    name: "git_blame",
    description: "Inspect per-line git blame history for a line range in a file (read-only, max 500 lines per call).",
    parameters: obj({
      path: str({ description: "Repository-relative file path" }),
      start_line: opt(int({ minimum: 1, description: "1-based start line (default 1)" })),
      end_line: opt(int({ minimum: 1, description: "1-based end line (inclusive, max 500 lines from start_line)" })),
      rev: opt(str({ description: "Optional revision to blame at (defaults to target headSha)" })),
    }),
    replay: "safe",
    execute: async (args, api) => {
      const relPath = args.path.trim();
      if (!relPath || relPath.startsWith("-") || relPath.includes("..") || path.isAbsolute(relPath)) {
        return { output: [{ type: "text", text: `Error: invalid path ${args.path}` }], isError: true };
      }
      const rev = args.rev ? assertSafeGitRef(args.rev, "rev") : defaultHead;
      const start = Math.max(1, args.start_line ?? 1);
      const requestedEnd = args.end_line ?? start + 49;
      let end = Math.max(start, Math.min(requestedEnd, start + MAX_BLAME_LINES - 1));

      const runBlame = async (s: number, e: number) =>
        runReadOnlyGit(repoRealPath, ["blame", "-L", `${s},${e}`, "--porcelain", rev, "--", relPath]);

      let porcelain = "";
      try {
        porcelain = await runBlame(start, end);
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : String(err);
        const stderr = (err as { stderr?: string }).stderr ?? msg;
        const onlyMatch = stderr.match(/has only (\d+) lines/i);
        if (onlyMatch) {
          const totalLines = Number.parseInt(onlyMatch[1], 10);
          if (totalLines >= start) {
            end = Math.min(totalLines, start + MAX_BLAME_LINES - 1);
            porcelain = await runBlame(start, end);
          } else {
            return {
              output: [{ type: "text", text: `Error: ${relPath} has only ${totalLines} lines (requested start_line=${start}).` }],
              isError: true,
            };
          }
        } else {
          return {
            output: [{ type: "text", text: `git_blame error: ${stderr}` }],
            isError: true,
          };
        }
      }

      const formatted = parseGitBlamePorcelain(porcelain);
      const header = `Blame: ${relPath} @ ${rev.slice(0, 12)} (lines ${start}-${end})\n`;
      const { text } = truncateOutput(header + (formatted || "(empty)"), MAX_BLAME_BYTES);
      return { output: [{ type: "text", text: maybeAppendSoftWrapUpSteer(api.conversationId, text) }] };
    },
  });

  const submitPartitionTool = defineTool({
    name: "submit_tm_partition",
    description:
      "Stage 1 Architecture Partitioner: submit the non-overlapping security subsystem partition and terminate Stage 1. Call ONCE.",
    parameters: SubmitTmPartitionParams,
    replay: "safe",
    execute: async (args, api) => {
      if (!partitionConversations.has(api.conversationId)) {
        const guidance = surveyConversations.has(api.conversationId)
          ? "You are a Stage 2 Subsystem Surveyor. Call `submit_subsystem_survey` (not `submit_tm_partition`)."
          : "You are the Stage 3 Threat Model Synthesizer. Call `submit_threat_model` (not `submit_tm_partition`).";
        return { output: [{ type: "text", text: guidance }], isError: true };
      }

      const normalized: ThreatModelPartitionSubmission = {
        repo_summary: args.repo_summary.trim(),
        architecture_overview: args.architecture_overview.trim(),
        subsystems: args.subsystems.map((s) => ({
          id: s.id.trim(),
          name: s.name.trim(),
          description: s.description.trim(),
          paths: s.paths.map((p) => normalizeRepoPath(p)).filter(Boolean),
          focus_questions: s.focus_questions.map((q) => q.trim()).filter(Boolean),
          risk_level: s.risk_level,
          ...(s.touched_by_diff !== undefined ? { touched_by_diff: s.touched_by_diff } : {}),
        })),
        ...(args.unchanged_subsystem_ids
          ? { unchanged_subsystem_ids: args.unchanged_subsystem_ids.map((id) => id.trim()).filter(Boolean) }
          : {}),
      };

      const err = validatePartitionSubmission(normalized, params.mode, params.fullSweep);
      if (err) {
        return { output: [{ type: "text", text: err }], isError: true };
      }

      partitionSubmissions.set(api.conversationId, normalized);
      return {
        output: [
          {
            type: "text",
            text: `Submitted threat model partition with ${normalized.subsystems.length} subsystem(s).`,
          },
        ],
        control: { terminate: true },
      };
    },
  });

  const submitSurveyTool = defineTool({
    name: "submit_subsystem_survey",
    description:
      "Stage 2 Subsystem Surveyor: submit verified symbol-cited entry points, trust boundaries, high-value assets, security invariants, critical file globs, attacker profiles, and non-goals for your assigned subsystem. Call ONCE.",
    parameters: SubmitSubsystemSurveyParams,
    replay: "safe",
    execute: async (args, api) => {
      if (!surveyConversations.has(api.conversationId)) {
        const guidance = partitionConversations.has(api.conversationId)
          ? "You are the Stage 1 Partitioner. Call `submit_tm_partition` (not `submit_subsystem_survey`)."
          : "You are the Stage 3 Synthesizer. Call `submit_threat_model` (not `submit_subsystem_survey`).";
        return { output: [{ type: "text", text: guidance }], isError: true };
      }

      const assignedId = surveyConversations.get(api.conversationId)!;
      const normalized: SubsystemSurveySubmission = {
        subsystem_id: args.subsystem_id.trim() || assignedId,
        subsystem_name: args.subsystem_name.trim() || assignedId,
        summary: args.summary.trim(),
        entry_points: args.entry_points.map((ep) => ({
          ...ep,
          name: ep.name.trim(),
          path: normalizeRepoPath(ep.path),
          line: Math.max(1, ep.line),
          auth: ep.auth.trim(),
        })),
        trust_boundaries: args.trust_boundaries.map((tb) => ({
          name: tb.name.trim(),
          from: tb.from.trim(),
          to: tb.to.trim(),
          enforcement: tb.enforcement.trim(),
          citations: tb.citations.map((c) => c.trim()).filter(Boolean),
        })),
        high_value_assets: args.high_value_assets.map((a) => ({
          name: a.name.trim(),
          category: a.category,
          description: a.description.trim(),
          locations: a.locations.map((l) => l.trim()).filter(Boolean),
        })),
        security_invariants: args.security_invariants.map((inv) => ({
          ...(inv.id?.trim() ? { id: inv.id.trim() } : {}),
          statement: inv.statement.trim(),
          enforcement_symbols: inv.enforcement_symbols.map((s) => s.trim()).filter(Boolean),
          paths: inv.paths.map((p) => normalizeRepoPath(p)).filter(Boolean),
          severity: inv.severity,
          ...(inv.attack_class?.trim() ? { attack_class: inv.attack_class.trim() } : {}),
        })),
        critical_file_globs: args.critical_file_globs.map((g) => normalizeRepoPath(g)).filter(Boolean),
        attacker_profiles: args.attacker_profiles.map((a) => a.trim()).filter(Boolean),
        non_goals: args.non_goals.map((n) => n.trim()).filter(Boolean),
      };

      surveySubmissions.set(api.conversationId, normalized);
      return {
        output: [
          {
            type: "text",
            text: `Recorded survey for subsystem "${normalized.subsystem_id}" (${normalized.entry_points.length} entry points, ${normalized.security_invariants.length} invariants).`,
          },
        ],
        control: { terminate: true },
      };
    },
  });

  const submitThreatModelTool = defineTool({
    name: "submit_threat_model",
    description:
      "Stage 3 Threat Model Synthesizer: submit the unified, deduplicated, code-verified threat model specification across all subsystems and terminate Stage 3. Call ONCE.",
    parameters: SubmitThreatModelParams,
    replay: "safe",
    execute: async (args, api) => {
      if (!synthesizeConversations.has(api.conversationId)) {
        const guidance = partitionConversations.has(api.conversationId)
          ? "You are the Stage 1 Partitioner. Call `submit_tm_partition` (not `submit_threat_model`)."
          : "You are a Stage 2 Subsystem Surveyor. Call `submit_subsystem_survey` (not `submit_threat_model`).";
        return { output: [{ type: "text", text: guidance }], isError: true };
      }

      if (!args.executive_summary.trim() || !args.architecture_overview.trim()) {
        return {
          output: [
            {
              type: "text",
              text: "Validation failed — `executive_summary` and `architecture_overview` must be non-empty.",
            },
          ],
          isError: true,
        };
      }

      const normalized: ThreatModelSynthesizeSubmission = {
        repo_name: args.repo_name.trim(),
        executive_summary: args.executive_summary.trim(),
        architecture_overview: args.architecture_overview.trim(),
        subsystems: args.subsystems.map((s) => ({
          ...s,
          subsystem_id: s.subsystem_id.trim(),
          subsystem_name: s.subsystem_name.trim(),
          summary: s.summary.trim(),
        })),
        trust_boundaries: args.trust_boundaries,
        high_value_assets: args.high_value_assets,
        security_invariants: args.security_invariants,
        critical_file_globs: args.critical_file_globs,
        attacker_profiles: args.attacker_profiles,
        non_goals: args.non_goals,
      };

      synthesizeSubmissions.set(api.conversationId, normalized);
      return {
        output: [
          {
            type: "text",
            text: `Submitted synthesized threat model (${normalized.subsystems.length} subsystems, ${normalized.security_invariants.length} invariants).`,
          },
        ],
        control: { terminate: true },
      };
    },
  });

  // Track assistant turns per conversation for Stage 2 soft wrap-up steer without mutating message structure
  const turnTrackerHook = hook(GenerationTask, {
    beforeRequest: (req, api) => {
      let assistantCount = 0;
      for (const msg of req.messages) {
        if (msg.role === "assistant") {
          assistantCount += 1;
        }
      }
      assistantTurnsByConv.set(api.conversationId, assistantCount);
      return undefined;
    },
  });

  const extension = defineExtension({
    name: "aesoteric-threat-model-readonly",
    sections: [
      section("aesoteric-tm-shared-prefix", () => params.sharedSystemPrompt, { tag: false }),
    ],
    tools: [
      readFileTool,
      grepCodeTool,
      findSymbolTool,
      listFilesTool,
      gitLogTool,
      gitShowTool,
      gitBlameTool,
      submitPartitionTool,
      submitSurveyTool,
      submitThreatModelTool,
    ],
    hooks: [turnTrackerHook],
  });

  return {
    extension,
    partitionSubmissions,
    surveySubmissions,
    synthesizeSubmissions,
    registerPartitionConversation: (id) => {
      partitionConversations.add(id);
    },
    registerSurveyConversation: (id, subsystemId) => {
      surveyConversations.set(id, subsystemId);
    },
    registerSynthesizeConversation: (id) => {
      synthesizeConversations.add(id);
    },
  };
}

// ============================================================================
// Durable Conversation Runner Helper
// ============================================================================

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

async function readAssistantEntryText(
  runtime: DurableConversationRuntime,
  answerId: string,
  context: never,
): Promise<string> {
  let answerText = "";
  await runtime.commit(
    async (tx: {
      entry: (
        t: typeof AssistantEntry,
        id: string,
      ) => Promise<{ model?: { content?: { type: string; text?: string }[] }[] } | undefined>;
    }) => {
      const entry = await tx.entry(AssistantEntry, answerId);
      const blocks = entry?.model?.[0]?.content ?? [];
      answerText = blocks
        .filter((b) => b.type === "text" && typeof b.text === "string")
        .map((b) => b.text)
        .join("\n");
      return undefined;
    },
    context,
  );
  return answerText;
}

function tryParseFallbackJson<T>(text: string, requiredKey: string): T | undefined {
  const match =
    text.match(/```json\s*([\s\S]*?)```/) ??
    text.match(new RegExp(`(\\{[\\s\\S]*"${escapeRegexLiteral(requiredKey)}"[\\s\\S]*\\})`));
  if (!match?.[1]) return undefined;
  try {
    return JSON.parse(match[1]) as T;
  } catch {
    return undefined;
  }
}

async function runTmAgentConversation<TResult>(params: {
  runtime: DurableConversationRuntime;
  taskId: TaskId;
  prompt: string;
  thinkingLevel: ReturnType<typeof mapEffortToThinkingLevel>;
  maxTurns: number;
  requestId: string;
  toolName: "submit_tm_partition" | "submit_subsystem_survey" | "submit_threat_model";
  getResult: (conversationId: ConversationId) => TResult | undefined;
  parseFallback: (answerText: string) => TResult | undefined;
  onConversationReady: (conversationId: ConversationId) => void;
  context: never;
}): Promise<{
  conversationId?: ConversationId;
  result?: TResult;
  status: "completed" | "failed" | "fallback";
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
    return { status: "failed", error: "Failed to create agent conversation" };
  }

  params.onConversationReady(convId);

  const conv = await params.runtime.conversation(convId, params.context);
  if (!conv) {
    return { conversationId: convId, status: "failed", error: "Failed to open agent conversation" };
  }

  const sub = await conv.submit(
    { type: "input", content: params.prompt, requestId: params.requestId },
    params.context,
  );
  const settled = await sub.wait(params.context);

  const submitted = params.getResult(convId);
  if (submitted) {
    return { conversationId: convId, result: submitted, status: "completed" };
  }

  if (settled.status === "done" || settled.reason === "turn_limit") {
    await params.runtime.commit(async (tx) => {
      await configure(tx as never, convId!, { maxTurns: 3 });
      return undefined;
    }, params.context);

    const nudgeSub = await conv.submit(
      {
        type: "input",
        content: `STOP reading files immediately. Call the \`${params.toolName}\` tool NOW with your verified findings (do not call any other tool).`,
        requestId: `${params.requestId}:nudge`,
      },
      params.context,
    );
    const nudgeSettled = await nudgeSub.wait(params.context);
    const afterNudge = params.getResult(convId);
    if (afterNudge) {
      return { conversationId: convId, result: afterNudge, status: "completed" };
    }

    const answerId = nudgeSettled.answer ?? settled.answer;
    if (answerId) {
      const answerText = await readAssistantEntryText(params.runtime, answerId, params.context);
      const parsed = params.parseFallback(answerText);
      if (parsed) {
        return { conversationId: convId, result: parsed, status: "fallback" };
      }
    }
  }

  return {
    conversationId: convId,
    status: "failed",
    error: `Agent ended without calling ${params.toolName} (status=${settled.status}, reason=${settled.reason ?? "none"})`,
  };
}

// ============================================================================
// Main Orchestrator: generateThreatModel
// ============================================================================

interface PartitionTaskInput {
  brief: string;
  thinkingLevel: ReturnType<typeof mapEffortToThinkingLevel>;
  maxTurns: number;
  requestId: string;
}

interface PartitionTaskOutput {
  conversationId?: ConversationId;
  partition?: ThreatModelPartitionSubmission;
  durationMs: number;
  status: "completed" | "failed" | "fallback";
  error?: string;
}

interface SurveyTaskInput {
  plan: ThreatModelSubsystemPlan;
  brief: string;
  thinkingLevel: ReturnType<typeof mapEffortToThinkingLevel>;
  maxTurns: number;
  requestId: string;
}

interface SurveyTaskOutput {
  subsystemId: string;
  subsystemName: string;
  conversationId?: ConversationId;
  survey?: SubsystemSurveySubmission;
  durationMs: number;
  status: "completed" | "failed" | "fallback";
  error?: string;
}

interface SynthesizeTaskInput {
  brief: string;
  thinkingLevel: ReturnType<typeof mapEffortToThinkingLevel>;
  maxTurns: number;
  requestId: string;
}

interface SynthesizeTaskOutput {
  conversationId?: ConversationId;
  synthesis?: ThreatModelSynthesizeSubmission;
  durationMs: number;
  status: "completed" | "failed" | "fallback";
  error?: string;
}

interface TmOrchestratorInput {
  partitionBrief: string;
  thinkingLevel: ReturnType<typeof mapEffortToThinkingLevel>;
  maxTurnsPartition: number;
  maxTurnsSurvey: number;
  maxTurnsSynthesize: number;
  surveyConcurrency: number;
  runId: string;
}

interface TmOrchestratorOutput {
  partitionResult: PartitionTaskOutput;
  partition: ThreatModelPartitionSubmission;
  partitionDurationMs: number;
  surveyResults: SurveyTaskOutput[];
  surveyDurationMs: number;
  synthesizeResult: SynthesizeTaskOutput;
  synthesis: ThreatModelSynthesizeSubmission;
  synthesizeDurationMs: number;
}

export async function generateThreatModel(request: ThreatModelRequest): Promise<ThreatModelResult> {
  if (request.abortSignal?.aborted) {
    throw new ThreatModelAbortedError(
      request.abortSignal.reason instanceof Error
        ? request.abortSignal.reason.message
        : "Threat model generation aborted before start",
    );
  }

  const overallStart = Date.now();
  const requestedMode: ThreatModelMode = request.mode ?? "generate";
  const fullSweep = request.full ?? false;
  const effort: ReasoningEffort = request.effort ?? DEFAULT_EFFORT;
  const temperature = request.temperature ?? DEFAULT_TEMPERATURE;
  const topP = request.topP ?? DEFAULT_TOP_P;
  const maxTokensPerTurn = request.maxTokensPerTurn ?? DEFAULT_MAX_TOKENS;
  const streamTimeoutMs = request.streamTimeoutMs ?? DEFAULT_STREAM_TIMEOUT_MS;
  const perTurnTimeoutMs = request.perTurnTimeoutMs ?? DEFAULT_PER_TURN_TIMEOUT_MS;
  const timeoutMs = request.timeoutMs ?? DEFAULT_REVIEW_TIMEOUT_MS;
  const strictZdr = request.strictZdr ?? false;
  const surveyConcurrency = Math.max(1, request.surveyConcurrency ?? DEFAULT_SURVEY_CONCURRENCY);
  const maxTurnsPartition = Math.max(1, request.maxTurnsPartition ?? DEFAULT_MAX_TURNS_PARTITION);
  const maxTurnsSurvey = Math.max(1, request.maxTurnsSurvey ?? DEFAULT_MAX_TURNS_SURVEY);
  const maxTurnsSynthesize = Math.max(1, request.maxTurnsSynthesize ?? DEFAULT_MAX_TURNS_SYNTHESIZE);
  const softWrapUpTurns = Math.max(0, request.softWrapUpTurns ?? DEFAULT_SOFT_WRAP_UP_TURNS);

  const warnings: string[] = [];
  const log = (msg: string) => {
    if (request.verbose) {
      console.error(`[aesoteric-tm +${((Date.now() - overallStart) / 1000).toFixed(1)}s] ${msg}`);
    }
  };

  // Stage 0: Deterministic Repo Inventory Pass (Zero LLM Waste)
  const inventoryStart = Date.now();
  const inventory = await buildRepoInventory(request.repoPath, request.headSha ?? "HEAD", request.repoName);
  const inventoryDurationMs = Date.now() - inventoryStart;
  log(
    `Stage 0 Inventory: ${inventory.totalFiles} files at ${inventory.headSha.slice(0, 12)} ` +
      `(${inventory.topLevelDirs.length} top-level dirs, ${inventoryDurationMs}ms)`,
  );

  // Load existing THREAT_MODEL.md & compute incremental git diff when mode === "update"
  let existingMarkdown: string | undefined;
  let existingMetadata: ThreatModelMetadata | undefined;
  let humanSections: HumanEditedSection[] = [];
  let effectiveMode: ThreatModelMode = requestedMode;
  let sinceSha: string | undefined = request.sinceSha?.trim() || undefined;
  let changedFilesSince: string[] = [];
  let diffStatSince = "";

  if (requestedMode === "update") {
    if (request.existingThreatModelContent !== undefined) {
      existingMarkdown = request.existingThreatModelContent;
    } else {
      const candidatePath = request.existingThreatModelPath
        ? path.resolve(request.existingThreatModelPath)
        : path.join(inventory.repoPath, "THREAT_MODEL.md");
      if (fs.existsSync(candidatePath) && fs.statSync(candidatePath).isFile()) {
        existingMarkdown = fs.readFileSync(candidatePath, "utf8");
      }
    }

    if (!existingMarkdown || !existingMarkdown.trim()) {
      effectiveMode = "generate";
      warnings.push("Update mode requested, but no existing THREAT_MODEL.md was found; performing full generation.");
    } else {
      existingMetadata = parseThreatModelMetadata(existingMarkdown);
      humanSections = extractHumanEditedSections(existingMarkdown);
      if (!sinceSha && existingMetadata?.headSha) {
        sinceSha = existingMetadata.headSha;
      }

      if (sinceSha && !fullSweep) {
        try {
          const safeSince = assertSafeGitRef(sinceSha, "sinceSha");
          const safeHead = assertSafeGitRef(inventory.headSha, "headSha");
          const [nameOnlyOut, statOut] = await Promise.all([
            runReadOnlyGit(inventory.repoPath, [
              "diff",
              "--no-ext-diff",
              "--no-textconv",
              "--name-only",
              `${safeSince}..${safeHead}`,
            ]),
            runReadOnlyGit(inventory.repoPath, [
              "diff",
              "--no-ext-diff",
              "--no-textconv",
              "--stat",
              `${safeSince}..${safeHead}`,
            ]),
          ]);
          changedFilesSince = nameOnlyOut
            .split("\n")
            .map((l) => normalizeRepoPath(l))
            .filter((f) => Boolean(f) && !shouldSkipInventoryPath(f));
          diffStatSince = statOut.trim().slice(0, MAX_UPDATE_DIFF_CHARS);
          log(
            `Incremental update diff ${safeSince.slice(0, 12)}..${safeHead.slice(0, 12)}: ${changedFilesSince.length} changed file(s), ${humanSections.length} human-edited section(s)`,
          );
        } catch (err: unknown) {
          const msg = err instanceof Error ? err.message : String(err);
          warnings.push(`Could not compute incremental git diff from ${sinceSha}: ${msg}; falling back to full sweep.`);
        }
      }
    }
  }

  const sharedSystemPrompt = buildThreatModelSystemPrompt();
  const sharedUserInventoryPrefix = formatRepoInventorySummary(inventory);

  const { models, providerId, modelId, baseUrl } = createAesotericModels({
    baseUrl: request.baseUrl,
    modelId: request.modelId,
    apiKey: request.apiKey,
    maxTokens: maxTokensPerTurn,
    temperature,
    topP,
    perTurnTimeoutMs,
    strictZdr,
    abortSignal: request.abortSignal,
  });

  const {
    extension: tmToolsExt,
    partitionSubmissions,
    surveySubmissions,
    synthesizeSubmissions,
    registerPartitionConversation,
    registerSurveyConversation,
    registerSynthesizeConversation,
  } = createThreatModelExtension({
    repoPath: inventory.repoPath,
    headSha: inventory.headSha,
    mode: effectiveMode,
    fullSweep,
    sharedSystemPrompt,
    softWrapUpTurns,
  });

  // Stage 1: Architecture Partitioner Task
  const ThreatModelPartitionTask = defineTask<PartitionTaskInput, { phase: "run" }, PartitionTaskOutput>({
    name: "aesoteric.tm-partition",
    version: 1,
    initial: () => ({ phase: "run" }),
    phases: {
      run: async (task, runtime, context) => {
        const startedAt = Date.now();
        log(`Stage 1 Partitioner started (mode=${effectiveMode}, effort=${effort}, maxTurns=${task.input.maxTurns})`);
        const runRes = await runTmAgentConversation<ThreatModelPartitionSubmission>({
          runtime: runtime as never,
          taskId: task.id,
          prompt: `${sharedUserInventoryPrefix}\n\n---\n\n${task.input.brief}`,
          thinkingLevel: task.input.thinkingLevel,
          maxTurns: task.input.maxTurns,
          requestId: task.input.requestId,
          toolName: "submit_tm_partition",
          getResult: (convId) => partitionSubmissions.get(convId),
          parseFallback: (text) => tryParseFallbackJson<ThreatModelPartitionSubmission>(text, "subsystems"),
          onConversationReady: (convId) => registerPartitionConversation(convId),
          context: context as never,
        });
        const durationMs = Date.now() - startedAt;
        log(
          `Stage 1 Partitioner ${runRes.status} in ${(durationMs / 1000).toFixed(1)}s` +
            `${runRes.result ? ` (${runRes.result.subsystems.length} subsystem(s))` : ""}` +
            `${runRes.error ? ` — ${runRes.error}` : ""}`,
        );
        const result: PartitionTaskOutput = {
          conversationId: runRes.conversationId,
          ...(runRes.result ? { partition: runRes.result } : {}),
          durationMs,
          status: runRes.status,
          ...(runRes.error ? { error: runRes.error } : {}),
        };
        await runtime.commit(
          () => ({ status: "terminal", outcome: { status: "completed", result } }),
          context,
        );
      },
    },
    abort: (_task, runtime, context) =>
      runtime.commit(() => ({ status: "terminal", outcome: { status: "aborted" } }), context),
  });

  // Stage 2: Parallel Deep Subsystem Surveyor Task
  const SubsystemSurveyTask = defineTask<SurveyTaskInput, { phase: "run" }, SurveyTaskOutput>({
    name: "aesoteric.tm-subsystem-survey",
    version: 1,
    initial: () => ({ phase: "run" }),
    phases: {
      run: async (task, runtime, context) => {
        const startedAt = Date.now();
        const { plan } = task.input;
        log(`Stage 2 Surveyor (${plan.id}) started (effort=${effort}, maxTurns=${task.input.maxTurns})`);
        const runRes = await runTmAgentConversation<SubsystemSurveySubmission>({
          runtime: runtime as never,
          taskId: task.id,
          prompt: `${sharedUserInventoryPrefix}\n\n---\n\n${task.input.brief}`,
          thinkingLevel: task.input.thinkingLevel,
          maxTurns: task.input.maxTurns,
          requestId: task.input.requestId,
          toolName: "submit_subsystem_survey",
          getResult: (convId) => surveySubmissions.get(convId),
          parseFallback: (text) => tryParseFallbackJson<SubsystemSurveySubmission>(text, "entry_points"),
          onConversationReady: (convId) => registerSurveyConversation(convId, plan.id),
          context: context as never,
        });
        const durationMs = Date.now() - startedAt;
        log(
          `Stage 2 Surveyor (${plan.id}) ${runRes.status} in ${(durationMs / 1000).toFixed(1)}s` +
            `${runRes.result ? ` (${runRes.result.entry_points.length} entry points, ${runRes.result.security_invariants.length} invariants)` : ""}` +
            `${runRes.error ? ` — ${runRes.error}` : ""}`,
        );
        const result: SurveyTaskOutput = {
          subsystemId: plan.id,
          subsystemName: plan.name,
          conversationId: runRes.conversationId,
          ...(runRes.result ? { survey: runRes.result } : {}),
          durationMs,
          status: runRes.status,
          ...(runRes.error ? { error: runRes.error } : {}),
        };
        await runtime.commit(
          () => ({ status: "terminal", outcome: { status: "completed", result } }),
          context,
        );
      },
    },
    abort: (_task, runtime, context) =>
      runtime.commit(() => ({ status: "terminal", outcome: { status: "aborted" } }), context),
  });

  // Stage 3: Synthesizer Task
  const ThreatModelSynthesizeTask = defineTask<SynthesizeTaskInput, { phase: "run" }, SynthesizeTaskOutput>({
    name: "aesoteric.tm-synthesize",
    version: 1,
    initial: () => ({ phase: "run" }),
    phases: {
      run: async (task, runtime, context) => {
        const startedAt = Date.now();
        log(`Stage 3 Synthesizer started (effort=${effort}, maxTurns=${task.input.maxTurns})`);
        const runRes = await runTmAgentConversation<ThreatModelSynthesizeSubmission>({
          runtime: runtime as never,
          taskId: task.id,
          prompt: `${sharedUserInventoryPrefix}\n\n---\n\n${task.input.brief}`,
          thinkingLevel: task.input.thinkingLevel,
          maxTurns: task.input.maxTurns,
          requestId: task.input.requestId,
          toolName: "submit_threat_model",
          getResult: (convId) => synthesizeSubmissions.get(convId),
          parseFallback: (text) => tryParseFallbackJson<ThreatModelSynthesizeSubmission>(text, "security_invariants"),
          onConversationReady: (convId) => registerSynthesizeConversation(convId),
          context: context as never,
        });
        const durationMs = Date.now() - startedAt;
        log(
          `Stage 3 Synthesizer ${runRes.status} in ${(durationMs / 1000).toFixed(1)}s` +
            `${runRes.result ? ` (${runRes.result.subsystems.length} subsystems, ${runRes.result.security_invariants.length} invariants)` : ""}` +
            `${runRes.error ? ` — ${runRes.error}` : ""}`,
        );
        const result: SynthesizeTaskOutput = {
          conversationId: runRes.conversationId,
          ...(runRes.result ? { synthesis: runRes.result } : {}),
          durationMs,
          status: runRes.status,
          ...(runRes.error ? { error: runRes.error } : {}),
        };
        await runtime.commit(
          () => ({ status: "terminal", outcome: { status: "completed", result } }),
          context,
        );
      },
    },
    abort: (_task, runtime, context) =>
      runtime.commit(() => ({ status: "terminal", outcome: { status: "aborted" } }), context),
  });

  type OrchestratorState =
    | { phase: "start" }
    | { phase: "after_partition"; partitionTaskId: TaskId<PartitionTaskOutput>; partitionStartedAt: number }
    | {
        phase: "survey_batch";
        partitionResult: PartitionTaskOutput;
        partition: ThreatModelPartitionSubmission;
        partitionDurationMs: number;
        surveyStartedAt: number;
        nextIndex: number;
        activeTaskIds: TaskId<SurveyTaskOutput>[];
        activePlans: ThreatModelSubsystemPlan[];
        completedSurveys: SurveyTaskOutput[];
      }
    | {
        phase: "after_synthesize";
        partitionResult: PartitionTaskOutput;
        partition: ThreatModelPartitionSubmission;
        partitionDurationMs: number;
        surveyResults: SurveyTaskOutput[];
        surveyDurationMs: number;
        synthesizeTaskId: TaskId<SynthesizeTaskOutput>;
        synthesizeStartedAt: number;
      };

  const ThreatModelOrchestratorTask = defineTask<TmOrchestratorInput, OrchestratorState, TmOrchestratorOutput>({
    name: "aesoteric.tm-orchestrator",
    version: 1,
    initial: () => ({ phase: "start" }),
    phases: {
      start: async (task, runtime, context) => {
        const partitionStartedAt = Date.now();
        await runtime.commit(async (tx) => {
          const partitionTaskId = await tx.createTask(
            ThreatModelPartitionTask,
            {
              brief: task.input.partitionBrief,
              thinkingLevel: task.input.thinkingLevel,
              maxTurns: task.input.maxTurnsPartition,
              requestId: `${task.input.runId}:partition`,
            },
            { ownership: { kind: "task", taskId: task.id } },
          );
          return {
            status: "waiting",
            checkpoint: { phase: "after_partition", partitionTaskId, partitionStartedAt },
            on: [partitionTaskId],
            policy: "allSettled",
          };
        }, context);
      },
      after_partition: async (task, runtime, context) => {
        if (task.state.checkpoint.phase !== "after_partition") return;
        const { partitionTaskId, partitionStartedAt } = task.state.checkpoint;
        const partitionDurationMs = Date.now() - partitionStartedAt;
        const [outcome] = await runtime.outcomes([partitionTaskId], context);

        const partitionResult: PartitionTaskOutput =
          outcome?.status === "completed"
            ? outcome.result
            : {
                durationMs: partitionDurationMs,
                status: "failed",
                error: `Partition task outcome: ${outcome?.status ?? "unknown"}`,
              };

        const partition = partitionResult.partition ?? buildFallbackPartitionFromInventory(inventory);
        const plans = partition.subsystems;

        // If incremental update determined 0 touched subsystems, skip directly to Stage 3 Synthesizer
        if (plans.length === 0) {
          const synthesizeStartedAt = Date.now();
          const synthesizeBrief = buildSynthesizeBrief({
            inventory,
            partition,
            surveys: [],
            mode: effectiveMode,
            existingMarkdown,
            humanSections,
          });
          await runtime.commit(async (tx) => {
            const synthesizeTaskId = await tx.createTask(
              ThreatModelSynthesizeTask,
              {
                brief: synthesizeBrief,
                thinkingLevel: task.input.thinkingLevel,
                maxTurns: task.input.maxTurnsSynthesize,
                requestId: `${task.input.runId}:synthesize`,
              },
              { ownership: { kind: "task", taskId: task.id } },
            );
            return {
              status: "waiting",
              checkpoint: {
                phase: "after_synthesize",
                partitionResult,
                partition,
                partitionDurationMs,
                surveyResults: [],
                surveyDurationMs: 0,
                synthesizeTaskId,
                synthesizeStartedAt,
              },
              on: [synthesizeTaskId],
              policy: "allSettled",
            };
          }, context);
          return;
        }

        const surveyStartedAt = Date.now();
        const batchEnd = Math.min(task.input.surveyConcurrency, plans.length);
        await runtime.commit(async (tx) => {
          const activeTaskIds: TaskId<SurveyTaskOutput>[] = [];
          const activePlans: ThreatModelSubsystemPlan[] = [];
          for (let i = 0; i < batchEnd; i++) {
            const plan = plans[i];
            const id = await tx.createTask(
              SubsystemSurveyTask,
              {
                plan,
                brief: buildSubsystemSurveyBrief(plan, partition),
                thinkingLevel: task.input.thinkingLevel,
                maxTurns: task.input.maxTurnsSurvey,
                requestId: `${task.input.runId}:survey:${plan.id}`,
              },
              { ownership: { kind: "task", taskId: task.id } },
            );
            activeTaskIds.push(id);
            activePlans.push(plan);
          }
          return {
            status: "waiting",
            checkpoint: {
              phase: "survey_batch",
              partitionResult,
              partition,
              partitionDurationMs,
              surveyStartedAt,
              nextIndex: batchEnd,
              activeTaskIds,
              activePlans,
              completedSurveys: [],
            },
            on: activeTaskIds,
            policy: "allSettled",
          };
        }, context);
      },
      survey_batch: async (task, runtime, context) => {
        if (task.state.checkpoint.phase !== "survey_batch") return;
        const cp = task.state.checkpoint;
        const outcomes = await runtime.outcomes(cp.activeTaskIds, context);

        const batchResults: SurveyTaskOutput[] = outcomes.map((o, idx) => {
          const plan = cp.activePlans[idx];
          if (o.status === "completed") return o.result;
          return {
            subsystemId: plan.id,
            subsystemName: plan.name,
            durationMs: Date.now() - cp.surveyStartedAt,
            status: "failed",
            error: `Survey task outcome: ${o.status}`,
          };
        });

        const completedSurveys = [...cp.completedSurveys, ...batchResults];
        const plans = cp.partition.subsystems;

        if (cp.nextIndex < plans.length) {
          const batchEnd = Math.min(cp.nextIndex + task.input.surveyConcurrency, plans.length);
          await runtime.commit(async (tx) => {
            const activeTaskIds: TaskId<SurveyTaskOutput>[] = [];
            const activePlans: ThreatModelSubsystemPlan[] = [];
            for (let i = cp.nextIndex; i < batchEnd; i++) {
              const plan = plans[i];
              const id = await tx.createTask(
                SubsystemSurveyTask,
                {
                  plan,
                  brief: buildSubsystemSurveyBrief(plan, cp.partition),
                  thinkingLevel: task.input.thinkingLevel,
                  maxTurns: task.input.maxTurnsSurvey,
                  requestId: `${task.input.runId}:survey:${plan.id}`,
                },
                { ownership: { kind: "task", taskId: task.id } },
              );
              activeTaskIds.push(id);
              activePlans.push(plan);
            }
            return {
              status: "waiting",
              checkpoint: {
                phase: "survey_batch",
                partitionResult: cp.partitionResult,
                partition: cp.partition,
                partitionDurationMs: cp.partitionDurationMs,
                surveyStartedAt: cp.surveyStartedAt,
                nextIndex: batchEnd,
                activeTaskIds,
                activePlans,
                completedSurveys,
              },
              on: activeTaskIds,
              policy: "allSettled",
            };
          }, context);
          return;
        }

        const surveyDurationMs = Date.now() - cp.surveyStartedAt;
        const surveys = completedSurveys
          .map((r) => r.survey)
          .filter((s): s is SubsystemSurveySubmission => s !== undefined);

        const synthesizeStartedAt = Date.now();
        const synthesizeBrief = buildSynthesizeBrief({
          inventory,
          partition: cp.partition,
          surveys,
          mode: effectiveMode,
          existingMarkdown,
          humanSections,
        });

        await runtime.commit(async (tx) => {
          const synthesizeTaskId = await tx.createTask(
            ThreatModelSynthesizeTask,
            {
              brief: synthesizeBrief,
              thinkingLevel: task.input.thinkingLevel,
              maxTurns: task.input.maxTurnsSynthesize,
              requestId: `${task.input.runId}:synthesize`,
            },
            { ownership: { kind: "task", taskId: task.id } },
          );
          return {
            status: "waiting",
            checkpoint: {
              phase: "after_synthesize",
              partitionResult: cp.partitionResult,
              partition: cp.partition,
              partitionDurationMs: cp.partitionDurationMs,
              surveyResults: completedSurveys,
              surveyDurationMs,
              synthesizeTaskId,
              synthesizeStartedAt,
            },
            on: [synthesizeTaskId],
            policy: "allSettled",
          };
        }, context);
      },
      after_synthesize: async (task, runtime, context) => {
        if (task.state.checkpoint.phase !== "after_synthesize") return;
        const cp = task.state.checkpoint;
        const synthesizeDurationMs = Date.now() - cp.synthesizeStartedAt;
        const [outcome] = await runtime.outcomes([cp.synthesizeTaskId], context);

        const synthesizeResult: SynthesizeTaskOutput =
          outcome?.status === "completed"
            ? outcome.result
            : {
                durationMs: synthesizeDurationMs,
                status: "failed",
                error: `Synthesize task outcome: ${outcome?.status ?? "unknown"}`,
              };

        const surveys = cp.surveyResults
          .map((r) => r.survey)
          .filter((s): s is SubsystemSurveySubmission => s !== undefined);
        const synthesis =
          synthesizeResult.synthesis ?? buildFallbackSynthesisFromSurveys(inventory, cp.partition, surveys);

        const output: TmOrchestratorOutput = {
          partitionResult: cp.partitionResult,
          partition: cp.partition,
          partitionDurationMs: cp.partitionDurationMs,
          surveyResults: cp.surveyResults,
          surveyDurationMs: cp.surveyDurationMs,
          synthesizeResult,
          synthesis,
          synthesizeDurationMs,
        };

        await runtime.commit(
          () => ({ status: "terminal", outcome: { status: "completed", result: output } }),
          context,
        );
      },
    },
    abort: (_task, runtime, context) =>
      runtime.commit(() => ({ status: "terminal", outcome: { status: "aborted" } }), context),
  });

  const tmTasksExt = defineExtension({
    name: "aesoteric-threat-model-pipeline",
    tasks: [
      ThreatModelPartitionTask,
      SubsystemSurveyTask,
      ThreatModelSynthesizeTask,
      ThreatModelOrchestratorTask,
    ],
  });

  return withEphemeralHarness(
    {
      models,
      providerId,
      modelId,
      extensions: [tmToolsExt, tmTasksExt],
      streamTimeoutMs,
      onReport: (report) => {
        if (request.verbose) {
          console.error(`[pi-durable report] kind=${report.kind}`, report.error ?? "");
        }
      },
    },
    async ({ harness, root, context }) => {
      const thinkingLevel = mapEffortToThinkingLevel(effort);
      const runId = `tm-${inventory.headSha.slice(0, 12)}-${Date.now()}`;
      const partitionBrief = buildPartitionBrief({
        mode: effectiveMode,
        fullSweep,
        existingMarkdown,
        existingMetadata,
        sinceSha,
        changedFilesSince,
        diffStatSince,
      });

      const orchestratorId = await root.commit(
        (tx) =>
          tx.createTask(
            ThreatModelOrchestratorTask,
            {
              partitionBrief,
              thinkingLevel,
              maxTurnsPartition,
              maxTurnsSurvey,
              maxTurnsSynthesize,
              surveyConcurrency,
              runId,
            },
            { ownership: { kind: "conversation" } },
          ),
        context,
      );

      let timedOut = false;
      let externallyAborted = false;
      const timer = setTimeout(() => {
        timedOut = true;
        log(`Threat model generation exceeded timeout (${timeoutMs}ms) — aborting orchestrator`);
        void harness.abortTask(orchestratorId, context).catch(() => {});
      }, timeoutMs);
      timer.unref?.();

      const onExternalAbort = () => {
        externallyAborted = true;
        log(`External abort signal received — aborting threat model orchestrator`);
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
        clearTimeout(timer);
        if (request.abortSignal) {
          request.abortSignal.removeEventListener("abort", onExternalAbort);
        }
      }

      if (settled.state.outcome.status !== "completed") {
        if (externallyAborted || request.abortSignal?.aborted) {
          throw new ThreatModelAbortedError(
            request.abortSignal?.reason instanceof Error
              ? request.abortSignal.reason.message
              : "Threat model generation aborted",
          );
        }
        throw new Error(
          timedOut
            ? `Threat model generation timed out after ${(timeoutMs / 1000).toFixed(0)}s`
            : `Threat model orchestrator ended with status: ${settled.state.outcome.status}`,
        );
      }

      const orch = settled.state.outcome.result;
      const totalUsageState = await harness.usage(context);
      const totalUsage: TokenUsageSummary = summarizeUsageState(totalUsageState);

      const agents: AgentRunStats[] = [];
      const errors: string[] = [];

      const recordAgent = async (
        name: string,
        conversationId: ConversationId | undefined,
        durationMs: number,
        findingsCount: number,
        status: "completed" | "failed" | "fallback",
        error?: string,
      ) => {
        const usage =
          conversationId !== undefined
            ? await readConversationUsage(harness, conversationId, context)
            : summarizeUsageState(undefined);
        const turnMetrics =
          conversationId !== undefined
            ? await readConversationTurnMetrics(harness, conversationId, context)
            : {};
        agents.push({
          name,
          durationMs,
          findingsCount,
          usage,
          ...turnMetrics,
          status,
          ...(error ? { error } : {}),
        });
        if (error) {
          errors.push(`${name}: ${error}`);
        }
      };

      await recordAgent(
        "Partitioner (Stage 1)",
        orch.partitionResult.conversationId,
        orch.partitionResult.durationMs,
        orch.partition.subsystems.length,
        orch.partitionResult.status,
        orch.partitionResult.error,
      );

      for (const sr of orch.surveyResults) {
        await recordAgent(
          `Surveyor (${sr.subsystemId})`,
          sr.conversationId,
          sr.durationMs,
          sr.survey?.security_invariants.length ?? 0,
          sr.status,
          sr.error,
        );
      }

      await recordAgent(
        "Synthesizer (Stage 3)",
        orch.synthesizeResult.conversationId,
        orch.synthesizeResult.durationMs,
        orch.synthesis.security_invariants.length,
        orch.synthesizeResult.status,
        orch.synthesizeResult.error,
      );

      const generatedAt = new Date().toISOString();
      const { spec, validation } = validateAndSanitizeThreatModel({
        synthesis: orch.synthesis,
        partitionPlans: orch.partition.subsystems,
        inventory,
        mode: effectiveMode,
        generatedAt,
        preservedHumanSections: humanSections,
      });

      const allWarnings = [...warnings, ...validation.warnings];
      const markdown = renderThreatModelMarkdown(spec);
      const metadata: ThreatModelMetadata = {
        headSha: spec.headSha,
        generatedAt: spec.generatedAt,
        subsystems: spec.subsystems.map((s) => s.id),
        version: spec.version,
      };

      let writtenOutputPath: string | undefined;
      if (request.outputPath) {
        writtenOutputPath = path.resolve(request.outputPath);
        fs.mkdirSync(path.dirname(writtenOutputPath), { recursive: true });
        fs.writeFileSync(writtenOutputPath, markdown, "utf8");
      }

      const telemetry: ThreatModelTelemetry = {
        modelId,
        baseUrl,
        mode: requestedMode,
        effectiveMode,
        fullSweep,
        effort,
        temperature,
        topP,
        maxTokensPerTurn,
        surveyConcurrency,
        softWrapUpTurns,
        headSha: inventory.headSha,
        ...(sinceSha ? { sinceSha } : {}),
        changedFilesSinceCount: changedFilesSince.length,
        inventoryFilesCount: inventory.totalFiles,
        subsystemsPartitioned: orch.partition.subsystems.length,
        subsystemsSurveyed: orch.surveyResults.filter((s) => s.survey !== undefined).length,
        totalDurationMs: Date.now() - overallStart,
        inventoryDurationMs,
        partitionDurationMs: orch.partitionDurationMs,
        surveyDurationMs: orch.surveyDurationMs,
        synthesizeDurationMs: orch.synthesizeDurationMs,
        agents,
        totalUsage,
        warnings: allWarnings,
        errors,
      };

      return {
        markdown,
        metadata,
        spec,
        inventory,
        validation,
        telemetry,
        ...(writtenOutputPath ? { outputPath: writtenOutputPath } : {}),
      };
    },
  );
}
