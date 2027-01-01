/**
 * Pure output formatters for `@aesoteric/core`:
 * - Canonical Markdown & Legacy Review Markdown
 * - JSON & NDJSON (`--agent` streaming protocol)
 * - Pure GitHub PR inline comment positioning, diff hunk parsing, and suggestion blocks
 *   (zero GitHub App server/webhook/network code).
 */

import crypto from "node:crypto";
import {
  countCanonicalSeverities,
  extractUniqueReviewErrors,
  sortCanonicalFindings,
  type DiffSide,
  type DroppedCandidate,
  type Finding,
  type FindingSeverity,
  type LegacyReviewSeverity,
  type LegacySeverityCounts,
  type PipelineFinding,
  type ReviewReport,
  type ReviewTelemetry,
} from "./types.js";

const LEGACY_SEVERITY_ORDER: Record<LegacyReviewSeverity, number> = {
  important: 0,
  nit: 1,
  pre_existing: 2,
};

const LEGACY_SEVERITY_BADGE: Record<LegacyReviewSeverity, string> = {
  important: "🔴 Important",
  nit: "🟡 Nit",
  pre_existing: "🟣 Pre-existing",
};

const CANONICAL_SEVERITY_BADGE: Record<FindingSeverity, string> = {
  critical: "🔴 Critical",
  high: "🟠 High",
  medium: "🟡 Medium",
  low: "🔵 Low",
  info: "⚪ Info",
};

export function sortLegacyFindings(findings: readonly PipelineFinding[]): PipelineFinding[] {
  return [...findings].sort((a, b) => {
    const sevDiff = LEGACY_SEVERITY_ORDER[a.severity] - LEGACY_SEVERITY_ORDER[b.severity];
    if (sevDiff !== 0) return sevDiff;
    const confDiff = (b.confidence ?? 0) - (a.confidence ?? 0);
    if (confDiff !== 0) return confDiff;
    const pathDiff = a.path.localeCompare(b.path);
    if (pathDiff !== 0) return pathDiff;
    return a.start_line - b.start_line;
  });
}

export function countLegacySeverities(findings: readonly PipelineFinding[]): LegacySeverityCounts {
  let important = 0;
  let nit = 0;
  let pre_existing = 0;
  for (const f of findings) {
    if (f.severity === "important") important += 1;
    else if (f.severity === "nit") nit += 1;
    else pre_existing += 1;
  }
  return { important, nit, pre_existing };
}

function formatLegacyLineRef(f: PipelineFinding): string {
  return f.start_line === f.end_line
    ? `\`${f.path}:${f.start_line}\``
    : `\`${f.path}:${f.start_line}-${f.end_line}\``;
}

function formatCanonicalLocation(f: Finding): string {
  if (!f.file) return "`(repository-level)`";
  if (f.startLine === undefined) return `\`${f.file}\``;
  if (f.endLine === undefined || f.endLine === f.startLine) {
    return `\`${f.file}:${f.startLine}\``;
  }
  return `\`${f.file}:${f.startLine}-${f.endLine}\``;
}

function formatSeconds(ms: number): string {
  return `${(ms / 1000).toFixed(1)}s`;
}

function formatUsd(usd: number): string {
  return `$${usd.toFixed(4)}`;
}

export function renderCanonicalMarkdown(params: {
  title?: string;
  prNumber?: number;
  headSha?: string;
  verdict: "approve" | "request_changes" | "comment";
  summary: string;
  findings: readonly Finding[];
  dropped?: readonly DroppedCandidate[];
  telemetry?: ReviewTelemetry;
}): string {
  const sorted = sortCanonicalFindings(params.findings);
  const counts = countCanonicalSeverities(sorted);
  const label = params.prNumber ? `PR #${params.prNumber}` : "Code Review";
  const incompleteCount = params.telemetry?.incompleteAgents.length ?? 0;
  const isPartial = incompleteCount > 0;

  const verdictEmoji =
    params.verdict === "approve"
      ? "✅ Approve"
      : params.verdict === "request_changes"
        ? "🚨 Request Changes"
        : "💬 Comment";

  const lines: string[] = [];
  lines.push(`### Aesoteric Review — ${label}${params.title ? `: ${params.title}` : ""}`);
  lines.push("");

  const headerBits = [`**Verdict:** ${verdictEmoji}`];
  if (params.telemetry) {
    headerBits.push(`**Level:** \`${params.telemetry.reviewLevel}\``);
  }
  if (params.headSha) {
    headerBits.push(`**Head:** \`${params.headSha.slice(0, 10)}\``);
  }
  if (params.telemetry) {
    headerBits.push(`**Model:** \`${params.telemetry.modelId}\``);
  }
  lines.push(headerBits.join(" · "));
  lines.push("");

  if (isPartial && params.telemetry) {
    const uniqueErrors = extractUniqueReviewErrors(params.telemetry.errors);
    lines.push("> [!WARNING]");
    lines.push(
      `> **⚠️ Partial Review — ${incompleteCount} agent(s) did not complete:** ${params.telemetry.incompleteAgents.map((a) => `\`${a}\``).join(", ")}`,
    );
    if (uniqueErrors.length > 0) {
      lines.push(`> **Error(s):** ${uniqueErrors.slice(0, 3).join("; ")}`);
    }
    lines.push(
      "> Findings or verification coverage may be incomplete. Do not treat this run as a clean pass until all review agents complete.",
    );
    lines.push("");
  }

  lines.push(params.summary.trim());
  lines.push("");

  lines.push("| Severity | Count |");
  lines.push("| :--- | :---: |");
  lines.push(`| 🔴 **Critical** | ${counts.critical} |`);
  lines.push(`| 🟠 **High** | ${counts.high} |`);
  lines.push(`| 🟡 **Medium** | ${counts.medium} |`);
  lines.push(`| 🔵 **Low** | ${counts.low} |`);
  lines.push(`| ⚪ **Info** | ${counts.info} |`);
  lines.push("");

  if (sorted.length === 0) {
    lines.push(
      isPartial
        ? `⚠️ Partial Review — ${incompleteCount} agent(s) did not complete.`
        : "No issues found after multi-lens analysis and parallel candidate verification.",
    );
    lines.push("");
  } else {
    lines.push("---");
    lines.push("");
    lines.push("## Findings");
    lines.push("");

    sorted.forEach((f, idx) => {
      lines.push(`#### ${idx + 1}. ${CANONICAL_SEVERITY_BADGE[f.severity]} — ${f.title}`);
      const meta = [
        `**ID:** \`${f.id}\``,
        `**Location:** ${formatCanonicalLocation(f)}${f.side ? ` (\`${f.side}\`)` : ""}`,
        `**Origin:** \`${f.origin}\``,
        `**Category:** \`${f.category}\``,
        `**Confidence:** \`${f.confidence}/100\``,
      ];
      if (f.source) meta.push(`**Source:** \`${f.source}\``);
      if (f.sandboxProof) meta.push(`**Sandbox:** \`${f.sandboxProof.verdict}\``);
      lines.push(`- ${meta.join(" · ")}`);
      lines.push("");
      lines.push(f.body.trim());
      lines.push("");
      if (f.attackPath) {
        lines.push("**Attack path:**");
        lines.push(`- **Entry point:** ${f.attackPath.entryPoint.trim()}`);
        lines.push(`- **Attacker input:** ${f.attackPath.attackerInput.trim()}`);
        lines.push(`- **Bypassed guard:** ${f.attackPath.bypassedGuard.trim()}`);
        lines.push(`- **Impact:** ${f.attackPath.impact.trim()}`);
        lines.push(`- **Repro sketch:** ${f.attackPath.reproSketch.trim()}`);
        lines.push("");
      }
      if (f.suggestedPatch) {
        lines.push("**Suggested patch:**");
        lines.push(f.suggestedPatch.trim());
        lines.push("");
      }
      if (f.evidence) {
        lines.push("<details>");
        lines.push("<summary>Verification evidence</summary>");
        lines.push("");
        lines.push(f.evidence.trim());
        lines.push("");
        lines.push("</details>");
        lines.push("");
      }
    });
  }

  return lines.join("\n");
}

/**
 * Renders the full structured Markdown review report with legacy severity badges + telemetry.
 */
export function renderReviewMarkdown(params: {
  prNumber?: number;
  prTitle: string;
  headSha: string;
  verdict: "approve" | "request_changes" | "comment";
  summary: string;
  findings: readonly PipelineFinding[];
  dropped: readonly DroppedCandidate[];
  telemetry: ReviewTelemetry;
}): string {
  const sorted = sortLegacyFindings(params.findings);
  const counts = countLegacySeverities(sorted);
  const prLabel = params.prNumber ? `PR #${params.prNumber}` : "Pull Request";
  const incompleteCount = params.telemetry.incompleteAgents.length;
  const isPartial = incompleteCount > 0;

  const verdictEmoji =
    params.verdict === "approve"
      ? "✅ Approve"
      : params.verdict === "request_changes"
        ? "🚨 Request Changes"
        : "💬 Comment";

  const lines: string[] = [];
  lines.push(`### Aesoteric Review — ${prLabel}: ${params.prTitle}`);
  lines.push("");
  lines.push(
    `**Verdict:** ${verdictEmoji} · **Level:** \`${params.telemetry.reviewLevel}\` · **Head:** \`${params.headSha.slice(0, 10)}\` · **Model:** \`${params.telemetry.modelId}\``,
  );
  lines.push("");

  if (isPartial) {
    const uniqueErrors = extractUniqueReviewErrors(params.telemetry.errors);
    lines.push("> [!WARNING]");
    lines.push(
      `> **⚠️ Partial Review — ${incompleteCount} agent(s) did not complete:** ${params.telemetry.incompleteAgents.map((a) => `\`${a}\``).join(", ")}`,
    );
    if (uniqueErrors.length > 0) {
      lines.push(`> **Error(s):** ${uniqueErrors.slice(0, 3).join("; ")}`);
    }
    lines.push(
      "> Findings or verification coverage may be incomplete. Do not treat this run as a clean pass until all review agents complete.",
    );
    lines.push("");
  }

  if (!params.telemetry.headMatchesWorkingTree) {
    lines.push("> [!NOTE]");
    lines.push(
      `> **Working-tree HEAD mismatch:** Local checkout is at \`${params.telemetry.workingTreeHeadSha?.slice(0, 12) ?? "unknown"}\` while review target \`headSha\` is \`${params.headSha.slice(0, 12)}\`.`,
    );
    lines.push("");
  }

  lines.push(params.summary.trim());
  lines.push("");

  lines.push("| Severity | Count | Meaning |");
  lines.push("| :--- | :---: | :--- |");
  lines.push(
    `| 🔴 **Important** | ${counts.important} | Bug, broken wiring, security/billing hazard, or scope/architecture flaw to fix before merge |`,
  );
  lines.push(`| 🟡 **Nit** | ${counts.nit} | Minor edge case, test gap, or clarity issue worth fixing |`);
  lines.push(`| 🟣 **Pre-existing** | ${counts.pre_existing} | Real bug discovered in untouched surrounding code |`);
  lines.push("");

  if (sorted.length === 0) {
    if (isPartial) {
      lines.push(
        `⚠️ Partial Review — ${incompleteCount} agent(s) did not complete. Zero verified findings were emitted, so this review cannot confirm the PR is issue-free.`,
      );
    } else {
      lines.push("No issues found after multi-lens analysis and parallel candidate verification.");
    }
    lines.push("");
  } else {
    lines.push("---");
    lines.push("");
    lines.push("## Findings");
    lines.push("");

    sorted.forEach((f, idx) => {
      lines.push(`#### ${idx + 1}. ${LEGACY_SEVERITY_BADGE[f.severity]} — ${f.title}`);
      const metaParts = [
        `**Location:** ${formatLegacyLineRef(f)} (\`${f.side}\`)`,
        `**Category:** \`${f.category}\``,
      ];
      if (f.confidence !== undefined) {
        metaParts.push(`**Confidence:** \`${f.confidence}/100\``);
      }
      if (f.consensus_lenses && f.consensus_lenses.length > 1) {
        metaParts.push(`**Consensus:** ${f.consensus_lenses.map((l) => `\`${l}\``).join(", ")}`);
      }
      if (f.tieBreakerNote) {
        metaParts.push(`**Tie-Breaker:** ⚖️ Overturned drop`);
      }
      lines.push(`- ${metaParts.join(" · ")}`);
      lines.push("");
      lines.push(f.explanation.trim());
      lines.push("");
      if (f.attack_path) {
        lines.push("**Attack path:**");
        lines.push(`- **Entry point:** ${f.attack_path.entry_point.trim()}`);
        lines.push(`- **Attacker input:** ${f.attack_path.attacker_input.trim()}`);
        lines.push(`- **Bypassed guard:** ${f.attack_path.bypassed_guard.trim()}`);
        lines.push(`- **Impact:** ${f.attack_path.impact.trim()}`);
        lines.push(`- **Repro sketch:** ${f.attack_path.repro_sketch.trim()}`);
        lines.push("");
      }
      if (f.suggested_fix && f.suggested_fix.trim()) {
        lines.push("**Suggested fix:**");
        lines.push(f.suggested_fix.trim());
        lines.push("");
      }
      lines.push("<details>");
      lines.push("<summary>Why this was flagged (verification evidence)</summary>");
      lines.push("");
      lines.push(f.evidence.trim());
      if (f.tieBreakerNote) {
        lines.push("");
        lines.push(`**⚖️ Tie-Breaker Ruling:** ${f.tieBreakerNote.trim()}`);
      }
      lines.push("");
      lines.push("</details>");
      lines.push("");
    });
  }

  if (params.dropped.length > 0) {
    lines.push("<details>");
    lines.push(`<summary>Parallel Verifiers filtered ${params.dropped.length} candidate cluster(s)</summary>`);
    lines.push("");
    for (const d of params.dropped) {
      const idPrefix = d.candidate_id !== undefined ? `#${d.candidate_id} — ` : "";
      const confSuffix = d.confidence !== undefined ? ` [confidence: ${d.confidence}/100]` : "";
      const tbSuffix = d.tieBreakerReason ? ` *(⚖️ Tie-Breaker confirmed: ${d.tieBreakerReason})*` : "";
      lines.push(`- **${idPrefix}${d.title}** (\`${d.path}\`)${confSuffix}: ${d.reason}${tbSuffix}`);
    }
    lines.push("");
    lines.push("</details>");
    lines.push("");
  }

  const u = params.telemetry.totalUsage;
  lines.push("---");
  lines.push("");
  lines.push("<details>");
  lines.push(
    `<summary>Review Telemetry — ${formatSeconds(params.telemetry.totalDurationMs)} · Cache Hit ${(u.cacheHitRate * 100).toFixed(1)}% · Cost ${formatUsd(u.costUsd)}</summary>`,
  );
  lines.push("");
  lines.push("| Stage / Agent | Status | Duration | Uncached In | Cached In | Output | Cache Hit % | Cost (USD) |");
  lines.push("| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |");
  for (const a of params.telemetry.agents) {
    lines.push(
      `| ${a.name} | ${a.status} (${a.findingsCount}) | ${formatSeconds(a.durationMs)} | ${a.usage.inputUncached.toLocaleString()} | ${a.usage.inputCached.toLocaleString()} | ${a.usage.output.toLocaleString()} | ${(a.usage.cacheHitRate * 100).toFixed(1)}% | ${formatUsd(a.usage.costUsd)} |`,
    );
  }
  lines.push(
    `| **Total** | — | **${formatSeconds(params.telemetry.totalDurationMs)}** | **${u.inputUncached.toLocaleString()}** | **${u.inputCached.toLocaleString()}** | **${u.output.toLocaleString()}** | **${(u.cacheHitRate * 100).toFixed(1)}%** | **${formatUsd(u.costUsd)}** |`,
  );
  lines.push("");
  const stageClockParts: string[] = [];
  if (params.telemetry.triageEnabled || params.telemetry.triageDurationMs > 0) {
    stageClockParts.push(`Triage ${formatSeconds(params.telemetry.triageDurationMs)}`);
  }
  stageClockParts.push(`Finders ${formatSeconds(params.telemetry.findersDurationMs)}`);
  stageClockParts.push(`Verifiers ${formatSeconds(params.telemetry.verifierDurationMs)}`);
  if (params.telemetry.tieBreakersRun > 0 || params.telemetry.tieBreakerDurationMs > 0) {
    stageClockParts.push(`Tie-Breakers ${formatSeconds(params.telemetry.tieBreakerDurationMs)}`);
  }
  lines.push(`- **Stage wall clock:** ${stageClockParts.join(" · ")}`);
  lines.push(
    `- **Profile:** Level \`${params.telemetry.reviewLevel}\` (${params.telemetry.reviewLevelReason}) · Triage \`${params.telemetry.triageStatus}\` (${params.telemetry.specialistsCount} specialist(s) / ${params.telemetry.finderRunsCount} Finder run(s)) · Min confidence \`${params.telemetry.minConfidence}/100\` · Per-turn timeout \`${formatSeconds(params.telemetry.perTurnTimeoutMs)}\``,
  );
  lines.push(
    `- **Diff & Prefix:** System \`${params.telemetry.systemPromptChars.toLocaleString()}\` chars · Shared User PR Prefix \`${params.telemetry.userPrPrefixChars.toLocaleString()}\` chars · Diff \`${params.telemetry.diffChars.toLocaleString()}\` chars (\`${params.telemetry.diffInlined ? "inline" : "manifest-only"}\`, threshold \`${params.telemetry.inlineDiffMaxChars.toLocaleString()}\`)`,
  );
  if (params.telemetry.tieBreakersRun > 0) {
    lines.push(
      `- **⚖️ Tie-Breakers:** \`${params.telemetry.tieBreakersRun}\` run · \`${params.telemetry.tieBreakersOverturned}\` overturned · \`${params.telemetry.tieBreakersConfirmed}\` confirmed`,
    );
  }
  lines.push(
    `- **Effort:** Finders \`${params.telemetry.finderEffort}\` · Verifiers \`${params.telemetry.verifierEffort}\` · Sampling: \`temp=${params.telemetry.temperature}, top_p=${params.telemetry.topP}, max_tokens=${params.telemetry.maxTokensPerTurn}\` · Strict ZDR: \`${params.telemetry.strictZdr}\``,
  );
  lines.push(
    `- **Threat model:** \`${params.telemetry.threatModelSource}\`${params.telemetry.threatModelPath ? ` (\`${params.telemetry.threatModelPath}\`)` : ""} · **Working tree matches headSha:** \`${params.telemetry.headMatchesWorkingTree}\``,
  );
  lines.push(
    `- **Base-ref instructions loaded:** ${params.telemetry.loadedInstructionFiles.length > 0 ? params.telemetry.loadedInstructionFiles.join(", ") : "none"}`,
  );
  if (params.telemetry.filteredLockfiles.length > 0) {
    lines.push(
      `- **Filtered lockfiles/generated (${params.telemetry.filteredLockfiles.length}):** ${params.telemetry.filteredLockfiles.join(", ")}`,
    );
  }
  if (params.telemetry.staticCheckEnabled) {
    lines.push(`- **Static analysis overlay:** enabled (${params.telemetry.staticCheckFindingsCount} hint(s))`);
  }
  if (params.telemetry.skippedInstructionFiles.length > 0) {
    lines.push(`- **Skipped instructions:** ${params.telemetry.skippedInstructionFiles.join("; ")}`);
  }
  if (params.telemetry.errors.length > 0) {
    lines.push(`- **Agent errors (${params.telemetry.errors.length}):** ${params.telemetry.errors.join("; ")}`);
  }
  lines.push("");
  lines.push("</details>");
  lines.push("");
  lines.push(
    `<!-- aesoteric-severity: ${JSON.stringify({
      important: counts.important,
      nit: counts.nit,
      pre_existing: counts.pre_existing,
      partial: isPartial,
    })} -->`,
  );

  return lines.join("\n");
}

// ---------------------------------------------------------------------------
// NDJSON Agent Output Protocol (`--agent`)
// ---------------------------------------------------------------------------

export type AgentNdjsonEvent =
  | { type: "start"; sessionId: string; mode: string; timestamp: string }
  | { type: "progress"; stage: string; message: string; timestamp: string }
  | { type: "finding"; finding: Finding }
  | { type: "result"; report: ReviewReport }
  | { type: "error"; message: string; code?: string };

export function formatAgentNdjsonEvent(event: AgentNdjsonEvent): string {
  return `${JSON.stringify(event)}\n`;
}

export function formatReportJson(report: ReviewReport): string {
  return `${JSON.stringify(report, null, 2)}\n`;
}

// ---------------------------------------------------------------------------
// Pure GitHub Inline Review Formatters (shared by CLI, Action, and Hosted App)
// ---------------------------------------------------------------------------

export interface DiffHunkRange {
  rightLines: Set<number>;
  leftLines: Set<number>;
}

export interface FileDiffHunks {
  path: string;
  hunks: DiffHunkRange[];
}

export interface GitHubInlinePosition {
  path: string;
  line: number;
  side: DiffSide;
  start_line?: number;
  start_side?: DiffSide;
}

export interface GitHubInlineComment {
  path: string;
  line: number;
  side: DiffSide;
  start_line?: number;
  start_side?: DiffSide;
  body: string;
}

function normalizePath(p: string): string {
  return p.trim().replace(/\\/g, "/").replace(/^\.\//, "");
}

export function computeNormalizedDiffHash(unifiedDiff: string): string {
  const normalized = unifiedDiff.replace(/\r\n/g, "\n").trim();
  return crypto.createHash("sha256").update(normalized, "utf8").digest("hex");
}

export function parseUnifiedDiffHunks(unifiedDiff: string): Map<string, FileDiffHunks> {
  const result = new Map<string, FileDiffHunks>();
  let currentPath = "";
  let currentHunk: DiffHunkRange | undefined;
  let oldLine = 0;
  let newLine = 0;

  for (const line of unifiedDiff.split("\n")) {
    if (line.startsWith("diff --git ")) {
      const m = line.match(/^diff --git a\/(.+?) b\/(.+)$/);
      currentPath = m ? normalizePath(m[2]) : "";
      currentHunk = undefined;
      continue;
    }
    if (line.startsWith("+++ b/")) {
      currentPath = normalizePath(line.slice("+++ b/".length));
      continue;
    }
    const hunkMatch = line.match(/^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/);
    if (hunkMatch && currentPath) {
      oldLine = Number.parseInt(hunkMatch[1], 10);
      newLine = Number.parseInt(hunkMatch[2], 10);
      currentHunk = { rightLines: new Set(), leftLines: new Set() };
      let fileEntry = result.get(currentPath);
      if (!fileEntry) {
        fileEntry = { path: currentPath, hunks: [] };
        result.set(currentPath, fileEntry);
      }
      fileEntry.hunks.push(currentHunk);
      continue;
    }
    if (!currentHunk) continue;
    if (line.startsWith("+") && !line.startsWith("+++")) {
      currentHunk.rightLines.add(newLine);
      newLine += 1;
    } else if (line.startsWith("-") && !line.startsWith("---")) {
      currentHunk.leftLines.add(oldLine);
      oldLine += 1;
    } else if (line.startsWith(" ")) {
      currentHunk.rightLines.add(newLine);
      currentHunk.leftLines.add(oldLine);
      oldLine += 1;
      newLine += 1;
    }
  }

  return result;
}

export function resolveGitHubInlinePosition(
  finding: Pick<Finding, "file" | "startLine" | "endLine" | "side">,
  diffHunks: ReadonlyMap<string, FileDiffHunks>,
): GitHubInlinePosition | undefined {
  if (!finding.file || finding.startLine === undefined) return undefined;
  const norm = normalizePath(finding.file);
  const fileHunks = diffHunks.get(norm);
  if (!fileHunks) return undefined;

  const side: DiffSide = finding.side ?? "RIGHT";
  const start = finding.startLine;
  const end = Math.max(start, finding.endLine ?? start);

  for (const hunk of fileHunks.hunks) {
    const lineSet = side === "LEFT" ? hunk.leftLines : hunk.rightLines;
    if (lineSet.has(end)) {
      if (start !== end && lineSet.has(start)) {
        return { path: norm, line: end, side, start_line: start, start_side: side };
      }
      return { path: norm, line: end, side };
    }
  }
  return undefined;
}

export function formatGitHubInlineCommentBody(finding: Finding): string {
  const lines: string[] = [
    `**${CANONICAL_SEVERITY_BADGE[finding.severity]} — ${finding.title}**`,
    "",
    finding.body.trim(),
  ];
  if (finding.attackPath) {
    lines.push(
      "",
      "**Attack path:**",
      `- Entry: ${finding.attackPath.entryPoint}`,
      `- Input: ${finding.attackPath.attackerInput}`,
      `- Bypassed guard: ${finding.attackPath.bypassedGuard}`,
      `- Impact: ${finding.attackPath.impact}`,
    );
  }
  if (finding.suggestedPatch) {
    const patch = finding.suggestedPatch.trim();
    if (!patch.includes("```")) {
      lines.push("", "```suggestion", patch, "```");
    } else {
      lines.push("", "**Suggested fix:**", patch);
    }
  }
  lines.push(
    "",
    `<!-- aesoteric-finding: ${JSON.stringify({ id: finding.id, severity: finding.severity, origin: finding.origin, category: finding.category })} -->`,
  );
  return lines.join("\n");
}

export function buildGitHubInlineComments(
  findings: readonly Finding[],
  unifiedDiff: string,
): {
  inlineComments: GitHubInlineComment[];
  offDiffFindings: Finding[];
} {
  const hunks = parseUnifiedDiffHunks(unifiedDiff);
  const inlineComments: GitHubInlineComment[] = [];
  const offDiffFindings: Finding[] = [];

  for (const finding of sortCanonicalFindings(findings)) {
    const pos = resolveGitHubInlinePosition(finding, hunks);
    if (pos) {
      inlineComments.push({
        ...pos,
        body: formatGitHubInlineCommentBody(finding),
      });
    } else {
      offDiffFindings.push(finding);
    }
  }

  return { inlineComments, offDiffFindings };
}
