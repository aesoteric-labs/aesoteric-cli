/**
 * Canonical `@aesoteric/core` Review & Ultrareview workflow entrypoints
 * built strictly on `ContextSource`, `RunStateStore`, `SandboxRunner`, and canonical `Finding[]`.
 */

import crypto from "node:crypto";
import type { ContextSource, WorkSnapshot } from "../../core/context/sources.js";
import type { SandboxRunner, SandboxValidationReport } from "../../core/sandbox/types.js";
import {
  countCanonicalSeverities,
  pipelineFindingToCanonical,
  type Finding,
  type ReviewReport,
} from "../../core/schema/types.js";
import { LOCAL_TENANT_SCOPE, type RunStateStore, type TenantScope } from "../../core/state/types.js";
import { validateFindingsInSandbox } from "../security/validate.js";
import { runAesotericReview, type ReviewRequest, type ReviewResult } from "./pipeline.js";

export interface RunReviewOptions extends Omit<ReviewRequest, "repoPath" | "baseSha" | "headSha" | "prTitle" | "prBody"> {
  source: ContextSource;
  stateStore?: RunStateStore;
  scope?: TenantScope;
  sessionId?: string;
  ephemeral?: boolean;
  sessionTtlSec?: number;
}

export interface RunReviewOutput {
  sessionId: string;
  snapshot: WorkSnapshot;
  report: ReviewReport;
  rawResult: ReviewResult;
}

/**
 * Runs a full read-only review workflow against any `ContextSource`, persists canonical
 * `Finding[]` to `RunStateStore` (or deletes immediately in `ephemeral` mode), and cleans
 * up any ephemeral worktree on exit.
 */
export async function runReviewWorkflow(options: RunReviewOptions): Promise<RunReviewOutput> {
  const sessionId = options.sessionId?.trim() || `rev-${crypto.randomBytes(6).toString("hex")}`;
  const scope = options.scope ?? LOCAL_TENANT_SCOPE;
  const snapshot = await options.source.load();

  try {
    if (!snapshot.prSnapshot) {
      throw new Error(
        `ContextSource returned kind='${snapshot.kind}' without a PR/diff snapshot; use GitDiffContextSource or GitHubPrContextSource for review.`,
      );
    }

    const baseSha = snapshot.baseSha ?? snapshot.prSnapshot.baseSha;
    const headSha = snapshot.headSha ?? snapshot.prSnapshot.headSha;

    const rawResult = await runAesotericReview({
      ...options,
      repoPath: snapshot.repoPath,
      baseSha,
      headSha,
      prNumber: snapshot.prNumber,
      prTitle: snapshot.title,
      prBody: snapshot.description,
      preloadedSnapshot: snapshot.prSnapshot,
    });

    const findings: Finding[] =
      rawResult.canonicalFindings ??
      rawResult.findings.map((f) => pipelineFindingToCanonical(f));

    const report: ReviewReport = {
      sessionId,
      verdict: rawResult.verdict,
      summary: rawResult.summary,
      findings,
      dropped: rawResult.dropped,
      severityCounts: countCanonicalSeverities(findings),
      legacySeverityCounts: rawResult.severityCounts,
      markdown: rawResult.markdown,
      telemetry: rawResult.telemetry,
    };

    if (options.stateStore) {
      if (options.ephemeral) {
        await options.stateStore.deleteSession(scope, sessionId);
        await options.stateStore.deleteRecord(scope, "session_meta", sessionId);
      } else {
        await options.stateStore.putFindings(scope, sessionId, findings, options.sessionTtlSec);
        const provenanceTarget = snapshot.isRemoteUntrusted
          ? "pr"
          : snapshot.kind === "uncommitted" || snapshot.kind === "base" || snapshot.kind === "commit"
            ? snapshot.kind
            : "local_repo";
        await options.stateStore.putRecord(
          scope,
          "session_meta",
          sessionId,
          {
            targetKind: provenanceTarget,
            isRemoteUntrusted: snapshot.isRemoteUntrusted,
            ...(snapshot.prNumber !== undefined ? { prNumber: snapshot.prNumber } : {}),
          },
          options.sessionTtlSec,
        );
      }
    }

    return { sessionId, snapshot, report, rawResult };
  } finally {
    if (snapshot.cleanup) {
      await snapshot.cleanup();
    }
  }
}

export interface UltrareviewOptions extends RunReviewOptions {
  /** Enable air-gapped sandbox PoC validation on surviving high-signal findings (default: false unless runner/Docker requested). */
  validateSandbox?: boolean;
  sandboxRunner?: SandboxRunner;
  sandboxImage?: string;
}

export interface UltrareviewOutput extends RunReviewOutput {
  sandboxValidationReport?: SandboxValidationReport;
}

/**
 * Deep multi-rollout Ultrareview workflow:
 * - Forces `level: "deep"`, `enableTriage: true`, `enableMultiRollout: true`, `enableTieBreaker: true`.
 * - Optionally pipes surviving high-signal findings into air-gapped `SandboxRunner` PoC validation
 *   and attaches `SandboxProof` onto matching canonical `Finding` objects.
 */
export async function runUltrareviewWorkflow(
  options: UltrareviewOptions,
): Promise<UltrareviewOutput> {
  const baseOut = await runReviewWorkflow({
    ...options,
    level: options.level ?? "deep",
    enableTriage: options.enableTriage ?? true,
    enableMultiRollout: options.enableMultiRollout ?? true,
    enableTieBreaker: options.enableTieBreaker ?? true,
  });

  if (!options.validateSandbox || baseOut.rawResult.findings.length === 0) {
    return baseOut;
  }

  const sandboxValidationReport = await validateFindingsInSandbox({
    repoPath: baseOut.snapshot.repoPath,
    headSha: baseOut.snapshot.headSha === "WORKTREE" ? undefined : baseOut.snapshot.headSha,
    findings: baseOut.rawResult.findings,
    sandboxRunner: options.sandboxRunner,
    sandboxImage: options.sandboxImage,
    apiKey: options.apiKey,
    baseUrl: options.baseUrl,
    modelId: options.modelId,
    effort: options.effort,
    strictZdr: options.strictZdr,
    abortSignal: options.abortSignal,
    verbose: options.verbose,
  });

  // Attach empirical SandboxProof onto corresponding canonical findings
  const byIdx = new Map(sandboxValidationReport.results.map((r) => [r.findingIndex, r]));
  const enrichedFindings: Finding[] = baseOut.report.findings.map((finding, idx) => {
    const proof = byIdx.get(idx);
    if (!proof) return finding;
    return {
      ...finding,
      source: proof.verdict === "EMPIRICALLY_PROVEN" ? "poc" : finding.source,
      sandboxProof: {
        verdict: proof.verdict,
        confidence: proof.confidence,
        summary: proof.summary,
        ...(proof.pocCommand ? { pocCommand: proof.pocCommand } : {}),
        ...(proof.pocScriptPath ? { pocScriptPath: proof.pocScriptPath } : {}),
        ...(proof.pocScriptContent ? { pocScriptContent: proof.pocScriptContent } : {}),
        ...(proof.sanitizedOutput ? { sanitizedOutput: proof.sanitizedOutput } : {}),
      },
    };
  });

  const updatedReport: ReviewReport = {
    ...baseOut.report,
    findings: enrichedFindings,
  };

  if (options.stateStore && !options.ephemeral) {
    await options.stateStore.putFindings(
      options.scope ?? LOCAL_TENANT_SCOPE,
      baseOut.sessionId,
      enrichedFindings,
      options.sessionTtlSec,
    );
  }

  return {
    ...baseOut,
    report: updatedReport,
    sandboxValidationReport,
  };
}
