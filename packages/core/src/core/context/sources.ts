/**
 * Locked `ContextSource` & `WorkSnapshot` abstractions (`@aesoteric/core`).
 */

import { execFile } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import type { StaticAnalysisResult } from "../schema/types.js";
import {
  MAX_ULTRAREVIEW_BUNDLE_BYTES,
  matchSecretDeniedPath,
  scanContentForSecrets,
  type StrippedPathNotice,
} from "./secret-scanner.js";
import {
  assertSafeGitRef,
  buildPrSnapshot,
  filterAndRiskOrderDiff,
  loadBaseInstructions,
  loadBaseThreatModel,
  normalizeRepoPath,
  parseNumstatZ,
  runReadOnlyGit,
  type PrSnapshot,
} from "./snapshot.js";
import { runStaticAnalysis } from "./static-analysis.js";

const execFileAsync = promisify(execFile);

export type WorkTargetKind =
  | "uncommitted"
  | "base"
  | "commit"
  | "range"
  | "pr"
  | "repo"
  | "ultrareview_bundle";

export interface WorkSnapshot {
  readonly kind: WorkTargetKind;
  readonly repoPath: string;
  readonly isRemoteUntrusted: boolean;
  readonly prSnapshot?: PrSnapshot;
  readonly title: string;
  readonly description: string;
  readonly baseSha?: string;
  readonly headSha?: string;
  readonly prNumber?: number;
  readonly strippedPaths?: StrippedPathNotice[];
  readonly bundleBytes?: number;
  readonly cleanup?: () => Promise<void>;
}

/**
 * Locked `ContextSource` interface.
 */
export interface ContextSource {
  load(): Promise<WorkSnapshot>;
}

export type GitDiffTargetMode =
  | { mode: "uncommitted" }
  | { mode: "base"; baseRef: string }
  | { mode: "commit"; commitSha: string }
  | { mode: "range"; baseSha: string; headSha: string };

export interface GitDiffContextSourceOptions {
  repoPath: string;
  target: GitDiffTargetMode;
  title?: string;
  body?: string;
  prNumber?: number;
  threatModelPath?: string;
  staticCheck?: boolean;
  isRemoteUntrusted?: boolean;
}

/**
 * Resolves local git targets (`--uncommitted`, `--base <ref>`, `--commit <sha>`, or `base..head` range)
 * into a canonical `WorkSnapshot` with base-ref-only instructions & threat model.
 */
export class GitDiffContextSource implements ContextSource {
  constructor(private readonly opts: GitDiffContextSourceOptions) {}

  async load(): Promise<WorkSnapshot> {
    const repoPath = fs.realpathSync(this.opts.repoPath);
    const { target } = this.opts;

    if (target.mode === "uncommitted") {
      const headSha = (await runReadOnlyGit(repoPath, ["rev-parse", "HEAD"])).trim();
      const [numstatZ, diffStat, rawDiff, nameOnly] = await Promise.all([
        runReadOnlyGit(repoPath, ["diff", "--no-ext-diff", "--no-textconv", "--numstat", "-z", "HEAD"]),
        runReadOnlyGit(repoPath, ["diff", "--no-ext-diff", "--no-textconv", "--stat", "HEAD"]),
        runReadOnlyGit(repoPath, ["diff", "--no-ext-diff", "--no-textconv", "-U3", "HEAD"], {
          maxBuffer: 32 * 1024 * 1024,
        }),
        runReadOnlyGit(repoPath, ["diff", "--no-ext-diff", "--no-textconv", "--name-only", "HEAD"]),
      ]);
      const parsedStats = parseNumstatZ(numstatZ);
      const changedFiles =
        parsedStats.length > 0
          ? parsedStats.map((s) => s.path)
          : nameOnly
              .split("\n")
              .map((l) => normalizeRepoPath(l))
              .filter(Boolean);
      const orderedFileStats = [...parsedStats].sort((a, b) => {
        if (a.filtered !== b.filtered) return a.filtered ? 1 : -1;
        return a.riskTier - b.riskTier;
      });
      const [instructions, threatModel] = await Promise.all([
        loadBaseInstructions(repoPath, headSha, changedFiles),
        loadBaseThreatModel(repoPath, headSha, this.opts.threatModelPath),
      ]);
      const staticAnalysis: StaticAnalysisResult | undefined = this.opts.staticCheck
        ? await runStaticAnalysis({ repoPath, changedFiles })
        : undefined;

      const { unifiedDiff, diffTruncated } = filterAndRiskOrderDiff(rawDiff);
      const filteredLockfiles = orderedFileStats.filter((s) => s.filtered).map((s) => s.path);
      const nonLockfileChangedLines = orderedFileStats
        .filter((s) => !s.filtered)
        .reduce((acc, s) => acc + s.added + s.deleted, 0);

      const warnings: string[] = [];
      if (unifiedDiff.length === 0) {
        try {
          const porcelain = await runReadOnlyGit(repoPath, ["status", "--porcelain"]);
          const untrackedCount = porcelain
            .split("\n")
            .filter((line) => line.startsWith("?? "))
            .length;
          if (untrackedCount > 0) {
            warnings.push(
              `Hint: Uncommitted diff is empty (0 chars), but ${untrackedCount} untracked file(s) exist. Untracked files are excluded from \`git diff HEAD\` — run \`git add <files>\` first to include them.`,
            );
          }
        } catch {
          // Best-effort hint only
        }
      }

      const prSnapshot: PrSnapshot = {
        baseSha: headSha,
        headSha: "WORKTREE",
        resolvedHeadSha: headSha,
        workingTreeHeadSha: headSha,
        headMatchesWorkingTree: true,
        prNumber: this.opts.prNumber,
        prTitle: this.opts.title ?? "Uncommitted local changes",
        prBody: this.opts.body ?? "",
        promptNonce: crypto.randomBytes(16).toString("hex"),
        changedFiles,
        changedFileStats: orderedFileStats,
        filteredLockfiles,
        nonLockfileChangedLines,
        diffStat: diffStat.trim(),
        unifiedDiff,
        diffTruncated,
        instructions,
        threatModel,
        staticAnalysis,
        warnings,
      };
      return {
        kind: "uncommitted",
        repoPath,
        isRemoteUntrusted: this.opts.isRemoteUntrusted ?? false,
        prSnapshot,
        title: prSnapshot.prTitle,
        description: prSnapshot.prBody,
        baseSha: headSha,
        headSha: "WORKTREE",
        prNumber: this.opts.prNumber,
      };
    }

    let baseSha: string;
    let headSha: string;
    let kind: WorkTargetKind;
    let defaultTitle: string;

    if (target.mode === "base") {
      const safeBase = assertSafeGitRef(target.baseRef, "baseRef");
      const mergeBase = (
        await runReadOnlyGit(repoPath, ["merge-base", safeBase, "HEAD"]).catch(() =>
          runReadOnlyGit(repoPath, ["rev-parse", safeBase]),
        )
      ).trim();
      baseSha = mergeBase;
      headSha = (await runReadOnlyGit(repoPath, ["rev-parse", "HEAD"])).trim();
      kind = "base";
      defaultTitle = `Changes vs ${safeBase}`;
    } else if (target.mode === "commit") {
      const safeCommit = assertSafeGitRef(target.commitSha, "commitSha");
      headSha = (await runReadOnlyGit(repoPath, ["rev-parse", `${safeCommit}^{commit}`])).trim();
      baseSha = (await runReadOnlyGit(repoPath, ["rev-parse", `${headSha}~1`])).trim();
      kind = "commit";
      defaultTitle = `Commit ${headSha.slice(0, 10)}`;
    } else {
      baseSha = assertSafeGitRef(target.baseSha, "baseSha");
      headSha = assertSafeGitRef(target.headSha, "headSha");
      kind = "range";
      defaultTitle = `Range ${baseSha.slice(0, 10)}..${headSha.slice(0, 10)}`;
    }

    const baseSnap = await buildPrSnapshot({
      repoPath,
      baseSha,
      headSha,
      prNumber: this.opts.prNumber,
      prTitle: this.opts.title ?? defaultTitle,
      prBody: this.opts.body ?? "",
      threatModelPath: this.opts.threatModelPath,
    });

    const staticAnalysis = this.opts.staticCheck
      ? await runStaticAnalysis({ repoPath, changedFiles: baseSnap.changedFiles })
      : undefined;

    const prSnapshot: PrSnapshot = staticAnalysis ? { ...baseSnap, staticAnalysis } : baseSnap;

    return {
      kind,
      repoPath,
      isRemoteUntrusted: this.opts.isRemoteUntrusted ?? false,
      prSnapshot,
      title: prSnapshot.prTitle,
      description: prSnapshot.prBody,
      baseSha: prSnapshot.baseSha,
      headSha: prSnapshot.headSha,
      prNumber: this.opts.prNumber,
    };
  }
}

export interface GitHubPrMetadata {
  number: number;
  title: string;
  body: string;
  baseSha: string;
  headSha: string;
  isCrossRepository?: boolean;
}

export interface GitHubPrContextSourceOptions {
  repoPath: string;
  prNumber: number;
  /** Optional `owner/repo` slug for GitHub REST API fallback (defaults to `process.env.GITHUB_REPOSITORY`). */
  repoSlug?: string;
  /** Optional GitHub token for REST API fallback (defaults to `process.env.GITHUB_TOKEN` / `GH_TOKEN`). */
  githubToken?: string;
  /** Optional GitHub REST API base URL (defaults to `process.env.GITHUB_API_URL` or `https://api.github.com`). */
  githubApiBaseUrl?: string;
  /** Optional fetch implementation for testing REST API fallback. */
  fetchImpl?: typeof fetch;
  /** Optional custom metadata fetcher (defaults to GitHub REST API when token+repoSlug available, else local `gh pr view`). */
  fetchPrMetadata?: (prNumber: number, repoPath: string) => Promise<GitHubPrMetadata>;
  threatModelPath?: string;
  staticCheck?: boolean;
  /** When true (default), checks out PR head into an ephemeral git worktree leaving local working tree untouched. */
  useEphemeralWorktree?: boolean;
}

const SAFE_REPO_SLUG_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;

async function fetchPrMetadataViaGitHubApi(params: {
  prNumber: number;
  repoSlug: string;
  githubToken: string;
  githubApiBaseUrl?: string;
  fetchImpl?: typeof fetch;
}): Promise<GitHubPrMetadata> {
  if (!Number.isInteger(params.prNumber) || params.prNumber < 1) {
    throw new Error(`Invalid pull request number: ${JSON.stringify(params.prNumber)}`);
  }
  const slug = params.repoSlug.trim();
  if (!SAFE_REPO_SLUG_RE.test(slug)) {
    throw new Error(`Invalid GitHub repository slug: ${JSON.stringify(params.repoSlug)}`);
  }
  const apiBase = (params.githubApiBaseUrl ?? process.env.GITHUB_API_URL ?? "https://api.github.com").replace(/\/+$/, "");
  const url = `${apiBase}/repos/${slug}/pulls/${params.prNumber}`;
  const fetchFn = params.fetchImpl ?? fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 20_000);
  timer.unref?.();
  try {
    const res = await fetchFn(url, {
      method: "GET",
      headers: {
        accept: "application/vnd.github+json",
        authorization: `Bearer ${params.githubToken}`,
        "x-github-api-version": "2022-11-28",
        "user-agent": "aesoteric-core",
      },
      signal: controller.signal,
    });
    if (!res.ok) {
      const rawBody = await res.text().catch(() => "");
      const redactedBody = rawBody
        .slice(0, 300)
        .split(params.githubToken)
        .join("[REDACTED]")
        .replace(/\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g, "[REDACTED]");
      throw new Error(
        `GitHub REST API GET ${url} failed with HTTP ${res.status}${redactedBody ? `: ${redactedBody}` : ""}`,
      );
    }
    const parsed = (await res.json()) as {
      number?: number;
      title?: string;
      body?: string | null;
      base?: { sha?: string; repo?: { full_name?: string } };
      head?: { sha?: string; repo?: { full_name?: string; fork?: boolean } | null };
    };
    const baseSha = parsed.base?.sha;
    const headSha = parsed.head?.sha;
    if (!baseSha || !headSha) {
      throw new Error(`GitHub REST API PR #${params.prNumber} did not return base.sha/head.sha`);
    }
    const baseRepo = parsed.base?.repo?.full_name;
    const headRepo = parsed.head?.repo?.full_name;
    const isDeletedForkHead = parsed.head?.repo === null;
    return {
      number: parsed.number ?? params.prNumber,
      title: parsed.title ?? `PR #${params.prNumber}`,
      body: parsed.body ?? "",
      baseSha,
      headSha,
      isCrossRepository:
        isDeletedForkHead ||
        Boolean(baseRepo && headRepo && baseRepo.toLowerCase() !== headRepo.toLowerCase()),
    };
  } finally {
    clearTimeout(timer);
  }
}

async function fetchPrMetadataViaGh(prNumber: number, repoPath: string): Promise<GitHubPrMetadata> {
  if (!Number.isInteger(prNumber) || prNumber < 1) {
    throw new Error(`Invalid pull request number: ${JSON.stringify(prNumber)}`);
  }
  const { stdout } = await execFileAsync(
    "gh",
    [
      "pr",
      "view",
      String(prNumber),
      "--json",
      "number,title,body,baseRefOid,headRefOid,isCrossRepository",
    ],
    {
      cwd: repoPath,
      timeout: 20_000,
      maxBuffer: 4 * 1024 * 1024,
    },
  );
  const parsed = JSON.parse(stdout) as {
    number?: number;
    title?: string;
    body?: string;
    baseRefOid?: string;
    headRefOid?: string;
    isCrossRepository?: boolean;
  };
  if (!parsed.baseRefOid || !parsed.headRefOid) {
    throw new Error(`gh pr view #${prNumber} did not return baseRefOid/headRefOid`);
  }
  return {
    number: parsed.number ?? prNumber,
    title: parsed.title ?? `PR #${prNumber}`,
    body: parsed.body ?? "",
    baseSha: parsed.baseRefOid,
    headSha: parsed.headRefOid,
    isCrossRepository: parsed.isCrossRepository,
  };
}

/**
 * Resolves a remote GitHub PR (`--pr <number>`) into an ephemeral detached worktree
 * (leaving the developer's local working tree untouched) and marks `isRemoteUntrusted: true`.
 */
export class GitHubPrContextSource implements ContextSource {
  constructor(private readonly opts: GitHubPrContextSourceOptions) {}

  async load(): Promise<WorkSnapshot> {
    const repoPath = fs.realpathSync(this.opts.repoPath);
    const resolvedRepoSlug = this.opts.repoSlug?.trim() || process.env.GITHUB_REPOSITORY?.trim();
    const resolvedToken =
      this.opts.githubToken?.trim() ||
      process.env.GITHUB_TOKEN?.trim() ||
      process.env.GH_TOKEN?.trim();

    const meta = this.opts.fetchPrMetadata
      ? await this.opts.fetchPrMetadata(this.opts.prNumber, repoPath)
      : resolvedRepoSlug && resolvedToken
        ? await fetchPrMetadataViaGitHubApi({
            prNumber: this.opts.prNumber,
            repoSlug: resolvedRepoSlug,
            githubToken: resolvedToken,
            githubApiBaseUrl: this.opts.githubApiBaseUrl,
            fetchImpl: this.opts.fetchImpl,
          })
        : await fetchPrMetadataViaGh(this.opts.prNumber, repoPath);
    const safeBase = assertSafeGitRef(meta.baseSha, "baseSha");
    const safeHead = assertSafeGitRef(meta.headSha, "headSha");

    let worktreePath = repoPath;
    let cleanup: (() => Promise<void>) | undefined;

    if (this.opts.useEphemeralWorktree !== false) {
      const wtDir = fs.mkdtempSync(path.join(os.tmpdir(), `aesoteric-pr-${meta.number}-`));
      try {
        await runReadOnlyGit(repoPath, ["worktree", "add", "--detach", wtDir, safeHead]);
        worktreePath = wtDir;
        cleanup = async () => {
          try {
            await runReadOnlyGit(repoPath, ["worktree", "remove", "--force", wtDir]);
          } catch {
            fs.rmSync(wtDir, { recursive: true, force: true });
          }
        };
      } catch (err) {
        fs.rmSync(wtDir, { recursive: true, force: true });
        const detail = err instanceof Error ? err.message : String(err);
        throw new Error(
          `Failed to create ephemeral worktree for PR #${meta.number} at ${safeHead.slice(0, 12)}: ${detail}. ` +
            `Hint: ensure the PR commit is fetched locally (e.g. 'git fetch origin pull/${meta.number}/head').`,
        );
      }
    }

    try {
      const prSnapshot = await buildPrSnapshot({
        repoPath: worktreePath,
        baseSha: safeBase,
        headSha: safeHead,
        prNumber: meta.number,
        prTitle: meta.title,
        prBody: meta.body,
        threatModelPath: this.opts.threatModelPath,
      });

      const staticAnalysis = this.opts.staticCheck
        ? await runStaticAnalysis({ repoPath: worktreePath, changedFiles: prSnapshot.changedFiles })
        : undefined;

      return {
        kind: "pr",
        repoPath: worktreePath,
        isRemoteUntrusted: true,
        prSnapshot: staticAnalysis ? { ...prSnapshot, staticAnalysis } : prSnapshot,
        title: meta.title,
        description: meta.body,
        baseSha: safeBase,
        headSha: safeHead,
        prNumber: meta.number,
        cleanup,
      };
    } catch (err) {
      if (cleanup) await cleanup();
      throw err;
    }
  }
}

/**
 * Full-repository context source (for Daybreak threat-model / scan workflows).
 */
export class RepoContextSource implements ContextSource {
  constructor(
    private readonly opts: {
      repoPath: string;
      headSha?: string;
      title?: string;
    },
  ) {}

  async load(): Promise<WorkSnapshot> {
    const repoPath = fs.realpathSync(this.opts.repoPath);
    const headSha = this.opts.headSha
      ? assertSafeGitRef(this.opts.headSha, "headSha")
      : (await runReadOnlyGit(repoPath, ["rev-parse", "HEAD"]).catch(() => "HEAD")).trim();
    return {
      kind: "repo",
      repoPath,
      isRemoteUntrusted: false,
      title: this.opts.title ?? path.basename(repoPath),
      description: "",
      headSha,
    };
  }
}

export interface UltrareviewBundleContextSourceOptions {
  repoPath: string;
  baseRef?: string;
  note?: string;
  maxBundleBytes?: number;
}

/**
 * Ultrareview local bundle context source:
 * - Includes committed + staged/uncommitted tracked files.
 * - Applies filename/path denylist AND gitleaks-style content secret scanner to BOTH committed and uncommitted files.
 * - Enforces `<100 MB` size cap and reports every stripped path (`strippedPaths`) for terminal disclosure.
 */
export class UltrareviewBundleContextSource implements ContextSource {
  constructor(private readonly opts: UltrareviewBundleContextSourceOptions) {}

  async load(): Promise<WorkSnapshot> {
    const repoPath = fs.realpathSync(this.opts.repoPath);
    const maxBytes = this.opts.maxBundleBytes ?? MAX_ULTRAREVIEW_BUNDLE_BYTES;

    const trackedRaw = await runReadOnlyGit(repoPath, ["ls-files", "-z"]);
    const trackedFiles = trackedRaw
      .split("\0")
      .map((f) => normalizeRepoPath(f))
      .filter(Boolean);

    const strippedPaths: StrippedPathNotice[] = [];
    let totalBytes = 0;

    for (const relPath of trackedFiles) {
      const deniedReason = matchSecretDeniedPath(relPath);
      if (deniedReason) {
        strippedPaths.push({ path: relPath, reason: deniedReason });
        continue;
      }

      const fullPath = path.resolve(repoPath, relPath);
      if (fullPath !== repoPath && !fullPath.startsWith(repoPath + path.sep)) {
        strippedPaths.push({ path: relPath, reason: "path escapes repository root" });
        continue;
      }

      let st: fs.Stats;
      try {
        st = fs.lstatSync(fullPath);
      } catch {
        continue;
      }
      if (st.isSymbolicLink() || !st.isFile()) continue;

      if (st.size <= 1024 * 1024) {
        try {
          const buf = fs.readFileSync(fullPath);
          const sample = buf.subarray(0, Math.min(buf.length, 4096));
          if (!sample.includes(0)) {
            const matches = scanContentForSecrets(buf.toString("utf8"));
            if (matches.length > 0) {
              strippedPaths.push({
                path: relPath,
                reason: `content secret detected (${matches.map((m) => m.ruleId).join(", ")})`,
              });
              continue;
            }
          }
        } catch {
          continue;
        }
      }

      totalBytes += st.size;
      if (totalBytes > maxBytes) {
        throw new Error(
          `Ultrareview bundle exceeds maximum size (${totalBytes} bytes > ${maxBytes} byte limit)`,
        );
      }
    }

    const diffSource = new GitDiffContextSource({
      repoPath,
      target: this.opts.baseRef ? { mode: "base", baseRef: this.opts.baseRef } : { mode: "uncommitted" },
      title: this.opts.note ? `Ultrareview: ${this.opts.note}` : "Local Ultrareview",
      body: this.opts.note ?? "",
    });
    const inner = await diffSource.load();

    return {
      ...inner,
      kind: "ultrareview_bundle",
      strippedPaths,
      bundleBytes: totalBytes,
    };
  }
}
