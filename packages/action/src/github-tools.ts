import crypto from "node:crypto";
import fs from "node:fs";
import {
  buildGitHubInlineComments,
  type Finding,
  type GitHubInlineComment,
} from "@aesoteric/core";
import { redactActionSecrets } from "./security.js";
import type { GitHubPullRequestPayload } from "./types.js";

const SAFE_REPO_SLUG_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const MAX_INLINE_COMMENTS = 30;
const MAX_COMMENT_PAGES = 20;

export interface GitHubClientOptions {
  token: string;
  repository: string;
  apiUrl?: string;
  serverUrl?: string;
  fetchImpl?: typeof fetch;
  /** Secrets redacted from every outbound comment/review body. */
  redactSecrets?: readonly (string | undefined)[];
}

export interface StickyCommentResult {
  id: number;
  url: string;
  updated: boolean;
}

export interface PullRequestReviewPostResult {
  reviewId?: number;
  reviewUrl?: string;
  inlinePosted: number;
  offDiffCount: number;
  fallbackToSummaryOnly: boolean;
  error?: string;
}

interface GitHubIssueCommentItem {
  id: number;
  body?: string;
  html_url?: string;
  user?: {
    login?: string;
    type?: string;
  };
}

class GitHubHttpError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.name = "GitHubHttpError";
    this.status = status;
  }
}

export function formatStickyMarker(stickyKey: string): string {
  const safe = stickyKey.trim().replace(/[^a-zA-Z0-9._:-]+/g, "-") || "default";
  return `<!-- aesoteric-action-sticky: ${safe} -->`;
}

/**
 * Extracts a safe same-origin `rel="next"` pagination URL from a GitHub `Link` header.
 */
export function parseNextLinkUrl(linkHeader: string | null, expectedOrigin: string): string | undefined {
  if (!linkHeader) return undefined;
  const parts = linkHeader.split(",");
  for (const part of parts) {
    const match = part.match(/<([^>]+)>\s*;\s*rel="next"/i);
    if (!match) continue;
    try {
      const parsed = new URL(match[1]);
      if (parsed.origin === expectedOrigin) {
        return parsed.toString();
      }
    } catch {
      return undefined;
    }
  }
  return undefined;
}

/**
 * Builds a safe 1-click GitHub Compare / Create PR URL for a pinned branch.
 */
export function buildCreatePrUrl(params: {
  serverUrl?: string;
  repository: string;
  baseBranch: string;
  headBranch: string;
  title?: string;
  body?: string;
}): string {
  if (!SAFE_REPO_SLUG_RE.test(params.repository.trim())) {
    throw new Error(`Invalid repository slug: ${JSON.stringify(params.repository)}`);
  }
  const server = (params.serverUrl ?? "https://github.com").replace(/\/+$/, "");
  const base = encodeURIComponent(params.baseBranch.trim());
  const head = encodeURIComponent(params.headBranch.trim());
  const url = new URL(`${server}/${params.repository.trim()}/compare/${base}...${head}`);
  url.searchParams.set("expand", "1");
  if (params.title?.trim()) {
    url.searchParams.set("title", params.title.trim().slice(0, 180));
  }
  if (params.body?.trim()) {
    url.searchParams.set("body", params.body.trim().slice(0, 1500));
  }
  return url.toString();
}

export class GitHubActionClient {
  private readonly token: string;
  private readonly repository: string;
  private readonly apiUrl: string;
  private readonly apiOrigin: string;
  private readonly fetchFn: typeof fetch;
  private readonly redactSecrets: readonly (string | undefined)[];
  private cachedAuthLogin: string | null | undefined = undefined;

  constructor(options: GitHubClientOptions) {
    const repo = options.repository.trim();
    if (!SAFE_REPO_SLUG_RE.test(repo)) {
      throw new Error(`Invalid GitHub repository slug: ${JSON.stringify(options.repository)}`);
    }
    this.token = options.token.trim();
    this.repository = repo;
    this.apiUrl = (options.apiUrl ?? "https://api.github.com").replace(/\/+$/, "");
    this.apiOrigin = new URL(this.apiUrl).origin;
    this.fetchFn = options.fetchImpl ?? fetch;
    this.redactSecrets = [options.token, ...(options.redactSecrets ?? [])];
  }

  private async requestWithHeaders<T>(
    method: string,
    urlOrPath: string,
    body?: unknown,
  ): Promise<{ data: T; headers: Headers }> {
    const url = urlOrPath.startsWith("http://") || urlOrPath.startsWith("https://")
      ? urlOrPath
      : `${this.apiUrl}${urlOrPath}`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 20_000);
    timer.unref?.();
    try {
      const res = await this.fetchFn(url, {
        method,
        headers: {
          accept: "application/vnd.github+json",
          authorization: `Bearer ${this.token}`,
          "x-github-api-version": "2022-11-28",
          "user-agent": "aesoteric-action/1.1.0",
          ...(body !== undefined ? { "content-type": "application/json" } : {}),
        },
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
        signal: controller.signal,
      });
      if (!res.ok) {
        const text = await res.text().catch(() => "");
        const safeSnippet = redactActionSecrets(text.slice(0, 300), this.redactSecrets);
        throw new GitHubHttpError(
          res.status,
          `GitHub API ${method} ${urlOrPath} failed (${res.status}): ${safeSnippet}`,
        );
      }
      if (res.status === 204) {
        return { data: undefined as T, headers: res.headers };
      }
      return { data: (await res.json()) as T, headers: res.headers };
    } finally {
      clearTimeout(timer);
    }
  }

  private async request<T>(method: string, urlOrPath: string, body?: unknown): Promise<T> {
    const res = await this.requestWithHeaders<T>(method, urlOrPath, body);
    return res.data;
  }

  async getPullRequest(prNumber: number): Promise<GitHubPullRequestPayload> {
    if (!Number.isInteger(prNumber) || prNumber < 1) {
      throw new Error(`Invalid pull request number: ${JSON.stringify(prNumber)}`);
    }
    return await this.request<GitHubPullRequestPayload>(
      "GET",
      `/repos/${this.repository}/pulls/${prNumber}`,
    );
  }

  async getCollaboratorPermission(username: string): Promise<string> {
    const cleanUser = username.trim();
    if (!cleanUser || !/^[A-Za-z0-9-]+(?:\[bot\])?$/.test(cleanUser)) {
      return "none";
    }
    try {
      const data = await this.request<{ permission?: string }>(
        "GET",
        `/repos/${this.repository}/collaborators/${encodeURIComponent(cleanUser)}/permission`,
      );
      return data.permission ?? "none";
    } catch {
      return "none";
    }
  }

  private async getAuthenticatedLoginBestEffort(): Promise<string | null> {
    if (this.cachedAuthLogin !== undefined) {
      return this.cachedAuthLogin;
    }
    try {
      const user = await this.request<{ login?: string }>("GET", "/user");
      this.cachedAuthLogin = user.login?.trim().toLowerCase() || null;
    } catch {
      // Installation / GITHUB_TOKEN returns 403 on /user; fall back cleanly to Bot-author matching
      this.cachedAuthLogin = null;
    }
    return this.cachedAuthLogin;
  }

  private isTrustedStickyAuthor(comment: GitHubIssueCommentItem, authLogin: string | null): boolean {
    const login = comment.user?.login?.trim().toLowerCase();
    const type = comment.user?.type?.trim();
    if (type === "Bot" || (login && login.endsWith("[bot]"))) {
      return true;
    }
    if (authLogin && login && login === authLogin) {
      return true;
    }
    return false;
  }

  private async listAllIssueComments(issueNumber: number): Promise<GitHubIssueCommentItem[]> {
    const comments: GitHubIssueCommentItem[] = [];
    let nextUrl: string | undefined = `/repos/${this.repository}/issues/${issueNumber}/comments?per_page=100`;

    for (let page = 0; page < MAX_COMMENT_PAGES && nextUrl; page++) {
      const { data, headers } = await this.requestWithHeaders<GitHubIssueCommentItem[]>("GET", nextUrl);
      if (Array.isArray(data)) {
        comments.push(...data);
      }
      nextUrl = parseNextLinkUrl(headers.get("link"), this.apiOrigin);
    }

    return comments;
  }

  async upsertStickyComment(params: {
    issueNumber: number;
    stickyKey: string;
    body: string;
  }): Promise<StickyCommentResult> {
    const marker = formatStickyMarker(params.stickyKey);
    const safeBody = redactActionSecrets(`${params.body.trim()}\n\n${marker}`, this.redactSecrets);

    const [existing, authLogin] = await Promise.all([
      this.listAllIssueComments(params.issueNumber),
      this.getAuthenticatedLoginBestEffort(),
    ]);

    const match = existing.find(
      (c) =>
        typeof c.body === "string" &&
        c.body.includes(marker) &&
        this.isTrustedStickyAuthor(c, authLogin),
    );

    if (match) {
      try {
        const updated = await this.request<{ id: number; html_url: string }>(
          "PATCH",
          `/repos/${this.repository}/issues/comments/${match.id}`,
          { body: safeBody },
        );
        return { id: updated.id, url: updated.html_url, updated: true };
      } catch (err) {
        if (!(err instanceof GitHubHttpError && (err.status === 403 || err.status === 404))) {
          throw err;
        }
        // Fall through to POST a fresh comment if the matched comment was deleted or uneditable
      }
    }

    const created = await this.request<{ id: number; html_url: string }>(
      "POST",
      `/repos/${this.repository}/issues/${params.issueNumber}/comments`,
      { body: safeBody },
    );
    return { id: created.id, url: created.html_url, updated: false };
  }

  async postPullRequestInlineReview(params: {
    prNumber: number;
    commitId: string;
    findings: readonly Finding[];
    unifiedDiff: string;
    summaryBody: string;
  }): Promise<PullRequestReviewPostResult> {
    const { inlineComments, offDiffFindings } = buildGitHubInlineComments(
      params.findings,
      params.unifiedDiff,
    );
    const capped: GitHubInlineComment[] = inlineComments.slice(0, MAX_INLINE_COMMENTS).map((c) => ({
      ...c,
      body: redactActionSecrets(c.body, this.redactSecrets),
    }));

    if (capped.length === 0) {
      return {
        inlinePosted: 0,
        offDiffCount: offDiffFindings.length,
        fallbackToSummaryOnly: false,
      };
    }

    const safeSummary = redactActionSecrets(params.summaryBody, this.redactSecrets);

    try {
      const review = await this.request<{ id: number; html_url?: string }>(
        "POST",
        `/repos/${this.repository}/pulls/${params.prNumber}/reviews`,
        {
          commit_id: params.commitId,
          body: safeSummary,
          event: "COMMENT",
          comments: capped,
        },
      );
      return {
        reviewId: review.id,
        reviewUrl: review.html_url,
        inlinePosted: capped.length,
        offDiffCount: offDiffFindings.length + Math.max(0, inlineComments.length - capped.length),
        fallbackToSummaryOnly: false,
      };
    } catch (err) {
      const safeErr = redactActionSecrets(
        err instanceof Error ? err.message : String(err),
        this.redactSecrets,
      );
      return {
        inlinePosted: 0,
        offDiffCount: params.findings.length,
        fallbackToSummaryOnly: true,
        error: safeErr,
      };
    }
  }
}

/**
 * Writes key/value pairs to `GITHUB_OUTPUT` using randomized heredoc delimiters
 * (immune to newline / delimiter injection) after scrubbing secrets.
 */
export function writeGitHubOutputs(
  outputPath: string,
  outputs: Record<string, string | undefined>,
  explicitSecrets: readonly (string | undefined)[] = [],
): void {
  const lines: string[] = [];
  for (const [key, rawVal] of Object.entries(outputs)) {
    if (rawVal === undefined) continue;
    if (!/^[A-Za-z_][A-Za-z0-9_-]*$/.test(key)) {
      throw new Error(`Invalid GitHub output key: ${JSON.stringify(key)}`);
    }
    const safeVal = redactActionSecrets(rawVal, explicitSecrets);
    const delim = `aesodelim_${crypto.randomBytes(8).toString("hex")}`;
    lines.push(`${key}<<${delim}\n${safeVal}\n${delim}\n`);
  }
  if (lines.length > 0) {
    fs.appendFileSync(outputPath, lines.join(""), "utf8");
  }
}

/**
 * Appends redacted Markdown to `GITHUB_STEP_SUMMARY`.
 */
export function writeStepSummary(
  summaryPath: string,
  markdown: string,
  explicitSecrets: readonly (string | undefined)[] = [],
): void {
  const safe = redactActionSecrets(markdown, explicitSecrets);
  fs.appendFileSync(summaryPath, `${safe.trim()}\n\n`, "utf8");
}
