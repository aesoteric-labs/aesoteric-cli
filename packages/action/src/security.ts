import {
  assertWriteAuthorized,
  createGitHubWriteAuthorization,
  evaluateWriteAuthorization,
  type WriteAuthorization,
  type WriteAuthorizationDecision,
  type WriteTargetKind,
} from "@aesoteric/core";
import type { ActionInputs, ActionRuntimeContext } from "./types.js";

const SAFE_BRANCH_RE = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/;
const PROTECTED_BRANCH_NAMES = new Set(["main", "master", "head"]);

const SECRET_PATTERNS: ReadonlyArray<{ label: string; re: RegExp; replacement?: string }> = [
  {
    label: "private-key-block",
    re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/g,
    replacement: "[REDACTED_SECRET]",
  },
  {
    label: "auth-header-token",
    re: /\b((?:Bearer|Basic)\s+)[A-Za-z0-9._~+/=-]{12,}\b/gi,
    replacement: "$1[REDACTED_SECRET]",
  },
  { label: "aesoteric-key", re: /\baesk-[A-Za-z0-9_-]{12,}\b/g },
  { label: "openai-anthropic-key", re: /\bsk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{16,}\b/g },
  { label: "github-token", re: /\b(?:gh[pousr])_[A-Za-z0-9]{20,}\b/g },
  { label: "github-pat", re: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g },
  { label: "aws-access-key", re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { label: "slack-token", re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g },
  {
    label: "env-secret-assignment",
    re: /\b((?:[A-Z0-9_]*?(?:API_KEY|ACCESS_TOKEN|AUTH_TOKEN|SECRET_KEY|CLIENT_SECRET|PRIVATE_KEY|SIGNING_SECRET|WEBHOOK_SECRET|PASSWORD|PASSWD))\s*[:=]\s*["']?)([^\s"'`;]{8,})(["']?)/gi,
    replacement: "$1[REDACTED_SECRET]$3",
  },
];

/**
 * Collects all runtime secret values from Action inputs and environment variables
 * so every outbound surface scrubs them (including encoded variants).
 */
export function collectRuntimeSecrets(
  inputs?: Partial<Pick<ActionInputs, "apiKey" | "githubToken">>,
  env: NodeJS.ProcessEnv = process.env,
): string[] {
  const raw = [
    inputs?.apiKey,
    inputs?.githubToken,
    env.AESOTERIC_API_KEY,
    env.GITHUB_TOKEN,
    env.GH_TOKEN,
    env.INPUT_API_KEY,
    env.INPUT_GITHUB_TOKEN,
  ];
  const deduped = new Set<string>();
  for (const val of raw) {
    const trimmed = val?.trim();
    if (trimmed && trimmed.length >= 6) {
      deduped.add(trimmed);
    }
  }
  return [...deduped];
}

/**
 * Escapes GitHub Actions workflow command data (`::error::`, `::warning::`, `::notice::`)
 * so untrusted strings cannot inject new workflow commands via newlines or `%` sequences.
 */
export function escapeWorkflowCommandData(value: string): string {
  return value.replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
}

/**
 * Validates and pins a target push branch (`pinPushBranch`):
 * - Rejects protected default branches (`main`, `master`, `HEAD`, and repository's `default_branch`),
 *   ref traversal (`..`), trailing `.` / `/.`, leading dashes, `refs/` prefixes, and unsafe characters.
 */
export function validatePushBranch(branch: string, defaultBranch?: string): string {
  const trimmed = branch.trim();
  if (!trimmed) {
    throw new Error("push_branch must not be empty");
  }
  if (
    trimmed.startsWith("-") ||
    trimmed.startsWith("/") ||
    trimmed.endsWith("/") ||
    trimmed.endsWith(".") ||
    trimmed.includes("/.") ||
    trimmed.endsWith(".lock") ||
    trimmed.includes("..") ||
    trimmed.includes("//") ||
    trimmed.includes("@{") ||
    trimmed.startsWith("refs/") ||
    !SAFE_BRANCH_RE.test(trimmed)
  ) {
    throw new Error(`Unsafe push_branch ref rejected: ${JSON.stringify(branch)}`);
  }
  const lower = trimmed.toLowerCase();
  if (
    PROTECTED_BRANCH_NAMES.has(lower) ||
    (defaultBranch?.trim() && lower === defaultBranch.trim().toLowerCase())
  ) {
    throw new Error(`Refusing to target protected branch '${trimmed}' via push_branch`);
  }
  return trimmed;
}

function expandSecretVariants(secret: string): string[] {
  const variants = new Set<string>([secret]);
  const encodedUri = encodeURIComponent(secret);
  if (encodedUri !== secret) variants.add(encodedUri);

  for (const base of [secret, `x-access-token:${secret}`]) {
    const b64 = Buffer.from(base, "utf8").toString("base64");
    const b64NoPad = b64.replace(/=+$/, "");
    const b64Url = Buffer.from(base, "utf8").toString("base64url");
    variants.add(b64);
    if (b64NoPad.length >= 8) variants.add(b64NoPad);
    variants.add(b64Url);
  }
  return [...variants].sort((a, b) => b.length - a.length);
}

/**
 * Fail-closed secret scrubber applied to EVERY posted GitHub comment, step summary,
 * and workflow output so API keys or tokens (including base64/base64url/URI-encoded forms
 * and truncated private keys) can never leak into PR comments or logs.
 */
export function redactActionSecrets(
  text: string,
  explicitSecrets: readonly (string | undefined)[] = [],
): string {
  let out = text;
  const allVariants = new Set<string>();
  for (const rawSecret of explicitSecrets) {
    const secret = rawSecret?.trim();
    if (!secret || secret.length < 6) continue;
    for (const v of expandSecretVariants(secret)) {
      allVariants.add(v);
    }
  }
  for (const variant of [...allVariants].sort((a, b) => b.length - a.length)) {
    if (out.includes(variant)) {
      out = out.split(variant).join("[REDACTED_SECRET]");
    }
  }
  for (const { re, replacement } of SECRET_PATTERNS) {
    out = out.replace(re, replacement ?? "[REDACTED_SECRET]");
  }
  return out;
}

export interface ActionSecurityGateInput {
  ctx: ActionRuntimeContext;
  inputs: Pick<
    ActionInputs,
    | "writeMode"
    | "allowBash"
    | "allowForkPrs"
    | "allowPublicTagMentions"
    | "restrictUntrustedPrs"
    | "pushBranch"
  >;
  isForkPr: boolean;
  isPullRequest: boolean;
  resolvedMode: "review" | "agent" | "tag";
  /** Collaborator permission from GitHub API (`admin` | `maintain` | `write` | `triage` | `read` | `none`). */
  actorPermission?: string;
}

export interface ActionSecurityGateResult {
  allowed: boolean;
  writeAuthorization?: WriteAuthorization;
  pinnedPushBranch?: string;
  decision?: WriteAuthorizationDecision;
  denyCode?: string;
  denyReason?: string;
}

const WRITE_PERMISSIONS = new Set(["admin", "maintain", "write"]);

export function hasWriteCollaboratorPermission(permission: string | undefined): boolean {
  if (!permission) return false;
  return WRITE_PERMISSIONS.has(permission.trim().toLowerCase());
}

/**
 * Evaluates hard technical security boundaries for GitHub Action execution BEFORE any LLM call:
 * 1. Cross-repo fork PRs are denied by default (`allow_fork_prs: false`) and NEVER allowed write mode.
 * 2. Interactive `tag` (`@aesoteric`) mode requires a verified human collaborator with write/maintain/admin
 *    access by default (`allow_public_tag_mentions: false`) so external users on public repos cannot
 *    burn API credits or query repository code.
 * 3. Read-only `review` mode NEVER receives write tools.
 * 4. Any `writeMode: true` request delegates directly to `@aesoteric/core`'s
 *    `createGitHubWriteAuthorization()` + `evaluateWriteAuthorization()` — rejecting bots,
 *    fork authors, and actors without verified repository write permission.
 * 5. `pushBranch` is validated via `validatePushBranch()` against protected & default branches.
 */
export function evaluateActionSecurityGate(input: ActionSecurityGateInput): ActionSecurityGateResult {
  const { ctx, inputs, isForkPr, isPullRequest, resolvedMode, actorPermission } = input;
  const defaultBranch = ctx.eventPayload.repository?.default_branch;

  let pinnedPushBranch: string | undefined;
  if (inputs.pushBranch?.trim()) {
    try {
      pinnedPushBranch = validatePushBranch(inputs.pushBranch, defaultBranch);
    } catch (err) {
      return {
        allowed: false,
        denyCode: "UNSAFE_PUSH_BRANCH",
        denyReason: err instanceof Error ? err.message : String(err),
      };
    }
  }

  // Block untrusted cross-repository fork PRs unless explicitly opted in for read-only
  if (isForkPr && !inputs.allowForkPrs) {
    return {
      allowed: false,
      denyCode: "FORK_PR_BLOCKED",
      denyReason:
        "Refusing to run on cross-repository fork PR because allow_fork_prs is false.",
    };
  }

  const hasWriteAccess = hasWriteCollaboratorPermission(actorPermission);

  // Interactive `tag` mode gate: block bots and require collaborator write/maintain/admin access
  // unless `allow_public_tag_mentions: true` is explicitly opted in (read-only only).
  if (resolvedMode === "tag") {
    if (ctx.actorIsBot || !ctx.actor.trim()) {
      return {
        allowed: false,
        denyCode: "BOT_ACTOR_DENIED",
        denyReason: "Interactive @aesoteric tag mode refuses bot or anonymous actors.",
      };
    }
    if (!hasWriteAccess && !inputs.allowPublicTagMentions) {
      return {
        allowed: false,
        denyCode: "TAG_ACTOR_UNAUTHORIZED",
        denyReason:
          `Interactive @aesoteric tag mode denied for actor '${ctx.actor}' (permission='${actorPermission ?? "none"}'). ` +
          `Requires write/maintain/admin collaborator access (or explicit allow_public_tag_mentions: true for read-only).`,
      };
    }
  }

  // Read-only review mode or read-only agent/tag mode never grants write tools
  if (resolvedMode === "review" || !inputs.writeMode) {
    return {
      allowed: true,
      ...(pinnedPushBranch ? { pinnedPushBranch } : {}),
    };
  }

  // Write mode requested in agent or tag mode: NEVER permitted on fork PRs
  if (isForkPr) {
    return {
      allowed: false,
      denyCode: "FORK_PR_WRITE_DENIED",
      denyReason: "Write mode is strictly prohibited on cross-repository fork PRs.",
    };
  }

  const targetKind: WriteTargetKind = isPullRequest
    ? "pr"
    : ctx.eventName === "issues" || ctx.eventName === "issue_comment"
      ? "issue"
      : "local_repo";

  const auth = createGitHubWriteAuthorization({
    login: ctx.actor,
    hasRepoWriteAccess: hasWriteAccess,
    isBot: ctx.actorIsBot,
    isForkAuthor: isForkPr,
    targetKind,
    sandboxed: !inputs.restrictUntrustedPrs,
    explicitOptIn: inputs.writeMode,
  });

  const decision = evaluateWriteAuthorization(auth);
  if (!decision.allowed) {
    return {
      allowed: false,
      decision,
      denyCode: decision.code,
      denyReason: decision.reason,
    };
  }

  assertWriteAuthorized(auth);

  return {
    allowed: true,
    writeAuthorization: auth,
    decision,
    ...(pinnedPushBranch ? { pinnedPushBranch } : {}),
  };
}
