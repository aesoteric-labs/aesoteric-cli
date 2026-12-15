/**
 * Core Write-Actor Authorization Gate.
 *
 * Security boundary (explicitly NOT prompt-only):
 * 1. Read-only review runs NEVER receive write, push, or shell execution tools.
 * 2. Write-capable runs (`--fix`, `workflows/agent` write mode, `remediate`, `tag` mode)
 *    require a validated `WriteAuthorization` grant.
 * 3. Direct host working-tree writes / test execution are permitted ONLY for the developer's
 *    own local targets (`uncommitted`, `base`, `commit`, `local_repo`).
 *    Remote untrusted targets (`pr`, `issue`, `untrusted_bundle`) MUST execute inside an
 *    isolated `SandboxRunner` (`sandboxed: true`) or be refused.
 * 4. Optional proof-gate enforcement requires verified execution proof before write promotion.
 */

export type WriteTargetKind =
  | "uncommitted"
  | "base"
  | "commit"
  | "local_repo"
  | "pr"
  | "issue"
  | "untrusted_bundle";

export type WriteActor =
  | {
      kind: "local_user";
      isBot?: false;
    }
  | {
      kind: "verified_human";
      login: string;
      hasRepoWriteAccess: boolean;
      isBot: boolean;
      isForkAuthor?: boolean;
    }
  | {
      kind: "bot" | "anonymous";
      login?: string;
      isBot: true;
    };

export interface ProofGateStatus {
  required: boolean;
  verified: boolean;
  commandsExecuted?: number;
  reason?: string;
}

export interface WriteAuthorization {
  mode: "read-only" | "write";
  explicitOptIn: boolean;
  targetKind: WriteTargetKind;
  actor: WriteActor;
  /** True when write/exec operations run exclusively inside an air-gapped SandboxRunner. */
  sandboxed: boolean;
  /** Optional proof-gate check (e.g., empirical PoC or post-edit test run verified). */
  proofGate?: ProofGateStatus;
}

export interface WriteAuthorizationDecision {
  allowed: boolean;
  code:
    | "ALLOWED"
    | "READ_ONLY_DEFAULT"
    | "MISSING_OPT_IN"
    | "BOT_ACTOR_DENIED"
    | "INSUFFICIENT_REPO_PERMISSION"
    | "FORK_AUTHOR_DENIED"
    | "REMOTE_TARGET_REQUIRES_SANDBOX"
    | "PROOF_GATE_UNVERIFIED";
  reason: string;
}

export class WriteAuthorizationError extends Error {
  readonly code: WriteAuthorizationDecision["code"];
  constructor(decision: WriteAuthorizationDecision) {
    super(decision.reason);
    this.name = "WriteAuthorizationError";
    this.code = decision.code;
  }
}

const REMOTE_UNTRUSTED_TARGETS: ReadonlySet<WriteTargetKind> = new Set([
  "pr",
  "issue",
  "untrusted_bundle",
]);

export function isRemoteUntrustedTarget(targetKind: WriteTargetKind): boolean {
  return REMOTE_UNTRUSTED_TARGETS.has(targetKind);
}

/**
 * Evaluates whether a write or command-execution action is authorized.
 */
export function evaluateWriteAuthorization(
  auth: WriteAuthorization | undefined,
): WriteAuthorizationDecision {
  if (!auth || auth.mode !== "write") {
    return {
      allowed: false,
      code: "READ_ONLY_DEFAULT",
      reason:
        "Write/exec action denied: read-only mode is the default. Explicitly opt in to write mode with a valid WriteAuthorization.",
    };
  }

  if (!auth.explicitOptIn) {
    return {
      allowed: false,
      code: "MISSING_OPT_IN",
      reason:
        "Write/exec action denied: explicit user opt-in (e.g. --fix / --write) is required.",
    };
  }

  if (auth.actor.kind === "bot" || auth.actor.kind === "anonymous" || auth.actor.isBot) {
    return {
      allowed: false,
      code: "BOT_ACTOR_DENIED",
      reason:
        "Write/exec action denied: bot or anonymous actors are never permitted to trigger write actions.",
    };
  }

  if (auth.actor.kind === "verified_human") {
    if (auth.actor.isForkAuthor) {
      return {
        allowed: false,
        code: "FORK_AUTHOR_DENIED",
        reason: `Write/exec action denied for fork author '${auth.actor.login}'.`,
      };
    }
    if (!auth.actor.hasRepoWriteAccess) {
      return {
        allowed: false,
        code: "INSUFFICIENT_REPO_PERMISSION",
        reason: `Write/exec action denied: actor '${auth.actor.login}' does not have repository write access.`,
      };
    }
  }

  if (isRemoteUntrustedTarget(auth.targetKind) && !auth.sandboxed) {
    return {
      allowed: false,
      code: "REMOTE_TARGET_REQUIRES_SANDBOX",
      reason:
        `Write/exec action denied on remote untrusted target '${auth.targetKind}': ` +
        `direct host working-tree writes and host test execution are prohibited. ` +
        `Run inside an air-gapped DockerSandboxRunner (--network=none) instead.`,
    };
  }

  if (auth.proofGate?.required && !auth.proofGate.verified) {
    return {
      allowed: false,
      code: "PROOF_GATE_UNVERIFIED",
      reason:
        auth.proofGate.reason ??
        "Write/exec action denied: required proof gate has not been satisfied (run verification command first).",
    };
  }

  return {
    allowed: true,
    code: "ALLOWED",
    reason: "Write authorization granted.",
  };
}

/**
 * Throws `WriteAuthorizationError` if write/exec authorization fails.
 */
export function assertWriteAuthorized(auth: WriteAuthorization | undefined): void {
  const decision = evaluateWriteAuthorization(auth);
  if (!decision.allowed) {
    throw new WriteAuthorizationError(decision);
  }
}

/**
 * Convenience builder for local developer `--fix` / `--write` invocations.
 */
export function createLocalWriteAuthorization(params: {
  targetKind: WriteTargetKind;
  sandboxed?: boolean;
  proofGate?: ProofGateStatus;
}): WriteAuthorization {
  return {
    mode: "write",
    explicitOptIn: true,
    targetKind: params.targetKind,
    actor: { kind: "local_user", isBot: false },
    sandboxed: params.sandboxed ?? false,
    ...(params.proofGate ? { proofGate: params.proofGate } : {}),
  };
}

/**
 * Convenience builder for GitHub Actions / GitHub Automation write invocations (`aesoteric-action`).
 * Rejects bots, fork authors, and actors without repository write access when evaluated via
 * `evaluateWriteAuthorization()` / `assertWriteAuthorized()`.
 */
export function createGitHubWriteAuthorization(params: {
  login: string;
  hasRepoWriteAccess: boolean;
  isBot: boolean;
  isForkAuthor?: boolean;
  targetKind: WriteTargetKind;
  sandboxed?: boolean;
  explicitOptIn?: boolean;
  proofGate?: ProofGateStatus;
}): WriteAuthorization {
  const trimmedLogin = params.login.trim();
  const isBotActor =
    params.isBot ||
    !trimmedLogin ||
    trimmedLogin.endsWith("[bot]") ||
    trimmedLogin.toLowerCase() === "github-actions";
  return {
    mode: "write",
    explicitOptIn: params.explicitOptIn ?? true,
    targetKind: params.targetKind,
    actor: isBotActor
      ? { kind: "bot", login: trimmedLogin || undefined, isBot: true }
      : {
          kind: "verified_human",
          login: trimmedLogin,
          hasRepoWriteAccess: params.hasRepoWriteAccess,
          isBot: false,
          ...(params.isForkAuthor !== undefined ? { isForkAuthor: params.isForkAuthor } : {}),
        },
    sandboxed: params.sandboxed ?? false,
    ...(params.proofGate ? { proofGate: params.proofGate } : {}),
  };
}
