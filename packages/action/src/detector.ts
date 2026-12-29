import type {
  ActionInputs,
  ActionRuntimeContext,
  GitHubEventPayload,
  ResolvedActionMode,
} from "./types.js";

export interface ModeDetectionResult {
  mode: ResolvedActionMode;
  reason: string;
  triggerText?: string;
  issueNumber?: number;
  isPullRequest: boolean;
  isForkPr: boolean;
}

/**
 * Strips fenced code blocks and inline code spans so mentioning `@aesoteric` inside
 * code examples or documentation does not falsely trigger `tag` mode.
 */
export function stripMarkdownCode(text: string): string {
  return text
    .replace(/```[\s\S]*?```/g, " ")
    .replace(/~~~[\s\S]*?~~~/g, " ")
    .replace(/`[^`\n]+`/g, " ");
}

/**
 * Checks whether `text` contains the mention trigger phrase outside code blocks
 * on clean word/mention boundaries.
 */
export function containsTriggerPhrase(text: string | null | undefined, triggerPhrase: string): boolean {
  const phrase = triggerPhrase.trim();
  if (!text || !phrase) return false;
  const cleaned = stripMarkdownCode(text);
  const escaped = phrase.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const re = new RegExp(`(?:^|[\\s(>\\[])(${escaped})(?:$|[\\s.,:;!?\\)\\]\\/])`, "i");
  return re.test(cleaned);
}

/**
 * Determines whether the event references a cross-repository fork PR.
 */
export function isCrossRepoForkPr(payload: GitHubEventPayload, repository: string): boolean {
  const pr = payload.pull_request;
  if (!pr) return false;
  const baseRepo = pr.base?.repo?.full_name?.trim().toLowerCase() || repository.trim().toLowerCase();
  const headRepo = pr.head?.repo?.full_name?.trim().toLowerCase();
  if (headRepo && baseRepo && headRepo !== baseRepo) {
    return true;
  }
  if (pr.head?.repo === null) {
    // Deleted fork repository head
    return true;
  }
  return Boolean(pr.head?.repo?.fork && headRepo !== baseRepo);
}

/**
 * Auto-detects execution mode (`review`, `agent`, `tag`, or `skip`) from the
 * GitHub event name, event payload, and explicit Action inputs.
 */
export function detectActionMode(
  ctx: ActionRuntimeContext,
  inputs: Pick<ActionInputs, "mode" | "prompt" | "jsonSchema" | "triggerPhrase" | "labelTrigger">,
): ModeDetectionResult {
  const { eventName, eventPayload, repository } = ctx;
  const pr = eventPayload.pull_request;
  const issue = eventPayload.issue;
  const isPullRequest = Boolean(pr || issue?.pull_request);
  const issueNumber = pr?.number ?? issue?.number;
  const isForkPr = isCrossRepoForkPr(eventPayload, repository);

  const commentText =
    eventPayload.comment?.body ??
    eventPayload.review?.body ??
    (eventName === "issues" ? `${eventPayload.issue?.title ?? ""}\n${eventPayload.issue?.body ?? ""}` : undefined);

  const isInteractiveEvent =
    eventName === "issue_comment" ||
    eventName === "pull_request_review_comment" ||
    eventName === "pull_request_review" ||
    eventName === "issues";

  if (inputs.mode !== "auto") {
    if (inputs.mode === "tag" && isInteractiveEvent && eventPayload.action?.toLowerCase() === "deleted") {
      return {
        mode: "skip",
        reason: `Ignoring deleted ${eventName} event`,
        ...(issueNumber !== undefined ? { issueNumber } : {}),
        isPullRequest,
        isForkPr,
      };
    }
    return {
      mode: inputs.mode,
      reason: `Explicit mode='${inputs.mode}' requested`,
      ...(commentText ? { triggerText: commentText } : {}),
      ...(issueNumber !== undefined ? { issueNumber } : {}),
      isPullRequest,
      isForkPr,
    };
  }

  // Interactive mention / label events -> tag mode
  if (isInteractiveEvent) {
    if (eventPayload.action?.toLowerCase() === "deleted") {
      return {
        mode: "skip",
        reason: `Ignoring deleted ${eventName} event`,
        ...(issueNumber !== undefined ? { issueNumber } : {}),
        isPullRequest,
        isForkPr,
      };
    }
    const labelMatched = Boolean(
      inputs.labelTrigger?.trim() &&
        eventPayload.action === "labeled" &&
        eventPayload.label?.name?.trim().toLowerCase() === inputs.labelTrigger.trim().toLowerCase(),
    );
    if (labelMatched || containsTriggerPhrase(commentText, inputs.triggerPhrase)) {
      return {
        mode: "tag",
        reason: labelMatched
          ? `Triggered by label '${inputs.labelTrigger}' on ${eventName}`
          : `Triggered by '${inputs.triggerPhrase}' mention on ${eventName}`,
        triggerText: commentText ?? "",
        ...(issueNumber !== undefined ? { issueNumber } : {}),
        isPullRequest,
        isForkPr,
      };
    }
    return {
      mode: "skip",
      reason: `No '${inputs.triggerPhrase}' trigger found on ${eventName}`,
      ...(issueNumber !== undefined ? { issueNumber } : {}),
      isPullRequest,
      isForkPr,
    };
  }

  // PR events -> multi-agent review by default (passing `prompt` as extra review instructions),
  // switching to headless `agent` mode only when `json_schema` is explicitly supplied (or `mode: agent`).
  if (eventName === "pull_request" || eventName === "pull_request_target") {
    if (inputs.jsonSchema) {
      return {
        mode: "agent",
        reason: `Explicit json_schema supplied on ${eventName}`,
        ...(issueNumber !== undefined ? { issueNumber } : {}),
        isPullRequest: true,
        isForkPr,
      };
    }
    return {
      mode: "review",
      reason:
        inputs.prompt.trim().length > 0
          ? `Automatic multi-agent PR code review with extra instructions on ${eventName}`
          : `Automatic multi-agent PR code review on ${eventName}`,
      ...(issueNumber !== undefined ? { issueNumber } : {}),
      isPullRequest: true,
      isForkPr,
    };
  }

  // Scheduled / dispatch / push automation
  if (inputs.prompt.trim().length > 0 || inputs.jsonSchema) {
    return {
      mode: "agent",
      reason: inputs.jsonSchema
        ? `Headless structured json_schema agent on ${eventName}`
        : `Headless agent prompt on ${eventName}`,
      ...(issueNumber !== undefined ? { issueNumber } : {}),
      isPullRequest,
      isForkPr,
    };
  }

  if (eventName === "push") {
    return {
      mode: "review",
      reason: "Automatic commit-range review on push",
      isPullRequest: false,
      isForkPr: false,
    };
  }

  return {
    mode: "skip",
    reason: `Unsupported auto-detection event '${eventName}' without an explicit prompt or mode`,
    ...(issueNumber !== undefined ? { issueNumber } : {}),
    isPullRequest,
    isForkPr,
  };
}
