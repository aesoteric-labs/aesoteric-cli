import type {
  Finding,
  FindingSeverity,
  ReasoningEffort,
  ReviewLevelSetting,
  SimpleJsonSchema,
  TokenUsageSummary,
} from "@aesoteric/core";

export type ActionModeInput = "auto" | "review" | "agent" | "tag";
export type ResolvedActionMode = "review" | "agent" | "tag" | "skip";

export interface GitHubUserPayload {
  login?: string;
  type?: string;
}

export interface GitHubPullRequestPayload {
  number?: number;
  title?: string;
  body?: string | null;
  html_url?: string;
  user?: GitHubUserPayload;
  base?: {
    ref?: string;
    sha?: string;
    repo?: { full_name?: string };
  };
  head?: {
    ref?: string;
    sha?: string;
    repo?: { full_name?: string; fork?: boolean } | null;
  };
}

export interface GitHubEventPayload {
  action?: string;
  sender?: GitHubUserPayload;
  repository?: {
    full_name?: string;
    default_branch?: string;
    html_url?: string;
  };
  pull_request?: GitHubPullRequestPayload;
  issue?: {
    number?: number;
    title?: string;
    body?: string | null;
    pull_request?: { url?: string };
    user?: GitHubUserPayload;
  };
  comment?: {
    id?: number;
    body?: string | null;
    user?: GitHubUserPayload;
    html_url?: string;
  };
  review?: {
    id?: number;
    body?: string | null;
    user?: GitHubUserPayload;
    html_url?: string;
  };
  label?: {
    name?: string;
  };
  before?: string;
  after?: string;
  ref?: string;
}

export interface ActionInputs {
  apiKey?: string;
  githubToken?: string;
  mode: ActionModeInput;
  prompt: string;
  jsonSchema?: SimpleJsonSchema;
  triggerPhrase: string;
  labelTrigger?: string;
  model: string;
  baseUrl: string;
  effort: ReasoningEffort;
  level: ReviewLevelSetting;
  failOn?: FindingSeverity;
  postComment: boolean;
  postInlineComments: boolean;
  writeMode: boolean;
  allowBash: boolean;
  allowForkPrs: boolean;
  allowPublicTagMentions?: boolean;
  restrictUntrustedPrs: boolean;
  pushBranch?: string;
  strictZdr: boolean;
  staticCheck: boolean;
  threatModelPath?: string;
  maxTurns?: number;
  timeoutMinutes?: number;
  sarifPath?: string;
  reportPath?: string;
}

export interface ActionRuntimeContext {
  eventName: string;
  eventPayload: GitHubEventPayload;
  repository: string;
  actor: string;
  actorIsBot: boolean;
  sha?: string;
  refName?: string;
  serverUrl: string;
  apiUrl: string;
  repoPath: string;
  stepSummaryPath?: string;
  outputPath?: string;
}

export interface ActionExecutionResult {
  exitCode: number;
  mode: ResolvedActionMode;
  verdict: "approve" | "request_changes" | "comment" | "completed" | "skipped";
  summary: string;
  findings: Finding[];
  structuredOutput?: unknown;
  sarifPath?: string;
  reportPath?: string;
  commentUrl?: string;
  createPrUrl?: string;
  usage?: TokenUsageSummary;
  turnsCount?: number;
  toolCallsCount?: number;
  parallelToolTurns?: number;
  skipReason?: string;
}
