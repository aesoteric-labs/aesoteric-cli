import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { BACKGROUND_CONTEXT, type Context } from "@earendil-works/chord/context";
import {
  createModels,
  createProvider,
  envApiKeyAuth,
  type Api,
  type Model,
  type ModelThinkingLevel,
  type Models,
  type ProviderStreams,
  type SimpleStreamOptions,
  type StreamOptions,
} from "@earendil-works/pi-ai";
import { anthropicMessagesApi } from "@earendil-works/pi-ai/api/anthropic-messages.lazy";
import { openAICompletionsApi } from "@earendil-works/pi-ai/api/openai-completions.lazy";
import {
  AssistantEntry,
  createRegistry,
  Harness,
  UsageDoc,
  type Conversation,
  type ConversationId,
  type Extension,
  type Report,
  type UsageState,
} from "@earendil-works/pi-durable";
import type {
  ReasoningEffort,
  ResolvedReviewLevel,
  TokenUsageSummary,
  TurnUsageSummary,
} from "../schema/types.js";
import { installSqliteWarningFilter } from "../state/sqlite-warning-filter.js";
import { redactApiKey } from "./account.js";
import type { CacheFriendlyPromptLayout, InferenceProtocol } from "./types.js";

export const DEFAULT_AESOTERIC_PROVIDER_ID = "aesoteric";
export const DEFAULT_AESOTERIC_BASE_URL = "https://api.aesoteric.ai/v1";
export const DEFAULT_AESOTERIC_MODEL = "DeepSeek-V4.1-Flash-1214-aeso";

// DeepSeek-V4.1-Flash model-card sampling defaults (sent explicitly on the wire)
export const DEFAULT_TEMPERATURE = 1.0;
export const DEFAULT_TOP_P = 0.95;
export const DEFAULT_MAX_TOKENS = 131_072;
export const DEFAULT_SUBMIT_ONLY_MAX_TOKENS = 32_768;
export const DEFAULT_CONTEXT_WINDOW = 1_048_576;
export const MIN_THINKING_OUTPUT_HEADROOM_TOKENS = 65_536;
export const DEFAULT_STREAM_TIMEOUT_MS = 300_000; // 5-minute idle-chunk timeout
export const DEFAULT_PER_TURN_TIMEOUT_MS = 1_200_000; // 20-minute wall-clock cap per LLM turn
export const DEFAULT_REVIEW_TIMEOUT_MS = 2_400_000; // 40-minute overall review wall-clock cap
export const DEFAULT_PREWARM_FALLBACK_MS = 30_000; // 30s safety fallback for first-chunk KV pre-warm barrier

// Unified effort default so token-0 Reasoning Effort prefix stays byte-identical across stages
export const DEFAULT_EFFORT: ReasoningEffort = "high";
export const DEFAULT_FINDER_EFFORT: ReasoningEffort = DEFAULT_EFFORT;
export const DEFAULT_VERIFIER_EFFORT: ReasoningEffort = DEFAULT_EFFORT;

export const DEFAULT_MAX_TURNS_FINDER = 20;
export const DEFAULT_MAX_TURNS_FINDER_BY_LEVEL: Readonly<Record<ResolvedReviewLevel, number>> = {
  quick: 12,
  standard: 20,
  deep: 30,
};
export const DEFAULT_MAX_TURNS_VERIFIER = 12;
export const DEFAULT_SOFT_WRAP_UP_AFTER_TURNS = 12;
export const DEFAULT_SOFT_WRAP_UP_AFTER_TURNS_BY_LEVEL: Readonly<Record<ResolvedReviewLevel, number>> = {
  quick: 8,
  standard: 12,
  deep: 20,
};
export const DEFAULT_VERIFIER_SOFT_WRAP_UP_AFTER_TURNS = 6;
export const DEFAULT_MIN_CONFIDENCE = 80;
export const DEFAULT_FINDER_CONCURRENCY = 3;
export const DEFAULT_VERIFIER_CONCURRENCY = 4;

export function resolveFinderMaxTurns(
  level: ResolvedReviewLevel | "ultra",
  explicitMaxTurns?: number,
): number {
  if (explicitMaxTurns !== undefined) {
    return Math.max(1, Math.floor(explicitMaxTurns));
  }
  const normalized: ResolvedReviewLevel = level === "ultra" ? "deep" : level;
  return DEFAULT_MAX_TURNS_FINDER_BY_LEVEL[normalized] ?? DEFAULT_MAX_TURNS_FINDER;
}

export function resolveFinderSoftWrapUpAfterTurns(
  level: ResolvedReviewLevel | "ultra",
  finderMaxTurns: number,
  explicitSoftWrapUp?: number,
): number {
  const normalized: ResolvedReviewLevel = level === "ultra" ? "deep" : level;
  const configured =
    explicitSoftWrapUp !== undefined
      ? Math.max(0, Math.floor(explicitSoftWrapUp))
      : (DEFAULT_SOFT_WRAP_UP_AFTER_TURNS_BY_LEVEL[normalized] ?? DEFAULT_SOFT_WRAP_UP_AFTER_TURNS);
  if (configured <= 0) return 0;
  return Math.min(configured, Math.max(1, Math.floor(finderMaxTurns) - 2));
}

export function resolveVerifierSoftWrapUpAfterTurns(
  verifierMaxTurns: number,
  explicitVerifierSoftWrapUp?: number,
): number {
  const configured =
    explicitVerifierSoftWrapUp !== undefined
      ? Math.max(0, Math.floor(explicitVerifierSoftWrapUp))
      : DEFAULT_VERIFIER_SOFT_WRAP_UP_AFTER_TURNS;
  if (configured <= 0) return 0;
  return Math.min(configured, Math.max(1, Math.floor(verifierMaxTurns) - 2));
}

export function mapEffortToThinkingLevel(effort: ReasoningEffort): ModelThinkingLevel {
  if (effort === "none") return "off";
  return effort;
}

export const MISSING_API_KEY_ERROR_MESSAGE =
  "Missing AESOTERIC_API_KEY. Run 'aesoteric login' or set AESOTERIC_API_KEY (keys: https://app.aesoteric.ai/keys)";

export function isAesotericEndpoint(baseUrl: string): boolean {
  try {
    const parsed = new URL(baseUrl);
    return parsed.hostname === "api.aesoteric.ai" || parsed.hostname.endsWith(".aesoteric.ai");
  } catch {
    return false;
  }
}

export function isLocalhostBaseUrl(baseUrl: string): boolean {
  try {
    const parsed = new URL(baseUrl);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
    const host = parsed.hostname.toLowerCase();
    return host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]";
  } catch {
    return false;
  }
}

/**
 * Redacts both an explicit API key and any active provider API key env vars
 * (`AESOTERIC_API_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`) from error text.
 */
export function redactActiveApiKeys(
  text: string,
  explicitApiKey?: string,
  env: NodeJS.ProcessEnv = process.env,
): string {
  let out = text;
  const candidates = [
    explicitApiKey,
    env.AESOTERIC_API_KEY,
    env.OPENAI_API_KEY,
    env.ANTHROPIC_API_KEY,
  ];
  for (const key of candidates) {
    const trimmed = key?.trim();
    if (trimmed) {
      out = redactApiKey(out, trimmed);
    }
  }
  return out;
}

/**
 * Fails fast before Stage 0 / LLM invocation when no API key is configured,
 * unless targeting a localhost/127.0.0.1/::1 endpoint (or a non-Aesoteric
 * endpoint with a matching provider env var when `checkEnv !== false`).
 */
export function assertApiKeyConfigured(
  apiKey: string | undefined,
  baseUrl: string = DEFAULT_AESOTERIC_BASE_URL,
  options?: { checkEnv?: boolean; env?: NodeJS.ProcessEnv },
): void {
  if (apiKey?.trim()) return;
  const resolvedBaseUrl = baseUrl.trim() || DEFAULT_AESOTERIC_BASE_URL;
  if (isLocalhostBaseUrl(resolvedBaseUrl)) return;
  if (options?.checkEnv !== false) {
    const env = options?.env ?? process.env;
    if (env.AESOTERIC_API_KEY?.trim()) return;
    if (!isAesotericEndpoint(resolvedBaseUrl)) {
      const protocol = resolveInferenceProtocol(resolvedBaseUrl);
      const fallbackEnv =
        protocol === "anthropic-messages" ? env.ANTHROPIC_API_KEY : env.OPENAI_API_KEY;
      if (fallbackEnv?.trim()) return;
    }
  }
  throw new Error(MISSING_API_KEY_ERROR_MESSAGE);
}

export function resolveInferenceProtocol(
  baseUrl: string,
  explicitProtocol?: InferenceProtocol,
): InferenceProtocol {
  if (explicitProtocol) return explicitProtocol;
  try {
    const parsed = new URL(baseUrl);
    if (
      parsed.hostname === "api.anthropic.com" ||
      parsed.pathname.endsWith("/v1/messages") ||
      parsed.pathname.endsWith("/messages")
    ) {
      return "anthropic-messages";
    }
  } catch {
    // Fallback to openai-completions
  }
  return "openai-completions";
}

/**
 * Builds the canonical 3-message KV-cache-friendly prompt layout:
 * - messages[0]: trusted system prompt (shared byte-identically across all subagents)
 * - messages[1]: untrusted shared snapshot (shared byte-identically across all subagents)
 * - messages[2]: role-specific per-subagent task brief
 */
export function buildCacheFriendlyMessages(params: {
  trustedSystemPrompt: string;
  sharedUserSnapshot: string;
  roleBrief: string;
}): CacheFriendlyPromptLayout {
  return {
    messages: [
      { role: "system", content: params.trustedSystemPrompt },
      { role: "user", content: params.sharedUserSnapshot },
      { role: "user", content: params.roleBrief },
    ],
  };
}

/**
 * Computes maximum prompt token budget reserving at least `MIN_THINKING_OUTPUT_HEADROOM_TOKENS`
 * (65,536 tokens) on `deep` / `ultra` runs.
 */
export function computePromptTokenBudget(params: {
  contextWindow?: number;
  minHeadroomTokens?: number;
}): {
  contextWindow: number;
  reservedHeadroomTokens: number;
  maxPromptTokens: number;
} {
  const contextWindow = Math.max(8_192, Math.floor(params.contextWindow ?? DEFAULT_CONTEXT_WINDOW));
  const reservedHeadroomTokens = Math.min(
    contextWindow - 4_096,
    Math.max(MIN_THINKING_OUTPUT_HEADROOM_TOKENS, Math.floor(params.minHeadroomTokens ?? MIN_THINKING_OUTPUT_HEADROOM_TOKENS)),
  );
  return {
    contextWindow,
    reservedHeadroomTokens,
    maxPromptTokens: Math.max(4_096, contextWindow - reservedHeadroomTokens),
  };
}

/**
 * Exact token counting via Anthropic-compatible `/v1/messages/count_tokens` endpoint.
 * Falls back gracefully to a deterministic char-based estimate if the endpoint is unavailable.
 */
export async function countTokensViaApi(params: {
  baseUrl?: string;
  apiKey?: string;
  modelId?: string;
  system?: string;
  messages: Array<{ role: "user" | "assistant"; content: string }>;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}): Promise<{ inputTokens: number; exact: boolean }> {
  const baseUrl = (params.baseUrl ?? DEFAULT_AESOTERIC_BASE_URL)
    .replace(/\/+$/, "")
    .replace(/\/v1\/messages$/, "/v1")
    .replace(/\/messages$/, "");
  const endpoint = baseUrl.endsWith("/v1")
    ? `${baseUrl}/messages/count_tokens`
    : `${baseUrl}/v1/messages/count_tokens`;
  const apiKey = params.apiKey?.trim() || process.env.AESOTERIC_API_KEY?.trim() || "";
  const fetchFn = params.fetchImpl ?? fetch;

  const estimate = () => {
    let chars = (params.system ?? "").length;
    for (const m of params.messages) chars += m.content.length;
    return Math.ceil(chars / 3.5);
  };

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), params.timeoutMs ?? 10_000);
    timer.unref?.();
    try {
      const headers: Record<string, string> = {
        "content-type": "application/json",
        "anthropic-version": "2023-06-01",
      };
      if (apiKey) {
        headers["x-api-key"] = apiKey;
        headers["authorization"] = `Bearer ${apiKey}`;
      }
      const res = await fetchFn(endpoint, {
        method: "POST",
        headers,
        body: JSON.stringify({
          model: params.modelId ?? DEFAULT_AESOTERIC_MODEL,
          ...(params.system ? { system: params.system } : {}),
          messages: params.messages,
        }),
        signal: controller.signal,
      });
      if (!res.ok) {
        return { inputTokens: estimate(), exact: false };
      }
      const data = (await res.json()) as { input_tokens?: unknown };
      if (typeof data.input_tokens === "number" && Number.isFinite(data.input_tokens) && data.input_tokens >= 0) {
        return { inputTokens: Math.floor(data.input_tokens), exact: true };
      }
      return { inputTokens: estimate(), exact: false };
    } finally {
      clearTimeout(timer);
    }
  } catch {
    return { inputTokens: estimate(), exact: false };
  }
}

export interface SessionStreamOverrides {
  /** Per-turn maxTokens cap (e.g., on submit-only turns), applied without altering thinkingLevel or prompt prefix. */
  maxTokens?: number;
  /** Per-session AbortSignal (e.g., per-Finder Stage 1 cutoff), independent of global review abort. */
  abortSignal?: AbortSignal;
}

/**
 * Wraps a pi-ai ProviderStreams implementation with:
 * 1. A total per-turn wall-clock timeout (in addition to idle-chunk streamTimeoutMs).
 * 2. An optional `onFirstChunk` hook fired as soon as the first streamed token chunk arrives.
 * 3. External `AbortSignal` propagation.
 * 4. Optional per-session `maxTokens` / `abortSignal` overrides keyed by `options.sessionId`
 *    (KV-cache-safe: never modifies `reasoning` / `thinkingLevel` or prompt prefix).
 */
export function wrapApiWithPerTurnTimeout(
  baseApi: ProviderStreams,
  perTurnTimeoutMs: number,
  hooks?: {
    onFirstChunk?: () => void;
    abortSignal?: AbortSignal;
    resolveSessionOverrides?: (sessionId: string) => SessionStreamOverrides | undefined;
  },
): ProviderStreams {
  const hasTimeout = Number.isFinite(perTurnTimeoutMs) && perTurnTimeoutMs > 0;
  const onFirstChunk = hooks?.onFirstChunk;
  const externalSignal = hooks?.abortSignal;
  const resolveSessionOverrides = hooks?.resolveSessionOverrides;
  if (!hasTimeout && !onFirstChunk && !externalSignal && !resolveSessionOverrides) {
    return baseApi;
  }

  const withTurnGuard = <TOpts extends StreamOptions | SimpleStreamOptions | undefined>(
    options: TOpts,
    invoke: (guardedOptions: TOpts) => ReturnType<ProviderStreams["stream"]>,
  ): ReturnType<ProviderStreams["stream"]> => {
    const sessionId = options?.sessionId;
    const sessionOverride =
      sessionId && resolveSessionOverrides ? resolveSessionOverrides(sessionId) : undefined;
    const sessionSignal = sessionOverride?.abortSignal;
    const overrideMaxTokens =
      sessionOverride?.maxTokens !== undefined &&
      Number.isFinite(sessionOverride.maxTokens) &&
      sessionOverride.maxTokens > 0
        ? Math.max(1, Math.floor(sessionOverride.maxTokens))
        : undefined;

    let timer: ReturnType<typeof setTimeout> | undefined;
    const callerSignal = options?.signal;
    const onCallerAbort = () => {
      if (timer) clearTimeout(timer);
    };

    const signals: AbortSignal[] = [];
    if (callerSignal) signals.push(callerSignal);
    if (externalSignal) signals.push(externalSignal);
    if (sessionSignal) signals.push(sessionSignal);

    let guardedOptions = options;
    if (hasTimeout) {
      const turnController = new AbortController();
      timer = setTimeout(() => {
        turnController.abort(new Error(`Per-turn wall-clock timeout exceeded (${perTurnTimeoutMs}ms)`));
      }, perTurnTimeoutMs);
      timer.unref?.();

      if (callerSignal?.aborted || externalSignal?.aborted || sessionSignal?.aborted) {
        clearTimeout(timer);
      } else {
        callerSignal?.addEventListener("abort", onCallerAbort, { once: true });
        externalSignal?.addEventListener("abort", onCallerAbort, { once: true });
        sessionSignal?.addEventListener("abort", onCallerAbort, { once: true });
      }

      signals.push(turnController.signal);
    }

    const effectiveMaxTokens =
      overrideMaxTokens !== undefined
        ? options?.maxTokens !== undefined
          ? Math.min(options.maxTokens, overrideMaxTokens)
          : overrideMaxTokens
        : undefined;

    if (signals.length > 0 || effectiveMaxTokens !== undefined) {
      const combinedSignal =
        signals.length === 0 ? undefined : signals.length === 1 ? signals[0] : AbortSignal.any(signals);
      guardedOptions = {
        ...(options ?? {}),
        ...(combinedSignal ? { signal: combinedSignal } : {}),
        ...(effectiveMaxTokens !== undefined ? { maxTokens: effectiveMaxTokens } : {}),
      } as TOpts;
    }

    const cleanup = () => {
      if (timer) clearTimeout(timer);
      if (callerSignal) callerSignal.removeEventListener("abort", onCallerAbort);
      if (externalSignal) externalSignal.removeEventListener("abort", onCallerAbort);
      if (sessionSignal) sessionSignal.removeEventListener("abort", onCallerAbort);
    };

    try {
      const eventStream = invoke(guardedOptions);
      if (onFirstChunk) {
        let notified = false;
        const notify = () => {
          if (notified) return;
          notified = true;
          try {
            onFirstChunk();
          } catch {
            // Never let a pre-warm listener break stream delivery
          }
        };
        const origPush = eventStream.push.bind(eventStream);
        eventStream.push = ((event: Parameters<typeof origPush>[0]) => {
          if (event && event.type !== "start") {
            notify();
          }
          return origPush(event);
        }) as typeof eventStream.push;
        void eventStream.result().then(notify, notify);
      }
      void eventStream.result().then(cleanup, cleanup);
      return eventStream;
    } catch (err) {
      cleanup();
      throw err;
    }
  };

  return {
    stream: (model: Model<Api>, context, options) =>
      withTurnGuard(options, (guarded) => baseApi.stream(model, context, guarded)),
    streamSimple: (model: Model<Api>, context, options) =>
      withTurnGuard(options, (guarded) => baseApi.streamSimple(model, context, guarded)),
    ...(baseApi.fetchDeferred ? { fetchDeferred: baseApi.fetchDeferred.bind(baseApi) } : {}),
    ...(baseApi.cancelDeferred ? { cancelDeferred: baseApi.cancelDeferred.bind(baseApi) } : {}),
  };
}

export interface CreateAesotericModelsOptions {
  baseUrl?: string;
  modelId?: string;
  apiKey?: string;
  protocol?: InferenceProtocol;
  contextWindow?: number;
  maxTokens?: number;
  temperature?: number;
  topP?: number;
  perTurnTimeoutMs?: number;
  strictZdr?: boolean;
  onFirstChunk?: () => void;
  abortSignal?: AbortSignal;
  resolveSessionOverrides?: (sessionId: string) => SessionStreamOverrides | undefined;
}

export interface CreatedAesotericModels {
  models: Models;
  providerId: string;
  modelId: string;
  baseUrl: string;
  protocol: InferenceProtocol;
  maxTokens: number;
  temperature: number;
  topP: number;
  perTurnTimeoutMs: number;
}

export function createAesotericModels(options: CreateAesotericModelsOptions = {}): CreatedAesotericModels {
  const providerId = DEFAULT_AESOTERIC_PROVIDER_ID;
  const baseUrl = (options.baseUrl ?? DEFAULT_AESOTERIC_BASE_URL).replace(/\/+$/, "");
  const modelId = options.modelId ?? DEFAULT_AESOTERIC_MODEL;
  const protocol = resolveInferenceProtocol(baseUrl, options.protocol);
  const maxTokens = options.maxTokens ?? DEFAULT_MAX_TOKENS;
  const contextWindow = options.contextWindow ?? DEFAULT_CONTEXT_WINDOW;
  const temperature = options.temperature ?? DEFAULT_TEMPERATURE;
  const topP = options.topP ?? DEFAULT_TOP_P;
  const perTurnTimeoutMs = options.perTurnTimeoutMs ?? DEFAULT_PER_TURN_TIMEOUT_MS;

  const headers: Record<string, string> = {};
  if (options.strictZdr) {
    headers["x-prompt-cache-retention"] = "none";
  }

  const explicitKey = options.apiKey?.trim();
  const envVars =
    protocol === "anthropic-messages"
      ? ["AESOTERIC_API_KEY", "ANTHROPIC_API_KEY"]
      : ["AESOTERIC_API_KEY", "OPENAI_API_KEY"];

  const isLocalhost = isLocalhostBaseUrl(baseUrl);
  const auth = explicitKey
    ? {
        apiKey: {
          name: "Aesoteric API key",
          resolve: async () => ({ auth: { apiKey: explicitKey } }),
        },
      }
    : isLocalhost
      ? {
          apiKey: {
            name: "Aesoteric API key",
            resolve: async () => {
              for (const envVar of envVars) {
                const val = process.env[envVar]?.trim();
                if (val) return { auth: { apiKey: val } };
              }
              return { auth: { apiKey: "local-no-key" } };
            },
          },
        }
      : {
          apiKey: envApiKeyAuth("Aesoteric API key", envVars),
        };

  const aesotericEndpoint = isAesotericEndpoint(baseUrl);

  const model: Model<Api> =
    protocol === "anthropic-messages"
      ? ({
          id: modelId,
          name: `${modelId} (Anthropic-compatible)`,
          api: "anthropic-messages",
          provider: providerId,
          baseUrl: baseUrl.replace(/\/v1\/messages$/, "").replace(/\/v1$/, ""),
          reasoning: true,
          input: ["text"],
          cost: {
            input: 0.32,
            output: 1.31,
            cacheRead: 0.008,
            cacheWrite: 0,
          },
          contextWindow,
          maxTokens,
          samplingParams: {
            temperature,
            top_p: topP,
            ...(aesotericEndpoint ? { context_length_exceeded_behavior: "truncate" } : {}),
          },
          ...(Object.keys(headers).length > 0 ? { headers } : {}),
        } as Model<"anthropic-messages">)
      : ({
          id: modelId,
          name: `${modelId} (Aesoteric)`,
          api: "openai-completions",
          provider: providerId,
          baseUrl,
          reasoning: true,
          input: ["text"],
          cost: {
            input: 0.32,
            output: 1.31,
            cacheRead: 0.008,
            cacheWrite: 0,
          },
          contextWindow,
          maxTokens,
          samplingParams: {
            temperature,
            top_p: topP,
            ...(aesotericEndpoint ? { context_length_exceeded_behavior: "truncate" } : {}),
          },
          ...(Object.keys(headers).length > 0 ? { headers } : {}),
          thinkingLevelMap: {
            off: "none",
            minimal: "low",
            low: "low",
            medium: "medium",
            high: "high",
            xhigh: "xhigh",
            max: "max",
          },
          compat: {
            supportsStore: false,
            supportsDeveloperRole: false,
            supportsReasoningEffort: true,
            supportsUsageInStreaming: true,
            thinkingFormat: "openai",
            maxTokensField: "max_tokens",
            requiresReasoningContentOnAssistantMessages: true,
          },
        } as Model<"openai-completions">);

  const baseApi =
    protocol === "anthropic-messages" ? anthropicMessagesApi() : openAICompletionsApi();

  const api = wrapApiWithPerTurnTimeout(baseApi, perTurnTimeoutMs, {
    onFirstChunk: options.onFirstChunk,
    abortSignal: options.abortSignal,
    resolveSessionOverrides: options.resolveSessionOverrides,
  });

  const provider = createProvider({
    id: providerId,
    name: "Aesoteric",
    baseUrl,
    auth,
    models: [model],
    api,
  });

  const models = createModels();
  models.setProvider(provider);

  return {
    models,
    providerId,
    modelId,
    baseUrl,
    protocol,
    maxTokens,
    temperature,
    topP,
    perTurnTimeoutMs,
  };
}

export function summarizeUsageState(state: UsageState | undefined): TokenUsageSummary {
  let inputUncached = 0;
  let inputCached = 0;
  let output = 0;
  let costUsd = 0;
  let costFromProvider = false;

  if (state) {
    for (const usage of Object.values(state.models)) {
      inputUncached += usage.input ?? 0;
      inputCached += usage.cacheRead ?? 0;
      output += usage.output ?? 0;
      costUsd += usage.cost?.total ?? 0;
      if (usage.cost?.totalFromProvider) {
        costFromProvider = true;
      }
    }
  }

  const totalInput = inputUncached + inputCached;
  const totalTokens = totalInput + output;
  const cacheHitRate = totalInput > 0 ? inputCached / totalInput : 0;

  return {
    inputUncached,
    inputCached,
    output,
    totalInput,
    totalTokens,
    cacheHitRate,
    costUsd,
    costFromProvider,
  };
}

export async function readConversationUsage(
  harness: Harness,
  conversationId: ConversationId,
  context: Context,
): Promise<TokenUsageSummary> {
  const snap = await harness.snapshot(UsageDoc, conversationId, context);
  return summarizeUsageState(snap);
}

export async function readConversationTurnMetrics(
  harness: Harness,
  conversationId: ConversationId,
  context: Context,
): Promise<{
  turnsCount?: number;
  toolCallsCount?: number;
  parallelToolTurns?: number;
  maxToolCallsPerTurn?: number;
  turn1Usage?: TurnUsageSummary;
}> {
  try {
    const conv = await harness.conversation(conversationId, context);
    if (!conv) return {};

    let turnsCount = 0;
    let toolCallsCount = 0;
    let parallelToolTurns = 0;
    let maxToolCallsPerTurn = 0;
    let turn1Usage: TurnUsageSummary | undefined;
    let cursor: Parameters<typeof conv.entries>[2] = undefined;

    for (let pageIdx = 0; pageIdx < 20; pageIdx++) {
      const page = await conv.entries({ order: "ascending" }, 200, cursor, context);
      for (const entry of page.items) {
        if (!AssistantEntry.is(entry)) continue;
        turnsCount += 1;
        const msg = entry.model?.[0] as
          | {
              content?: Array<{ type?: string }>;
              usage?: {
                input?: number;
                cacheRead?: number;
                output?: number;
              };
            }
          | undefined;
        const contentBlocks = Array.isArray(msg?.content) ? msg.content : [];
        const callsInTurn = contentBlocks.filter((b) => b && b.type === "toolCall").length;
        if (callsInTurn > 0) {
          toolCallsCount += callsInTurn;
          if (callsInTurn >= 2) {
            parallelToolTurns += 1;
          }
          if (callsInTurn > maxToolCallsPerTurn) {
            maxToolCallsPerTurn = callsInTurn;
          }
        }
        if (!turn1Usage) {
          const u = msg?.usage;
          if (u) {
            const inputUncached = u.input ?? 0;
            const inputCached = u.cacheRead ?? 0;
            const output = u.output ?? 0;
            const totalInput = inputUncached + inputCached;
            if (totalInput > 0 || output > 0) {
              turn1Usage = {
                inputUncached,
                inputCached,
                output,
                totalInput,
                cacheHitRate: totalInput > 0 ? inputCached / totalInput : 0,
              };
            }
          }
        }
      }
      if (!page.next) break;
      cursor = page.next;
    }

    return {
      ...(turnsCount > 0 ? { turnsCount } : {}),
      ...(toolCallsCount > 0 ? { toolCallsCount } : {}),
      ...(parallelToolTurns > 0 ? { parallelToolTurns } : {}),
      ...(maxToolCallsPerTurn > 0 ? { maxToolCallsPerTurn } : {}),
      ...(turn1Usage ? { turn1Usage } : {}),
    };
  } catch {
    return {};
  }
}

export interface EphemeralRuntimeHandle {
  harness: Harness;
  root: Conversation;
  context: Context;
  reports: Report[];
}

/**
 * Thin wrapper isolating `@earendil-works/pi-durable` behind an ephemeral per-run SQLite store
 * in `os.tmpdir()` (chmod 600) that is guaranteed to be closed and wiped in `finally`.
 * Installs the in-process `node:sqlite` experimental warning filter before opening SQLite.
 */
export async function withEphemeralHarness<T>(
  options: {
    models: Models;
    providerId: string;
    modelId: string;
    extensions: Extension[];
    streamTimeoutMs?: number;
    onReport?: (report: Report) => void;
  },
  run: (handle: EphemeralRuntimeHandle) => Promise<T>,
): Promise<T> {
  installSqliteWarningFilter();
  const context = BACKGROUND_CONTEXT;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "aesoteric-run-"));
  try {
    fs.chmodSync(tmpDir, 0o700);
  } catch {
    // Best-effort on non-POSIX filesystems
  }
  const dbPath = path.join(tmpDir, "run.sqlite");
  const reports: Report[] = [];
  let harness: Harness | undefined;

  try {
    const { openNodeSqliteStorage } = await import("@earendil-works/pi-durable/storage/sqlite/node");
    const storage = await openNodeSqliteStorage(dbPath);
    try {
      if (fs.existsSync(dbPath)) fs.chmodSync(dbPath, 0o600);
    } catch {
      // Best-effort
    }
    const registry = createRegistry();
    for (const ext of options.extensions) {
      registry.install(ext);
    }

    harness = await Harness.open(
      storage,
      {
        models: options.models,
        registry,
        identity: { attribution: { name: "aesoteric-cli", url: "https://aesoteric.ai" } },
        onReport: (report) => {
          reports.push(report);
          options.onReport?.(report);
        },
        settings: {
          extensions: options.extensions,
          stream: { timeoutMs: options.streamTimeoutMs ?? DEFAULT_STREAM_TIMEOUT_MS },
          retry: { maxRetries: 2 },
          toolExecution: "parallel",
          compaction: { enabled: false },
        },
      },
      context,
    );

    const root = await harness.root(context, {
      agent: {
        model: { provider: options.providerId, modelId: options.modelId },
      },
    });

    return await run({ harness, root, context, reports });
  } finally {
    if (harness) {
      try {
        await harness.close(context);
      } catch {
        // Best-effort close before wiping ephemeral tmpdir
      }
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}
