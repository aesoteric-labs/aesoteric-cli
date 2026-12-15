/**
 * Locked `AgentRuntime` contracts (`@aesoteric/core`).
 */

import type { TokenUsageSummary } from "../schema/types.js";
import type { DurableCheckpoint, RunStateStore, TenantScope } from "../state/types.js";

export type InferenceProtocol = "openai-completions" | "anthropic-messages";

export interface AgentTaskContext {
  readonly runId: string;
  readonly state: RunStateStore;
  readonly scope: TenantScope;
  readonly signal?: AbortSignal;
  /** Persist intermediate durable checkpoint state in `RunStateStore`. */
  checkpoint(phase: string, data: unknown, metadata?: Record<string, unknown>): Promise<void>;
  /** Read prior checkpoint if resuming. */
  loadCheckpoint(): Promise<DurableCheckpoint | null>;
}

export interface DurableTaskSpec<T> {
  /** Optional stable run ID (generated if omitted). */
  id?: string;
  /** Logical task name (e.g. "review", "threat-model", "agent"). */
  name: string;
  /** Task schema version (default: 1). */
  version?: number;
  /** Optional checkpoint TTL in seconds (0 = immediate delete). */
  ttlSec?: number;
  /** When true, deletes checkpoint immediately in `finally` (ephemeral mode). */
  ephemeral?: boolean;
  /** Optional metadata persisted with checkpoints. */
  metadata?: Record<string, unknown>;
  /** Task execution body receiving durable checkpoint helpers and abort signal. */
  execute(ctx: AgentTaskContext): Promise<T>;
}

export interface TaskResult<T> {
  runId: string;
  value: T;
  durationMs: number;
  usage?: TokenUsageSummary;
  resumedFromCheckpoint?: boolean;
}

export interface AgentRuntimeRunOptions {
  state: RunStateStore;
  scope: TenantScope;
  signal?: AbortSignal;
}

/**
 * Locked `AgentRuntime` interface.
 */
export interface AgentRuntime {
  run<T>(task: DurableTaskSpec<T>, opts: AgentRuntimeRunOptions): Promise<TaskResult<T>>;
}

export interface CacheFriendlyPromptLayout {
  messages: [
    { role: "system"; content: string },
    { role: "user"; content: string },
    { role: "user"; content: string },
  ];
}
