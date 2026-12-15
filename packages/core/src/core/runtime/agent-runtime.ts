import crypto from "node:crypto";
import type { DurableCheckpoint } from "../state/types.js";
import type {
  AgentRuntime,
  AgentRuntimeRunOptions,
  AgentTaskContext,
  DurableTaskSpec,
  TaskResult,
} from "./types.js";

/**
 * Concrete `AgentRuntime` implementation backing durable workflows on `RunStateStore`:
 * - Tracks run lifecycle checkpoints (`running` -> `completed` / `failed` / `aborted`)
 * - Honors `AbortSignal` before and during task execution
 * - Honors `task.ephemeral` (deletes checkpoint in `finally` via `deleteRun`)
 */
export class PiDurableAgentRuntime implements AgentRuntime {
  async run<T>(
    task: DurableTaskSpec<T>,
    opts: AgentRuntimeRunOptions,
  ): Promise<TaskResult<T>> {
    const startedAt = Date.now();
    const runId = task.id?.trim() || `${task.name}-${crypto.randomBytes(6).toString("hex")}`;
    const version = task.version ?? 1;

    if (opts.signal?.aborted) {
      throw opts.signal.reason instanceof Error
        ? opts.signal.reason
        : new Error(`Task ${task.name} (${runId}) aborted before start`);
    }

    const existing = await opts.state.getCheckpoint(opts.scope, runId);
    const createdAt = existing?.createdAt ?? new Date(startedAt).toISOString();
    const resumedFromCheckpoint = existing !== null;

    const writeCheckpoint = async (
      phase: string,
      status: DurableCheckpoint["status"],
      data: unknown,
      metadata?: Record<string, unknown>,
    ) => {
      const cp: DurableCheckpoint = {
        runId,
        taskName: task.name,
        version,
        phase,
        status,
        state: data,
        createdAt,
        updatedAt: new Date().toISOString(),
        ...(metadata || task.metadata ? { metadata: { ...task.metadata, ...metadata } } : {}),
      };
      await opts.state.putCheckpoint(opts.scope, runId, cp, task.ttlSec);
    };

    const ctx: AgentTaskContext = {
      runId,
      state: opts.state,
      scope: opts.scope,
      signal: opts.signal,
      checkpoint: async (phase, data, metadata) => {
        await writeCheckpoint(phase, "running", data, metadata);
      },
      loadCheckpoint: async () => opts.state.getCheckpoint(opts.scope, runId),
    };

    try {
      await writeCheckpoint("started", "running", existing?.state ?? null);
      const value = await task.execute(ctx);
      if (opts.signal?.aborted) {
        await writeCheckpoint("aborted", "aborted", null);
        throw opts.signal.reason instanceof Error
          ? opts.signal.reason
          : new Error(`Task ${task.name} (${runId}) aborted`);
      }
      if (!task.ephemeral) {
        await writeCheckpoint("completed", "completed", { completed: true });
      }
      return {
        runId,
        value,
        durationMs: Date.now() - startedAt,
        resumedFromCheckpoint,
      };
    } catch (err) {
      if (!task.ephemeral) {
        const status = opts.signal?.aborted ? "aborted" : "failed";
        const message = err instanceof Error ? err.message : String(err);
        await writeCheckpoint(status, status, { error: message }).catch(() => {
          // Best-effort failure checkpoint
        });
      }
      throw err;
    } finally {
      if (task.ephemeral) {
        await opts.state.deleteRun(opts.scope, runId).catch(() => {
          // Best-effort ephemeral cleanup
        });
      }
    }
  }
}
