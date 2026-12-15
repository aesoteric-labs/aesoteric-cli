import type { Finding } from "../schema/types.js";
import type { DurableCheckpoint, PruneResult, RunStateStore, TenantScope } from "./types.js";

interface TimedEntry<T> {
  value: T;
  expiresAtMs: number | null;
}

/**
 * In-memory `RunStateStore` implementation with tenant scoping and TTL semantics
 * (ideal for unit tests and zero-disk `--ephemeral` runs).
 */
export class InMemoryStateStore implements RunStateStore {
  private readonly checkpoints = new Map<string, TimedEntry<DurableCheckpoint>>();
  private readonly sessions = new Map<string, TimedEntry<Finding[]>>();
  private readonly records = new Map<string, TimedEntry<unknown>>();
  private readonly nowMs: () => number;

  constructor(options?: { nowMs?: () => number }) {
    this.nowMs = options?.nowMs ?? (() => Date.now());
  }

  private key2(scope: TenantScope, id: string): string {
    if (!scope?.tenantId?.trim()) throw new Error("TenantScope.tenantId is required");
    return `${scope.tenantId.trim()}\0${id.trim()}`;
  }

  private key3(scope: TenantScope, ns: string, key: string): string {
    if (!scope?.tenantId?.trim()) throw new Error("TenantScope.tenantId is required");
    return `${scope.tenantId.trim()}\0${ns.trim()}\0${key.trim()}`;
  }

  private expires(ttlSec?: number): number | null {
    if (ttlSec === undefined) return null;
    if (!Number.isFinite(ttlSec) || ttlSec < 0) throw new Error(`Invalid ttlSec: ${ttlSec}`);
    return this.nowMs() + Math.floor(ttlSec * 1000);
  }

  private isExpired(entry: TimedEntry<unknown>): boolean {
    return entry.expiresAtMs !== null && entry.expiresAtMs <= this.nowMs();
  }

  async putCheckpoint(
    scope: TenantScope,
    runId: string,
    state: DurableCheckpoint,
    ttlSec?: number,
  ): Promise<void> {
    const k = this.key2(scope, runId);
    if (ttlSec === 0) {
      this.checkpoints.delete(k);
      return;
    }
    this.checkpoints.set(k, {
      value: structuredClone(state),
      expiresAtMs: this.expires(ttlSec),
    });
  }

  async getCheckpoint(scope: TenantScope, runId: string): Promise<DurableCheckpoint | null> {
    const k = this.key2(scope, runId);
    const entry = this.checkpoints.get(k);
    if (!entry) return null;
    if (this.isExpired(entry)) {
      this.checkpoints.delete(k);
      return null;
    }
    return structuredClone(entry.value);
  }

  async deleteRun(scope: TenantScope, runId: string): Promise<void> {
    this.checkpoints.delete(this.key2(scope, runId));
  }

  async putFindings(
    scope: TenantScope,
    sessionId: string,
    findings: Finding[],
    ttlSec?: number,
  ): Promise<void> {
    const k = this.key2(scope, sessionId);
    if (ttlSec === 0) {
      this.sessions.delete(k);
      return;
    }
    this.sessions.set(k, {
      value: structuredClone(findings),
      expiresAtMs: this.expires(ttlSec),
    });
  }

  async getFindings(scope: TenantScope, sessionId: string): Promise<Finding[] | null> {
    const k = this.key2(scope, sessionId);
    const entry = this.sessions.get(k);
    if (!entry) return null;
    if (this.isExpired(entry)) {
      this.sessions.delete(k);
      return null;
    }
    return structuredClone(entry.value);
  }

  async deleteSession(scope: TenantScope, sessionId: string): Promise<void> {
    this.sessions.delete(this.key2(scope, sessionId));
  }

  async putRecord(
    scope: TenantScope,
    namespace: string,
    key: string,
    value: unknown,
    ttlSec?: number,
  ): Promise<void> {
    const k = this.key3(scope, namespace, key);
    if (ttlSec === 0) {
      this.records.delete(k);
      return;
    }
    this.records.set(k, {
      value: structuredClone(value),
      expiresAtMs: this.expires(ttlSec),
    });
  }

  async getRecord<T = unknown>(
    scope: TenantScope,
    namespace: string,
    key: string,
  ): Promise<T | null> {
    const k = this.key3(scope, namespace, key);
    const entry = this.records.get(k);
    if (!entry) return null;
    if (this.isExpired(entry)) {
      this.records.delete(k);
      return null;
    }
    return structuredClone(entry.value) as T;
  }

  async deleteRecord(scope: TenantScope, namespace: string, key: string): Promise<void> {
    this.records.delete(this.key3(scope, namespace, key));
  }

  async pruneExpired(): Promise<PruneResult> {
    let checkpointsDeleted = 0;
    let sessionsDeleted = 0;
    let recordsDeleted = 0;
    for (const [k, v] of this.checkpoints) {
      if (this.isExpired(v)) {
        this.checkpoints.delete(k);
        checkpointsDeleted += 1;
      }
    }
    for (const [k, v] of this.sessions) {
      if (this.isExpired(v)) {
        this.sessions.delete(k);
        sessionsDeleted += 1;
      }
    }
    for (const [k, v] of this.records) {
      if (this.isExpired(v)) {
        this.records.delete(k);
        recordsDeleted += 1;
      }
    }
    return {
      checkpointsDeleted,
      sessionsDeleted,
      recordsDeleted,
      totalDeleted: checkpointsDeleted + sessionsDeleted + recordsDeleted,
    };
  }
}
