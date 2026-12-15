/**
 * Locked `RunStateStore` & `TenantScope` contracts (`@aesoteric/core`).
 */

import type { Finding } from "../schema/types.js";

export const LOCAL_TENANT_SCOPE: TenantScope = Object.freeze({ tenantId: "local" });

export interface TenantScope {
  /** `"local"` for OSS `LocalSqliteStore`; org/team ID for hosted stores. */
  tenantId: string;
}

export type CheckpointStatus = "running" | "completed" | "failed" | "aborted";

export interface DurableCheckpoint {
  runId: string;
  taskName: string;
  version: number;
  phase: string;
  status: CheckpointStatus;
  state: unknown;
  createdAt: string;
  updatedAt: string;
  metadata?: Record<string, unknown>;
}

/**
 * Tenant-scoped operational state store with TTL expiry and full deletion across
 * every keyspace (`deleteRun`, `deleteSession`, `deleteRecord`).
 */
export interface RunStateStore {
  putCheckpoint(
    scope: TenantScope,
    runId: string,
    state: DurableCheckpoint,
    ttlSec?: number,
  ): Promise<void>;
  getCheckpoint(scope: TenantScope, runId: string): Promise<DurableCheckpoint | null>;
  deleteRun(scope: TenantScope, runId: string): Promise<void>;

  putFindings(
    scope: TenantScope,
    sessionId: string,
    findings: Finding[],
    ttlSec?: number,
  ): Promise<void>;
  getFindings(scope: TenantScope, sessionId: string): Promise<Finding[] | null>;
  deleteSession(scope: TenantScope, sessionId: string): Promise<void>;

  putRecord(
    scope: TenantScope,
    namespace: string,
    key: string,
    value: unknown,
    ttlSec?: number,
  ): Promise<void>;
  getRecord<T = unknown>(
    scope: TenantScope,
    namespace: string,
    key: string,
  ): Promise<T | null>;
  deleteRecord(scope: TenantScope, namespace: string, key: string): Promise<void>;
}

export interface PruneResult {
  checkpointsDeleted: number;
  sessionsDeleted: number;
  recordsDeleted: number;
  totalDeleted: number;
}
