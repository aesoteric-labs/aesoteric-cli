import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { DatabaseSync } from "node:sqlite";
import type { Finding } from "../schema/types.js";
import { loadNodeSqlite } from "./sqlite-warning-filter.js";
import type { DurableCheckpoint, PruneResult, RunStateStore, TenantScope } from "./types.js";

export const DEFAULT_CHECKPOINT_TTL_SEC = 24 * 60 * 60; // 24h
export const DEFAULT_SESSION_TTL_SEC = 7 * 24 * 60 * 60; // 7d
export const DEFAULT_SWEEP_INTERVAL_MS = 5 * 60 * 1000; // 5m

export interface LocalSqliteStoreOptions {
  /** Path to the SQLite database file. Defaults to `~/.cache/aesoteric/state.sqlite` (never inside repo). */
  dbPath?: string;
  /** Default TTL for checkpoints when `ttlSec` is omitted (default: 24h). */
  defaultCheckpointTtlSec?: number;
  /** Default TTL for finding sessions when `ttlSec` is omitted (default: 7d). */
  defaultSessionTtlSec?: number;
  /** Optional periodic TTL sweeper interval in ms (0 disables background timer; default: 0 for short-lived CLI). */
  sweepIntervalMs?: number;
  /** Clock provider for deterministic TTL testing. */
  nowMs?: () => number;
}

export function resolveDefaultSqlitePath(): string {
  const xdgCache = process.env.XDG_CACHE_HOME?.trim();
  const baseCache = xdgCache ? path.resolve(xdgCache) : path.join(os.homedir(), ".cache");
  return path.join(baseCache, "aesoteric", "state.sqlite");
}

function assertValidTenant(scope: TenantScope): string {
  const tenantId = scope?.tenantId?.trim();
  if (!tenantId) {
    throw new Error("TenantScope.tenantId must be a non-empty string");
  }
  return tenantId;
}

function assertNonEmptyKey(val: string, label: string): string {
  const trimmed = val.trim();
  if (!trimmed) {
    throw new Error(`${label} must be a non-empty string`);
  }
  return trimmed;
}

function computeExpiresAtMs(nowMs: number, ttlSec: number | undefined): number | null {
  if (ttlSec === undefined) return null;
  if (!Number.isFinite(ttlSec) || ttlSec < 0) {
    throw new Error(`Invalid ttlSec: ${ttlSec}`);
  }
  if (ttlSec === 0) {
    return nowMs; // Caller handles immediate-delete semantics
  }
  return nowMs + Math.floor(ttlSec * 1000);
}

function safeChmod(targetPath: string, mode: number): void {
  try {
    if (fs.existsSync(targetPath)) {
      fs.chmodSync(targetPath, mode);
    }
  } catch {
    // Best-effort on platforms/filesystems without POSIX permissions
  }
}

/**
 * Local OSS `RunStateStore` backed by built-in `node:sqlite`:
 * - Stored outside the git working tree (`~/.cache/aesoteric/state.sqlite` by default).
 * - Enforces `chmod 700` on cache directory and `chmod 600` on database files.
 * - Installs in-process `ExperimentalWarning` filter before lazily importing `node:sqlite`.
 * - Enforces TTL expiry BOTH lazily on read (never returns expired rows) AND via `pruneExpired()`.
 * - Supports `ttlSec === 0` immediate-delete semantics and full keyspace deletion (`deleteRun`, `deleteSession`, `deleteRecord`).
 */
export class LocalSqliteStore implements RunStateStore {
  readonly dbPath: string;
  private db: DatabaseSync | null = null;
  private initPromise: Promise<DatabaseSync> | null = null;
  private sweepTimer: ReturnType<typeof setInterval> | null = null;
  private closed = false;
  private readonly defaultCheckpointTtlSec: number;
  private readonly defaultSessionTtlSec: number;
  private readonly sweepIntervalMs: number;
  private readonly nowMs: () => number;

  constructor(options: LocalSqliteStoreOptions = {}) {
    this.dbPath = options.dbPath ? path.resolve(options.dbPath) : resolveDefaultSqlitePath();
    this.defaultCheckpointTtlSec = options.defaultCheckpointTtlSec ?? DEFAULT_CHECKPOINT_TTL_SEC;
    this.defaultSessionTtlSec = options.defaultSessionTtlSec ?? DEFAULT_SESSION_TTL_SEC;
    this.sweepIntervalMs = Math.max(0, options.sweepIntervalMs ?? 0);
    this.nowMs = options.nowMs ?? (() => Date.now());
  }

  private async ensureDb(): Promise<DatabaseSync> {
    if (this.closed) {
      throw new Error("LocalSqliteStore has been closed");
    }
    if (this.db) return this.db;
    if (!this.initPromise) {
      this.initPromise = this.openDb();
    }
    return await this.initPromise;
  }

  private async openDb(): Promise<DatabaseSync> {
    const dir = path.dirname(this.dbPath);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    safeChmod(dir, 0o700);

    const { DatabaseSync: SqliteDatabaseSync } = await loadNodeSqlite();
    const db = new SqliteDatabaseSync(this.dbPath);

    // Restrict database file permissions immediately to owner read/write (0600)
    safeChmod(this.dbPath, 0o600);

    db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = NORMAL;
      PRAGMA busy_timeout = 5000;

      CREATE TABLE IF NOT EXISTS checkpoints (
        tenant_id TEXT NOT NULL,
        run_id TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        updated_at_ms INTEGER NOT NULL,
        expires_at_ms INTEGER,
        PRIMARY KEY (tenant_id, run_id)
      );
      CREATE INDEX IF NOT EXISTS idx_checkpoints_expires ON checkpoints (expires_at_ms);

      CREATE TABLE IF NOT EXISTS finding_sessions (
        tenant_id TEXT NOT NULL,
        session_id TEXT NOT NULL,
        findings_json TEXT NOT NULL,
        updated_at_ms INTEGER NOT NULL,
        expires_at_ms INTEGER,
        PRIMARY KEY (tenant_id, session_id)
      );
      CREATE INDEX IF NOT EXISTS idx_sessions_expires ON finding_sessions (expires_at_ms);

      CREATE TABLE IF NOT EXISTS records (
        tenant_id TEXT NOT NULL,
        namespace TEXT NOT NULL,
        record_key TEXT NOT NULL,
        value_json TEXT NOT NULL,
        updated_at_ms INTEGER NOT NULL,
        expires_at_ms INTEGER,
        PRIMARY KEY (tenant_id, namespace, record_key)
      );
      CREATE INDEX IF NOT EXISTS idx_records_expires ON records (expires_at_ms);
    `);

    // Ensure WAL/SHM sidecars are also 0600 if created
    this.hardenDbPermissions();

    this.db = db;

    if (this.sweepIntervalMs > 0) {
      this.sweepTimer = setInterval(() => {
        void this.pruneExpired().catch(() => {
          // Best-effort background sweep
        });
      }, this.sweepIntervalMs);
      this.sweepTimer.unref?.();
    }

    return db;
  }

  async putCheckpoint(
    scope: TenantScope,
    runId: string,
    state: DurableCheckpoint,
    ttlSec?: number,
  ): Promise<void> {
    const tenantId = assertValidTenant(scope);
    const id = assertNonEmptyKey(runId, "runId");
    const effectiveTtl = ttlSec !== undefined ? ttlSec : this.defaultCheckpointTtlSec;
    if (effectiveTtl === 0) {
      await this.deleteRun(scope, id);
      return;
    }
    const db = await this.ensureDb();
    const now = this.nowMs();
    const expiresAt = computeExpiresAtMs(now, effectiveTtl);
    const stmt = db.prepare(`
      INSERT INTO checkpoints (tenant_id, run_id, payload_json, updated_at_ms, expires_at_ms)
      VALUES (?, ?, ?, ?, ?)
      ON CONFLICT(tenant_id, run_id) DO UPDATE SET
        payload_json = excluded.payload_json,
        updated_at_ms = excluded.updated_at_ms,
        expires_at_ms = excluded.expires_at_ms
    `);
    stmt.run(tenantId, id, JSON.stringify(state), now, expiresAt);
    this.hardenDbPermissions();
  }

  private hardenDbPermissions(): void {
    safeChmod(this.dbPath, 0o600);
    safeChmod(`${this.dbPath}-wal`, 0o600);
    safeChmod(`${this.dbPath}-shm`, 0o600);
  }

  async getCheckpoint(scope: TenantScope, runId: string): Promise<DurableCheckpoint | null> {
    const tenantId = assertValidTenant(scope);
    const id = assertNonEmptyKey(runId, "runId");
    const db = await this.ensureDb();
    const row = db
      .prepare(
        `SELECT payload_json, expires_at_ms FROM checkpoints WHERE tenant_id = ? AND run_id = ?`,
      )
      .get(tenantId, id) as { payload_json: string; expires_at_ms: number | null } | undefined;

    if (!row) return null;
    const now = this.nowMs();
    if (row.expires_at_ms !== null && row.expires_at_ms <= now) {
      db.prepare(`DELETE FROM checkpoints WHERE tenant_id = ? AND run_id = ?`).run(tenantId, id);
      return null;
    }
    return JSON.parse(row.payload_json) as DurableCheckpoint;
  }

  async deleteRun(scope: TenantScope, runId: string): Promise<void> {
    const tenantId = assertValidTenant(scope);
    const id = assertNonEmptyKey(runId, "runId");
    const db = await this.ensureDb();
    db.prepare(`DELETE FROM checkpoints WHERE tenant_id = ? AND run_id = ?`).run(tenantId, id);
  }

  async putFindings(
    scope: TenantScope,
    sessionId: string,
    findings: Finding[],
    ttlSec?: number,
  ): Promise<void> {
    const tenantId = assertValidTenant(scope);
    const id = assertNonEmptyKey(sessionId, "sessionId");
    const effectiveTtl = ttlSec !== undefined ? ttlSec : this.defaultSessionTtlSec;
    if (effectiveTtl === 0) {
      await this.deleteSession(scope, id);
      return;
    }
    const db = await this.ensureDb();
    const now = this.nowMs();
    const expiresAt = computeExpiresAtMs(now, effectiveTtl);
    db.prepare(`
      INSERT INTO finding_sessions (tenant_id, session_id, findings_json, updated_at_ms, expires_at_ms)
      VALUES (?, ?, ?, ?, ?)
      ON CONFLICT(tenant_id, session_id) DO UPDATE SET
        findings_json = excluded.findings_json,
        updated_at_ms = excluded.updated_at_ms,
        expires_at_ms = excluded.expires_at_ms
    `).run(tenantId, id, JSON.stringify(findings), now, expiresAt);
    this.hardenDbPermissions();
  }

  async getFindings(scope: TenantScope, sessionId: string): Promise<Finding[] | null> {
    const tenantId = assertValidTenant(scope);
    const id = assertNonEmptyKey(sessionId, "sessionId");
    const db = await this.ensureDb();
    const row = db
      .prepare(
        `SELECT findings_json, expires_at_ms FROM finding_sessions WHERE tenant_id = ? AND session_id = ?`,
      )
      .get(tenantId, id) as { findings_json: string; expires_at_ms: number | null } | undefined;

    if (!row) return null;
    const now = this.nowMs();
    if (row.expires_at_ms !== null && row.expires_at_ms <= now) {
      db.prepare(`DELETE FROM finding_sessions WHERE tenant_id = ? AND session_id = ?`).run(
        tenantId,
        id,
      );
      return null;
    }
    return JSON.parse(row.findings_json) as Finding[];
  }

  async deleteSession(scope: TenantScope, sessionId: string): Promise<void> {
    const tenantId = assertValidTenant(scope);
    const id = assertNonEmptyKey(sessionId, "sessionId");
    const db = await this.ensureDb();
    db.prepare(`DELETE FROM finding_sessions WHERE tenant_id = ? AND session_id = ?`).run(
      tenantId,
      id,
    );
  }

  async putRecord(
    scope: TenantScope,
    namespace: string,
    key: string,
    value: unknown,
    ttlSec?: number,
  ): Promise<void> {
    const tenantId = assertValidTenant(scope);
    const ns = assertNonEmptyKey(namespace, "namespace");
    const k = assertNonEmptyKey(key, "key");
    if (ttlSec === 0) {
      await this.deleteRecord(scope, ns, k);
      return;
    }
    const db = await this.ensureDb();
    const now = this.nowMs();
    const expiresAt = computeExpiresAtMs(now, ttlSec);
    db.prepare(`
      INSERT INTO records (tenant_id, namespace, record_key, value_json, updated_at_ms, expires_at_ms)
      VALUES (?, ?, ?, ?, ?, ?)
      ON CONFLICT(tenant_id, namespace, record_key) DO UPDATE SET
        value_json = excluded.value_json,
        updated_at_ms = excluded.updated_at_ms,
        expires_at_ms = excluded.expires_at_ms
    `).run(tenantId, ns, k, JSON.stringify(value), now, expiresAt);
    this.hardenDbPermissions();
  }

  async getRecord<T = unknown>(
    scope: TenantScope,
    namespace: string,
    key: string,
  ): Promise<T | null> {
    const tenantId = assertValidTenant(scope);
    const ns = assertNonEmptyKey(namespace, "namespace");
    const k = assertNonEmptyKey(key, "key");
    const db = await this.ensureDb();
    const row = db
      .prepare(
        `SELECT value_json, expires_at_ms FROM records WHERE tenant_id = ? AND namespace = ? AND record_key = ?`,
      )
      .get(tenantId, ns, k) as { value_json: string; expires_at_ms: number | null } | undefined;

    if (!row) return null;
    const now = this.nowMs();
    if (row.expires_at_ms !== null && row.expires_at_ms <= now) {
      db.prepare(
        `DELETE FROM records WHERE tenant_id = ? AND namespace = ? AND record_key = ?`,
      ).run(tenantId, ns, k);
      return null;
    }
    return JSON.parse(row.value_json) as T;
  }

  async deleteRecord(scope: TenantScope, namespace: string, key: string): Promise<void> {
    const tenantId = assertValidTenant(scope);
    const ns = assertNonEmptyKey(namespace, "namespace");
    const k = assertNonEmptyKey(key, "key");
    const db = await this.ensureDb();
    db.prepare(
      `DELETE FROM records WHERE tenant_id = ? AND namespace = ? AND record_key = ?`,
    ).run(tenantId, ns, k);
  }

  /**
   * Prunes all expired rows across checkpoints, finding sessions, and records.
   */
  async pruneExpired(): Promise<PruneResult> {
    const db = await this.ensureDb();
    const now = this.nowMs();
    const r1 = db
      .prepare(`DELETE FROM checkpoints WHERE expires_at_ms IS NOT NULL AND expires_at_ms <= ?`)
      .run(now);
    const r2 = db
      .prepare(`DELETE FROM finding_sessions WHERE expires_at_ms IS NOT NULL AND expires_at_ms <= ?`)
      .run(now);
    const r3 = db
      .prepare(`DELETE FROM records WHERE expires_at_ms IS NOT NULL AND expires_at_ms <= ?`)
      .run(now);

    const checkpointsDeleted = Number(r1.changes ?? 0);
    const sessionsDeleted = Number(r2.changes ?? 0);
    const recordsDeleted = Number(r3.changes ?? 0);
    return {
      checkpointsDeleted,
      sessionsDeleted,
      recordsDeleted,
      totalDeleted: checkpointsDeleted + sessionsDeleted + recordsDeleted,
    };
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    if (this.sweepTimer) {
      clearInterval(this.sweepTimer);
      this.sweepTimer = null;
    }
    if (this.db) {
      try {
        this.db.close();
      } catch {
        // Ignore close errors
      }
      this.db = null;
    }
  }

  /**
   * Closes the SQLite store and deletes the database file + WAL/SHM sidecars (used for `--ephemeral`).
   */
  async destroy(): Promise<void> {
    await this.close();
    for (const suffix of ["", "-wal", "-shm"]) {
      fs.rmSync(`${this.dbPath}${suffix}`, { force: true });
    }
  }
}
