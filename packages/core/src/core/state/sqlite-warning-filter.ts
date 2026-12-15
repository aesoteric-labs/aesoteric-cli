/**
 * Portable in-process filter for Node 22's `node:sqlite` `ExperimentalWarning`.
 *
 * Install before lazy `await import("node:sqlite")` so `stderr` stays 100% clean
 * for `--agent` NDJSON consumers across macOS, Linux, and Windows while preserving
 * all unrelated Node.js warnings.
 */

let installed = false;

export function isNodeSqliteExperimentalWarning(warning: unknown): boolean {
  if (!warning) return false;
  if (typeof warning === "string") {
    return /sqlite/i.test(warning) && /experimental/i.test(warning);
  }
  if (typeof warning === "object") {
    const w = warning as { name?: unknown; message?: unknown };
    const name = typeof w.name === "string" ? w.name : "";
    const message = typeof w.message === "string" ? w.message : "";
    return name === "ExperimentalWarning" && /sqlite/i.test(message);
  }
  return false;
}

/**
 * Idempotently installs an in-process filter suppressing ONLY Node's `node:sqlite`
 * `ExperimentalWarning`, forwarding all other warnings unchanged.
 */
export function installSqliteWarningFilter(): void {
  if (installed) return;
  installed = true;

  const origEmit = process.emit.bind(process);
  process.emit = ((event: string | symbol, ...args: unknown[]) => {
    if (event === "warning" && isNodeSqliteExperimentalWarning(args[0])) {
      return false;
    }
    return (origEmit as (ev: string | symbol, ...a: unknown[]) => boolean)(event, ...args);
  }) as typeof process.emit;
}

/**
 * Lazily imports `node:sqlite` after ensuring the experimental warning filter is installed.
 */
export async function loadNodeSqlite(): Promise<typeof import("node:sqlite")> {
  installSqliteWarningFilter();
  return await import("node:sqlite");
}
