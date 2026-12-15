/**
 * Opt-in Write / Git / Shell Tools gated strictly by `WriteAuthorization`.
 *
 * Never included in read-only review/scan/triage extensions.
 * Every write path is confined inside `repoRealPath` using `lstatSync` (rejecting
 * traversal, `.git` metadata writes, and any symlink along the path).
 */

import { execFile } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { promisify } from "node:util";
import { defineTool } from "@earendil-works/pi-durable";
import { int, obj, opt, str } from "@earendil-works/pi-schema";
import { getSanitizedToolEnv, resolveConfinedPath } from "./readonly.js";
import { assertWriteAuthorized, type WriteAuthorization } from "./write-gate.js";

const execFileAsync = promisify(execFile);

const MAX_WRITE_BYTES = 1024 * 1024; // 1 MB per write
const MAX_BASH_OUTPUT_BYTES = 64 * 1024;

function lstatOrNull(p: string): fs.Stats | null {
  try {
    return fs.lstatSync(p);
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === "ENOENT") return null;
    throw err;
  }
}

/**
 * Confines a write target strictly inside `repoRealPath`, rejecting `.git` segments,
 * absolute paths, `..` traversal, and ANY existing symlink along any path segment.
 */
export function resolveConfinedWritePath(repoRealPath: string, relPath: string): string {
  const cleaned = relPath.trim();
  if (!cleaned || cleaned === "." || cleaned.includes("\0")) {
    throw new Error(`Invalid write path: ${JSON.stringify(relPath)}`);
  }
  if (path.isAbsolute(cleaned)) {
    throw new Error(`Absolute paths are not permitted: ${relPath}`);
  }
  const normalized = cleaned.replace(/\\/g, "/");
  const segments = normalized.split("/").filter(Boolean);
  if (segments.some((s) => s === ".." || s === "." || s.toLowerCase() === ".git")) {
    throw new Error(`Unsafe write path segment rejected: ${relPath}`);
  }
  const candidate = path.resolve(repoRealPath, normalized);
  if (candidate !== repoRealPath && !candidate.startsWith(repoRealPath + path.sep)) {
    throw new Error(`Write path escapes repository root: ${relPath}`);
  }

  let current = repoRealPath;
  for (let i = 0; i < segments.length; i++) {
    current = path.join(current, segments[i]);
    const st = lstatOrNull(current);
    if (st !== null) {
      if (st.isSymbolicLink()) {
        throw new Error(`Symlink rejected in write path: ${relPath}`);
      }
      if (i < segments.length - 1 && !st.isDirectory()) {
        throw new Error(`Parent path is not a directory: ${relPath}`);
      }
      if (i === segments.length - 1 && !st.isFile()) {
        throw new Error(`Target path is not a regular file: ${relPath}`);
      }
    }
  }
  return candidate;
}

export interface StopHookContext {
  writtenFiles: readonly string[];
  executedCommands: readonly { command: string; exitCode: number }[];
}

export type AgentStopHook = (ctx: StopHookContext) => { ok: boolean; error?: string };

export interface WriteToolsOptions {
  repoPath: string;
  authorization: WriteAuthorization;
  allowBash?: boolean;
  bashTimeoutMs?: number;
  onFileWritten?: (relPath: string) => void;
  onCommandExecuted?: (record: { command: string; exitCode: number }) => void;
}

/**
 * Instantiates opt-in write/edit/bash tools ONLY after verifying `WriteAuthorization`.
 * Throws `WriteAuthorizationError` immediately if authorization is denied.
 */
export function createAuthorizedWriteTools(options: WriteToolsOptions) {
  assertWriteAuthorized(options.authorization);
  const repoRealPath = fs.realpathSync(options.repoPath);
  const defaultTimeout = Math.max(1_000, Math.min(300_000, options.bashTimeoutMs ?? 60_000));

  const writeFileTool = defineTool({
    name: "write_file",
    description:
      "Write UTF-8 text to a file strictly inside the repository (opt-in write mode only; rejects .git and symlinks).",
    parameters: obj({
      path: str({ description: "Repository-relative file path" }),
      content: str({ description: "Full UTF-8 content to write" }),
    }),
    replay: "safe",
    execute: async (args) => {
      assertWriteAuthorized(options.authorization);
      const byteLen = Buffer.byteLength(args.content, "utf8");
      if (byteLen > MAX_WRITE_BYTES) {
        return {
          output: [{ type: "text", text: `Error: write exceeds ${MAX_WRITE_BYTES} byte limit.` }],
          isError: true,
        };
      }
      const target = resolveConfinedWritePath(repoRealPath, args.path);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, args.content, "utf8");
      options.onFileWritten?.(args.path.trim());
      return {
        output: [{ type: "text", text: `Wrote ${byteLen} bytes to ${args.path.trim()}` }],
      };
    },
  });

  const editFileTool = defineTool({
    name: "edit_file",
    description:
      "Replace an exact target snippet inside a repository file (opt-in write mode only).",
    parameters: obj({
      path: str({ description: "Repository-relative file path" }),
      target: str({ description: "Exact existing substring to replace" }),
      replacement: str({ description: "Replacement substring" }),
    }),
    replay: "safe",
    execute: async (args) => {
      assertWriteAuthorized(options.authorization);
      const targetPath = resolveConfinedWritePath(repoRealPath, args.path);
      if (!fs.existsSync(targetPath)) {
        return {
          output: [{ type: "text", text: `Error: file does not exist: ${args.path}` }],
          isError: true,
        };
      }
      const existing = fs.readFileSync(targetPath, "utf8");
      if (!existing.includes(args.target)) {
        return {
          output: [{ type: "text", text: `Error: target snippet not found in ${args.path}` }],
          isError: true,
        };
      }
      const updated = existing.replace(args.target, () => args.replacement);
      fs.writeFileSync(targetPath, updated, "utf8");
      options.onFileWritten?.(args.path.trim());
      return {
        output: [{ type: "text", text: `Updated ${args.path.trim()}` }],
      };
    },
  });

  const runCommandTool = defineTool({
    name: "run_command",
    description:
      "Run a local verification/test command inside the repository working tree (opt-in local write mode only).",
    parameters: obj({
      command: str({ description: "Shell command to execute (e.g. 'npm test' or 'pytest')" }),
      cwd: opt(str({ description: "Optional repository-relative subdirectory" })),
      timeout_ms: opt(int({ minimum: 1_000, maximum: 300_000, description: "Command timeout in ms" })),
    }),
    replay: "safe",
    execute: async (args) => {
      assertWriteAuthorized(options.authorization);
      const cwd = args.cwd ? resolveConfinedPath(repoRealPath, args.cwd) : repoRealPath;
      const timeoutMs = args.timeout_ms ?? defaultTimeout;
      try {
        const { stdout, stderr } = await execFileAsync("sh", ["-c", args.command], {
          cwd,
          timeout: timeoutMs,
          maxBuffer: 4 * 1024 * 1024,
          env: {
            ...getSanitizedToolEnv(),
            HOME: process.env.HOME ?? "/nonexistent",
          },
        });
        options.onCommandExecuted?.({ command: args.command, exitCode: 0 });
        const out = `${stdout}${stderr ? `\n--- stderr ---\n${stderr}` : ""}`.slice(0, MAX_BASH_OUTPUT_BYTES);
        return { output: [{ type: "text", text: `exit_code: 0\n${out}` }] };
      } catch (err: unknown) {
        const e = err as { code?: number | string; stdout?: string; stderr?: string; message?: string };
        const exitCode = typeof e.code === "number" ? e.code : 1;
        options.onCommandExecuted?.({ command: args.command, exitCode });
        const out = `${e.stdout ?? ""}\n--- stderr ---\n${e.stderr ?? e.message ?? String(err)}`.slice(
          0,
          MAX_BASH_OUTPUT_BYTES,
        );
        return { output: [{ type: "text", text: `exit_code: ${exitCode}\n${out}` }] };
      }
    },
  });

  return options.allowBash === true
    ? [writeFileTool, editFileTool, runCommandTool]
    : [writeFileTool, editFileTool];
}
