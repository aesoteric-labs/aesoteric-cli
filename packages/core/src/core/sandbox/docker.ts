import { execFile, spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { assertSafeGitRef } from "../context/snapshot.js";
import {
  DEFAULT_SANDBOX_COMMAND_TIMEOUT_MS,
  DEFAULT_SANDBOX_CPUS,
  DEFAULT_SANDBOX_MEMORY,
  DEFAULT_SANDBOX_OUTPUT_MAX_BYTES,
  DEFAULT_SANDBOX_PIDS_LIMIT,
  DEFAULT_SANDBOX_TMPFS_SIZE,
  HARDENED_GIT_CONFIG_FLAGS,
  MAX_SANDBOX_READ_FILE_BYTES,
  SANDBOX_WORKSPACE_DIR,
  assertSafeSandboxRelPath,
  buildHardenedGitEnv,
  buildInnerTimeoutExecArgs,
  buildSandboxReadFileScript,
  buildSandboxWriteFileScript,
  computeHostExecTimeoutMs,
  isInnerTimeoutExit,
  sanitizeSandboxEnv,
  sanitizeSandboxOutput,
  type SandboxCreateOptions,
  type SandboxExecOptions,
  type SandboxExecResult,
  type SandboxHandle,
  type SandboxRunner,
} from "./types.js";

const execFileAsync = promisify(execFile);

const MAX_RAW_CAPTURE_BYTES = 256 * 1024;
const MAX_READ_FILE_BYTES = MAX_SANDBOX_READ_FILE_BYTES;

const PYTHON_PREFERRED_IMAGES = [
  "python:3.14.10-slim",
  "python:3.14-slim",
  "python:3.13-slim",
  "python:3.13-slim-bookworm",
  "python:3.12-slim",
  "python:3.11-slim",
];

const NODE_PREFERRED_IMAGES = [
  "node:24-slim",
  "node:24-bookworm",
  "node:22-slim",
  "node:20-slim",
];

const GENERAL_FALLBACK_IMAGES = [
  "ubuntu:24.04",
  "debian:bookworm-slim",
  ...PYTHON_PREFERRED_IMAGES,
  ...NODE_PREFERRED_IMAGES,
];

const COPY_SKIP_NAMES = new Set([
  ".git",
  "node_modules",
  "__pycache__",
  ".venv",
  "venv",
  ".pytest_cache",
  ".mypy_cache",
]);

export interface DockerRunArgsParams {
  containerName: string;
  image: string;
  ephemeralWorkspacePath: string;
  memory?: string;
  cpus?: number | string;
  pidsLimit?: number;
  tmpfsSize?: string;
  userSpec?: string;
}

export interface DockerSandboxRunnerConfig {
  /** Default container image when not provided on `create()`. */
  defaultImage?: string;
  /** Default container memory limit (default "2g"). */
  memory?: string;
  /** Default container CPU limit (default 2). */
  cpus?: number | string;
  /** Default container PIDs limit (default 256). */
  pidsLimit?: number;
  /** Default `/tmp` tmpfs size limit (default "512m"). */
  tmpfsSize?: string;
  /** Optional docker binary path (default "docker"). */
  dockerBin?: string;
  /** Optional explicit container user (`uid:gid`). Defaults to host uid:gid on POSIX when non-root. */
  userSpec?: string;
}

function assertSafeDockerImage(image: string): string {
  const cleaned = image.trim();
  if (!cleaned || cleaned.startsWith("-") || /[\s\0]/.test(cleaned)) {
    throw new Error(`Invalid Docker sandbox image name: ${JSON.stringify(image)}`);
  }
  return cleaned;
}

function assertSafeResourceValue(value: string, label: string): string {
  const cleaned = value.trim();
  if (!cleaned || cleaned.startsWith("-") || !/^[0-9]+(?:\.[0-9]+)?[kmgKMG]?$/.test(cleaned)) {
    throw new Error(`Invalid Docker ${label} value: ${JSON.stringify(value)}`);
  }
  return cleaned;
}

export const DEFAULT_NON_ROOT_USER_SPEC = "65532:65532";

export function defaultHostUserSpec(
  getUid: (() => number) | null = process.getuid ?? null,
  getGid: (() => number) | null = process.getgid ?? null,
): string {
  if (typeof getUid === "function" && typeof getGid === "function") {
    const uid = getUid();
    const gid = getGid();
    if (Number.isSafeInteger(uid) && Number.isSafeInteger(gid) && uid > 0 && gid > 0) {
      return `${uid}:${gid}`;
    }
  }
  return DEFAULT_NON_ROOT_USER_SPEC;
}

function parseNonRootUserSpec(userSpec: string): { spec: string; uid: number; gid: number } {
  const cleaned = userSpec.trim();
  if (!/^[0-9]+:[0-9]+$/.test(cleaned)) {
    throw new Error(`Invalid Docker --user spec (expected '<uid>:<gid>'): ${JSON.stringify(userSpec)}`);
  }
  const [uidStr, gidStr] = cleaned.split(":");
  const uid = Number.parseInt(uidStr, 10);
  const gid = Number.parseInt(gidStr, 10);
  if (!Number.isSafeInteger(uid) || !Number.isSafeInteger(gid) || uid <= 0 || gid <= 0) {
    throw new Error(
      `Docker --user must be strictly non-root (uid > 0 && gid > 0); got ${JSON.stringify(userSpec)}`,
    );
  }
  return { spec: `${uid}:${gid}`, uid, gid };
}

function assertSafeDockerBindSourcePath(workspacePath: string): string {
  if (
    !workspacePath ||
    workspacePath.startsWith("-") ||
    !path.isAbsolute(workspacePath) ||
    /[:,\0\r\n]/.test(workspacePath)
  ) {
    throw new Error(
      `Invalid ephemeral workspace path for Docker bind mount: ${JSON.stringify(workspacePath)}`,
    );
  }
  return workspacePath;
}

/**
 * Pure builder for the hardened `docker run` argument vector.
 * Enforces:
 * - `--network=none` (zero egress, no metadata IP, no LAN/cluster)
 * - `--read-only` (immutable root filesystem)
 * - `--cap-drop=ALL`
 * - `--security-opt=no-new-privileges:true`
 * - `--pids-limit=<N>` (default 256)
 * - `--memory=<M>` (default 2g)
 * - `--cpus=<C>` (default 2)
 * - `--tmpfs /tmp:rw,nosuid,nodev,size=512m`
 * - Ephemeral copy bind mount `-v <ephemeralWorkspace>:/workspace:rw`
 * - Mandatory strictly non-root `--user <uid>:<gid>` (uid > 0 && gid > 0, never root)
 * - Zero host environment variables / secrets passed into container
 */
export function buildDockerRunArgs(params: DockerRunArgsParams): string[] {
  const image = assertSafeDockerImage(params.image);
  const memory = assertSafeResourceValue(params.memory ?? DEFAULT_SANDBOX_MEMORY, "memory");
  const cpus = assertSafeResourceValue(String(params.cpus ?? DEFAULT_SANDBOX_CPUS), "cpus");
  const pidsLimit = Math.max(16, Math.floor(params.pidsLimit ?? DEFAULT_SANDBOX_PIDS_LIMIT));
  const tmpfsSize = assertSafeResourceValue(params.tmpfsSize ?? DEFAULT_SANDBOX_TMPFS_SIZE, "tmpfsSize");

  if (!params.containerName || params.containerName.startsWith("-") || !/^[a-zA-Z0-9_.-]+$/.test(params.containerName)) {
    throw new Error(`Invalid Docker container name: ${JSON.stringify(params.containerName)}`);
  }
  const safeWorkspacePath = assertSafeDockerBindSourcePath(params.ephemeralWorkspacePath);
  const resolvedUser = parseNonRootUserSpec(
    params.userSpec !== undefined ? params.userSpec : defaultHostUserSpec(),
  );

  const env = sanitizeSandboxEnv();
  const args: string[] = [
    "run",
    "-d",
    "--name",
    params.containerName,
    "--label",
    "aesoteric.sandbox=true",
    "--network=none",
    "--read-only",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges:true",
    `--pids-limit=${pidsLimit}`,
    `--memory=${memory}`,
    `--cpus=${cpus}`,
    "--tmpfs",
    `/tmp:rw,nosuid,nodev,size=${tmpfsSize}`,
    "-v",
    `${safeWorkspacePath}:${SANDBOX_WORKSPACE_DIR}:rw`,
    "-w",
    SANDBOX_WORKSPACE_DIR,
    "--user",
    resolvedUser.spec,
  ];

  for (const [key, value] of Object.entries(env)) {
    args.push("-e", `${key}=${value}`);
  }

  args.push(image, "sh", "-c", "trap 'exit 0' TERM INT; while :; do sleep 1; done");
  return args;
}

/**
 * Pure image selection heuristic given top-level repo files and locally available Docker images.
 */
export function selectBestSandboxImage(repoFiles: string[], availableImages: string[]): string {
  const availableSet = new Set(availableImages.map((img) => img.trim()).filter(Boolean));
  const lowerFiles = repoFiles.map((f) => f.toLowerCase());

  const looksPython = lowerFiles.some(
    (f) =>
      f === "pyproject.toml" ||
      f === "requirements.txt" ||
      f === "setup.py" ||
      f === "setup.cfg" ||
      f === "pipfile" ||
      f.endsWith(".py"),
  );
  const looksNode = lowerFiles.some(
    (f) =>
      f === "package.json" ||
      f === "tsconfig.json" ||
      f === "pnpm-lock.yaml" ||
      f === "yarn.lock" ||
      f.endsWith(".ts") ||
      f.endsWith(".js") ||
      f.endsWith(".mjs"),
  );

  const orderedCandidates: string[] = [];
  if (looksPython) {
    orderedCandidates.push(...PYTHON_PREFERRED_IMAGES, ...NODE_PREFERRED_IMAGES, ...GENERAL_FALLBACK_IMAGES);
  } else if (looksNode) {
    orderedCandidates.push(...NODE_PREFERRED_IMAGES, ...PYTHON_PREFERRED_IMAGES, ...GENERAL_FALLBACK_IMAGES);
  } else {
    orderedCandidates.push(...GENERAL_FALLBACK_IMAGES);
  }

  for (const candidate of orderedCandidates) {
    if (availableSet.has(candidate)) {
      return candidate;
    }
  }

  // Fallback to any locally available python/node/ubuntu image if exact tag differed
  if (looksPython) {
    const anyPy = availableImages.find((img) => /^python:3\.\d+/.test(img));
    if (anyPy) return anyPy;
  }
  if (looksNode) {
    const anyNode = availableImages.find((img) => /^node:(?:2[024]|18)/.test(img));
    if (anyNode) return anyNode;
  }

  return looksPython
    ? PYTHON_PREFERRED_IMAGES[0]
    : looksNode
      ? NODE_PREFERRED_IMAGES[0]
      : "ubuntu:24.04";
}

function listTopLevelRepoEntries(repoPath: string): string[] {
  try {
    return fs.readdirSync(repoPath).filter((name) => !COPY_SKIP_NAMES.has(name));
  } catch {
    return [];
  }
}

async function listLocalDockerImages(dockerBin: string): Promise<string[]> {
  try {
    const { stdout } = await execFileAsync(dockerBin, ["images", "--format", "{{.Repository}}:{{.Tag}}"], {
      timeout: 5_000,
      maxBuffer: 2 * 1024 * 1024,
    });
    return stdout
      .split("\n")
      .map((line) => line.trim())
      .filter((line) => line.length > 0 && !line.includes("<none>"));
  } catch {
    return [];
  }
}

async function isGitRepository(repoPath: string): Promise<boolean> {
  try {
    const { stdout } = await execFileAsync(
      "git",
      [...HARDENED_GIT_CONFIG_FLAGS, "-C", repoPath, "rev-parse", "--is-inside-work-tree"],
      {
        timeout: 5_000,
        env: buildHardenedGitEnv(),
      },
    );
    return stdout.trim() === "true";
  } catch {
    return false;
  }
}

/**
 * Walks an extracted host workspace directory without following symlinks (using `lstatSync` so
 * arbitrary filenames including newlines are handled safely) and removes any symlink that is
 * absolute, dangling, or resolves outside `workspaceDir` (as well as any non-regular special
 * filesystem entries like FIFOs/sockets/devices).
 */
export function stripUnsafeWorkspaceSymlinks(workspaceDir: string): string[] {
  const workspaceRealPath = fs.realpathSync(workspaceDir);
  const removed: string[] = [];

  const ensureDirWritable = (dirPath: string) => {
    try {
      const st = fs.lstatSync(dirPath);
      if (st.isDirectory() && (st.mode & 0o700) !== 0o700) {
        fs.chmodSync(dirPath, (st.mode & 0o777) | 0o700);
      }
    } catch {
      // Best-effort permission normalization
    }
  };

  const walk = (dir: string) => {
    ensureDirWritable(dir);
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const fullPath = path.join(dir, entry.name);
      const st = fs.lstatSync(fullPath);
      if (st.isSymbolicLink()) {
        let unsafe = false;
        try {
          const rawTarget = fs.readlinkSync(fullPath);
          if (path.isAbsolute(rawTarget)) {
            unsafe = true;
          } else {
            const lexicalTarget = path.resolve(dir, rawTarget);
            if (
              lexicalTarget !== workspaceRealPath &&
              !lexicalTarget.startsWith(workspaceRealPath + path.sep)
            ) {
              unsafe = true;
            } else {
              const realTarget = fs.realpathSync(fullPath);
              if (
                realTarget !== workspaceRealPath &&
                !realTarget.startsWith(workspaceRealPath + path.sep)
              ) {
                unsafe = true;
              }
            }
          }
        } catch {
          // Dangling symlink or unreadable link target -> strip unconditionally
          unsafe = true;
        }
        if (unsafe) {
          fs.unlinkSync(fullPath);
          removed.push(path.relative(workspaceRealPath, fullPath));
        }
      } else if (st.isDirectory()) {
        walk(fullPath);
      } else if (!st.isFile()) {
        // Strip FIFOs, sockets, or device nodes if any were archived
        fs.rmSync(fullPath, { force: true });
        removed.push(path.relative(workspaceRealPath, fullPath));
      }
    }
  };

  walk(workspaceRealPath);
  return removed;
}

function chownRecursiveNoFollow(rootDir: string, uid: number, gid: number): void {
  const walk = (dir: string) => {
    fs.chownSync(dir, uid, gid);
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const fullPath = path.join(dir, entry.name);
      if (entry.isSymbolicLink()) {
        if (typeof fs.lchownSync === "function") {
          fs.lchownSync(fullPath, uid, gid);
        }
      } else if (entry.isDirectory()) {
        walk(fullPath);
      } else {
        fs.chownSync(fullPath, uid, gid);
      }
    }
  };
  walk(rootDir);
}

function copyDirectoryClean(srcRoot: string, dstRoot: string): void {
  const realSrcRoot = fs.realpathSync(srcRoot);
  const walk = (srcDir: string, dstDir: string) => {
    fs.mkdirSync(dstDir, { recursive: true });
    for (const entry of fs.readdirSync(srcDir, { withFileTypes: true })) {
      if (COPY_SKIP_NAMES.has(entry.name)) continue;
      const srcPath = path.join(srcDir, entry.name);
      const dstPath = path.join(dstDir, entry.name);
      if (entry.isSymbolicLink()) {
        // Only copy symlinks whose target stays inside srcRoot
        try {
          const resolved = fs.realpathSync(srcPath);
          if (resolved !== realSrcRoot && !resolved.startsWith(realSrcRoot + path.sep)) {
            continue;
          }
        } catch {
          continue;
        }
        const linkTarget = fs.readlinkSync(srcPath);
        if (path.isAbsolute(linkTarget)) continue;
        fs.symlinkSync(linkTarget, dstPath);
      } else if (entry.isDirectory()) {
        walk(srcPath, dstPath);
      } else if (entry.isFile()) {
        fs.copyFileSync(srcPath, dstPath);
      }
    }
  };
  walk(realSrcRoot, dstRoot);
}

/**
 * Exports a clean detached copy of `repoPath` at `headSha` (using `git archive` when git repo,
 * NEVER mounting the user's live working tree) and records a host-side baseline git repository
 * OUTSIDE `/workspace` so `gitDiff()` works even without `git` inside the container image.
 */
async function exportDetachedWorkspace(
  repoPath: string,
  headSha?: string,
): Promise<{
  ephemeralRoot: string;
  workspaceDir: string;
  baselineGitDir: string;
  hasBaselineGit: boolean;
}> {
  const repoRealPath = fs.realpathSync(repoPath);
  const ephemeralRoot = fs.mkdtempSync(path.join(os.tmpdir(), "aesoteric-sandbox-"));
  const workspaceDir = path.join(ephemeralRoot, "workspace");
  const baselineGitDir = path.join(ephemeralRoot, "baseline.git");
  fs.mkdirSync(workspaceDir, { recursive: true });

  try {
    const isGit = await isGitRepository(repoRealPath);
    if (isGit) {
      const safeRef = assertSafeGitRef(headSha ?? "HEAD", "headSha");
      const tarPath = path.join(ephemeralRoot, "snapshot.tar");
      await execFileAsync(
        "git",
        [
          ...HARDENED_GIT_CONFIG_FLAGS,
          "-C",
          repoRealPath,
          "archive",
          "--format=tar",
          "-o",
          tarPath,
          safeRef,
        ],
        {
          timeout: 30_000,
          maxBuffer: 8 * 1024 * 1024,
          env: buildHardenedGitEnv(),
        },
      );
      try {
        await execFileAsync(
          "tar",
          ["--no-same-owner", "--no-same-permissions", "-xf", tarPath, "-C", workspaceDir],
          {
            timeout: 30_000,
            maxBuffer: 8 * 1024 * 1024,
          },
        );
      } catch (tarErr) {
        const msg = tarErr instanceof Error ? tarErr.message : String(tarErr);
        if (/unrecognized option|unknown option|illegal option/i.test(msg)) {
          await execFileAsync("tar", ["-xf", tarPath, "-C", workspaceDir], {
            timeout: 30_000,
            maxBuffer: 8 * 1024 * 1024,
          });
        } else {
          throw tarErr;
        }
      }
      fs.rmSync(tarPath, { force: true });
    } else {
      copyDirectoryClean(repoRealPath, workspaceDir);
    }

    // Immediately strip any symlinks pointing outside `/workspace` or dangling symlinks.
    stripUnsafeWorkspaceSymlinks(workspaceDir);

    // Create host-side detached baseline git repo outside `/workspace` for tamper-proof `gitDiff()`.
    let hasBaselineGit = false;
    try {
      const gitEnv = buildHardenedGitEnv({
        GIT_AUTHOR_NAME: "aesoteric-sandbox",
        GIT_AUTHOR_EMAIL: "sandbox@aesoteric.ai",
        GIT_COMMITTER_NAME: "aesoteric-sandbox",
        GIT_COMMITTER_EMAIL: "sandbox@aesoteric.ai",
      });
      await execFileAsync("git", [...HARDENED_GIT_CONFIG_FLAGS, "init", "--bare", baselineGitDir], {
        timeout: 10_000,
        env: gitEnv,
      });
      const baseArgs = [
        "--git-dir",
        baselineGitDir,
        "--work-tree",
        workspaceDir,
        ...HARDENED_GIT_CONFIG_FLAGS,
      ];
      await execFileAsync("git", [...baseArgs, "add", "-A"], { timeout: 15_000, env: gitEnv });
      await execFileAsync(
        "git",
        [...baseArgs, "commit", "--allow-empty", "--no-gpg-sign", "-m", "sandbox-baseline"],
        { timeout: 15_000, env: gitEnv },
      );
      hasBaselineGit = true;
    } catch {
      hasBaselineGit = false;
    }

    return { ephemeralRoot, workspaceDir, baselineGitDir, hasBaselineGit };
  } catch (err) {
    fs.rmSync(ephemeralRoot, { recursive: true, force: true });
    throw err;
  }
}

function lstatOrNull(targetPath: string): fs.Stats | null {
  try {
    return fs.lstatSync(targetPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
      return null;
    }
    throw err;
  }
}

/**
 * Builds the in-container POSIX `sh` script used by `DockerSandboxHandle.readFile()`.
 * All paths and diagnostics are strictly POSIX single-quoted (zero double-quoted interpolation).
 */
export function buildDockerReadFileScript(
  relPath: string,
  workspaceDir: string = SANDBOX_WORKSPACE_DIR,
): string {
  return buildSandboxReadFileScript(relPath, workspaceDir, MAX_READ_FILE_BYTES);
}

/**
 * Builds the in-container POSIX `sh` script used by `DockerSandboxHandle.writeFile()`.
 * All paths and diagnostics are strictly POSIX single-quoted (zero double-quoted interpolation).
 */
export function buildDockerWriteFileScript(
  relPath: string,
  workspaceDir: string = SANDBOX_WORKSPACE_DIR,
): string {
  return buildSandboxWriteFileScript(relPath, workspaceDir);
}

/**
 * Resolves a workspace-relative path onto a host workspace directory, strictly rejecting
 * traversal, absolute paths, and symlink escapes (both for reads and writes).
 * Uses `lstatSync` exclusively (never `existsSync`) so dangling symlinks are always detected
 * and unconditionally rejected in write mode.
 *
 * Note: Live `DockerSandboxHandle.readFile()` and `DockerSandboxHandle.writeFile()` do NOT
 * open host bind-mount paths directly — they execute strictly inside the container namespace
 * via `docker exec -i` so host-side intermediate-directory TOCTOU is structurally impossible.
 */
export function resolveHostSandboxPath(
  workspaceRealPath: string,
  relPath: string,
  mode: "read" | "write",
): string {
  const normalized = assertSafeSandboxRelPath(relPath);
  const candidate = path.resolve(workspaceRealPath, normalized);
  if (candidate !== workspaceRealPath && !candidate.startsWith(workspaceRealPath + path.sep)) {
    throw new Error(`Path escapes sandbox workspace: ${relPath}`);
  }

  const parts = normalized.split("/");
  let current = workspaceRealPath;

  if (mode === "read") {
    for (let i = 0; i < parts.length; i++) {
      const next = path.join(current, parts[i]);
      const stat = lstatOrNull(next);
      if (stat === null) {
        const err = new Error(`File does not exist in sandbox workspace: ${relPath}`) as NodeJS.ErrnoException;
        err.code = "ENOENT";
        throw err;
      }
      if (stat.isSymbolicLink()) {
        let real: string;
        try {
          real = fs.realpathSync(next);
        } catch {
          throw new Error(`Symlink escapes sandbox workspace (dangling symlink): ${relPath}`);
        }
        if (real !== workspaceRealPath && !real.startsWith(workspaceRealPath + path.sep)) {
          throw new Error(`Symlink escapes sandbox workspace: ${relPath}`);
        }
      }
      current = next;
    }
    let realTarget: string;
    try {
      realTarget = fs.realpathSync(candidate);
    } catch {
      throw new Error(`Symlink escapes sandbox workspace (dangling symlink): ${relPath}`);
    }
    if (realTarget !== workspaceRealPath && !realTarget.startsWith(workspaceRealPath + path.sep)) {
      throw new Error(`Symlink escapes sandbox workspace: ${relPath}`);
    }
    return realTarget;
  }

  // Write mode: walk every segment with lstatSync (never existsSync!) and unconditionally reject
  // ANY symlink along the path (including dangling symlinks and internal symlinks).
  for (let i = 0; i < parts.length; i++) {
    const next = path.join(current, parts[i]);
    const stat = lstatOrNull(next);
    if (stat !== null) {
      if (stat.isSymbolicLink()) {
        throw new Error(`Symlink escapes or is not permitted in sandbox workspace write path: ${relPath}`);
      }
      if (i < parts.length - 1 && !stat.isDirectory()) {
        throw new Error(`Parent path is not a directory in sandbox workspace: ${relPath}`);
      }
    }
    current = next;
  }
  return candidate;
}

async function execDockerContainerStream(params: {
  dockerBin: string;
  containerId: string;
  script: string;
  stdin?: Buffer;
  timeoutMs: number;
  maxStdoutBytes: number;
}): Promise<{
  exitCode: number;
  stdout: Buffer;
  stderr: string;
  stdoutExceeded: boolean;
  timedOut: boolean;
}> {
  return await new Promise((resolve, reject) => {
    const child = spawn(
      params.dockerBin,
      ["exec", "-i", params.containerId, "sh", "-c", params.script],
      {
        stdio: ["pipe", "pipe", "pipe"],
        env: { PATH: process.env.PATH ?? "/usr/bin:/bin" },
      },
    );

    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let stdoutBytes = 0;
    let stderrBytes = 0;
    let stdoutExceeded = false;
    let timedOut = false;
    let settled = false;

    child.stdin.on("error", () => {
      // Ignore EPIPE when container script exits early (e.g. symlink rejection) before consuming stdin
    });
    if (params.stdin !== undefined) {
      child.stdin.end(params.stdin);
    } else {
      child.stdin.end();
    }

    child.stdout.on("data", (chunk: Buffer) => {
      if (stdoutExceeded) return;
      if (stdoutBytes + chunk.byteLength > params.maxStdoutBytes) {
        stdoutExceeded = true;
        child.kill("SIGKILL");
        return;
      }
      stdoutChunks.push(chunk);
      stdoutBytes += chunk.byteLength;
    });

    child.stderr.on("data", (chunk: Buffer) => {
      if (stderrBytes >= MAX_RAW_CAPTURE_BYTES) return;
      const rem = MAX_RAW_CAPTURE_BYTES - stderrBytes;
      const slice = chunk.byteLength > rem ? chunk.subarray(0, rem) : chunk;
      stderrChunks.push(slice);
      stderrBytes += slice.byteLength;
    });

    let killTimer: ReturnType<typeof setTimeout> | undefined;
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill("SIGTERM");
      killTimer = setTimeout(() => child.kill("SIGKILL"), 1_500);
      killTimer.unref?.();
    }, params.timeoutMs);
    timer.unref?.();

    const clearTimers = () => {
      clearTimeout(timer);
      if (killTimer) clearTimeout(killTimer);
    };

    child.on("error", (err) => {
      if (settled) return;
      settled = true;
      clearTimers();
      reject(err);
    });

    child.on("close", (code) => {
      if (settled) return;
      settled = true;
      clearTimers();
      resolve({
        exitCode: timedOut ? 124 : (code ?? 1),
        stdout: Buffer.concat(stdoutChunks, stdoutBytes),
        stderr: Buffer.concat(stderrChunks, stderrBytes).toString("utf8"),
        stdoutExceeded,
        timedOut,
      });
    });
  });
}

class DockerSandboxHandle implements SandboxHandle {
  readonly id: string;
  readonly backend = "docker" as const;
  readonly workspacePath = SANDBOX_WORKSPACE_DIR;

  private destroyed = false;
  private destroyPromise?: Promise<void>;
  private readonly workspaceRealPath: string;

  constructor(
    private readonly params: {
      containerId: string;
      containerName: string;
      ephemeralRoot: string;
      workspaceDir: string;
      baselineGitDir: string;
      hasBaselineGit: boolean;
      dockerBin: string;
    },
  ) {
    this.id = params.containerName;
    this.workspaceRealPath = fs.realpathSync(params.workspaceDir);
  }

  private assertAlive(): void {
    if (this.destroyed) {
      throw new Error(`Sandbox ${this.id} has already been destroyed`);
    }
  }

  async exec(command: string, opts?: SandboxExecOptions): Promise<SandboxExecResult> {
    this.assertAlive();
    const timeoutMs = Math.max(500, Math.min(300_000, opts?.timeoutMs ?? DEFAULT_SANDBOX_COMMAND_TIMEOUT_MS));
    const safeEnv = sanitizeSandboxEnv(opts?.env);

    let containerWorkdir = SANDBOX_WORKSPACE_DIR;
    if (opts?.cwd && opts.cwd.trim().length > 0 && opts.cwd.trim() !== ".") {
      const relCwd = assertSafeSandboxRelPath(opts.cwd, { allowDot: true });
      if (relCwd !== ".") {
        containerWorkdir = path.posix.join(SANDBOX_WORKSPACE_DIR, relCwd);
      }
    }

    const args: string[] = ["exec", "-w", containerWorkdir];
    for (const [key, value] of Object.entries(safeEnv)) {
      args.push("-e", `${key}=${value}`);
    }
    const { timeoutSec, hostTimeoutMs } = computeHostExecTimeoutMs(timeoutMs);
    args.push(this.params.containerId, ...buildInnerTimeoutExecArgs(command, timeoutMs));

    const startedAt = Date.now();
    return await new Promise<SandboxExecResult>((resolve, reject) => {
      const child = spawn(this.params.dockerBin, args, {
        stdio: ["ignore", "pipe", "pipe"],
        env: { PATH: process.env.PATH ?? "/usr/bin:/bin" },
      });

      const stdoutChunks: Buffer[] = [];
      const stderrChunks: Buffer[] = [];
      let stdoutBytes = 0;
      let stderrBytes = 0;
      let rawTruncated = false;
      let timedOut = false;
      let settled = false;

      const onChunk = (target: Buffer[], chunk: Buffer, isStdout: boolean) => {
        const current = isStdout ? stdoutBytes : stderrBytes;
        if (current >= MAX_RAW_CAPTURE_BYTES) {
          rawTruncated = true;
          return;
        }
        const remaining = MAX_RAW_CAPTURE_BYTES - current;
        const slice = chunk.byteLength > remaining ? chunk.subarray(0, remaining) : chunk;
        if (chunk.byteLength > remaining) rawTruncated = true;
        target.push(slice);
        if (isStdout) {
          stdoutBytes += slice.byteLength;
        } else {
          stderrBytes += slice.byteLength;
        }
      };

      child.stdout?.on("data", (chunk: Buffer) => onChunk(stdoutChunks, chunk, true));
      child.stderr?.on("data", (chunk: Buffer) => onChunk(stderrChunks, chunk, false));

      let killTimer: ReturnType<typeof setTimeout> | undefined;
      // Outer host timeout exceeds inner `timeout -k 2 <sec>` by 3.5s so the container-side
      // SIGTERM -> SIGKILL escalation always completes before `docker exec` is terminated.
      const timer = setTimeout(() => {
        timedOut = true;
        child.kill("SIGTERM");
        killTimer = setTimeout(() => {
          child.kill("SIGKILL");
        }, 1_500);
        killTimer.unref?.();
      }, hostTimeoutMs);
      timer.unref?.();

      const clearTimers = () => {
        clearTimeout(timer);
        if (killTimer) clearTimeout(killTimer);
      };

      child.on("error", (err) => {
        if (settled) return;
        settled = true;
        clearTimers();
        reject(err);
      });

      child.on("close", (code) => {
        if (settled) return;
        settled = true;
        clearTimers();
        const durationMs = Date.now() - startedAt;
        const innerTimedOut = isInnerTimeoutExit(code, durationMs, timeoutSec);
        const effectiveTimedOut = timedOut || innerTimedOut;
        const rawStdout = Buffer.concat(stdoutChunks).toString("utf8");
        const rawStderr = Buffer.concat(stderrChunks).toString("utf8");
        const cleanOut = sanitizeSandboxOutput(rawStdout, DEFAULT_SANDBOX_OUTPUT_MAX_BYTES);
        const cleanErr = sanitizeSandboxOutput(rawStderr, DEFAULT_SANDBOX_OUTPUT_MAX_BYTES);
        resolve({
          exitCode: effectiveTimedOut ? 124 : (code ?? 1),
          stdout: cleanOut.text,
          stderr: cleanErr.text,
          timedOut: effectiveTimedOut,
          durationMs,
          truncated: rawTruncated || cleanOut.truncated || cleanErr.truncated,
        });
      });
    });
  }

  async writeFile(relPath: string, content: string): Promise<void> {
    this.assertAlive();
    const script = buildDockerWriteFileScript(relPath, SANDBOX_WORKSPACE_DIR);
    const res = await execDockerContainerStream({
      dockerBin: this.params.dockerBin,
      containerId: this.params.containerId,
      script,
      stdin: Buffer.from(content, "utf8"),
      timeoutMs: 30_000,
      maxStdoutBytes: 64 * 1024,
    });
    if (res.timedOut) {
      throw new Error(`Docker sandbox writeFile(${relPath}) timed out`);
    }
    if (res.exitCode !== 0) {
      throw new Error(
        `Docker sandbox writeFile(${relPath}) failed (exit=${res.exitCode}): ${res.stderr.trim()}`,
      );
    }
  }

  async readFile(relPath: string): Promise<string> {
    this.assertAlive();
    const script = buildDockerReadFileScript(relPath, SANDBOX_WORKSPACE_DIR);
    const res = await execDockerContainerStream({
      dockerBin: this.params.dockerBin,
      containerId: this.params.containerId,
      script,
      timeoutMs: 15_000,
      maxStdoutBytes: MAX_READ_FILE_BYTES,
    });
    if (res.stdoutExceeded) {
      throw new Error(`Sandbox file exceeds ${MAX_READ_FILE_BYTES} bytes limit: ${relPath}`);
    }
    if (res.timedOut) {
      throw new Error(`Docker sandbox readFile(${relPath}) timed out`);
    }
    if (res.exitCode !== 0) {
      const err = new Error(
        `Docker sandbox readFile(${relPath}) failed (exit=${res.exitCode}): ${res.stderr.trim()}`,
      ) as NodeJS.ErrnoException;
      if (res.exitCode === 2 || /ENOENT|does not exist|No such file/i.test(res.stderr)) {
        err.code = "ENOENT";
      }
      throw err;
    }
    const sample = res.stdout.subarray(0, Math.min(res.stdout.length, 4096));
    if (sample.includes(0)) {
      throw new Error(`Sandbox file appears to be binary: ${relPath}`);
    }
    return res.stdout.toString("utf8");
  }

  async gitDiff(): Promise<string> {
    this.assertAlive();
    if (!this.params.hasBaselineGit) {
      return "";
    }
    const tempIndex = path.join(this.params.ephemeralRoot, `diff-${crypto.randomBytes(4).toString("hex")}.index`);
    const baseIndex = path.join(this.params.baselineGitDir, "index");
    try {
      if (fs.existsSync(baseIndex)) {
        fs.copyFileSync(baseIndex, tempIndex);
      }
      const env = buildHardenedGitEnv({ GIT_INDEX_FILE: tempIndex });
      const baseArgs = [
        "--git-dir",
        this.params.baselineGitDir,
        "--work-tree",
        this.workspaceRealPath,
        ...HARDENED_GIT_CONFIG_FLAGS,
      ];
      await execFileAsync("git", [...baseArgs, "add", "-N", "."], { timeout: 10_000, env });
      const { stdout } = await execFileAsync(
        "git",
        [...baseArgs, "diff", "--no-ext-diff", "--no-textconv", "HEAD"],
        { timeout: 15_000, maxBuffer: 4 * 1024 * 1024, env },
      );
      return sanitizeSandboxOutput(stdout, DEFAULT_SANDBOX_OUTPUT_MAX_BYTES).text;
    } finally {
      fs.rmSync(tempIndex, { force: true });
    }
  }

  async destroy(): Promise<void> {
    if (this.destroyPromise) {
      return this.destroyPromise;
    }
    this.destroyed = true;
    this.destroyPromise = (async () => {
      try {
        await execFileAsync(this.params.dockerBin, ["rm", "-f", this.params.containerId], {
          timeout: 15_000,
          env: { PATH: process.env.PATH ?? "/usr/bin:/bin" },
        });
      } catch {
        // Best-effort container removal (already gone or stopped)
      } finally {
        fs.rmSync(this.params.ephemeralRoot, { recursive: true, force: true });
      }
    })();
    return this.destroyPromise;
  }
}

/**
 * Hardened air-gapped Docker SandboxRunner:
 * - Exports a clean detached repo snapshot at `headSha` into an ephemeral `mkdtemp` workspace
 *   (NEVER mounting the user's live working tree RW).
 * - Launches a disposable container with `--network=none`, `--read-only`, `--cap-drop=ALL`,
 *   `--security-opt=no-new-privileges:true`, `--pids-limit=256`, bounded CPU/memory/tmpfs,
 *   and zero host environment variables.
 * - Unconditionally tears down the container (`docker rm -f`) and ephemeral directory in `destroy()`.
 */
export class DockerSandboxRunner implements SandboxRunner {
  readonly backend = "docker" as const;
  private readonly dockerBin: string;

  constructor(private readonly config: DockerSandboxRunnerConfig = {}) {
    this.dockerBin = config.dockerBin ?? "docker";
  }

  async create(options: SandboxCreateOptions): Promise<SandboxHandle> {
    const repoRealPath = fs.realpathSync(options.repoPath);
    const image =
      options.image ??
      this.config.defaultImage ??
      selectBestSandboxImage(
        listTopLevelRepoEntries(repoRealPath),
        await listLocalDockerImages(this.dockerBin),
      );

    const snapshot = await exportDetachedWorkspace(repoRealPath, options.headSha);
    const containerName = `aesoteric-sandbox-${crypto.randomBytes(6).toString("hex")}`;
    const resolvedUser = parseNonRootUserSpec(
      this.config.userSpec !== undefined ? this.config.userSpec : defaultHostUserSpec(),
    );

    let containerId = "";
    try {
      // When host runs as UID 0 (e.g. CI/DinD), transfer ownership of the detached workspace
      // to the strictly non-root container UID:GID so `/workspace` is writable inside the container
      // while keeping `baseline.git` inaccessible outside the mount.
      if (typeof process.getuid === "function" && process.getuid() === 0) {
        fs.chmodSync(snapshot.ephemeralRoot, 0o711);
        chownRecursiveNoFollow(snapshot.workspaceDir, resolvedUser.uid, resolvedUser.gid);
      }

      const runArgs = buildDockerRunArgs({
        containerName,
        image,
        ephemeralWorkspacePath: snapshot.workspaceDir,
        memory: options.memory ?? this.config.memory,
        cpus: options.cpus ?? this.config.cpus,
        pidsLimit: options.pidsLimit ?? this.config.pidsLimit,
        tmpfsSize: options.tmpfsSize ?? this.config.tmpfsSize,
        userSpec: resolvedUser.spec,
      });

      const { stdout } = await execFileAsync(this.dockerBin, runArgs, {
        timeout: options.timeoutMs ?? 30_000,
        env: { PATH: process.env.PATH ?? "/usr/bin:/bin" },
      });
      containerId = stdout.trim();
      if (!containerId) {
        throw new Error("docker run did not return a container ID");
      }

      return new DockerSandboxHandle({
        containerId,
        containerName,
        ephemeralRoot: snapshot.ephemeralRoot,
        workspaceDir: snapshot.workspaceDir,
        baselineGitDir: snapshot.baselineGitDir,
        hasBaselineGit: snapshot.hasBaselineGit,
        dockerBin: this.dockerBin,
      });
    } catch (err) {
      // Always clean up by containerId OR containerName (e.g., if `docker run` timed out after
      // creating the container before printing its container ID).
      try {
        await execFileAsync(this.dockerBin, ["rm", "-f", containerId || containerName], {
          timeout: 10_000,
          env: { PATH: process.env.PATH ?? "/usr/bin:/bin" },
        });
      } catch {
        // ignore cleanup failure (container may not exist yet)
      }
      fs.rmSync(snapshot.ephemeralRoot, { recursive: true, force: true });
      throw err;
    }
  }
}
