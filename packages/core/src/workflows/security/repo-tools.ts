import { execFile } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { promisify } from "node:util";
import { defineTool } from "@earendil-works/pi-durable";
import { bool, int, obj, opt, str } from "@earendil-works/pi-schema";
import { assertSafeGitRef, runReadOnlyGit } from "../../core/context/snapshot.js";
import {
  MAX_BLAME_BYTES,
  MAX_BLAME_LINES,
  MAX_GIT_BYTES,
  MAX_GREP_BYTES,
  MAX_READ_BYTES,
  MAX_READ_FILE_BYTES,
  MAX_READ_LINES,
  getSanitizedToolEnv,
  parseGitBlamePorcelain,
  resolveConfinedPath,
} from "../../core/tools/readonly.js";

const MAX_FALLBACK_REGEX_LENGTH = 256;
const MAX_FALLBACK_REGEX_QUANTIFIERS = 12;

/**
 * Heuristic ReDoS guard for the JS RegExp fallback when `rg` is unavailable.
 * Detects excessive pattern length, backreferences, nested quantifiers (including
 * across nested parenthesized groups like `((a+))+`), and quantified alternations (`(a|aa)+`),
 * while permitting safe patterns such as `find_symbol`'s definition regex.
 */
export function isUnsafeFallbackRegex(pattern: string): boolean {
  if (pattern.length > MAX_FALLBACK_REGEX_LENGTH) return true;
  // Backreferences (\1..\9) can cause exponential backtracking in JS RegExp
  if (/(^|[^\\])(?:\\\\)*\\[1-9]/.test(pattern)) return true;

  let inCharClass = false;
  let quantifierCount = 0;
  // Stack tracking whether each open parenthesized group contains a quantifier (+, *, {m,n}) or alternation (|)
  const groupStack: Array<{ hasUnboundedQuantifier: boolean; hasAlternation: boolean }> = [];

  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i];
    if (ch === "\\") {
      i += 1; // skip escaped char
      continue;
    }
    if (inCharClass) {
      if (ch === "]") inCharClass = false;
      continue;
    }
    if (ch === "[") {
      inCharClass = true;
      continue;
    }
    if (ch === "(") {
      groupStack.push({ hasUnboundedQuantifier: false, hasAlternation: false });
      continue;
    }
    if (ch === "|") {
      if (groupStack.length > 0) {
        groupStack[groupStack.length - 1].hasAlternation = true;
      }
      continue;
    }
    if (ch === ")") {
      const closed = groupStack.pop();
      // Check whether this group is followed by a repetition quantifier (+, *, or {m,n} where repeat > 1)
      let j = i + 1;
      const next = pattern[j];
      let groupIsRepeated = false;
      if (next === "+" || next === "*") {
        groupIsRepeated = true;
      } else if (next === "{") {
        const braceEnd = pattern.indexOf("}", j + 1);
        if (braceEnd !== -1) {
          const body = pattern.slice(j + 1, braceEnd);
          const m = body.match(/^(\d+)(?:,(\d*))?$/);
          if (m) {
            const minRep = Number.parseInt(m[1], 10);
            const maxRep = m[2] === undefined ? minRep : m[2] === "" ? Infinity : Number.parseInt(m[2], 10);
            if (maxRep > 1) {
              groupIsRepeated = true;
            }
          }
        }
      }
      if (groupIsRepeated) {
        if (closed && (closed.hasUnboundedQuantifier || closed.hasAlternation)) {
          return true;
        }
      }
      if (closed && groupStack.length > 0) {
        // Propagate inner complexity upward so `((a+))+` is caught at the outer group
        if (closed.hasUnboundedQuantifier || groupIsRepeated) {
          groupStack[groupStack.length - 1].hasUnboundedQuantifier = true;
        }
        if (closed.hasAlternation) {
          groupStack[groupStack.length - 1].hasAlternation = true;
        }
      }
      continue;
    }
    if (ch === "+" || ch === "*") {
      quantifierCount += 1;
      if (quantifierCount > MAX_FALLBACK_REGEX_QUANTIFIERS) return true;
      if (groupStack.length > 0) {
        groupStack[groupStack.length - 1].hasUnboundedQuantifier = true;
      }
      continue;
    }
    if (ch === "{") {
      const braceEnd = pattern.indexOf("}", i + 1);
      if (braceEnd !== -1) {
        const body = pattern.slice(i + 1, braceEnd);
        const m = body.match(/^(\d+)(?:,(\d*))?$/);
        if (m) {
          quantifierCount += 1;
          if (quantifierCount > MAX_FALLBACK_REGEX_QUANTIFIERS) return true;
          const minRep = Number.parseInt(m[1], 10);
          const maxRep = m[2] === undefined ? minRep : m[2] === "" ? Infinity : Number.parseInt(m[2], 10);
          if (maxRep > 1 && groupStack.length > 0) {
            groupStack[groupStack.length - 1].hasUnboundedQuantifier = true;
          }
        }
      }
    }
  }

  return false;
}

export function buildSafeFallbackRegExp(pattern: string, isRegex: boolean): RegExp {
  if (!isRegex) {
    return new RegExp(escapeRegexLiteral(pattern));
  }
  if (isUnsafeFallbackRegex(pattern)) {
    throw new Error(
      `Unsafe regex pattern rejected in JS fallback search (potential ReDoS or exceeds ${MAX_FALLBACK_REGEX_LENGTH} chars); simplify the regex or set is_regex=false.`,
    );
  }
  return new RegExp(pattern);
}

const execFileAsync = promisify(execFile);

const RG_EXCLUDED_GLOBS = [
  "--glob=!.git/**",
  "--glob=!node_modules/**",
  "--glob=!__pycache__/**",
  "--glob=!.venv/**",
  "--glob=!venv/**",
  "--glob=!dist/**",
  "--glob=!build/**",
  "--glob=!.next/**",
  "--glob=!coverage/**",
];

const SKIP_DIRS = new Set([
  ".git",
  "node_modules",
  "__pycache__",
  ".venv",
  "venv",
  "dist",
  "build",
  ".next",
  "coverage",
]);

function truncateOutput(text: string, maxBytes: number): { text: string; truncated: boolean } {
  const buf = Buffer.from(text, "utf8");
  if (buf.byteLength <= maxBytes) {
    return { text, truncated: false };
  }
  const sliced = buf.subarray(0, maxBytes).toString("utf8");
  return {
    text: `${sliced}\n\n[... output truncated at ${maxBytes} bytes ...]`,
    truncated: true,
  };
}

function escapeRegexLiteral(input: string): string {
  return input.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function listFilesRecursive(rootRealPath: string, dirPath: string, limit: number): string[] {
  const results: string[] = [];
  const walk = (currentDir: string) => {
    if (results.length >= limit) return;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(currentDir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (results.length >= limit) break;
      if (SKIP_DIRS.has(entry.name)) continue;
      const fullPath = path.join(currentDir, entry.name);
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        walk(fullPath);
      } else if (entry.isFile()) {
        results.push(path.relative(rootRealPath, fullPath).replace(/\\/g, "/"));
      }
    }
  };
  walk(dirPath);
  return results;
}

async function runRipgrepOrFallback(params: {
  repoRealPath: string;
  targetPath: string;
  pattern: string;
  isRegex: boolean;
  glob?: string;
  maxResults: number;
}): Promise<string> {
  const args: string[] = [
    "--line-number",
    "--no-heading",
    "--color=never",
    "--no-follow",
  ];
  if (!params.isRegex) {
    args.push("-F");
  }
  if (params.glob && params.glob.trim()) {
    const cleanGlob = params.glob.trim();
    if (cleanGlob.startsWith("-")) {
      throw new Error(`Invalid glob: ${cleanGlob}`);
    }
    args.push(`--glob=${cleanGlob}`);
  }
  args.push(...RG_EXCLUDED_GLOBS);
  args.push("--", params.pattern, params.targetPath);

  try {
    const { stdout } = await execFileAsync("rg", args, {
      cwd: params.repoRealPath,
      timeout: 15_000,
      maxBuffer: 4 * 1024 * 1024,
      env: getSanitizedToolEnv(),
    });
    const rawLines = stdout.split("\n").filter((l) => l.length > 0);
    const sliced = rawLines.slice(0, params.maxResults).map((line) => {
      if (line.startsWith(params.repoRealPath + path.sep)) {
        return line.slice(params.repoRealPath.length + 1);
      }
      return line;
    });
    const suffix =
      rawLines.length > params.maxResults
        ? `\n[... showing ${params.maxResults} of ${rawLines.length} matches ...]`
        : "";
    return truncateOutput(sliced.join("\n") + suffix, MAX_GREP_BYTES).text;
  } catch (err) {
    const e = err as { code?: number | string; stdout?: string };
    // rg exits 1 when no matches found
    if (e.code === 1) {
      return "(no matches)";
    }
    // Fallback JS scan if rg is unavailable
    if (e.code === "ENOENT") {
      const stat = fs.statSync(params.targetPath);
      const files = stat.isFile()
        ? [path.relative(params.repoRealPath, params.targetPath).replace(/\\/g, "/")]
        : listFilesRecursive(params.repoRealPath, params.targetPath, 2000);
      const re = buildSafeFallbackRegExp(params.pattern, params.isRegex);
      const matches: string[] = [];
      for (const rel of files) {
        if (matches.length >= params.maxResults) break;
        const abs = path.join(params.repoRealPath, rel);
        try {
          const fStat = fs.statSync(abs);
          if (!fStat.isFile() || fStat.size > MAX_READ_FILE_BYTES) continue;
          const content = fs.readFileSync(abs, "utf8");
          if (content.includes("\0")) continue;
          const lines = content.split("\n");
          for (let i = 0; i < lines.length; i++) {
            if (re.test(lines[i])) {
              matches.push(`${rel}:${i + 1}:${lines[i]}`);
              if (matches.length >= params.maxResults) break;
            }
          }
        } catch {
          // ignore unreadable file
        }
      }
      return matches.length > 0
        ? truncateOutput(matches.join("\n"), MAX_GREP_BYTES).text
        : "(no matches)";
    }
    throw err;
  }
}

/**
 * Creates the strictly read-only repository inspection toolset shared by Daybreak Pillar 2 (scan)
 * and Pillar 5 (triage-alert):
 * `read_file`, `grep_code`, `find_symbol`, `list_files`, `git_log`, `git_show`, `git_blame`.
 */
export function createReadOnlyRepoTools(repoRealPath: string) {
  const readFileTool = defineTool({
    name: "read_file",
    description:
      "Read a text file in the repository with 1-based line numbers (strictly read-only, confined to repository root).",
    parameters: obj({
      path: str({ description: "Repository-relative file path" }),
      start_line: opt(int({ minimum: 1, description: "1-based start line (default 1)" })),
      end_line: opt(
        int({
          minimum: 1,
          description: `1-based end line inclusive (default start_line + 399, max ${MAX_READ_LINES} lines per call)`,
        }),
      ),
    }),
    replay: "safe",
    execute: async (args) => {
      try {
        const absPath = resolveConfinedPath(repoRealPath, args.path);
        const stat = fs.statSync(absPath);
        if (!stat.isFile()) {
          return { output: [{ type: "text", text: `Not a regular file: ${args.path}` }], isError: true };
        }
        if (stat.size > MAX_READ_FILE_BYTES) {
          return {
            output: [
              {
                type: "text",
                text: `File too large (${stat.size} bytes > ${MAX_READ_FILE_BYTES} byte limit): ${args.path}`,
              },
            ],
            isError: true,
          };
        }
        const buf = fs.readFileSync(absPath);
        if (buf.subarray(0, Math.min(buf.length, 4096)).includes(0)) {
          return { output: [{ type: "text", text: `Binary file cannot be read as text: ${args.path}` }], isError: true };
        }
        const lines = buf.toString("utf8").split("\n");
        const start = Math.max(1, args.start_line ?? 1);
        const requestedEnd = args.end_line ?? start + 399;
        const end = Math.min(lines.length, Math.max(start, Math.min(requestedEnd, start + MAX_READ_LINES - 1)));
        const numbered: string[] = [];
        for (let lineNo = start; lineNo <= end; lineNo++) {
          numbered.push(`${lineNo}: ${lines[lineNo - 1]}`);
        }
        const header = `File: ${args.path} (lines ${start}-${end} of ${lines.length})\n`;
        return { output: [{ type: "text", text: truncateOutput(header + numbered.join("\n"), MAX_READ_BYTES).text }] };
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return { output: [{ type: "text", text: `read_file error: ${msg}` }], isError: true };
      }
    },
  });

  const grepCodeTool = defineTool({
    name: "grep_code",
    description:
      "Search repository source files for a literal string or regex pattern (strictly read-only, excludes .git/node_modules/build).",
    parameters: obj({
      pattern: str({ description: "Search string or regular expression" }),
      path: opt(str({ description: "Optional repo-relative subdirectory or file to scope search (default '.')" })),
      is_regex: opt(bool({ description: "Treat pattern as regex when true (default false / fixed string)" })),
      glob: opt(str({ description: "Optional file glob filter (e.g. '*.py', '*.ts')" })),
      max_results: opt(int({ minimum: 1, maximum: 200, description: "Max matching lines (default 60)" })),
    }),
    replay: "safe",
    execute: async (args) => {
      try {
        const targetPath = resolveConfinedPath(repoRealPath, args.path ?? ".");
        const out = await runRipgrepOrFallback({
          repoRealPath,
          targetPath,
          pattern: args.pattern,
          isRegex: args.is_regex ?? false,
          glob: args.glob,
          maxResults: args.max_results ?? 60,
        });
        return { output: [{ type: "text", text: out }] };
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return { output: [{ type: "text", text: `grep_code error: ${msg}` }], isError: true };
      }
    },
  });

  const findSymbolTool = defineTool({
    name: "find_symbol",
    description:
      "Locate definitions and call-site references for a symbol (function, class, route, middleware, config key) across the repository.",
    parameters: obj({
      symbol: str({ description: "Exact identifier or symbol name to locate" }),
      path: opt(str({ description: "Optional repo-relative directory to scope search (default '.')" })),
      max_results: opt(int({ minimum: 1, maximum: 150, description: "Max total matches (default 50)" })),
    }),
    replay: "safe",
    execute: async (args) => {
      try {
        const targetPath = resolveConfinedPath(repoRealPath, args.path ?? ".");
        const sym = args.symbol.trim();
        if (!sym) {
          return { output: [{ type: "text", text: "find_symbol error: symbol must be non-empty" }], isError: true };
        }
        const escaped = escapeRegexLiteral(sym);
        const defPattern = `\\b(?:def|async\\s+def|class|function|async\\s+function|const|let|var|type|interface|enum|export\\s+(?:async\\s+)?function|fn|pub\\s+fn|func)\\s+${escaped}\\b`;
        const [defs, refs] = await Promise.all([
          runRipgrepOrFallback({
            repoRealPath,
            targetPath,
            pattern: defPattern,
            isRegex: true,
            maxResults: Math.min(25, args.max_results ?? 50),
          }),
          runRipgrepOrFallback({
            repoRealPath,
            targetPath,
            pattern: `\\b${escaped}\\b`,
            isRegex: true,
            maxResults: args.max_results ?? 50,
          }),
        ]);
        const text = `=== Definitions for "${sym}" ===\n${defs}\n\n=== References for "${sym}" ===\n${refs}`;
        return { output: [{ type: "text", text: truncateOutput(text, MAX_GREP_BYTES).text }] };
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return { output: [{ type: "text", text: `find_symbol error: ${msg}` }], isError: true };
      }
    },
  });

  const listFilesTool = defineTool({
    name: "list_files",
    description: "List non-ignored repository files under a repo-relative directory.",
    parameters: obj({
      path: opt(str({ description: "Optional repo-relative directory (default '.')" })),
      limit: opt(int({ minimum: 1, maximum: 500, description: "Max files to return (default 150)" })),
    }),
    replay: "safe",
    execute: async (args) => {
      try {
        const absDir = resolveConfinedPath(repoRealPath, args.path ?? ".");
        const stat = fs.statSync(absDir);
        if (!stat.isDirectory()) {
          return { output: [{ type: "text", text: `Not a directory: ${args.path ?? "."}` }], isError: true };
        }
        const limit = args.limit ?? 150;
        const files = listFilesRecursive(repoRealPath, absDir, limit);
        const header = `Files under ${args.path ?? "."} (${files.length}${files.length >= limit ? "+" : ""}):\n`;
        return { output: [{ type: "text", text: header + (files.join("\n") || "(empty)") }] };
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return { output: [{ type: "text", text: `list_files error: ${msg}` }], isError: true };
      }
    },
  });

  const gitLogTool = defineTool({
    name: "git_log",
    description: "Inspect recent git commit history (optionally scoped to a path or ref).",
    parameters: obj({
      path: opt(str({ description: "Optional repo-relative file or directory path" })),
      ref: opt(str({ description: "Optional git ref/SHA (default HEAD)" })),
      limit: opt(int({ minimum: 1, maximum: 50, description: "Max commits to show (default 15)" })),
    }),
    replay: "safe",
    execute: async (args) => {
      try {
        const safeRef = assertSafeGitRef(args.ref ?? "HEAD", "ref");
        const limit = args.limit ?? 15;
        const gitArgs = [
          "log",
          "--no-textconv",
          `--max-count=${limit}`,
          "--oneline",
          "--date=short",
          "--format=%h %ad %an | %s",
          safeRef,
        ];
        if (args.path && args.path.trim()) {
          resolveConfinedPath(repoRealPath, args.path);
          gitArgs.push("--", args.path.trim());
        }
        const out = await runReadOnlyGit(repoRealPath, gitArgs);
        return { output: [{ type: "text", text: truncateOutput(out.trim() || "(no commits)", MAX_GIT_BYTES).text }] };
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return { output: [{ type: "text", text: `git_log error: ${msg}` }], isError: true };
      }
    },
  });

  const gitShowTool = defineTool({
    name: "git_show",
    description: "Inspect a specific git commit or file at a commit (read-only).",
    parameters: obj({
      rev: str({ description: "Commit SHA/ref or ref:path specification" }),
      stat_only: opt(bool({ description: "Show commit message and diffstat only (default false)" })),
    }),
    replay: "safe",
    execute: async (args) => {
      try {
        const safeRev = assertSafeGitRef(args.rev, "rev");
        const gitArgs = args.stat_only
          ? ["show", "--no-ext-diff", "--no-textconv", "--stat", safeRev]
          : ["show", "--no-ext-diff", "--no-textconv", safeRev];
        const out = await runReadOnlyGit(repoRealPath, gitArgs);
        return { output: [{ type: "text", text: truncateOutput(out, MAX_GIT_BYTES).text }] };
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return { output: [{ type: "text", text: `git_show error: ${msg}` }], isError: true };
      }
    },
  });

  const gitBlameTool = defineTool({
    name: "git_blame",
    description: "Inspect line-by-line git blame attribution for a file range.",
    parameters: obj({
      path: str({ description: "Repository-relative file path" }),
      start_line: opt(int({ minimum: 1, description: "1-based start line (default 1)" })),
      end_line: opt(int({ minimum: 1, description: `1-based end line (max ${MAX_BLAME_LINES} lines)` })),
      ref: opt(str({ description: "Optional git ref/SHA (default HEAD)" })),
    }),
    replay: "safe",
    execute: async (args) => {
      try {
        resolveConfinedPath(repoRealPath, args.path);
        const safeRef = assertSafeGitRef(args.ref ?? "HEAD", "ref");
        const start = Math.max(1, args.start_line ?? 1);
        const end = Math.max(start, Math.min(args.end_line ?? start + 199, start + MAX_BLAME_LINES - 1));
        const raw = await runReadOnlyGit(repoRealPath, [
          "blame",
          "--porcelain",
          `-L${start},${end}`,
          safeRef,
          "--",
          args.path.trim(),
        ]);
        const formatted = parseGitBlamePorcelain(raw);
        return {
          output: [{ type: "text", text: truncateOutput(formatted || "(no blame lines)", MAX_BLAME_BYTES).text }],
        };
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return { output: [{ type: "text", text: `git_blame error: ${msg}` }], isError: true };
      }
    },
  });

  return [readFileTool, grepCodeTool, findSymbolTool, listFilesTool, gitLogTool, gitShowTool, gitBlameTool];
}
