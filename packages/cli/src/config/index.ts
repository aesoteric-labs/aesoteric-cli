import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  DEFAULT_AESOTERIC_BASE_URL,
  DEFAULT_AESOTERIC_MODEL,
  DEFAULT_EFFORT,
  type ReasoningEffort,
} from "@aesoteric/core";

export interface AesotericCliConfig {
  apiKey?: string;
  baseUrl?: string;
  model?: string;
  effort?: ReasoningEffort;
}

export function resolveConfigPath(customPath?: string): string {
  if (customPath) return path.resolve(customPath);
  const xdgConfig = process.env.XDG_CONFIG_HOME?.trim();
  const base = xdgConfig ? path.resolve(xdgConfig) : path.join(os.homedir(), ".config");
  return path.join(base, "aesoteric", "config.json");
}

function safeChmod(target: string, mode: number): void {
  try {
    if (fs.existsSync(target)) {
      fs.chmodSync(target, mode);
    }
  } catch {
    // Best-effort on non-POSIX filesystems
  }
}

export function loadCliConfig(configPath?: string): AesotericCliConfig {
  const filePath = resolveConfigPath(configPath);
  if (!fs.existsSync(filePath)) {
    return {};
  }
  try {
    const raw = fs.readFileSync(filePath, "utf8");
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return {};
    }
    const obj = parsed as Record<string, unknown>;
    return {
      ...(typeof obj.apiKey === "string" && obj.apiKey.trim() ? { apiKey: obj.apiKey.trim() } : {}),
      ...(typeof obj.baseUrl === "string" && obj.baseUrl.trim() ? { baseUrl: obj.baseUrl.trim() } : {}),
      ...(typeof obj.model === "string" && obj.model.trim() ? { model: obj.model.trim() } : {}),
      ...(typeof obj.effort === "string" ? { effort: obj.effort as ReasoningEffort } : {}),
    };
  } catch {
    return {};
  }
}

export function saveCliConfig(config: AesotericCliConfig, configPath?: string): string {
  const filePath = resolveConfigPath(configPath);
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  safeChmod(dir, 0o700);

  const existing = loadCliConfig(filePath);
  const merged: AesotericCliConfig = {
    ...existing,
    ...Object.fromEntries(
      Object.entries(config).filter(([, v]) => v !== undefined && String(v).trim() !== ""),
    ),
  };

  fs.writeFileSync(filePath, JSON.stringify(merged, null, 2) + "\n", {
    encoding: "utf8",
    mode: 0o600,
  });
  safeChmod(filePath, 0o600);
  return filePath;
}

export function resolveEffectiveSettings(
  overrides: Partial<AesotericCliConfig> = {},
  configPath?: string,
): {
  apiKey?: string;
  baseUrl: string;
  model: string;
  effort: ReasoningEffort;
} {
  const saved = loadCliConfig(configPath);
  const apiKey =
    overrides.apiKey?.trim() ||
    process.env.AESOTERIC_API_KEY?.trim() ||
    saved.apiKey;
  const baseUrl =
    overrides.baseUrl?.trim() ||
    process.env.AESOTERIC_BASE_URL?.trim() ||
    saved.baseUrl ||
    DEFAULT_AESOTERIC_BASE_URL;
  const model =
    overrides.model?.trim() ||
    process.env.AESOTERIC_MODEL?.trim() ||
    saved.model ||
    DEFAULT_AESOTERIC_MODEL;
  const effort = (overrides.effort ||
    (process.env.AESOTERIC_EFFORT as ReasoningEffort | undefined) ||
    saved.effort ||
    DEFAULT_EFFORT) as ReasoningEffort;

  return { apiKey, baseUrl, model, effort };
}
