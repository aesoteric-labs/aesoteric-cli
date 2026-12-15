/**
 * Defense-in-depth secret protection for local Ultrareview bundles:
 * 1. Comprehensive filename/path denylist applied to BOTH committed and uncommitted files.
 * 2. Content secret scanner (gitleaks-style token / private-key / credential patterns).
 * 3. Explicit terminal notice formatting listing every stripped/redacted path.
 */

import path from "node:path";

export const MAX_ULTRAREVIEW_BUNDLE_BYTES = 100 * 1024 * 1024; // 100 MB

const SENSITIVE_BASENAMES = new Set([
  ".env",
  ".envrc",
  ".npmrc",
  ".pypirc",
  ".netrc",
]);

const SENSITIVE_EXTENSIONS = [".tfvars", ".pem", ".key", ".p12", ".pfx"];

/**
 * Returns a human-readable reason if a repo-relative path matches the secret filename/path denylist.
 */
export function matchSecretDeniedPath(relPath: string): string | undefined {
  const normalized = relPath.trim().replace(/\\/g, "/").replace(/^\.\//, "");
  if (!normalized) return undefined;
  const lower = normalized.toLowerCase();
  const base = path.posix.basename(lower);
  const segments = lower.split("/");

  if (SENSITIVE_BASENAMES.has(base)) {
    return `denied sensitive file (${base})`;
  }
  if (/^\.env\..+$/.test(base) || /^.+\.env\..+$/.test(base)) {
    return `denied dotenv file (${base})`;
  }
  for (const ext of SENSITIVE_EXTENSIONS) {
    if (base.endsWith(ext)) {
      return `denied secret/key extension (${ext})`;
    }
  }
  if (base.startsWith("id_rsa") || base.startsWith("id_ed25519")) {
    return `denied SSH private key (${base})`;
  }
  if (segments.includes(".aws")) {
    return "denied AWS credentials path (.aws/**)";
  }
  if (lower.includes("kubeconfig")) {
    return "denied kubeconfig file";
  }
  if (base.endsWith(".json") && (base.includes("service-account") || base.includes("credentials"))) {
    return `denied credential JSON (${base})`;
  }
  return undefined;
}

export interface ContentSecretMatch {
  ruleId: string;
  description: string;
}

const CONTENT_SECRET_RULES: ReadonlyArray<{
  ruleId: string;
  description: string;
  pattern: RegExp;
}> = [
  {
    ruleId: "private-key-block",
    description: "PEM private key header",
    pattern: /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/,
  },
  {
    ruleId: "aws-access-key-id",
    description: "AWS Access Key ID",
    pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/,
  },
  {
    ruleId: "github-token",
    description: "GitHub personal/OAuth/fine-grained token",
    pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/,
  },
  {
    ruleId: "anthropic-openai-key",
    description: "API secret key (sk-*)",
    pattern: /\bsk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b/,
  },
  {
    ruleId: "slack-token",
    description: "Slack API token",
    pattern: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/,
  },
  {
    ruleId: "stripe-live-key",
    description: "Stripe secret/restricted key",
    pattern: /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/,
  },
  {
    ruleId: "gcp-service-account",
    description: "GCP service account private key JSON",
    pattern: /"type"\s*:\s*"service_account"[\s\S]{0,500}"private_key"\s*:/,
  },
  {
    ruleId: "generic-secret-assignment",
    description: "Hardcoded secret/password assignment",
    pattern:
      /\b(?:API_KEY|SECRET_KEY|ACCESS_TOKEN|PRIVATE_KEY|WEBHOOK_SECRET|SIGNING_SECRET|CLIENT_SECRET)\s*[:=]\s*["'][A-Za-z0-9/_+=.-]{20,}["']/,
  },
];

/**
 * Scans UTF-8 text content for embedded secrets / credentials.
 */
export function scanContentForSecrets(content: string): ContentSecretMatch[] {
  const matches: ContentSecretMatch[] = [];
  for (const rule of CONTENT_SECRET_RULES) {
    if (rule.pattern.test(content)) {
      matches.push({ ruleId: rule.ruleId, description: rule.description });
    }
  }
  return matches;
}

export interface StrippedPathNotice {
  path: string;
  reason: string;
}

export function formatStrippedPathsNotice(stripped: readonly StrippedPathNotice[]): string {
  if (stripped.length === 0) return "";
  const lines = [`Left on this machine: ${stripped.length} stripped path(s)`];
  for (const item of stripped) {
    lines.push(`  - ${item.path} (${item.reason})`);
  }
  return lines.join("\n");
}
