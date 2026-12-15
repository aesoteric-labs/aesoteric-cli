import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export type IntegrationHost = "pi" | "claude-code" | "opencode" | "cursor";

export interface IntegrationSkillSpec {
  host: IntegrationHost;
  name: string;
  relativePath: string;
  absolutePath: string;
  defaultTargetPath: string;
}

const PACKAGE_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

export const INTEGRATION_SKILLS: readonly IntegrationSkillSpec[] = [
  {
    host: "pi",
    name: "aesoteric-review",
    relativePath: "pi/SKILL.md",
    absolutePath: path.join(PACKAGE_ROOT, "pi", "SKILL.md"),
    defaultTargetPath: ".pi/skills/aesoteric-review/SKILL.md",
  },
  {
    host: "claude-code",
    name: "aesoteric-review",
    relativePath: "claude-code/SKILL.md",
    absolutePath: path.join(PACKAGE_ROOT, "claude-code", "SKILL.md"),
    defaultTargetPath: ".claude/skills/aesoteric-review/SKILL.md",
  },
  {
    host: "opencode",
    name: "aesoteric-review",
    relativePath: "opencode/SKILL.md",
    absolutePath: path.join(PACKAGE_ROOT, "opencode", "SKILL.md"),
    defaultTargetPath: ".opencode/skills/aesoteric-review/SKILL.md",
  },
  {
    host: "cursor",
    name: "aesoteric-review",
    relativePath: "cursor/aesoteric-review.mdc",
    absolutePath: path.join(PACKAGE_ROOT, "cursor", "aesoteric-review.mdc"),
    defaultTargetPath: ".cursor/rules/aesoteric-review.mdc",
  },
];

export function getIntegrationSkill(host: IntegrationHost): IntegrationSkillSpec {
  const found = INTEGRATION_SKILLS.find((s) => s.host === host);
  if (!found) {
    throw new Error(`Unknown integration host: ${host}`);
  }
  return found;
}

export function readIntegrationSkillContent(host: IntegrationHost): string {
  const spec = getIntegrationSkill(host);
  return fs.readFileSync(spec.absolutePath, "utf8");
}

export function installIntegrationSkill(host: IntegrationHost, repoRoot: string): string {
  const spec = getIntegrationSkill(host);
  const content = readIntegrationSkillContent(host);
  const dest = path.resolve(repoRoot, spec.defaultTargetPath);
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.writeFileSync(dest, content, "utf8");
  return dest;
}
