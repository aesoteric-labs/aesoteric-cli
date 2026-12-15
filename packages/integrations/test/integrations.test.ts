import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import {
  INTEGRATION_SKILLS,
  getIntegrationSkill,
  installIntegrationSkill,
  readIntegrationSkillContent,
  type IntegrationHost,
} from "../src/index.js";

const FORBIDDEN_INTERNAL_PATTERNS = [
  /\/home\/[a-z0-9_-]+\//i,
  /internal\.cluster\.local/i,
  /GITHUB_APP_PRIVATE_KEY/i,
  /webhook server/i,
];

describe("@aesoteric/integrations — Pi, Claude Code, OpenCode & Cursor Skills", () => {
  it("provides all 4 thin host skills calling `aesoteric review` with zero internal/server references", () => {
    const hosts: IntegrationHost[] = ["pi", "claude-code", "opencode", "cursor"];
    assert.equal(INTEGRATION_SKILLS.length, 4);

    for (const host of hosts) {
      const spec = getIntegrationSkill(host);
      assert.equal(fs.existsSync(spec.absolutePath), true, `Missing skill file for ${host}`);
      const content = readIntegrationSkillContent(host);
      assert.match(content, /aesoteric review .*--agent/, `${host} skill must call \`aesoteric review ... --agent\``);
      for (const forbidden of FORBIDDEN_INTERNAL_PATTERNS) {
        assert.doesNotMatch(content, forbidden, `${host} skill must contain zero internal/server references`);
      }
    }
  });

  it("installs each integration skill into the expected target path", () => {
    const tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), "aesoteric-int-"));
    try {
      for (const spec of INTEGRATION_SKILLS) {
        const dest = installIntegrationSkill(spec.host, tmpRepo);
        assert.equal(fs.existsSync(dest), true);
        assert.equal(fs.readFileSync(dest, "utf8"), readIntegrationSkillContent(spec.host));
      }
    } finally {
      fs.rmSync(tmpRepo, { recursive: true, force: true });
    }
  });
});
