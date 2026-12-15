/**
 * Deterministic SARIF 2.1.0 serializer for canonical `@aesoteric/core` Findings.
 *
 * Exact severity mapping:
 *   critical -> level: "error",   rank: 95.0
 *   high     -> level: "error",   rank: 80.0
 *   medium   -> level: "warning", rank: 55.0
 *   low      -> level: "note",    rank: 30.0
 *   info     -> level: "note",    rank: 10.0
 */

import {
  sortCanonicalFindings,
  type Finding,
  type FindingCategory,
  type FindingSeverity,
} from "./types.js";

export const SARIF_SCHEMA_URL =
  "https://json.schemastore.org/sarif-2.1.0.json";
export const SARIF_VERSION = "2.1.0";

export type SarifLevel = "error" | "warning" | "note";

export interface SarifSeverityMapping {
  level: SarifLevel;
  rank: number;
}

export const SARIF_SEVERITY_MAP: Readonly<Record<FindingSeverity, SarifSeverityMapping>> = {
  critical: { level: "error", rank: 95.0 },
  high: { level: "error", rank: 80.0 },
  medium: { level: "warning", rank: 55.0 },
  low: { level: "note", rank: 30.0 },
  info: { level: "note", rank: 10.0 },
};

export interface SarifRule {
  id: string;
  name: string;
  shortDescription: { text: string };
  defaultConfiguration: { level: SarifLevel; rank: number };
  properties: {
    category: FindingCategory;
    tags: string[];
  };
}

export interface SarifLocation {
  physicalLocation: {
    artifactLocation: { uri: string };
    region?: {
      startLine: number;
      endLine?: number;
    };
  };
}

export interface SarifResult {
  ruleId: string;
  level: SarifLevel;
  rank: number;
  message: { text: string };
  partialFingerprints: {
    primaryLocationLineHash: string;
  };
  locations?: SarifLocation[];
  properties: Record<string, unknown>;
}

export interface SarifLog {
  $schema: string;
  version: "2.1.0";
  runs: Array<{
    tool: {
      driver: {
        name: string;
        version: string;
        informationUri: string;
        rules: SarifRule[];
      };
    };
    results: SarifResult[];
  }>;
}

export interface SarifSerializeOptions {
  toolName?: string;
  toolVersion?: string;
  informationUri?: string;
}

function normalizeSarifUri(filePath: string): string {
  return filePath
    .trim()
    .replace(/\\/g, "/")
    .replace(/^\.\//, "");
}

function formatSarifMessage(finding: Finding): string {
  const parts: string[] = [`${finding.title}: ${finding.body}`];
  if (finding.attackPath) {
    parts.push(
      `Attack path — Entry: ${finding.attackPath.entryPoint}; Input: ${finding.attackPath.attackerInput}; Bypassed guard: ${finding.attackPath.bypassedGuard}; Impact: ${finding.attackPath.impact}`,
    );
  }
  if (finding.suggestedPatch) {
    parts.push(`Suggested fix: ${finding.suggestedPatch}`);
  }
  return parts.join("\n\n");
}

/**
 * Serializes canonical `Finding[]` into a deterministic SARIF 2.1.0 log object.
 * Identical input findings in any order produce byte-identical JSON output.
 */
export function serializeToSarif(
  findings: readonly Finding[],
  options: SarifSerializeOptions = {},
): SarifLog {
  const sorted = sortCanonicalFindings(findings);
  const rulesById = new Map<string, SarifRule>();
  const results: SarifResult[] = [];

  for (const finding of sorted) {
    const ruleId = finding.ruleId?.trim() || `aesoteric/${finding.category}`;
    const mapping = SARIF_SEVERITY_MAP[finding.severity];

    if (!rulesById.has(ruleId)) {
      rulesById.set(ruleId, {
        id: ruleId,
        name: ruleId.replace(/[^A-Za-z0-9]+/g, "_"),
        shortDescription: {
          text: `Aesoteric ${finding.category} finding`,
        },
        defaultConfiguration: {
          level: mapping.level,
          rank: mapping.rank,
        },
        properties: {
          category: finding.category,
          tags: [finding.category, ...(finding.category === "security" ? ["security"] : [])],
        },
      });
    }

    const locations: SarifLocation[] | undefined = finding.file
      ? [
          {
            physicalLocation: {
              artifactLocation: { uri: normalizeSarifUri(finding.file) },
              ...(finding.startLine !== undefined
                ? {
                    region: {
                      startLine: Math.max(1, Math.floor(finding.startLine)),
                      ...(finding.endLine !== undefined && finding.endLine >= finding.startLine
                        ? { endLine: Math.floor(finding.endLine) }
                        : {}),
                    },
                  }
                : {}),
            },
          },
        ]
      : undefined;

    const properties: Record<string, unknown> = {
      id: finding.id,
      severity: finding.severity,
      origin: finding.origin,
      category: finding.category,
      confidence: finding.confidence,
      ...(finding.source ? { source: finding.source } : {}),
      ...(finding.side ? { side: finding.side } : {}),
      ...(finding.evidence ? { evidence: finding.evidence } : {}),
      ...(finding.attackPath ? { attackPath: finding.attackPath } : {}),
      ...(finding.sandboxProof ? { sandboxProof: finding.sandboxProof } : {}),
      ...(finding.suggestedPatch ? { suggestedPatch: finding.suggestedPatch } : {}),
      ...(finding.consensusLenses ? { consensusLenses: finding.consensusLenses } : {}),
      ...(finding.tieBreakerNote ? { tieBreakerNote: finding.tieBreakerNote } : {}),
    };

    results.push({
      ruleId,
      level: mapping.level,
      rank: mapping.rank,
      message: { text: formatSarifMessage(finding) },
      partialFingerprints: {
        primaryLocationLineHash: finding.id,
      },
      ...(locations ? { locations } : {}),
      properties,
    });
  }

  const rules = [...rulesById.values()].sort((a, b) => a.id.localeCompare(b.id));

  return {
    $schema: SARIF_SCHEMA_URL,
    version: SARIF_VERSION,
    runs: [
      {
        tool: {
          driver: {
            name: options.toolName ?? "Aesoteric",
            version: options.toolVersion ?? "0.1.0",
            informationUri: options.informationUri ?? "https://aesoteric.ai",
            rules,
          },
        },
        results,
      },
    ],
  };
}

export function formatSarifJson(
  findings: readonly Finding[],
  options: SarifSerializeOptions = {},
): string {
  return JSON.stringify(serializeToSarif(findings, options), null, 2) + "\n";
}
