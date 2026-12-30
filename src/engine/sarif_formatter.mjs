/**
 * Zero-Dependency OASIS SARIF 2.1.0 Serializer for AI Shield Security & Solidity Audit
 *
 * Produces GitHub Code Scanning compliant SARIF 2.1.0 JSON (`github/codeql-action/upload-sarif@v3`)
 * with deduplicated rule metadata, CVSS security-severity properties, CWE tags, deterministic
 * `partialFingerprints`, in-source auditable suppressions, and SHA-256 audit receipt binding.
 */

import crypto from "node:crypto";

export const SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json";
export const SARIF_VERSION = "2.1.0";
export const MAX_SARIF_RESULTS = 5000; // GitHub Code Scanning hard limit per run

const SEVERITY_TO_SARIF_LEVEL = Object.freeze({
  CRITICAL: "error",
  HIGH: "error",
  MEDIUM: "warning",
  LOW: "note",
});

const SEVERITY_TO_CVSS = Object.freeze({
  CRITICAL: "9.0",
  HIGH: "7.5",
  MEDIUM: "5.0",
  LOW: "2.5",
});

function sha256Hex(text) {
  return crypto.createHash("sha256").update(String(text ?? ""), "utf8").digest("hex");
}

function normalizeArtifactUri(rawFile) {
  const cleaned = String(rawFile ?? "")
    .trim()
    .replace(/^[A-Za-z]:[\\/]+/, "")
    .replace(/\\/g, "/");
  const segments = cleaned
    .split("/")
    .filter((seg) => seg && seg !== "." && seg !== "..")
    .map((seg) => encodeURIComponent(seg));
  return segments.length > 0 ? segments.join("/") : "unknown";
}

function tagsForFinding(finding) {
  const tags = ["security"];
  if (finding.scanner === "solidity") tags.push("solidity", "smart-contracts", "web3");
  else if (finding.scanner === "secret-leak") tags.push("secrets", "external/cwe/cwe-798");
  else if (finding.scanner === "council-cwe") tags.push("static-analysis");

  const cweMatch = String(finding.rule_id || "").match(/^CWE-(\d{1,5})$/i);
  if (cweMatch) {
    tags.push(`external/cwe/cwe-${cweMatch[1].padStart(3, "0")}`);
  }
  return Array.from(new Set(tags));
}

/**
 * Converts an AI Shield GitHub Action audit report into a spec-compliant SARIF 2.1.0 log object.
 * Never embeds raw source snippets or secret values.
 */
export function formatAuditReportToSarif(
  report,
  {
    toolName = "AI Shield Security & Solidity Audit",
    toolVersion = "1.5.0",
    informationUri = "https://github.com/Simultech369/ai-shield-gateway",
  } = {}
) {
  const activeFindings = Array.isArray(report?.findings) ? report.findings : [];
  const suppressedFindings = Array.isArray(report?.suppressedFindings) ? report.suppressedFindings : [];
  const combined = [
    ...activeFindings.map((f) => ({ ...f, _suppressed: false })),
    ...suppressedFindings.map((f) => ({ ...f, _suppressed: true })),
  ];
  const truncated = combined.length > MAX_SARIF_RESULTS;
  const allFindings = truncated ? combined.slice(0, MAX_SARIF_RESULTS) : combined;

  const ruleIndexMap = new Map();
  const occurrenceMap = new Map();
  const rules = [];
  const results = [];

  for (const f of allFindings) {
    const ruleId = String(f.rule_id || "AI_SHIELD_FINDING").trim() || "AI_SHIELD_FINDING";
    const severity = String(f.severity || "MEDIUM").toUpperCase();
    const level = SEVERITY_TO_SARIF_LEVEL[severity] || "warning";
    const cvss = SEVERITY_TO_CVSS[severity] || "5.0";
    const artifactUri = normalizeArtifactUri(f.file || "unknown");
    const startLine = Number.isInteger(f.line) && f.line >= 1 ? f.line : 1;
    const rawTitle = String(f.title || "").trim() || ruleId;
    const rawRemediation = String(f.remediation || "").trim();

    let ruleIndex = ruleIndexMap.get(ruleId);
    if (ruleIndex === undefined) {
      ruleIndex = rules.length;
      ruleIndexMap.set(ruleId, ruleIndex);
      const ruleTitle =
        ruleId === "SECRET_LEAK_DETECTED"
          ? "Potential hardcoded API key or private key (redacted)"
          : rawTitle;
      const ruleHelp =
        ruleId === "SECRET_LEAK_DETECTED"
          ? "Remove the credential from source control, rotate it immediately, and load via runtime secrets/env."
          : rawRemediation || ruleTitle || "Resolve this security finding.";
      rules.push({
        id: ruleId,
        shortDescription: { text: ruleTitle },
        fullDescription: { text: `${ruleTitle} (${severity})` },
        help: {
          text: ruleHelp,
          markdown: `**${ruleTitle}** (${severity})\n\n${ruleHelp}`,
        },
        defaultConfiguration: { level },
        properties: {
          tags: tagsForFinding(f),
          precision: f.scanner === "secret-leak" || f.scanner === "solidity" ? "high" : "medium",
          "security-severity": cvss,
        },
      });
    }

    const locKey = `${artifactUri}:${ruleId}:${startLine}`;
    const occ = (occurrenceMap.get(locKey) || 0) + 1;
    occurrenceMap.set(locKey, occ);
    const fingerprint = sha256Hex(occ === 1 ? locKey : `${locKey}#${occ}`);
    const resultEntry = {
      ruleId,
      ruleIndex,
      level,
      message: {
        text: `${rawTitle}${rawRemediation ? ` — ${rawRemediation}` : ""}`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: artifactUri,
              uriBaseId: "%SRCROOT%",
            },
            region: {
              startLine,
            },
          },
        },
      ],
      partialFingerprints: {
        primaryLocationLineHash: fingerprint,
        "aiShieldRuleLocation/v1": fingerprint,
      },
    };

    if (f._suppressed) {
      const justification = String(f.suppression_reason || "").trim() || `Suppressed via inline ai-shield-ignore ${ruleId}`;
      resultEntry.suppressions = [
        {
          kind: "inSource",
          status: "accepted",
          justification,
        },
      ];
    }

    results.push(resultEntry);
  }

  return {
    $schema: SARIF_SCHEMA_URI,
    version: SARIF_VERSION,
    runs: [
      {
        tool: {
          driver: {
            name: toolName,
            version: toolVersion,
            semanticVersion: toolVersion,
            informationUri,
            rules,
          },
        },
        originalUriBaseIds: {
          "%SRCROOT%": {
            description: { text: "Repository root" },
          },
        },
        results,
        properties: {
          verdict: report?.verdict || "PASS",
          filesScanned: Number(report?.filesScanned || 0),
          suppressionsCount: suppressedFindings.length,
          resultsTruncated: truncated,
          receiptSchema: report?.receipt?.schema_version || null,
          receiptSha256: report?.receipt?.evidence_sha256 || null,
        },
      },
    ],
  };
}
