import crypto from "crypto";
import fs from "fs";
import path from "path";

export const CITATION_GROUNDING_SCHEMA = "dizzy.citation_grounding.v1";
export const CITATION_GROUNDING_AUTHORITY = "deterministic_evidence_not_authority";
export const CITATION_GROUNDING_DISCLAIMER = "Citation proves textual presence in local corpus; citation does not prove global factuality or fiduciary settlement.";

export class CitationGroundingVerifier {
  constructor(options = {}) {
    this.rootDir = options.rootDir || process.cwd();
    this.fuzzyLineSearchWindow = options.fuzzyLineSearchWindow || 20;
    // Disabled by default for HTTP API safety so remote callers cannot probe server files
    this.allowFilesystem = Boolean(options.allowFilesystem ?? false);
  }

  /**
   * Verifies an array of citations against local source files or packet text.
   * Supports options: { requireEvidence: boolean, claimType: "grounded" | "unverified_explanation" }
   */
  verifyCitations(claimId, citations = [], contextPackets = {}, options = {}) {
    // 0. Handle Evidence Gap and Unverified Model Explanations (Strict evidence discipline)
    if (!citations || citations.length === 0) {
      const isUnverifiedExplanation = options.claimType === "unverified_explanation" || options.unverifiedExplanation;
      const verdict = isUnverifiedExplanation ? "UNVERIFIED_MODEL_EXPLANATION" : "EVIDENCE_GAP";
      const provenanceBadge = isUnverifiedExplanation ? "[UNVERIFIED_MODEL_EXPLANATION]" : "[EVIDENCE_GAP]";
      const details = isUnverifiedExplanation
        ? "Model explanation without local source citations; zero grounding authority."
        : "Requested evidence-backed claim contains zero supporting citations; corpus lacks grounded evidence.";

      const receipt = {
        schema_version: CITATION_GROUNDING_SCHEMA,
        authority: CITATION_GROUNDING_AUTHORITY,
        disclaimer: CITATION_GROUNDING_DISCLAIMER,
        claim_id: claimId || `claim_${crypto.randomUUID().slice(0, 8)}`,
        timestamp: new Date().toISOString(),
        citations_evaluated: 0,
        exact_matches: 0,
        normalized_matches: 0,
        line_drifts: 0,
        phantom_citations: 0,
        missing_files: 0,
        accuracy_score: 0,
        evidence_gap: !isUnverifiedExplanation,
        provenance_badge: provenanceBadge,
        grounding_verdict: verdict,
        details,
        citations: []
      };

      const receiptSha256 = crypto
        .createHash("sha256")
        .update(JSON.stringify(receipt))
        .digest("hex");

      return { ...receipt, receipt_sha256: receiptSha256 };
    }

    const verificationResults = [];
    let exactMatches = 0;
    let normalizedMatches = 0;
    let lineDrifts = 0;
    let phantomCitations = 0;
    let missingFiles = 0;

    for (let i = 0; i < citations.length; i++) {
      const cit = citations[i];
      if (!cit || typeof cit !== "object" || Array.isArray(cit)) {
        verificationResults.push({
          citation_index: i,
          file_path: "",
          claimed_quote: "",
          claimed_lines: [],
          status: "INVALID_CITATION_OBJECT",
          verified: false,
          details: "Citation entry must be a JSON object",
        });
        phantomCitations++;
        continue;
      }
      const res = this._verifySingleCitation(cit, contextPackets);
      verificationResults.push({
        citation_index: i,
        file_path: cit.file_path || cit.file || "",
        claimed_quote: cit.quote || cit.exact_quote || "",
        claimed_lines: cit.lines || [cit.start_line, cit.end_line],
        ...res
      });

      if (res.status === "EXACT_MATCH") exactMatches++;
      else if (res.status === "WHITESPACE_NORMALIZED_MATCH") normalizedMatches++;
      else if (res.status === "LINE_DRIFT") lineDrifts++;
      else if (res.status === "PHANTOM_CITATION") phantomCitations++;
      else if (res.status === "MISSING_TARGET_DOCUMENT") missingFiles++;
    }

    const total = Math.max(1, citations.length);
    const validCount = exactMatches + normalizedMatches;
    const accuracyScore = Math.round((validCount / total) * 1000) / 1000;
    const isGroundingPassed = phantomCitations === 0 && missingFiles === 0 && accuracyScore >= 0.8;

    let provenanceBadge = "[PASSAGE_GROUNDED]";
    if (!isGroundingPassed) {
      if (phantomCitations > 0) provenanceBadge = "[PHANTOM_CITATION_FAILED]";
      else if (missingFiles > 0) provenanceBadge = "[MISSING_DOCUMENT_FAILED]";
      else provenanceBadge = "[GROUNDING_FAILED]";
    }

    const receipt = {
      schema_version: CITATION_GROUNDING_SCHEMA,
      authority: CITATION_GROUNDING_AUTHORITY,
      disclaimer: CITATION_GROUNDING_DISCLAIMER,
      claim_id: claimId || `claim_${crypto.randomUUID().slice(0, 8)}`,
      timestamp: new Date().toISOString(),
      citations_evaluated: citations.length,
      exact_matches: exactMatches,
      normalized_matches: normalizedMatches,
      line_drifts: lineDrifts,
      phantom_citations: phantomCitations,
      missing_files: missingFiles,
      accuracy_score: accuracyScore,
      evidence_gap: false,
      provenance_badge: provenanceBadge,
      grounding_verdict: isGroundingPassed ? "GROUNDING_VERIFIED_PASSED" : "GROUNDING_VERIFICATION_FAILED",
      citations: verificationResults
    };

    const receiptSha256 = crypto
      .createHash("sha256")
      .update(JSON.stringify(receipt))
      .digest("hex");

    return { ...receipt, receipt_sha256: receiptSha256 };
  }

  _verifySingleCitation(cit, contextPackets = {}) {
    if (!cit || typeof cit !== "object" || Array.isArray(cit)) {
      return { status: "INVALID_CITATION_OBJECT", verified: false, details: "Citation entry must be a JSON object" };
    }
    const filePath = String(cit.file_path || cit.file || "").trim();
    const quote = String(cit.quote || cit.exact_quote || "").trim();
    const rawLines = Array.isArray(cit.lines) ? cit.lines : [cit.start_line, cit.end_line];
    const lines = rawLines.filter((n) => typeof n === "number" && Number.isFinite(n)).map((n) => Math.trunc(n));

    if (!quote) {
      return { status: "EMPTY_QUOTE", verified: false, details: "No quote string supplied" };
    }

    // 1. Resolve Document Content
    let docContent = "";
    if (Object.prototype.hasOwnProperty.call(contextPackets, filePath)) {
      docContent = String(contextPackets[filePath]);
    } else if (filePath && this.allowFilesystem) {
      const resolved = path.isAbsolute(filePath) ? filePath : path.resolve(this.rootDir, filePath);
      if (!fs.existsSync(resolved)) {
        return { status: "MISSING_TARGET_DOCUMENT", verified: false, details: `File not found: ${filePath}` };
      }
      try {
        docContent = fs.readFileSync(resolved, "utf8");
      } catch (err) {
        return { status: "READ_ERROR", verified: false, details: String(err.message || err) };
      }
    } else if (filePath) {
      return { status: "MISSING_TARGET_DOCUMENT", verified: false, details: `Document not present in context_packets: ${filePath}` };
    } else {
      return { status: "MISSING_FILE_PATH", verified: false, details: "No file_path specified" };
    }

    const docLines = docContent.split(/\r?\n/);
    const startLine = lines.length >= 1 ? Math.max(1, lines[0]) : null;
    const endLine = startLine !== null
      ? Math.max(startLine, lines.length >= 2 ? Math.min(docLines.length, lines[1]) : Math.min(docLines.length, startLine))
      : null;

    // 2. Check Line Bounds if specified
    if (startLine && startLine > docLines.length) {
      return { status: "OUT_OF_BOUNDS", verified: false, details: `Line ${startLine} exceeds total lines ${docLines.length}` };
    }

    // 3. Extract Claimed Block if lines provided
    if (startLine) {
      const extractedLines = docLines.slice(startLine - 1, endLine);
      const extractedText = extractedLines.join("\n");

      if (extractedText.includes(quote)) {
        return { status: "EXACT_MATCH", verified: true, actual_lines: [startLine, endLine] };
      }

      const normExtracted = extractedText.replace(/\s+/g, " ").trim();
      const normQuote = quote.replace(/\s+/g, " ").trim();
      if (normExtracted.includes(normQuote)) {
        return { status: "WHITESPACE_NORMALIZED_MATCH", verified: true, actual_lines: [startLine, endLine] };
      }
    }

    // 4. Search Entire Document for Quote in O(N) time & O(N) memory (zero quadratic slice/join DoS)
    const fullText = docContent;
    const lineOffsets = [0];
    for (let i = 0; i < fullText.length; i++) {
      if (fullText.charCodeAt(i) === 10) lineOffsets.push(i + 1);
    }
    const lineAtOffset = (charIdx) => {
      let lo = 0;
      let hi = lineOffsets.length - 1;
      while (lo <= hi) {
        const mid = (lo + hi) >>> 1;
        if (lineOffsets[mid] <= charIdx) lo = mid + 1;
        else hi = mid - 1;
      }
      return Math.max(1, hi + 1);
    };

    const exactPos = fullText.indexOf(quote);
    if (exactPos !== -1) {
      const actualStart = lineAtOffset(exactPos);
      const actualEnd = lineAtOffset(exactPos + Math.max(0, quote.length - 1));
      return {
        status: "LINE_DRIFT",
        verified: false,
        claimed_lines: lines,
        actual_lines: [actualStart, actualEnd],
        details: `Quote found at lines [${actualStart}, ${actualEnd}] instead of claimed line ${startLine || "unspecified"}`,
      };
    }

    const normQuote = quote.replace(/\s+/g, " ").trim();
    if (normQuote.length > 0) {
      const normChars = [];
      const normLineMap = [];
      let currentLine = 1;
      let prevWasSpace = true;
      for (let i = 0; i < fullText.length; i++) {
        const code = fullText.charCodeAt(i);
        const isWs = code === 32 || code === 9 || code === 10 || code === 13 || code === 12 || code === 11;
        if (isWs) {
          if (!prevWasSpace) {
            normChars.push(" ");
            normLineMap.push(currentLine);
            prevWasSpace = true;
          }
          if (code === 10) currentLine++;
        } else {
          normChars.push(fullText[i]);
          normLineMap.push(currentLine);
          prevWasSpace = false;
        }
      }
      const normDoc = normChars.join("");
      const normPos = normDoc.indexOf(normQuote);
      if (normPos !== -1) {
        const actualStart = normLineMap[normPos] || 1;
        const actualEnd = normLineMap[normPos + Math.max(0, normQuote.length - 1)] || actualStart;
        return {
          status: "LINE_DRIFT",
          verified: false,
          claimed_lines: lines,
          actual_lines: [actualStart, actualEnd],
          details: `Quote found at lines [${actualStart}, ${actualEnd}] instead of claimed line ${startLine || "unspecified"}`,
        };
      }
    }

    // 5. Quote not found anywhere in document
    return {
      status: "PHANTOM_CITATION",
      verified: false,
      details: "Claimed quote does not exist anywhere in target document"
    };
  }
}
