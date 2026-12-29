import * as cheerio from "cheerio";
import crypto from "node:crypto";
import dns from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import net from "node:net";

const DEFAULT_MAX_REDIRECTS = 5;
const DEFAULT_MAX_RESPONSE_BYTES = 2 * 1024 * 1024; // 2 MB
const ALLOWED_TEXT_MIME_RE = /^(?:text\/[a-z0-9.+-]+|application\/(?:xhtml\+xml|xml|json|ld\+json|rss\+xml|atom\+xml))$/i;
const SAFE_MARKDOWN_HREF_RE = /^(?:https?:\/\/|mailto:|\/(?!\/)|\.\/|\.\.\/|#)/i;

function isBlockedIpv4(ip) {
  const octets = ip.split(".").map(Number);
  if (octets.length !== 4 || octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b, c] = octets;
  if (a === 0) return true; // 0.0.0.0/8 (this network)
  if (a === 10) return true; // 10.0.0.0/8 (RFC 1918)
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT / Tailscale / cloud VPCs)
  if (a === 127) return true; // 127.0.0.0/8 (loopback)
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 (link-local & cloud IMDS)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 (RFC 1918)
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true; // 192.0.0.0/24, 192.0.2.0/24
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 (RFC 1918)
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 (benchmark)
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24
  if (a >= 224) return true; // multicast (224.0.0.0/4) & reserved/broadcast (240.0.0.0/4)
  return false;
}

function expandIpv6Groups(ip) {
  const withoutZone = ip.split("%")[0].toLowerCase();
  // Convert embedded IPv4 tail (e.g. ::ffff:127.0.0.1) into two 16-bit hex groups
  const ipv4Tail = withoutZone.match(/:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
  let normalized = withoutZone;
  if (ipv4Tail && net.isIP(ipv4Tail[1]) === 4) {
    const [a, b, c, d] = ipv4Tail[1].split(".").map(Number);
    const hi = ((a << 8) | b).toString(16);
    const lo = ((c << 8) | d).toString(16);
    normalized = withoutZone.slice(0, ipv4Tail.index + 1) + `${hi}:${lo}`;
  }
  const halves = normalized.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const missing = 8 - (left.length + right.length);
  if (halves.length === 1 && missing !== 0) return null;
  if (halves.length === 2 && missing < 0) return null;
  const groups = [...left, ...Array(Math.max(0, missing)).fill("0"), ...right];
  if (groups.length !== 8) return null;
  const nums = groups.map((g) => (/^[0-9a-f]{1,4}$/.test(g) ? parseInt(g, 16) : NaN));
  return nums.some(Number.isNaN) ? null : nums;
}

export function isBlockedIp(rawIp) {
  if (typeof rawIp !== "string") return true;
  const stripped = rawIp.trim().replace(/^\[|\]$/g, "").split("%")[0];
  const ipVersion = net.isIP(stripped);
  if (ipVersion === 4) return isBlockedIpv4(stripped);
  if (ipVersion === 6) {
    const groups = expandIpv6Groups(stripped);
    if (!groups) return true;
    const isAllZeroPrefix = groups.slice(0, 6).every((g) => g === 0);
    // Unspecified :: and loopback ::1
    if (isAllZeroPrefix && groups[6] === 0 && (groups[7] === 0 || groups[7] === 1)) return true;
    // IPv4-mapped ::ffff:0:0/96, SIIT ::ffff:0:0:0/96, IPv4-compatible ::/96, NAT64 64:ff9b::/96 & 64:ff9b:1::/48
    const isV4Mapped = groups.slice(0, 5).every((g) => g === 0) && groups[5] === 0xffff;
    const isSiit = groups.slice(0, 4).every((g) => g === 0) && groups[4] === 0xffff && groups[5] === 0;
    const isNat64WellKnown = groups[0] === 0x0064 && groups[1] === 0xff9b && groups.slice(2, 6).every((g) => g === 0);
    const isNat64Local = groups[0] === 0x0064 && groups[1] === 0xff9b && groups[2] === 0x0001;
    if (isNat64Local) return true;
    if (isV4Mapped || isSiit || isNat64WellKnown || (isAllZeroPrefix && (groups[6] !== 0 || groups[7] > 1))) {
      const a = (groups[6] >> 8) & 0xff;
      const b = groups[6] & 0xff;
      const c = (groups[7] >> 8) & 0xff;
      const d = groups[7] & 0xff;
      return isBlockedIpv4(`${a}.${b}.${c}.${d}`);
    }
    const first = groups[0];
    if ((first & 0xfe00) === 0xfc00) return true; // fc00::/7 (ULA)
    if ((first & 0xffc0) === 0xfe80) return true; // fe80::/10 (link-local)
    if ((first & 0xffc0) === 0xfec0) return true; // fec0::/10 (deprecated site-local)
    if ((first & 0xff00) === 0xff00) return true; // ff00::/8 (multicast)
    if (first === 0x2002) return true; // 2002::/16 (6to4 relay)
    if (first === 0x2001 && groups[1] === 0x0000) return true; // 2001::/32 (Teredo)
    if (first === 0x2001 && groups[1] === 0x0db8) return true; // 2001:db8::/32 (documentation)
    if (first === 0x0100 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0) return true; // discard prefix
    return false;
  }
  return true;
}

export function validateSafeUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { valid: false, reason: "Malformed URL" };
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { valid: false, reason: "Only HTTP and HTTPS protocols are allowed" };
  }

  if (parsed.username || parsed.password) {
    return { valid: false, reason: "URL credentials are disallowed" };
  }

  // Strip IPv6 brackets and trailing DNS root dots before validation
  const host = parsed.hostname.replace(/^\[|\]$/g, "").replace(/\.+$/, "").toLowerCase();
  if (!host) {
    return { valid: false, reason: "Missing hostname" };
  }

  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal")
  ) {
    return { valid: false, reason: `Access to internal host '${host}' is disallowed` };
  }

  if (net.isIP(host) !== 0 && isBlockedIp(host)) {
    return { valid: false, reason: "Access to internal IP address is disallowed" };
  }

  return { valid: true, url: parsed.toString(), parsed, host };
}

/**
 * Validates URL syntax, resolves DNS, ensures every returned IP is public, and returns
 * pinned validated IPs for connection so DNS rebinding between check and connect is prevented.
 */
export async function resolveAndValidateUrl(rawUrl, lookupFn = dns.lookup) {
  const safe = validateSafeUrl(rawUrl);
  if (!safe.valid) {
    throw new Error(`SSRF Blocked: ${safe.reason}`);
  }

  const ipVersion = net.isIP(safe.host);
  if (ipVersion !== 0) {
    const pinnedRecords = [{ address: safe.host, family: ipVersion }];
    return { ...safe, pinnedAddress: safe.host, family: ipVersion, pinnedRecords };
  }

  let records;
  try {
    records = await lookupFn(safe.host, { all: true, verbatim: true });
  } catch (err) {
    throw new Error(`SSRF Blocked: DNS resolution failed for '${safe.host}': ${err.message}`);
  }

  if (!Array.isArray(records) || records.length === 0) {
    throw new Error(`SSRF Blocked: No DNS records found for '${safe.host}'`);
  }

  const pinnedRecords = [];
  for (const record of records) {
    if (isBlockedIp(record.address)) {
      throw new Error(`SSRF Blocked: Host '${safe.host}' resolves to a disallowed private/internal address`);
    }
    pinnedRecords.push({
      address: record.address,
      family: record.family || net.isIP(record.address),
    });
  }

  const first = pinnedRecords[0];
  return { ...safe, pinnedAddress: first.address, family: first.family, pinnedRecords };
}

function fetchPinnedHttp({ parsed, host, pinnedAddress, family, pinnedRecords, timeoutMs, maxBytes }) {
  const records =
    Array.isArray(pinnedRecords) && pinnedRecords.length > 0
      ? pinnedRecords
      : [{ address: pinnedAddress, family }];

  return new Promise((resolve, reject) => {
    const isHttps = parsed.protocol === "https:";
    const transport = isHttps ? https : http;
    let settled = false;
    let req;
    let wallTimer = null;

    const finish = (fn, val) => {
      if (!settled) {
        settled = true;
        if (wallTimer) {
          clearTimeout(wallTimer);
          wallTimer = null;
        }
        fn(val);
      }
    };

    req = transport.request(
      {
        protocol: parsed.protocol,
        hostname: host,
        port: parsed.port || (isHttps ? 443 : 80),
        path: `${parsed.pathname}${parsed.search}`,
        method: "GET",
        ...(isHttps ? { servername: net.isIP(host) === 0 ? host : undefined } : {}),
        // Pin DNS resolution to pre-validated IPs (prevents DNS rebinding & supports Node 20+ autoSelectFamily `{ all: true }`)
        lookup: (_hostname, opts, cb) => {
          const callback = typeof opts === "function" ? opts : cb;
          if (opts && typeof opts === "object" && opts.all) {
            callback(null, records);
          } else {
            callback(null, records[0].address, records[0].family);
          }
        },
        headers: {
          Host: parsed.host,
          "Accept-Encoding": "identity",
          "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36 (AI-Agent-Extractor/1.0)",
          Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        },
      },
      (res) => {
        const status = res.statusCode || 0;
        if (status >= 300 && status < 400 && res.headers.location) {
          const loc = res.headers.location;
          res.destroy();
          req.destroy();
          finish(resolve, { status, location: loc, body: "" });
          return;
        }

        const rawContentType = String(res.headers["content-type"] || "").split(";")[0].trim();
        if (!rawContentType || !ALLOWED_TEXT_MIME_RE.test(rawContentType)) {
          res.destroy();
          req.destroy();
          finish(
            reject,
            new Error(
              `Unsupported or missing upstream Content-Type '${rawContentType || "(none)"}' (expected text/html or text/*)`
            )
          );
          return;
        }

        const chunks = [];
        let totalBytes = 0;
        res.on("data", (chunk) => {
          totalBytes += chunk.length;
          if (totalBytes > maxBytes) {
            res.destroy();
            req.destroy();
            finish(reject, new Error(`Upstream response exceeded maximum allowed size (${maxBytes} bytes)`));
            return;
          }
          chunks.push(chunk);
        });
        res.on("end", () => {
          finish(resolve, {
            status,
            statusMessage: res.statusMessage || "",
            location: null,
            body: Buffer.concat(chunks, totalBytes).toString("utf8"),
          });
        });
        res.on("close", () => {
          if (!res.complete) {
            finish(reject, new Error("Upstream connection closed prematurely before response completed"));
          }
        });
        res.on("error", (err) => finish(reject, err));
      }
    );

    // Wall-clock deadline prevents slow-loris trickle servers from holding sockets open indefinitely
    wallTimer = setTimeout(() => {
      req.destroy();
      finish(reject, new Error(`Upstream request exceeded ${timeoutMs}ms wall-clock deadline`));
    }, timeoutMs);
    wallTimer.unref?.();

    req.setTimeout(timeoutMs, () => {
      req.destroy();
      finish(reject, new Error(`Upstream request timed out after ${timeoutMs}ms`));
    });
    req.on("error", (err) => finish(reject, err));
    req.end();
  });
}

function sha256Hex(text) {
  return crypto.createHash("sha256").update(String(text ?? ""), "utf8").digest("hex");
}

function escapeMarkdownBrackets(text) {
  return String(text ?? "").replace(/([\[\]\\])/g, "\\$1").replace(/[\r\n]+/g, " ").trim();
}

function sanitizeMarkdownUrl(rawUrl) {
  const trimmed = String(rawUrl ?? "").trim();
  if (!trimmed || !SAFE_MARKDOWN_HREF_RE.test(trimmed)) return null;
  // Block control chars, whitespace, quotes, and parens/brackets that can break out of Markdown links
  const safe = trimmed.replace(/[\x00-\x20\x7f()"'<>\\]/g, (ch) =>
    `%${ch.charCodeAt(0).toString(16).toUpperCase().padStart(2, "0")}`
  );
  return safe;
}

function fenceCodeBlock(code) {
  const text = String(code ?? "").trim();
  const longestTickRun = Math.max(0, ...(text.match(/`+/g) || []).map((m) => m.length));
  const fence = "`".repeat(Math.max(3, longestTickRun + 1));
  return `\n\n${fence}\n${text}\n${fence}\n\n`;
}

/**
 * Single-pass read-only DOM-to-Markdown serializer (zero Cheerio HTML re-parsing,
 * zero mXSS/tag-stripping of `<T>` generics inside code blocks, safe link escaping).
 */
function serializeDomNode($, node, options) {
  if (!node) return "";
  if (node.type === "text") {
    return node.data || "";
  }
  if (node.type !== "tag") {
    return "";
  }

  const tag = (node.name || "").toLowerCase();
  const $el = $(node);

  if (tag === "br") return "\n";
  if (tag === "img") {
    if (!options.include_images) return "";
    const safeSrc = sanitizeMarkdownUrl($el.attr("src"));
    if (!safeSrc) return "";
    const alt = escapeMarkdownBrackets($el.attr("alt") || "image") || "image";
    return ` ![${alt}](${safeSrc}) `;
  }
  if (tag === "pre") {
    return fenceCodeBlock($el.text());
  }
  if (tag === "code") {
    const codeText = $el.text().replace(/[\r\n]+/g, " ").trim();
    if (!codeText) return "";
    return ` \`${codeText.replace(/`/g, "\\`")}\` `;
  }

  const childrenText = (node.children || []).map((child) => serializeDomNode($, child, options)).join("");

  if (tag === "a") {
    const safeHref = sanitizeMarkdownUrl($el.attr("href"));
    const trimmedChildren = childrenText.trim();
    const isMarkdownImageOnly = /^!\[[^\]]*\]\([^)]+\)$/.test(trimmedChildren);
    const label = isMarkdownImageOnly ? trimmedChildren : escapeMarkdownBrackets(childrenText);
    if (safeHref && label) {
      return ` [${label}](${safeHref}) `;
    }
    return childrenText;
  }
  if (tag === "h1") return `\n\n# ${childrenText.trim()}\n\n`;
  if (tag === "h2") return `\n\n## ${childrenText.trim()}\n\n`;
  if (tag === "h3") return `\n\n### ${childrenText.trim()}\n\n`;
  if (tag === "h4" || tag === "h5" || tag === "h6") return `\n\n#### ${childrenText.trim()}\n\n`;
  if (tag === "blockquote") {
    const quoted = childrenText
      .trim()
      .split("\n")
      .map((line) => `> ${line.trim()}`)
      .join("\n");
    return `\n\n${quoted}\n\n`;
  }
  if (tag === "li") return `\n* ${childrenText.trim()}`;
  if (tag === "p" || tag === "section" || tag === "article" || tag === "div") {
    return `\n\n${childrenText}\n\n`;
  }
  return childrenText;
}

export function htmlToMarkdown(html, options = {}) {
  const $ = cheerio.load(String(html ?? ""));

  // Extract metadata
  const title =
    $("title").first().text().trim() ||
    $('meta[property="og:title"]').attr("content") ||
    $('meta[name="twitter:title"]').attr("content") ||
    "";

  const description =
    $('meta[name="description"]').attr("content") ||
    $('meta[property="og:description"]').attr("content") ||
    $('meta[name="twitter:description"]').attr("content") ||
    "";

  const author =
    $('meta[name="author"]').attr("content") ||
    $('meta[property="article:author"]').attr("content") ||
    "";

  const rawCanonical = ($('link[rel="canonical"]').attr("href") || "").trim();
  const canonical = /^https?:\/\//i.test(rawCanonical) ? rawCanonical : "";

  // Strip boilerplate and non-content tags
  $(
    "script, style, noscript, nav, footer, iframe, svg, [role='banner'], [role='navigation'], " +
      ".ads, .advertisement, #cookie-banner, .cookie-notice, .footer, .header, .nav, .sidebar"
  ).remove();

  // Target main content container if available
  let $root = $("article").first();
  if (!$root.length) $root = $("main").first();
  if (!$root.length) $root = $("[role='main']").first();
  if (!$root.length) $root = $("#content").first();
  if (!$root.length) $root = $(".content").first();
  if (!$root.length) $root = $("body").first();

  let markdown = $root.length
    ? ($root[0].children || []).map((child) => serializeDomNode($, child, options)).join("")
    : "";

  markdown = markdown
    .split("\n")
    .map((line) => line.replace(/[ \t]+/g, " ").trimEnd())
    .join("\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();

  const maxChars = Number(options.max_chars);
  if (Number.isFinite(maxChars) && maxChars > 0 && markdown.length > maxChars) {
    markdown = markdown.slice(0, Math.trunc(maxChars)) + "\n\n...[truncated]";
  }

  const wordCount = markdown ? markdown.split(/\s+/).length : 0;
  const estimatedTokens = Math.ceil(markdown.length / 4);

  return {
    title,
    description,
    author,
    canonical_url: canonical,
    markdown,
    word_count: wordCount,
    estimated_tokens: estimatedTokens,
    content_sha256: sha256Hex(markdown),
  };
}

export async function extractUrlToMarkdown(url, options = {}) {
  const timeoutMs = Math.min(Math.max(Number(options.timeout_ms) || 10000, 500), 30000);
  const rawMaxRedirects = options.max_redirects === undefined ? DEFAULT_MAX_REDIRECTS : Number(options.max_redirects);
  const maxRedirects = Number.isFinite(rawMaxRedirects)
    ? Math.min(Math.max(Math.trunc(rawMaxRedirects), 0), DEFAULT_MAX_REDIRECTS)
    : DEFAULT_MAX_REDIRECTS;
  const maxBytes = Math.min(
    Math.max(Number(options.max_bytes) || DEFAULT_MAX_RESPONSE_BYTES, 1024),
    DEFAULT_MAX_RESPONSE_BYTES
  );
  const lookupFn = typeof options._lookup === "function" ? options._lookup : dns.lookup;
  const fetchFn = typeof options._fetchPinned === "function" ? options._fetchPinned : fetchPinnedHttp;

  let currentUrl = url;
  const visitedUrls = new Set();
  for (let hop = 0; hop <= maxRedirects; hop++) {
    const resolved = await resolveAndValidateUrl(currentUrl, lookupFn);
    if (visitedUrls.has(resolved.url)) {
      throw new Error("SSRF Blocked: Redirect loop detected");
    }
    visitedUrls.add(resolved.url);

    const response = await fetchFn({
      parsed: resolved.parsed,
      host: resolved.host,
      pinnedAddress: resolved.pinnedAddress,
      family: resolved.family,
      pinnedRecords: resolved.pinnedRecords,
      timeoutMs,
      maxBytes,
    });

    if (response.location) {
      if (hop === maxRedirects) {
        throw new Error(`SSRF Blocked: Too many redirects (max ${maxRedirects})`);
      }
      let nextParsed;
      try {
        nextParsed = new URL(response.location, resolved.url);
      } catch {
        throw new Error("SSRF Blocked: Malformed redirect Location header");
      }
      if (resolved.parsed.protocol === "https:" && nextParsed.protocol === "http:") {
        throw new Error("SSRF Blocked: Refusing HTTPS to HTTP protocol downgrade on redirect");
      }
      currentUrl = nextParsed.toString();
      continue;
    }

    if (response.status < 200 || response.status >= 300) {
      throw new Error(`Upstream fetch returned HTTP ${response.status}: ${response.statusMessage || ""}`.trim());
    }

    const result = htmlToMarkdown(response.body, options);
    return {
      url: resolved.url,
      ...result,
      fetched_at: new Date().toISOString(),
    };
  }
}

export { fetchPinnedHttp };
