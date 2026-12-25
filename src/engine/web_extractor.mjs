import * as cheerio from "cheerio";
import crypto from "node:crypto";
import dns from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import net from "node:net";

const DEFAULT_MAX_REDIRECTS = 5;
const DEFAULT_MAX_RESPONSE_BYTES = 2 * 1024 * 1024; // 2 MB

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
    // IPv4-mapped ::ffff:0:0/96 or IPv4-compatible ::/96 or NAT64 64:ff9b::/96
    const isV4Mapped = groups.slice(0, 5).every((g) => g === 0) && groups[5] === 0xffff;
    const isNat64 = groups[0] === 0x0064 && groups[1] === 0xff9b && groups.slice(2, 6).every((g) => g === 0);
    if (isV4Mapped || isNat64 || (isAllZeroPrefix && (groups[6] !== 0 || groups[7] > 1))) {
      const a = (groups[6] >> 8) & 0xff;
      const b = groups[6] & 0xff;
      const c = (groups[7] >> 8) & 0xff;
      const d = groups[7] & 0xff;
      return isBlockedIpv4(`${a}.${b}.${c}.${d}`);
    }
    const first = groups[0];
    if ((first & 0xfe00) === 0xfc00) return true; // fc00::/7 (ULA)
    if ((first & 0xffc0) === 0xfe80) return true; // fe80::/10 (link-local)
    if ((first & 0xff00) === 0xff00) return true; // ff00::/8 (multicast)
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
    return { valid: false, reason: `Access to internal IP '${host}' is disallowed` };
  }

  return { valid: true, url: parsed.toString(), parsed, host };
}

/**
 * Validates URL syntax, resolves DNS, ensures every returned IP is public, and returns
 * a pinned IP for connection so DNS rebinding between check and connect is prevented.
 */
export async function resolveAndValidateUrl(rawUrl, lookupFn = dns.lookup) {
  const safe = validateSafeUrl(rawUrl);
  if (!safe.valid) {
    throw new Error(`SSRF Blocked: ${safe.reason}`);
  }

  const ipVersion = net.isIP(safe.host);
  if (ipVersion !== 0) {
    return { ...safe, pinnedAddress: safe.host, family: ipVersion };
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

  for (const record of records) {
    if (isBlockedIp(record.address)) {
      throw new Error(
        `SSRF Blocked: Host '${safe.host}' resolves to disallowed address '${record.address}'`
      );
    }
  }

  const first = records[0];
  return { ...safe, pinnedAddress: first.address, family: first.family || net.isIP(first.address) };
}

function fetchPinnedHttp({ parsed, host, pinnedAddress, family, timeoutMs, maxBytes }) {
  return new Promise((resolve, reject) => {
    const isHttps = parsed.protocol === "https:";
    const transport = isHttps ? https : http;
    let settled = false;
    const finish = (fn, val) => {
      if (!settled) {
        settled = true;
        fn(val);
      }
    };

    const req = transport.request(
      {
        protocol: parsed.protocol,
        hostname: host,
        port: parsed.port || (isHttps ? 443 : 80),
        path: `${parsed.pathname}${parsed.search}`,
        method: "GET",
        ...(isHttps ? { servername: net.isIP(host) === 0 ? host : undefined } : {}),
        // Pin DNS resolution to the exact pre-validated IP (prevents DNS rebinding)
        lookup: (_hostname, _opts, cb) => cb(null, pinnedAddress, family),
        headers: {
          Host: parsed.host,
          "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36 (AI-Agent-Extractor/1.0)",
          Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        },
      },
      (res) => {
        const status = res.statusCode || 0;
        if (status >= 300 && status < 400 && res.headers.location) {
          res.resume();
          finish(resolve, { status, location: res.headers.location, body: "" });
          return;
        }

        const chunks = [];
        let totalBytes = 0;
        res.on("data", (chunk) => {
          totalBytes += chunk.length;
          if (totalBytes > maxBytes) {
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
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
        res.on("error", (err) => finish(reject, err));
      }
    );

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

export function htmlToMarkdown(html, options = {}) {
  const $ = cheerio.load(html);

  // Extract metadata
  const title = $("title").first().text().trim() ||
                $('meta[property="og:title"]').attr("content") ||
                $('meta[name="twitter:title"]').attr("content") || "";

  const description = $('meta[name="description"]').attr("content") ||
                      $('meta[property="og:description"]').attr("content") ||
                      $('meta[name="twitter:description"]').attr("content") || "";

  const author = $('meta[name="author"]').attr("content") ||
                 $('meta[property="article:author"]').attr("content") || "";

  const canonical = $('link[rel="canonical"]').attr("href") || "";

  // Strip boilerplate and non-content tags
  $(
    "script, style, noscript, nav, footer, iframe, svg, [role='banner'], [role='navigation'], " +
    ".ads, .advertisement, #cookie-banner, .cookie-notice, .footer, .header, .nav, .sidebar"
  ).remove();

  // Target main content container if available
  let $root = $("article");
  if (!$root.length) $root = $("main");
  if (!$root.length) $root = $("[role='main']");
  if (!$root.length) $root = $("#content");
  if (!$root.length) $root = $(".content");
  if (!$root.length) $root = $("body");

  // Replace links with markdown links
  $root.find("a").each((_, el) => {
    const $el = $(el);
    const href = $el.attr("href");
    const text = $el.text().trim();
    if (href && text && !href.startsWith("javascript:")) {
      $el.replaceWith(` [${text}](${href}) `);
    } else {
      $el.replaceWith(text);
    }
  });

  // Replace images
  if (options.include_images) {
    $root.find("img").each((_, el) => {
      const $el = $(el);
      const src = $el.attr("src");
      const alt = $el.attr("alt") || "image";
      if (src) {
        $el.replaceWith(` ![${alt}](${src}) `);
      }
    });
  } else {
    $root.find("img").remove();
  }

  // Headings
  $root.find("h1").each((_, el) => { const $el = $(el); $el.replaceWith(`\n\n# ${$el.text().trim()}\n\n`); });
  $root.find("h2").each((_, el) => { const $el = $(el); $el.replaceWith(`\n\n## ${$el.text().trim()}\n\n`); });
  $root.find("h3").each((_, el) => { const $el = $(el); $el.replaceWith(`\n\n### ${$el.text().trim()}\n\n`); });
  $root.find("h4, h5, h6").each((_, el) => { const $el = $(el); $el.replaceWith(`\n\n#### ${$el.text().trim()}\n\n`); });

  // Code blocks
  $root.find("pre").each((_, el) => {
    const $el = $(el);
    const code = $el.text().trim();
    $el.replaceWith(`\n\n\`\`\`\n${code}\n\`\`\`\n\n`);
  });
  $root.find("code").each((_, el) => {
    const $el = $(el);
    if ($el.parent("pre").length === 0) {
      $el.replaceWith(` \`${$el.text().trim()}\` `);
    }
  });

  // Blockquotes
  $root.find("blockquote").each((_, el) => {
    const $el = $(el);
    const quote = $el.text().trim().split("\n").map(line => `> ${line.trim()}`).join("\n");
    $el.replaceWith(`\n\n${quote}\n\n`);
  });

  // Lists
  $root.find("li").each((_, el) => {
    const $el = $(el);
    $el.replaceWith(`\n* ${$el.text().trim()}`);
  });

  // Paragraphs and divs
  $root.find("p").each((_, el) => {
    const $el = $(el);
    $el.replaceWith(`\n\n${$el.text().trim()}\n\n`);
  });
  $root.find("br").replaceWith("\n");

  // Clean up whitespace
  let markdown = $root.text();
  markdown = markdown
    .replace(/[ \t]+/g, " ")
    .replace(/\n{3,}/g, "\n\n")
    .trim();

  if (options.max_chars && markdown.length > options.max_chars) {
    markdown = markdown.slice(0, options.max_chars) + "\n\n...[truncated]";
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
  const maxRedirects = options.max_redirects ?? DEFAULT_MAX_REDIRECTS;
  const maxBytes = Math.min(Number(options.max_bytes) || DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_MAX_RESPONSE_BYTES);
  const lookupFn = options._lookup || dns.lookup;
  const fetchFn = options._fetchPinned || fetchPinnedHttp;

  let currentUrl = url;
  for (let hop = 0; hop <= maxRedirects; hop++) {
    const resolved = await resolveAndValidateUrl(currentUrl, lookupFn);
    const response = await fetchFn({
      parsed: resolved.parsed,
      host: resolved.host,
      pinnedAddress: resolved.pinnedAddress,
      family: resolved.family,
      timeoutMs,
      maxBytes,
    });

    if (response.location) {
      if (hop === maxRedirects) {
        throw new Error(`SSRF Blocked: Too many redirects (max ${maxRedirects})`);
      }
      currentUrl = new URL(response.location, resolved.url).toString();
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
