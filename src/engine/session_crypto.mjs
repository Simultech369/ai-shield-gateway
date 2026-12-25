import crypto from "node:crypto";

const TOKEN_VERSION = "v2";
const IV_BYTES = 12;
const AUTH_TAG_BYTES = 16;
const HKDF_INFO = Buffer.from("ai-shield-gateway:session-map:v2", "utf8");
const MIN_SECRET_LENGTH = 16;
const PLACEHOLDER_SECRETS = new Set([
  "replace_with_32_byte_random_hex_secret",
  "your_admin_secret_token",
  "your_rapidapi_proxy_secret_here",
]);

let ephemeralDevSecret = null;
let warnedEphemeral = false;

export function isPlaceholderSecret(value) {
  if (typeof value !== "string") return false;
  const normalized = value.trim().toLowerCase();
  return PLACEHOLDER_SECRETS.has(normalized) || normalized.startsWith("replace_with_");
}

/**
 * Derives a 32-byte AES-256-GCM key via HKDF-SHA256.
 * Fails closed in production if SESSION_SECRET is unset, too short, or left as a template placeholder.
 * In non-production environments, generates a per-process ephemeral secret once.
 */
export function resolveSessionKey(options = {}) {
  const env = options.nodeEnv ?? process.env.NODE_ENV ?? "development";
  const provided = options.secret ?? process.env.SESSION_SECRET;

  if (typeof provided === "string" && provided.trim().length >= MIN_SECRET_LENGTH) {
    if (env === "production" && isPlaceholderSecret(provided)) {
      throw new Error(
        "SESSION_SECRET is set to an example placeholder value; provide a real random secret in production."
      );
    }
    return Buffer.from(
      crypto.hkdfSync("sha256", Buffer.from(provided, "utf8"), Buffer.alloc(0), HKDF_INFO, 32)
    );
  }

  if (env === "production") {
    throw new Error(
      `SESSION_SECRET must be set to at least ${MIN_SECRET_LENGTH} characters in production.`
    );
  }

  if (!ephemeralDevSecret) {
    ephemeralDevSecret = crypto.randomBytes(32).toString("hex");
  }
  if (!warnedEphemeral && env !== "test") {
    warnedEphemeral = true;
    console.warn(
      "[AI-Shield-Gateway] SESSION_SECRET not set; using an ephemeral per-process key (dev only)."
    );
  }

  return Buffer.from(
    crypto.hkdfSync("sha256", Buffer.from(ephemeralDevSecret, "utf8"), Buffer.alloc(0), HKDF_INFO, 32)
  );
}

/**
 * Encrypts a Map<string, string> using authenticated AES-256-GCM with a fresh 12-byte IV.
 * Output format: v2.<ivHex>.<authTagHex>.<ciphertextHex>
 */
export function encryptSessionMap(tokenMap, options = {}) {
  const key = resolveSessionKey(options);
  const iv = crypto.randomBytes(IV_BYTES);
  const payload = JSON.stringify(Array.from(tokenMap.entries()));

  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const encrypted = Buffer.concat([cipher.update(payload, "utf8"), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return `${TOKEN_VERSION}.${iv.toString("hex")}.${authTag.toString("hex")}.${encrypted.toString("hex")}`;
}

/**
 * Decrypts and authenticates a v2 AES-256-GCM recovery token.
 * Returns null on any malformed input, wrong key, or authentication failure.
 */
export function decryptSessionMap(token, options = {}) {
  if (typeof token !== "string") return null;

  const parts = token.split(".");
  if (parts.length !== 4 || parts[0] !== TOKEN_VERSION) {
    return null;
  }

  const [, ivHex, tagHex, ciphertextHex] = parts;
  if (!/^[0-9a-f]+$/i.test(ivHex) || !/^[0-9a-f]+$/i.test(tagHex)) {
    return null;
  }
  if (ciphertextHex.length > 0 && !/^[0-9a-f]+$/i.test(ciphertextHex)) {
    return null;
  }

  const iv = Buffer.from(ivHex, "hex");
  const authTag = Buffer.from(tagHex, "hex");
  const ciphertext = Buffer.from(ciphertextHex, "hex");

  if (iv.length !== IV_BYTES || authTag.length !== AUTH_TAG_BYTES) {
    return null;
  }

  try {
    const key = resolveSessionKey(options);
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
    decipher.setAuthTag(authTag);

    const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8");
    const entries = JSON.parse(decrypted);
    if (
      !Array.isArray(entries) ||
      !entries.every((pair) => Array.isArray(pair) && pair.length === 2 && typeof pair[0] === "string" && typeof pair[1] === "string")
    ) {
      return null;
    }
    return new Map(entries);
  } catch {
    return null;
  }
}
