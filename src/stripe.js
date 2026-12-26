/**
 * paygate-402 — Owner-Ready Stripe Metered Billing & Edge API Keys
 * Uses Web Crypto API (crypto.subtle) — runs identically in Cloudflare Workers & Node 22+.
 */

const enc = new TextEncoder();

function toHex(buf) {
  const bytes = new Uint8Array(buf);
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function toBase64Url(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(str) {
  const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (str.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function timingSafeEqualStr(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const aBytes = enc.encode(a);
  const bBytes = enc.encode(b);
  if (aBytes.length !== bBytes.length) return false;
  let diff = 0;
  for (let i = 0; i < aBytes.length; i++) {
    diff |= aBytes[i] ^ bBytes[i];
  }
  return diff === 0;
}

async function hmacSha256(secret, message) {
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  return crypto.subtle.sign("HMAC", key, enc.encode(message));
}

/**
 * Verify Stripe-Signature header (`t=<ts>,v1=<hex_hmac>`).
 * Constant-time comparison + replay window tolerance (default 300s).
 */
export async function verifyStripeWebhookSignature({
  rawBody,
  signatureHeader,
  webhookSecret,
  toleranceSec = 300,
  nowSec = Math.floor(Date.now() / 1000),
}) {
  if (!webhookSecret) {
    return { ok: false, error: "webhook_secret_not_configured" };
  }
  if (!signatureHeader || typeof signatureHeader !== "string") {
    return { ok: false, error: "missing_stripe_signature" };
  }

  const parts = signatureHeader.split(",").map((p) => p.trim());
  let timestamp = null;
  const v1Sigs = [];
  for (const part of parts) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const k = part.slice(0, idx);
    const v = part.slice(idx + 1);
    if (k === "t") timestamp = Number(v);
    if (k === "v1") v1Sigs.push(v);
  }

  if (!Number.isFinite(timestamp) || v1Sigs.length === 0) {
    return { ok: false, error: "malformed_stripe_signature" };
  }

  if (Math.abs(nowSec - timestamp) > toleranceSec) {
    return { ok: false, error: "signature_timestamp_out_of_tolerance" };
  }

  const signedPayload = `${timestamp}.${rawBody}`;
  const expectedHex = toHex(await hmacSha256(webhookSecret, signedPayload));
  const matched = v1Sigs.some((sig) => timingSafeEqualStr(sig, expectedHex));
  if (!matched) {
    return { ok: false, error: "invalid_signature" };
  }
  return { ok: true, timestamp };
}

/**
 * Mint a stateless HMAC-SHA256 API key (`pg_live_<b64url_json>.<b64url_sig>`).
 * Enables zero-latency edge verification in Cloudflare Workers without a DB lookup.
 */
export async function mintSignedApiKey({ customerId, tier = "pro", expiresAt = null }, signingSecret) {
  if (!customerId || !signingSecret) {
    throw new Error("customerId and signingSecret are required");
  }
  const claims = {
    sub: customerId,
    tier,
    iat: Math.floor(Date.now() / 1000),
    ...(expiresAt ? { exp: expiresAt } : {}),
  };
  const payloadB64 = toBase64Url(enc.encode(JSON.stringify(claims)));
  const sigBuf = await hmacSha256(signingSecret, `pg_live_${payloadB64}`);
  const sigB64 = toBase64Url(new Uint8Array(sigBuf));
  return `pg_live_${payloadB64}.${sigB64}`;
}

export async function verifySignedApiKey(apiKey, signingSecret, nowSec = Math.floor(Date.now() / 1000)) {
  if (!apiKey || !signingSecret || !apiKey.startsWith("pg_live_")) {
    return { ok: false, error: "invalid_api_key_format" };
  }
  const dot = apiKey.indexOf(".");
  if (dot === -1) {
    return { ok: false, error: "malformed_api_key" };
  }
  const prefixAndPayload = apiKey.slice(0, dot);
  const sigB64 = apiKey.slice(dot + 1);
  const payloadB64 = prefixAndPayload.slice("pg_live_".length);

  const expectedSigBuf = await hmacSha256(signingSecret, prefixAndPayload);
  const expectedSigB64 = toBase64Url(new Uint8Array(expectedSigBuf));
  if (!timingSafeEqualStr(sigB64, expectedSigB64)) {
    return { ok: false, error: "invalid_api_key_signature" };
  }

  try {
    const claims = JSON.parse(new TextDecoder().decode(fromBase64Url(payloadB64)));
    if (claims.exp && nowSec > claims.exp) {
      return { ok: false, error: "api_key_expired" };
    }
    return { ok: true, claims };
  } catch {
    return { ok: false, error: "corrupt_api_key_claims" };
  }
}

export function extractApiKey(request) {
  const auth = request.headers.get("Authorization");
  if (auth && auth.toLowerCase().startsWith("bearer ")) {
    return auth.slice(7).trim();
  }
  const xKey = request.headers.get("X-API-Key");
  return xKey ? xKey.trim() : null;
}

/**
 * Report a usage event to Stripe Billing Meters (`POST /v1/billing/meter_events`).
 */
export async function reportStripeMeterEvent({
  stripeSecretKey,
  eventName,
  stripeCustomerId,
  value = 1,
  identifier,
  fetchImpl = fetch,
}) {
  if (!stripeSecretKey) {
    return { ok: false, skipped: true, reason: "stripe_secret_key_not_configured" };
  }
  const params = new URLSearchParams();
  params.set("event_name", eventName);
  params.set("payload[stripe_customer_id]", stripeCustomerId);
  params.set("payload[value]", String(value));
  if (identifier) {
    params.set("identifier", identifier);
  }

  const res = await fetchImpl("https://api.stripe.com/v1/billing/meter_events", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${stripeSecretKey}`,
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: params.toString(),
  });
  const text = await res.text();
  if (!res.ok) {
    return { ok: false, status: res.status, error: text.slice(0, 300) };
  }
  return { ok: true, status: res.status };
}
