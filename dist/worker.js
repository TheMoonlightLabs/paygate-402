// --- src/x402.js ---
/**
 * paygate-402 — x402 v2 & v1 HTTP-402 Micropayment Protocol Engine
 * Zero-dependency, Web-Standard (Cloudflare Workers + Node 22+).
 */

const X402_NETWORKS = {
  "eip155:84532": {
    name: "Base Sepolia",
    usdc: "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
    decimals: 6,
    defaultFacilitator: "https://x402.org/facilitator",
    testnet: true,
  },
  "eip155:8453": {
    name: "Base Mainnet",
    usdc: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    decimals: 6,
    defaultFacilitator: null, // Production mainnet requires CDP or self-hosted facilitator
    testnet: false,
  },
};

const MAX_PAYMENT_HEADER_BYTES = 16384; // 16 KiB strict bound

function encodeBase64Json(obj) {
  const json = JSON.stringify(obj);
  const bytes = new TextEncoder().encode(json);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function decodeBase64Json(b64, maxBytes = MAX_PAYMENT_HEADER_BYTES) {
  if (typeof b64 !== "string" || b64.length === 0) {
    return { ok: false, error: "empty_header" };
  }
  // Base64 expands 3 bytes -> 4 chars
  if (b64.length > Math.ceil((maxBytes * 4) / 3) + 4) {
    return { ok: false, error: "header_too_large" };
  }
  try {
    const binary = atob(b64.trim());
    if (binary.length > maxBytes) {
      return { ok: false, error: "payload_too_large" };
    }
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    const data = JSON.parse(text);
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      return { ok: false, error: "invalid_json_object" };
    }
    return { ok: true, data };
  } catch {
    return { ok: false, error: "malformed_base64_or_json" };
  }
}

/**
 * Convert a USD string/number (e.g. "0.001" or 0.005) to USDC atomic units (6 decimals).
 */
function usdToUsdcAtomic(usdAmount) {
  const str = String(usdAmount).trim();
  if (!/^\d+(\.\d{1,6})?$/.test(str)) {
    throw new Error(`Invalid USD amount for USDC (max 6 decimals): ${usdAmount}`);
  }
  const [whole, frac = ""] = str.split(".");
  const padded = frac.padEnd(6, "0");
  const atomic = BigInt(whole) * 1_000_000n + BigInt(padded);
  if (atomic <= 0n) {
    throw new Error("USD amount must be greater than 0");
  }
  return atomic.toString();
}

function buildPaymentRequirements({
  scheme = "exact",
  network = "eip155:84532",
  amountUsd,
  payTo,
  resource,
  description = "Paid API endpoint",
  maxTimeoutSeconds = 60,
  asset,
}) {
  if (!payTo || !/^0x[0-9a-fA-F]{40}$/.test(payTo)) {
    throw new Error("payTo must be a valid 0x EVM address");
  }
  const netInfo = X402_NETWORKS[network];
  const resolvedAsset = asset || netInfo?.usdc;
  if (!resolvedAsset) {
    throw new Error(`No default asset for network ${network}; pass asset explicitly`);
  }
  return {
    scheme,
    network,
    amount: usdToUsdcAtomic(amountUsd),
    asset: resolvedAsset,
    payTo,
    maxTimeoutSeconds,
    resource,
    description,
    extra: {
      name: "USD Coin",
      version: "2",
    },
  };
}

function buildPaymentRequiredResponse({
  resource,
  description,
  accepts,
  x402Version = 2,
  stripeCheckoutUrl = null,
  error = null,
}) {
  const payload = {
    x402Version,
    resource: {
      url: resource,
      description,
      mimeType: "application/json",
    },
    accepts,
  };
  if (error) {
    payload.error = error;
  }

  const headerValue = encodeBase64Json(payload);
  const body = {
    error: "payment_required",
    message:
      "This endpoint requires payment via x402 (PAYMENT-SIGNATURE header) or a Stripe API key (Authorization: Bearer <key>).",
    x402: payload,
    ...(stripeCheckoutUrl
      ? {
          stripe: {
            checkoutUrl: stripeCheckoutUrl,
            authHeader: "Authorization: Bearer <api_key>",
          },
        }
      : {}),
  };

  return new Response(JSON.stringify(body, null, 2), {
    status: 402,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "PAYMENT-REQUIRED": headerValue,
      "Cache-Control": "no-store",
    },
  });
}

function parsePaymentSignature(request) {
  const v2 = request.headers.get("PAYMENT-SIGNATURE");
  const v1 = request.headers.get("X-PAYMENT");
  const raw = v2 || v1;
  if (!raw) {
    return { present: false };
  }
  const version = v2 ? 2 : 1;
  const decoded = decodeBase64Json(raw);
  if (!decoded.ok) {
    return { present: true, ok: false, version, error: decoded.error };
  }
  const data = decoded.data;
  if (typeof data.scheme !== "string" || !data.payload || typeof data.payload !== "object") {
    return { present: true, ok: false, version, error: "missing_payment_fields" };
  }
  return { present: true, ok: true, version, payload: data };
}

async function verifyWithFacilitator({
  facilitatorUrl,
  paymentPayload,
  paymentRequirements,
  fetchImpl = fetch,
  timeoutMs = 8000,
}) {
  const base = facilitatorUrl.replace(/\/+$/, "");
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(`${base}/verify`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        x402Version: paymentPayload.x402Version || 2,
        paymentPayload,
        paymentRequirements,
      }),
      signal: controller.signal,
    });
    const text = await res.text();
    let json = null;
    try {
      json = JSON.parse(text);
    } catch {
      return { ok: false, isValid: false, error: `facilitator_non_json_${res.status}` };
    }
    if (!res.ok) {
      return {
        ok: false,
        isValid: false,
        error: json?.invalidReason || json?.error || `facilitator_http_${res.status}`,
        raw: json,
      };
    }
    return {
      ok: true,
      isValid: Boolean(json?.isValid),
      invalidReason: json?.invalidReason || null,
      payer: json?.payer || null,
      raw: json,
    };
  } catch (err) {
    return {
      ok: false,
      isValid: false,
      error: err?.name === "AbortError" ? "facilitator_timeout" : `facilitator_error:${err?.message || "unknown"}`,
    };
  } finally {
    clearTimeout(timer);
  }
}

async function settleWithFacilitator({
  facilitatorUrl,
  paymentPayload,
  paymentRequirements,
  fetchImpl = fetch,
  timeoutMs = 12000,
}) {
  const base = facilitatorUrl.replace(/\/+$/, "");
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(`${base}/settle`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        x402Version: paymentPayload.x402Version || 2,
        paymentPayload,
        paymentRequirements,
      }),
      signal: controller.signal,
    });
    const text = await res.text();
    let json = null;
    try {
      json = JSON.parse(text);
    } catch {
      return { ok: false, success: false, error: `settle_non_json_${res.status}` };
    }
    if (!res.ok || !json?.success) {
      return {
        ok: false,
        success: false,
        error: json?.errorReason || json?.error || `settle_http_${res.status}`,
        raw: json,
      };
    }
    return {
      ok: true,
      success: true,
      transaction: json.transaction || null,
      network: json.network || paymentRequirements.network,
      payer: json.payer || null,
      headerValue: encodeBase64Json(json),
      raw: json,
    };
  } catch (err) {
    return {
      ok: false,
      success: false,
      error: err?.name === "AbortError" ? "settle_timeout" : `settle_error:${err?.message || "unknown"}`,
    };
  } finally {
    clearTimeout(timer);
  }
}

function buildWellKnownManifest({
  serviceName,
  version = "0.1.0",
  baseUrl,
  facilitatorUrl,
  payTo,
  network = "eip155:84532",
  routes = [],
  stripeCheckoutUrl = null,
}) {
  return {
    x402Version: 2,
    service: serviceName,
    version,
    baseUrl,
    facilitator: facilitatorUrl,
    network,
    payTo,
    rails: {
      x402: true,
      stripe: Boolean(stripeCheckoutUrl),
      ...(stripeCheckoutUrl ? { stripeCheckoutUrl } : {}),
    },
    endpoints: routes.map((r) => ({
      method: r.method,
      path: r.path,
      priceUsd: r.priceUsd,
      usdcAtomic: usdToUsdcAtomic(r.priceUsd),
      description: r.description,
    })),
  };
}

// --- src/stripe.js ---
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
async function verifyStripeWebhookSignature({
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
async function mintSignedApiKey({ customerId, tier = "pro", expiresAt = null }, signingSecret) {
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

async function verifySignedApiKey(apiKey, signingSecret, nowSec = Math.floor(Date.now() / 1000)) {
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

function extractApiKey(request) {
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
async function reportStripeMeterEvent({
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

// --- src/middleware.js ---
/**
 * paygate-402 — Dual-Rail Payment Middleware for Cloudflare Workers & Web APIs
 * Combines x402 HTTP-402 micropayments + Stripe owner-ready metered API keys.
 */



function createPaygate(config) {
  const {
    serviceName = "paygate-service",
    version = "0.1.0",
    payTo,
    network = "eip155:84532",
    facilitatorUrl = X402_NETWORKS[network]?.defaultFacilitator || "https://x402.org/facilitator",
    stripeCheckoutUrl = null,
    stripeMeterEventName = "api_request",
    routes = [],
    fetchImpl = fetch,
    onStripeWebhook = null,
  } = config;

  function matchRoute(method, pathname) {
    const m = method.toUpperCase();
    for (const r of routes) {
      const rm = (r.method || "GET").toUpperCase();
      if ((rm === "*" || rm === m) && r.path === pathname) {
        return r;
      }
    }
    return null;
  }

  return function withPaygate(handler) {
    return async function paygatedFetch(request, env = {}, ctx = null) {
      const url = new URL(request.url);
      const pathname = url.pathname;
      const method = request.method.toUpperCase();

      // 1. Machine-readable x402 discovery manifest
      if (method === "GET" && pathname === "/.well-known/x402") {
        const manifest = buildWellKnownManifest({
          serviceName,
          version,
          baseUrl: url.origin,
          facilitatorUrl: env.X402_FACILITATOR_URL || facilitatorUrl,
          payTo: env.X402_PAY_TO || payTo,
          network: env.X402_NETWORK || network,
          routes,
          stripeCheckoutUrl: env.STRIPE_CHECKOUT_URL || stripeCheckoutUrl,
        });
        return new Response(JSON.stringify(manifest, null, 2), {
          status: 200,
          headers: {
            "Content-Type": "application/json; charset=utf-8",
            "Access-Control-Allow-Origin": "*",
            "Cache-Control": "public, max-age=60",
          },
        });
      }

      // 2. Owner-ready Stripe webhook endpoint
      if (method === "POST" && pathname === "/_paygate/stripe/webhook") {
        const rawBody = await request.text();
        const sigHeader = request.headers.get("Stripe-Signature");
        const secret = env.STRIPE_WEBHOOK_SECRET || config.stripeWebhookSecret || "";
        const check = await verifyStripeWebhookSignature({
          rawBody,
          signatureHeader: sigHeader,
          webhookSecret: secret,
        });
        if (!check.ok) {
          return new Response(JSON.stringify({ ok: false, error: check.error }), {
            status: 400,
            headers: { "Content-Type": "application/json; charset=utf-8" },
          });
        }
        let event;
        try {
          event = JSON.parse(rawBody);
        } catch {
          return new Response(JSON.stringify({ ok: false, error: "invalid_json" }), {
            status: 400,
            headers: { "Content-Type": "application/json; charset=utf-8" },
          });
        }
        if (typeof onStripeWebhook === "function") {
          await onStripeWebhook(event, env);
        }
        return new Response(JSON.stringify({ ok: true, received: event.type || "unknown" }), {
          status: 200,
          headers: { "Content-Type": "application/json; charset=utf-8" },
        });
      }

      // 3. Check if route is paygated
      const route = matchRoute(method, pathname);
      if (!route) {
        return handler(request, env, ctx);
      }

      const activePayTo = env.X402_PAY_TO || payTo;
      const activeNetwork = env.X402_NETWORK || network;
      const activeFacilitator = env.X402_FACILITATOR_URL || facilitatorUrl;
      const activeCheckoutUrl = env.STRIPE_CHECKOUT_URL || stripeCheckoutUrl;
      const apiKeySecret = env.PAYGATE_API_KEY_SECRET || config.apiKeySecret || "";

      // Rail A: Stripe signed API key (Bearer or X-API-Key)
      const apiKey = extractApiKey(request);
      if (apiKey && apiKeySecret) {
        const verified = await verifySignedApiKey(apiKey, apiKeySecret);
        if (verified.ok) {
          const response = await handler(request, env, ctx, {
            rail: "stripe",
            payer: verified.claims.sub,
            tier: verified.claims.tier,
          });
          // Report Stripe Billing Meter Event asynchronously if configured
          const stripeKey = env.STRIPE_SECRET_KEY || config.stripeSecretKey;
          if (stripeKey) {
            const meterPromise = reportStripeMeterEvent({
              stripeSecretKey: stripeKey,
              eventName: route.stripeMeterEvent || stripeMeterEventName,
              stripeCustomerId: verified.claims.sub,
              value: route.meterUnits || 1,
              identifier: `${verified.claims.sub}:${crypto.randomUUID()}`,
              fetchImpl,
            });
            if (ctx && typeof ctx.waitUntil === "function") {
              ctx.waitUntil(meterPromise);
            } else {
              await meterPromise;
            }
          }
          const headers = new Headers(response.headers);
          headers.set("X-Paygate-Rail", "stripe");
          headers.set("X-Paygate-Customer", verified.claims.sub);
          return new Response(response.body, {
            status: response.status,
            statusText: response.statusText,
            headers,
          });
        }
      }

      const requirements = buildPaymentRequirements({
        scheme: route.scheme || "exact",
        network: activeNetwork,
        amountUsd: route.priceUsd,
        payTo: activePayTo,
        resource: url.toString(),
        description: route.description || `${method} ${pathname}`,
      });

      // Rail B: x402 HTTP-402 Micropayment
      const parsed = parsePaymentSignature(request);
      if (!parsed.present) {
        return buildPaymentRequiredResponse({
          resource: url.toString(),
          description: route.description || `${method} ${pathname}`,
          accepts: [requirements],
          stripeCheckoutUrl: activeCheckoutUrl,
        });
      }

      if (!parsed.ok) {
        return buildPaymentRequiredResponse({
          resource: url.toString(),
          description: route.description || `${method} ${pathname}`,
          accepts: [requirements],
          stripeCheckoutUrl: activeCheckoutUrl,
          error: parsed.error,
        });
      }

      // Verify with x402 facilitator
      const verifyResult = await verifyWithFacilitator({
        facilitatorUrl: activeFacilitator,
        paymentPayload: parsed.payload,
        paymentRequirements: requirements,
        fetchImpl,
      });

      if (!verifyResult.ok || !verifyResult.isValid) {
        return buildPaymentRequiredResponse({
          resource: url.toString(),
          description: route.description || `${method} ${pathname}`,
          accepts: [requirements],
          stripeCheckoutUrl: activeCheckoutUrl,
          error: verifyResult.invalidReason || verifyResult.error || "payment_verification_failed",
        });
      }

      // Execute protected handler
      const upstreamResponse = await handler(request, env, ctx, {
        rail: "x402",
        payer: verifyResult.payer,
        network: activeNetwork,
      });

      // Settle only if handler succeeded (< 500)
      if (upstreamResponse.status < 500) {
        const settleResult = await settleWithFacilitator({
          facilitatorUrl: activeFacilitator,
          paymentPayload: parsed.payload,
          paymentRequirements: requirements,
          fetchImpl,
        });
        if (!settleResult.ok || !settleResult.success) {
          return buildPaymentRequiredResponse({
            resource: url.toString(),
            description: route.description || `${method} ${pathname}`,
            accepts: [requirements],
            stripeCheckoutUrl: activeCheckoutUrl,
            error: settleResult.error || "settlement_failed",
          });
        }
        const headers = new Headers(upstreamResponse.headers);
        headers.set("PAYMENT-RESPONSE", settleResult.headerValue);
        headers.set("X-Paygate-Rail", "x402");
        if (settleResult.transaction) {
          headers.set("X-Paygate-Tx", settleResult.transaction);
        }
        return new Response(upstreamResponse.body, {
          status: upstreamResponse.status,
          statusText: upstreamResponse.statusText,
          headers,
        });
      }

      return upstreamResponse;
    };
  };
}

// --- src/worker.js ---
/**
 * paygate-402 — Live Cloudflare Worker Demo & Developer Inspector
 */



const DEFAULT_PAY_TO = "0x000000000000000000000000000000000000dEaD";

const paygate = createPaygate({
  serviceName: "paygate-402",
  version: "0.1.0",
  payTo: DEFAULT_PAY_TO,
  network: "eip155:84532",
  facilitatorUrl: "https://x402.org/facilitator",
  stripeCheckoutUrl: "https://github.com/TheMoonlightLabs/paygate-402#stripe-setup",
  routes: [
    {
      method: "POST",
      path: "/api/quote",
      priceUsd: "0.001",
      description: "Compute API monetization unit-economics & x402/Stripe fee breakdown",
      stripeMeterEvent: "paygate_quote",
    },
  ],
});

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
    },
  });
}

async function baseHandler(request, env, _ctx, payment = null) {
  const url = new URL(request.url);
  const { pathname } = url;

  if (request.method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, Authorization, X-API-Key, PAYMENT-SIGNATURE, X-PAYMENT",
      },
    });
  }

  if (request.method === "GET" && pathname === "/") {
    return jsonResponse({
      service: "paygate-402",
      version: "0.1.0",
      description:
        "Zero-dependency dual-rail payment middleware for Cloudflare Workers: x402 HTTP-402 micropayments + owner-ready Stripe metered billing.",
      repo: "https://github.com/TheMoonlightLabs/paygate-402",
      endpoints: {
        discovery: "GET /.well-known/x402",
        health: "GET /health",
        inspectHeader: "POST /api/inspect-x402 (free)",
        paidQuote: "POST /api/quote ($0.001 USDC on Base Sepolia or Stripe API key)",
        stripeWebhook: "POST /_paygate/stripe/webhook (HMAC-SHA256 verified)",
      },
    });
  }

  if (request.method === "GET" && pathname === "/health") {
    const facilitator = env.X402_FACILITATOR_URL || "https://x402.org/facilitator";
    let facilitatorStatus = "unknown";
    let supportedNetworks = [];
    try {
      const res = await fetch(`${facilitator.replace(/\/+$/, "")}/supported`);
      if (res.ok) {
        const data = await res.json();
        facilitatorStatus = "reachable";
        supportedNetworks = [...new Set((data.kinds || []).map((k) => k.network))];
      } else {
        facilitatorStatus = `http_${res.status}`;
      }
    } catch {
      facilitatorStatus = "unreachable";
    }
    return jsonResponse({
      ok: true,
      service: "paygate-402",
      facilitator,
      facilitatorStatus,
      supportedNetworks,
      stripeConfigured: Boolean(env.STRIPE_SECRET_KEY),
      webhookConfigured: Boolean(env.STRIPE_WEBHOOK_SECRET),
    });
  }

  if (request.method === "POST" && pathname === "/api/inspect-x402") {
    let body;
    try {
      body = await request.json();
    } catch {
      return jsonResponse({ ok: false, error: "invalid_json_body" }, 400);
    }
    const header = body?.header;
    const decoded = decodeBase64Json(header);
    if (!decoded.ok) {
      return jsonResponse({ ok: false, error: decoded.error }, 400);
    }
    return jsonResponse({ ok: true, decoded: decoded.data });
  }

  if (request.method === "POST" && pathname === "/api/quote") {
    let body = {};
    try {
      body = await request.json();
    } catch {
      return jsonResponse({ ok: false, error: "invalid_json_body" }, 400);
    }
    const rawReqs = Number(body.monthlyRequests);
    const rawPrice = Number(body.pricePerRequestUsd);
    const monthlyRequests = Number.isFinite(rawReqs) ? Math.max(1, Math.min(1e9, rawReqs)) : 100000;
    const pricePerRequestUsd = Number.isFinite(rawPrice) ? Math.max(0.000001, Math.min(100, rawPrice)) : 0.001;
    const grossUsd = +(monthlyRequests * pricePerRequestUsd).toFixed(4);
    // Stripe standard card fee: 2.9% + $0.30 per invoice (assuming monthly metered invoice)
    const stripeFeeUsd = +(grossUsd * 0.029 + 0.3).toFixed(4);
    const x402GasSponsoredNetUsd = grossUsd;
    return jsonResponse({
      ok: true,
      payment,
      input: { monthlyRequests, pricePerRequestUsd, usdcAtomicPerCall: usdToUsdcAtomic(pricePerRequestUsd.toFixed(6)) },
      economics: {
        grossMonthlyUsd: grossUsd,
        stripeMonthlyNetUsd: +(grossUsd - stripeFeeUsd).toFixed(4),
        stripeEstimatedFeeUsd: stripeFeeUsd,
        x402MonthlyNetUsd: x402GasSponsoredNetUsd,
        recommendation:
          pricePerRequestUsd < 0.05
            ? "Use x402 for anonymous pay-per-call micropayments + Stripe monthly metered billing for enterprise accounts."
            : "Both x402 and Stripe Checkout work cleanly; offer dual-rail for maximum conversion.",
      },
    });
  }

  return jsonResponse({ ok: false, error: "not_found" }, 404);
}

export default {
  fetch: paygate(baseHandler),
};
