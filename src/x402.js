/**
 * paygate-402 — x402 v2 & v1 HTTP-402 Micropayment Protocol Engine
 * Zero-dependency, Web-Standard (Cloudflare Workers + Node 22+).
 */

export const X402_NETWORKS = {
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

export const MAX_PAYMENT_HEADER_BYTES = 16384; // 16 KiB strict bound

export function encodeBase64Json(obj) {
  const json = JSON.stringify(obj);
  const bytes = new TextEncoder().encode(json);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function decodeBase64Json(b64, maxBytes = MAX_PAYMENT_HEADER_BYTES) {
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
export function usdToUsdcAtomic(usdAmount) {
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

export function buildPaymentRequirements({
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

export function buildPaymentRequiredResponse({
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

export function parsePaymentSignature(request) {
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

export async function verifyWithFacilitator({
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

export async function settleWithFacilitator({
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

export function buildWellKnownManifest({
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
