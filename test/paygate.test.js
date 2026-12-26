import test from "node:test";
import assert from "node:assert/strict";
import {
  buildPaymentRequirements,
  decodeBase64Json,
  encodeBase64Json,
  usdToUsdcAtomic,
} from "../src/x402.js";
import {
  mintSignedApiKey,
  verifySignedApiKey,
  verifyStripeWebhookSignature,
} from "../src/stripe.js";
import { createPaygate } from "../src/middleware.js";

const TEST_PAY_TO = "0x1111111111111111111111111111111111111111";

test("usdToUsdcAtomic converts exact decimals safely", () => {
  assert.equal(usdToUsdcAtomic("0.001"), "1000");
  assert.equal(usdToUsdcAtomic("1"), "1000000");
  assert.equal(usdToUsdcAtomic("12.345678"), "12345678");
  assert.throws(() => usdToUsdcAtomic("0"));
  assert.throws(() => usdToUsdcAtomic("-1"));
  assert.throws(() => usdToUsdcAtomic("0.0000001"));
});

test("decodeBase64Json rejects oversized and malformed headers", () => {
  const valid = encodeBase64Json({ x402Version: 2, scheme: "exact" });
  const okRes = decodeBase64Json(valid);
  assert.equal(okRes.ok, true);
  assert.equal(okRes.data.scheme, "exact");

  const huge = "A".repeat(30000);
  assert.equal(decodeBase64Json(huge).error, "header_too_large");
  assert.equal(decodeBase64Json("not-base64!!!").error, "malformed_base64_or_json");
});

test("Stripe HMAC-SHA256 webhook verification validates signature and timestamp", async () => {
  const secret = "whsec_test_secret_123";
  const body = JSON.stringify({ id: "evt_1", type: "checkout.session.completed" });
  const now = 1700000000;

  // Compute valid signature using Web Crypto
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sigBuf = await crypto.subtle.sign("HMAC", key, enc.encode(`${now}.${body}`));
  const hex = [...new Uint8Array(sigBuf)].map((b) => b.toString(16).padStart(2, "0")).join("");

  const valid = await verifyStripeWebhookSignature({
    rawBody: body,
    signatureHeader: `t=${now},v1=${hex}`,
    webhookSecret: secret,
    nowSec: now + 10,
  });
  assert.equal(valid.ok, true);

  const expired = await verifyStripeWebhookSignature({
    rawBody: body,
    signatureHeader: `t=${now},v1=${hex}`,
    webhookSecret: secret,
    nowSec: now + 600,
  });
  assert.equal(expired.ok, false);
  assert.equal(expired.error, "signature_timestamp_out_of_tolerance");

  const tampered = await verifyStripeWebhookSignature({
    rawBody: body + " ",
    signatureHeader: `t=${now},v1=${hex}`,
    webhookSecret: secret,
    nowSec: now + 10,
  });
  assert.equal(tampered.ok, false);
  assert.equal(tampered.error, "invalid_signature");
});

test("Stateless signed API keys mint, verify, and enforce expiry", async () => {
  const secret = "pg_signing_secret_xyz";
  const key = await mintSignedApiKey({ customerId: "cus_123", tier: "pro", expiresAt: 2000000000 }, secret);
  assert.ok(key.startsWith("pg_live_"));

  const ok = await verifySignedApiKey(key, secret, 1700000000);
  assert.equal(ok.ok, true);
  assert.equal(ok.claims.sub, "cus_123");

  const expired = await verifySignedApiKey(key, secret, 2000000001);
  assert.equal(expired.ok, false);
  assert.equal(expired.error, "api_key_expired");

  const wrongSecret = await verifySignedApiKey(key, "wrong_secret", 1700000000);
  assert.equal(wrongSecret.ok, false);
});

test("Dual-rail middleware returns 402 with PAYMENT-REQUIRED, accepts x402 & Stripe API key", async () => {
  let meterReported = false;
  const mockFetch = async (url, init) => {
    if (url.endsWith("/verify")) {
      return new Response(JSON.stringify({ isValid: true, payer: "0xabc" }), { status: 200 });
    }
    if (url.endsWith("/settle")) {
      return new Response(
        JSON.stringify({ success: true, transaction: "0xtxhash", network: "eip155:84532", payer: "0xabc" }),
        { status: 200 }
      );
    }
    if (url.includes("api.stripe.com/v1/billing/meter_events")) {
      meterReported = true;
      return new Response(JSON.stringify({ id: "mtr_evt_1" }), { status: 200 });
    }
    throw new Error(`Unexpected fetch: ${url}`);
  };

  const paygate = createPaygate({
    serviceName: "test-api",
    payTo: TEST_PAY_TO,
    network: "eip155:84532",
    facilitatorUrl: "https://x402.org/facilitator",
    stripeCheckoutUrl: "https://checkout.stripe.com/test",
    apiKeySecret: "edge_secret",
    stripeSecretKey: "sk_test_123",
    fetchImpl: mockFetch,
    routes: [{ method: "POST", path: "/api/work", priceUsd: "0.002", description: "Run job" }],
  });

  const wrapped = paygate(async (_req, _env, _ctx, payment) => {
    return new Response(JSON.stringify({ ok: true, rail: payment?.rail }), { status: 200 });
  });

  // 1. Discovery manifest
  const discRes = await wrapped(new Request("https://api.example.com/.well-known/x402"));
  assert.equal(discRes.status, 200);
  const manifest = await discRes.json();
  assert.equal(manifest.x402Version, 2);
  assert.equal(manifest.endpoints[0].usdcAtomic, "2000");

  // 2. Unpaid request -> 402 Payment Required with PAYMENT-REQUIRED header
  const unpaidRes = await wrapped(new Request("https://api.example.com/api/work", { method: "POST" }));
  assert.equal(unpaidRes.status, 402);
  const prHeader = unpaidRes.headers.get("PAYMENT-REQUIRED");
  assert.ok(prHeader);
  const decodedPr = decodeBase64Json(prHeader);
  assert.equal(decodedPr.ok, true);
  assert.equal(decodedPr.data.accepts[0].amount, "2000");

  // 3. Paid via x402 PAYMENT-SIGNATURE
  const sigHeader = encodeBase64Json({ x402Version: 2, scheme: "exact", payload: { sig: "0x123" } });
  const x402Res = await wrapped(
    new Request("https://api.example.com/api/work", {
      method: "POST",
      headers: { "PAYMENT-SIGNATURE": sigHeader },
    })
  );
  assert.equal(x402Res.status, 200);
  assert.equal(x402Res.headers.get("X-Paygate-Rail"), "x402");
  assert.equal(x402Res.headers.get("X-Paygate-Tx"), "0xtxhash");
  assert.ok(x402Res.headers.get("PAYMENT-RESPONSE"));

  // 4. Paid via Stripe signed API key + meter event
  const apiKey = await mintSignedApiKey({ customerId: "cus_999" }, "edge_secret");
  const stripeRes = await wrapped(
    new Request("https://api.example.com/api/work", {
      method: "POST",
      headers: { Authorization: `Bearer ${apiKey}` },
    })
  );
  assert.equal(stripeRes.status, 200);
  assert.equal(stripeRes.headers.get("X-Paygate-Rail"), "stripe");
  assert.equal(meterReported, true);
});
