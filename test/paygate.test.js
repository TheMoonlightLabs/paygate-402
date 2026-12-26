import test from "node:test";
import assert from "node:assert/strict";
import { decodeBase64Json, encodeBase64Json, usdToUsdcAtomic } from "../src/x402.js";
import { mintSignedApiKey, verifySignedApiKey, verifyStripeWebhookSignature } from "../src/stripe.js";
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
  assert.equal(decodeBase64Json("A".repeat(30000)).error, "header_too_large");
  assert.equal(decodeBase64Json("not-base64!!!").error, "malformed_base64_or_json");
});

test("Stripe HMAC-SHA256 webhook verification validates signature and timestamp", async () => {
  const secret = "whsec_test_secret_123";
  const body = JSON.stringify({ id: "evt_1", type: "checkout.session.completed" });
  const now = 1700000000;
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sigBuf = await crypto.subtle.sign("HMAC", key, enc.encode(`${now}.${body}`));
  const hex = [...new Uint8Array(sigBuf)].map((b) => b.toString(16).padStart(2, "0")).join("");

  assert.equal((await verifyStripeWebhookSignature({ rawBody: body, signatureHeader: `t=${now},v1=${hex}`, webhookSecret: secret, nowSec: now + 10 })).ok, true);
  assert.equal((await verifyStripeWebhookSignature({ rawBody: body, signatureHeader: `t=${now},v1=${hex}`, webhookSecret: secret, nowSec: now + 600 })).error, "signature_timestamp_out_of_tolerance");
  assert.equal((await verifyStripeWebhookSignature({ rawBody: body + " ", signatureHeader: `t=${now},v1=${hex}`, webhookSecret: secret, nowSec: now + 10 })).error, "invalid_signature");
});

test("Stateless signed API keys mint, verify, and enforce expiry", async () => {
  const secret = "pg_signing_secret_xyz";
  const key = await mintSignedApiKey({ customerId: "cus_123", tier: "pro", expiresAt: 2000000000 }, secret);
  assert.ok(key.startsWith("pg_live_"));
  assert.equal((await verifySignedApiKey(key, secret, 1700000000)).ok, true);
  assert.equal((await verifySignedApiKey(key, secret, 2000000001)).error, "api_key_expired");
  assert.equal((await verifySignedApiKey(key, "wrong_secret", 1700000000)).ok, false);
});

test("Dual-rail middleware returns 402 with PAYMENT-REQUIRED, accepts x402 & Stripe API key", async () => {
  let meterReported = false;
  const mockFetch = async (url) => {
    if (url.endsWith("/verify")) return new Response(JSON.stringify({ isValid: true, payer: "0xabc" }), { status: 200 });
    if (url.endsWith("/settle")) return new Response(JSON.stringify({ success: true, transaction: "0xtxhash", network: "eip155:84532", payer: "0xabc" }), { status: 200 });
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
  const wrapped = paygate(async (_req, _env, _ctx, payment) => new Response(JSON.stringify({ ok: true, rail: payment?.rail }), { status: 200 }));

  const discRes = await wrapped(new Request("https://api.example.com/.well-known/x402"));
  assert.equal(discRes.status, 200);
  const unpaidRes = await wrapped(new Request("https://api.example.com/api/work", { method: "POST" }));
  assert.equal(unpaidRes.status, 402);
  assert.ok(unpaidRes.headers.get("PAYMENT-REQUIRED"));

  const sigHeader = encodeBase64Json({ x402Version: 2, scheme: "exact", payload: { sig: "0x123" } });
  const x402Res = await wrapped(new Request("https://api.example.com/api/work", { method: "POST", headers: { "PAYMENT-SIGNATURE": sigHeader } }));
  assert.equal(x402Res.status, 200);
  assert.equal(x402Res.headers.get("X-Paygate-Rail"), "x402");
  assert.equal(x402Res.headers.get("X-Paygate-Tx"), "0xtxhash");

  const apiKey = await mintSignedApiKey({ customerId: "cus_999" }, "edge_secret");
  const stripeRes = await wrapped(new Request("https://api.example.com/api/work", { method: "POST", headers: { Authorization: `Bearer ${apiKey}` } }));
  assert.equal(stripeRes.status, 200);
  assert.equal(stripeRes.headers.get("X-Paygate-Rail"), "stripe");
  assert.equal(meterReported, true);
});
