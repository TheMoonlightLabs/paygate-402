/**
 * paygate-402 — Live Cloudflare Worker Demo & Developer Inspector
 */

import { createPaygate } from "./middleware.js";
import { decodeBase64Json, usdToUsdcAtomic } from "./x402.js";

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
