/**
 * paygate-402 — Dual-Rail Payment Middleware for Cloudflare Workers & Web APIs
 * Combines x402 HTTP-402 micropayments + Stripe owner-ready metered API keys.
 */

import {
  X402_NETWORKS,
  buildPaymentRequiredResponse,
  buildPaymentRequirements,
  buildWellKnownManifest,
  parsePaymentSignature,
  settleWithFacilitator,
  verifyWithFacilitator,
} from "./x402.js";
import {
  extractApiKey,
  reportStripeMeterEvent,
  verifySignedApiKey,
  verifyStripeWebhookSignature,
} from "./stripe.js";

export function createPaygate(config) {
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
