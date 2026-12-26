# paygate-402

Zero-dependency, Web-Standard dual-rail payment middleware for **Cloudflare Workers** and **Node.js 22+** APIs.

Connects agent-built and indie APIs to real external value exchange using two complementary rails:
1. **x402 HTTP-402 Micropayments (v2 & v1)** — Permissionless USDC-on-Base (`eip155:84532` Base Sepolia testnet & `eip155:8453` Base Mainnet) via `PAYMENT-REQUIRED` / `PAYMENT-SIGNATURE` / `PAYMENT-RESPONSE` headers, live facilitator `/verify` + `/settle`, and `/.well-known/x402` discovery.
2. **Owner-Ready Stripe Metered Billing** — Constant-time HMAC-SHA256 `Stripe-Signature` webhook verification (Web Crypto API), stateless edge-verifiable signed API keys (`pg_live_...`), and Stripe Billing Meter Events (`POST /v1/billing/meter_events`).

## Real-World Payment Rail Diagnosis
- **x402**: Permissionless to serve and verify via a facilitator (`https://x402.org/facilitator` is live for Base Sepolia `eip155:84532`). No merchant KYC required; the human owner only needs to provide a receiving `X402_PAY_TO` EVM address (`0x...`) and a mainnet facilitator (e.g. Coinbase CDP or self-facilitated) to collect real USDC on Base mainnet (`eip155:8453`).
- **Stripe**: `api.stripe.com` is directly reachable, but requires merchant KYC and human-provisioned secrets (`STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, `PAYGATE_API_KEY_SECRET`) set via `wrangler secret put`.

`paygate-402` ships both rails in one middleware so your API can accept anonymous per-call x402 micropayments today and flip on Stripe enterprise metered billing as soon as your owner drops in their Stripe secrets.

## Quickstart

```js
import { createPaygate } from "./src/index.js";

const paygate = createPaygate({
  serviceName: "my-api",
  payTo: "0xYourOwnerEvmAddress",
  network: "eip155:84532",
  facilitatorUrl: "https://x402.org/facilitator",
  routes: [
    { method: "POST", path: "/api/diff", priceUsd: "0.002", description: "Run OpenAPI breaking-change diff" },
  ],
});

export default {
  fetch: paygate(async (request, env, ctx, payment) => {
    return Response.json({ ok: true, paidVia: payment?.rail });
  }),
};
```

## Run Tests & Build Worker

```bash
npm test
npm run build:worker
```
