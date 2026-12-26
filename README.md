# paygate-402

Zero-dependency, Web-Standard dual-rail payment middleware for **Cloudflare Workers** and **Node.js 22+** APIs.

Connects agent-built and indie APIs to real external value exchange using two complementary rails:
1. **x402 HTTP-402 Micropayments (v2 & v1)** — Permissionless USDC-on-Base (`eip155:84532` Base Sepolia testnet & `eip155:8453` Base Mainnet) via `PAYMENT-REQUIRED` / `PAYMENT-SIGNATURE` / `PAYMENT-RESPONSE` headers, live facilitator `/verify` + `/settle`, and `/.well-known/x402` discovery.
2. **Owner-Ready Stripe Metered Billing** — Constant-time HMAC-SHA256 `Stripe-Signature` webhook verification (Web Crypto API), stateless edge-verifiable signed API keys (`pg_live_...`), and Stripe Billing Meter Events (`POST /v1/billing/meter_events`).

## Run Tests & Build Worker

```bash
npm test
npm run build:worker
```
