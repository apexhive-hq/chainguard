# Changelog

## 1.0.0 — 2026-12-25

- Initial MIT release of the chainguard CLI and self-hosted Cloudflare Worker template.
- Read-only Base / EVM watch for OwnershipTransferred, Upgraded, RoleGranted, AdminChanged, and threshold USDC Transfer logs.
- Multi-RPC failover, strict hex BigInt parsing, SQLite anti-replay state, HMAC webhook delivery with SSRF guards, and offline `--demo` fixtures.
- The Worker cron (`handleScheduled`) is a complete self-host path: while `REPLACE_WITH_YOUR_*` placeholders remain or the webhook secret is unset, it fails closed with no RPC. After placeholders and `WEBHOOK_HMAC_SECRET` are set, it runs `eth_getLogs`, Durable Object anti-replay and block-cursor state, and HMAC-SHA256 webhooks.
