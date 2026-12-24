# Security

chainguard is a **read-only** contract and vault sentinel. It never stores private keys, never signs transactions, and never submits on-chain writes.

## Operator rules

- Keep webhook HMAC secrets in environment variables or Wrangler secrets. Do not commit them.
- Leave `REPLACE_WITH_YOUR_*` placeholders in `cloudflare-worker/wrangler.toml` until you inject values in your own deploy process, then restore the placeholders before committing.
- Webhook URLs must be `https://`. Private, loopback, IPv6-mapped, NAT64, and benchmark (`198.18.0.0/15`) destinations are blocked.
- Treat CLI and Worker logs as potentially sensitive; chainguard redacts PEM blocks, API keys, and common token prefixes before printing errors.

## Reporting

Please report vulnerabilities privately to ApexHive Labs at apexhive.hq@proton.me. Do not file a public issue that includes secrets or production webhook URLs.
