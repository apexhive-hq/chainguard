# chainguard

[![CI](https://github.com/apexhive-hq/chainguard/actions/workflows/ci.yml/badge.svg)](https://github.com/apexhive-hq/chainguard/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/@apexhive.hq/chainguard)](https://www.npmjs.com/package/@apexhive.hq/chainguard)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Read-only Base / EVM contract and vault security sentinel (MIT).

chainguard watches high-risk contract events over HTTPS JSON-RPC, stores anti-replay receipts in SQLite (`node:sqlite`, Node.js >= 24), and can post HMAC-signed webhook alerts. It never stores private keys and never sends on-chain transactions.

Requires **Node.js >= 24.0.0**. Run directly with `npx`:

```bash
npx -y @apexhive.hq/chainguard watch --demo
npx -y @apexhive.hq/chainguard init --out chainguard.config.json
```

Or install globally from npm:

```bash
npm install -g @apexhive.hq/chainguard
chainguard --help
```

## What it watches

- `OwnershipTransferred`
- `Upgraded`
- `RoleGranted`
- Proxy admin changes (`AdminChanged`)
- User-defined large USDC `Transfer` amounts (atomic units, compared with `BigInt`)

All block numbers, log indexes, and token amounts are parsed with strict `0x` hex checks and `BigInt`. Missing or malformed hex fails closed.

## Quickstart (from a copy of this source tree)

Run these commands in the directory that contains this README (a clean copy or checkout is enough; no extra config files are required for `--demo`).

```bash
pnpm install --frozen-lockfile --ignore-scripts
pnpm run typecheck
pnpm run build:prod

# Verify the CLI version
node dist/cli.js --version
node dist/cli.js -v

# Show help (commands and flags listed below must match this output)
node dist/cli.js --help
node dist/cli.js -h

# Offline fixture demonstration (no network, no SQLite file in the current directory)
node dist/cli.js watch --demo
node dist/cli.js watch --demo --json

# Write an example config (creates chainguard.config.json in the current directory)
node dist/cli.js init --out chainguard.config.json
```

`watch --demo` loads `examples/demo-logs.json` shipped with this package, decodes the five event types above, skips an unconfirmed log, and ignores a replayed log. It uses an in-memory store and writes nothing to your working directory.

## Commands and flags

These options are the same as `node dist/cli.js --help`.

```text
chainguard v1.0.0 — Base / EVM contract and vault security sentinel (MIT)

Usage:
  node dist/cli.js <command> [options]

Commands:
  watch     Watch contracts and vaults for high-risk events (read-only)
  init      Write an example JSON config file
  help      Show this help
  version   Show the version

Global options:
  --help, -h        Show this help
  --version, -v     Show the version
  --json            Print machine-readable JSON

watch options:
  --demo            Run the offline fixture demonstration (no network)
  --config <path>   Path to a JSON config file
  --state <path>    Override the anti-replay SQLite path (:memory: writes no file)
  --once            Scan once and exit (implied by --demo)

init options:
  --out <path>      Output path (default: chainguard.config.json)

Notes:
  - chainguard is read-only. It never stores private keys and never sends transactions.
  - Live watch requires --config. Use --demo to exercise fixtures without RPC access.
  - Webhook URLs must be https. Private, loopback, IPv6-mapped, NAT64, and 198.18.0.0/15 destinations are blocked.
  - Put the webhook HMAC secret in CHAINGUARD_WEBHOOK_SECRET rather than the config file when possible.
```

Live (non-demo) watch requires `--config`. A documented example is `examples/chainguard.config.example.json`. Set `CHAINGUARD_WEBHOOK_SECRET` in the environment rather than putting the HMAC secret in the file when possible. The default live `statePath` (`chainguard-state.sqlite`) is created only when you run a non-demo watch with that setting. Use `--state :memory:` if you do not want a file.

Webhook URLs must be `https`. Private, loopback, IPv6-mapped, NAT64, and `198.18.0.0/15` destinations are blocked. Redirects are not followed. Logs and errors are redacted for PEM blocks, API keys, and common token prefixes.

## Reproducible verification

From the same source directory, after the Quickstart install:

```bash
pnpm test
pnpm pack --dry-run
```

`pnpm run build:prod` compiles both the CLI (`tsc -p tsconfig.json`) and the Worker (`tsc -p cloudflare-worker/tsconfig.json`). `pnpm test` runs that build, then the CLI unit suite (`tests/unit.test.mjs`), the CLI E2E suite (`tests/e2e.test.mjs`), and the Worker suite (`cloudflare-worker/tests/worker.test.mjs`). You can also run `pnpm run test:worker` on its own. All tests must finish with 0 failed and 0 skipped.

## Self-hosted Cloudflare Worker template

The Worker is a self-host template with the same read-only watch path as the CLI. Keep the `REPLACE_WITH_YOUR_*` placeholders in `cloudflare-worker/wrangler.toml` until you inject values in your own account. Do not commit secrets. The Worker entrypoint does not export a non-function `VERSION` constant; `GET /api/health` returns the version in JSON (`{"ok":true,"product":"chainguard","version":"1.0.0"}`).

Cron behaviour is fail-closed:

- If `WATCH_ADDRESSES`, `USDC_TRANSFER_THRESHOLD_ATOMIC`, or `WEBHOOK_URL` still contains `REPLACE_WITH_YOUR_*`, or if `WEBHOOK_HMAC_SECRET` is unset, `handleScheduled` returns immediately. It does not call RPC and does not send webhooks.
- After you replace those placeholders with real values and set `WEBHOOK_HMAC_SECRET` (for example with `wrangler secret put WEBHOOK_HMAC_SECRET` on your own account), each cron tick performs a read-only `eth_blockNumber` + `eth_getLogs` scan for `OwnershipTransferred`, `Upgraded`, `RoleGranted`, `AdminChanged`, and threshold USDC `Transfer` events. Confirmations and amounts use strict hex/`BigInt` and fail closed on malformed data. The `REPLAY_LOCK` Durable Object stores both per-event anti-replay ids (`chainId:txHash:logIndex`) and the last processed block cursor. New alerts are POSTed as HMAC-SHA256 webhooks (`x-chainguard-signature`, `x-chainguard-timestamp`). Redirects are not followed. Webhook and RPC URLs must be `https`; private, loopback, IPv6-mapped, NAT64, and `198.18.0.0/15` destinations are blocked.

Because this repository is a pnpm workspace, the root `pnpm install --frozen-lockfile --ignore-scripts` already installs the Worker package. Root `pnpm run build:prod` and `pnpm test` already compile and test the Worker; the commands below are optional repeats plus the wrangler dry-run.

```bash
cd cloudflare-worker
pnpm run typecheck
pnpm test
pnpm exec wrangler deploy --dry-run --outdir dist-dryrun
```

`wrangler deploy --dry-run` only validates the bundle. It may also leave an empty `cloudflare-worker/.wrangler/tmp` directory (and a `dist-dryrun` output folder). Both are safe to delete and are listed in `.gitignore`. After you replace placeholders and set `WEBHOOK_HMAC_SECRET` on your own Cloudflare account, you may deploy from your machine. This template is also usable with `wrangler dev --local`.

Then remove the dry-run leftovers (`dist-dryrun` and `.wrangler`) so they are not committed.

## Configuration fields

| Field | Meaning |
| --- | --- |
| `chainId` | EVM chain id as a decimal string (`8453` for Base) |
| `rpcUrls` | HTTPS JSON-RPC endpoints, tried in order (failover keeps every host error) |
| `addresses` | Contract or vault addresses to watch |
| `usdc.contract` | USDC token contract (Base mainnet default is included in the example) |
| `usdc.thresholdAtomic` | Minimum `Transfer` value in atomic units (USDC has 6 decimals) |
| `minConfirmations` | Inclusive confirmation count, compared with `BigInt` |
| `webhookUrl` | Optional HTTPS webhook endpoint |
| `statePath` | SQLite path, or `:memory:` |
| `pollIntervalMs` | Reserved for a future looping runner; `watch` currently scans once unless you wrap it |

## License

[MIT License](./LICENSE) — Copyright (c) 2026 ApexHive Labs.
