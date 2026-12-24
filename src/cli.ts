#!/usr/bin/env node
import { realpathSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { CLI_VERSION, demoFixturePath, loadDemoFixture, runOfflineDemo } from './demo.js';
import { exampleConfigJson, loadConfigFile } from './config.js';
import { openReplayStore } from './state.js';
import { scanOnce } from './watcher.js';
import { redactSecrets, redactUnknown } from './redact.js';

export const HELP_TEXT = `chainguard v${CLI_VERSION} — Base / EVM contract and vault security sentinel (MIT)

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
`;

function stdout(line: string): void {
  process.stdout.write(`${line}\n`);
}

function stderr(line: string): void {
  process.stderr.write(`${redactSecrets(line)}\n`);
}

function parseArgs(argv: string[]): { command: string; flags: Record<string, string | boolean> } {
  const flags: Record<string, string | boolean> = {};
  const rest: string[] = [];
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (arg === '--json') flags.json = true;
    else if (arg === '--demo') flags.demo = true;
    else if (arg === '--once') flags.once = true;
    else if (arg === '--help' || arg === '-h') flags.help = true;
    else if (arg === '--version' || arg === '-v') flags.version = true;
    else if (arg === '--config' || arg === '--state' || arg === '--out') {
      const value = argv[i + 1];
      if (!value || value.startsWith('-')) throw new Error(`${arg} requires a value`);
      flags[arg.slice(2)] = value;
      i += 1;
    } else if (arg.startsWith('-')) {
      throw new Error(`Unknown option: ${arg}`);
    } else {
      rest.push(arg);
    }
  }
  return { command: rest[0] ?? '', flags };
}

async function runWatch(flags: Record<string, string | boolean>): Promise<number> {
  if (flags.demo) {
    const fixturePath = demoFixturePath(import.meta.url);
    const fixture = loadDemoFixture(fixturePath);
    const demo = runOfflineDemo(fixture);
    if (flags.json) {
      stdout(JSON.stringify({ ok: demo.errors.length === 0, version: CLI_VERSION, mode: 'demo', ...demo }, null, 2));
    } else {
      stdout(`chainguard ${CLI_VERSION} demo: ${demo.alerts.length} alert(s), ${demo.skippedReplays} replay(s), ${demo.skippedUnconfirmed} unconfirmed, ${demo.errors.length} error(s)`);
      for (const alert of demo.alerts) {
        stdout(`- ${alert.type} @ ${alert.address} tx=${alert.txHash} block=${alert.blockNumber} ${JSON.stringify(alert.details)}`);
      }
      if (demo.errors.length) {
        for (const err of demo.errors) stderr(err);
        return 1;
      }
    }
    return demo.errors.length === 0 ? 0 : 1;
  }

  const configPath = flags.config;
  if (typeof configPath !== 'string') {
    stderr('watch requires --config <path> or --demo');
    return 2;
  }
  const config = loadConfigFile(configPath);
  if (typeof flags.state === 'string') config.statePath = flags.state;
  const store = openReplayStore(config.statePath);
  try {
    const { result } = await scanOnce({ config, store, cursorBlock: null, deliver: true });
    if (flags.json) {
      stdout(JSON.stringify({ ok: result.errors.length === 0, version: CLI_VERSION, mode: 'watch', ...result }, null, 2));
    } else {
      stdout(`chainguard ${CLI_VERSION} watch: scanned ${result.fromBlock}-${result.toBlock} (head ${result.headBlock}), ${result.alerts.length} alert(s), ${result.skippedReplays} replay(s)`);
      for (const alert of result.alerts) {
        stdout(`- ${alert.type} @ ${alert.address} tx=${alert.txHash} block=${alert.blockNumber} ${JSON.stringify(alert.details)}`);
      }
      for (const err of result.errors) stderr(err);
    }
    return result.errors.length === 0 ? 0 : 1;
  } finally {
    store.close();
  }
}

export async function main(argv = process.argv.slice(2)): Promise<number> {
  let parsed: { command: string; flags: Record<string, string | boolean> };
  try {
    parsed = parseArgs(argv);
  } catch (err) {
    stderr(redactUnknown(err));
    return 2;
  }
  const { command, flags } = parsed;
  if (flags.help || command === 'help' || command === '') {
    if (command === '' && flags.version) {
      stdout(CLI_VERSION);
      return 0;
    }
    stdout(HELP_TEXT.trimEnd());
    return 0;
  }
  if (flags.version || command === 'version') {
    stdout(CLI_VERSION);
    return 0;
  }
  if (command === 'init') {
    const out = typeof flags.out === 'string' ? flags.out : 'chainguard.config.json';
    writeFileSync(out, exampleConfigJson(), { encoding: 'utf8' });
    if (flags.json) stdout(JSON.stringify({ ok: true, out }, null, 2));
    else stdout(`Wrote example config to ${out}`);
    return 0;
  }
  if (command === 'watch') {
    return runWatch(flags);
  }
  stderr(`Unknown command: ${command}`);
  stderr('Run node dist/cli.js --help');
  return 2;
}

const invokedDirectly = process.argv[1] ? fileIsCli(process.argv[1]) : false;

function fileIsCli(entryPath: string): boolean {
  try {
    return realpathSync(entryPath) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (invokedDirectly) {
  main().then((code) => {
    process.exit(code);
  }).catch((err) => {
    stderr(redactUnknown(err));
    process.exit(1);
  });
}
