import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { cpSync, existsSync, mkdtempSync, mkdirSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const cli = join(root, 'dist', 'cli.js');

function resolvePnpmLaunch() {
  const execpath = process.env.npm_execpath;
  if (execpath && existsSync(execpath)) {
    if (/\.(cjs|js|mjs)$/i.test(execpath)) {
      return { command: process.execPath, prefix: [execpath] };
    }
    return { command: execpath, prefix: [] };
  }
  const dirs = (process.env.PATH ?? '').split(delimiter);
  for (const dir of dirs) {
    const directExe = join(dir, process.platform === 'win32' ? 'pnpm.exe' : 'pnpm');
    if (existsSync(directExe) && !directExe.toLowerCase().endsWith('.cmd') && !directExe.toLowerCase().endsWith('.ps1')) {
      if (process.platform !== 'win32' || directExe.toLowerCase().endsWith('.exe')) {
        return { command: directExe, prefix: [] };
      }
      if (process.platform !== 'win32') return { command: directExe, prefix: [] };
    }
    const nestedExe = join(dir, 'node_modules', 'pnpm', 'pnpm.exe');
    if (existsSync(nestedExe)) return { command: nestedExe, prefix: [] };
    const cjs = join(dir, 'node_modules', 'pnpm', 'bin', 'pnpm.cjs');
    if (existsSync(cjs)) return { command: process.execPath, prefix: [cjs] };
    const shimCmd = join(dir, 'pnpm.cmd');
    if (existsSync(shimCmd)) {
      const beside = join(dir, 'node_modules', 'pnpm', 'pnpm.exe');
      if (existsSync(beside)) return { command: beside, prefix: [] };
    }
  }
  throw new Error('Unable to resolve a pnpm binary without using a shell shim');
}


function run(args, cwd, extraEnv = {}) {
  return spawnSync(process.execPath, args, {
    cwd,
    encoding: 'utf8',
    env: { ...process.env, ...extraEnv }
  });
}

test('watch --demo from an empty temp directory exits 0 and writes no sqlite file', () => {
  const cwd = mkdtempSync(join(tmpdir(), 'chainguard-demo-'));
  try {
    const result = run([cli, 'watch', '--demo'], cwd);
    assert.equal(result.status, 0, result.stderr || result.stdout);
    assert.match(result.stdout, /5 alert\(s\)/);
    assert.match(result.stdout, /OwnershipTransferred/);
    assert.match(result.stdout, /Upgraded/);
    assert.match(result.stdout, /RoleGranted/);
    assert.match(result.stdout, /AdminChanged/);
    assert.match(result.stdout, /UsdcTransferThreshold/);
    const leftovers = readdirSync(cwd);
    assert.deepEqual(leftovers, []);
  } finally {
    rmSync(cwd, { recursive: true, force: true });
  }
});

test('watch --demo --json reports five alerts and zero errors', () => {
  const cwd = mkdtempSync(join(tmpdir(), 'chainguard-json-'));
  try {
    const result = run([cli, 'watch', '--demo', '--json'], cwd);
    assert.equal(result.status, 0, result.stderr || result.stdout);
    const payload = JSON.parse(result.stdout);
    assert.equal(payload.ok, true);
    assert.equal(payload.version, '1.0.0');
    assert.equal(payload.alerts.length, 5);
    assert.equal(payload.errors.length, 0);
    assert.equal(payload.skippedReplays, 1);
    assert.equal(payload.skippedUnconfirmed, 1);
    assert.deepEqual(readdirSync(cwd), []);
  } finally {
    rmSync(cwd, { recursive: true, force: true });
  }
});

test('init writes the example config and watch without flags fails closed', () => {
  const cwd = mkdtempSync(join(tmpdir(), 'chainguard-init-'));
  try {
    const init = run([cli, 'init', '--out', 'chainguard.config.json'], cwd);
    assert.equal(init.status, 0, init.stderr || init.stdout);
    assert.equal(existsSync(join(cwd, 'chainguard.config.json')), true);
    const cfg = JSON.parse(readFileSync(join(cwd, 'chainguard.config.json'), 'utf8'));
    assert.equal(cfg.chainId, '8453');
    const bare = run([cli, 'watch'], cwd);
    assert.equal(bare.status, 2);
    assert.match(bare.stderr, /--config|--demo/);
  } finally {
    rmSync(cwd, { recursive: true, force: true });
  }
});

test('clean-room README quickstart: install, typecheck, build:prod, and CLI demo', () => {
  const parent = mkdtempSync(join(tmpdir(), 'chainguard-rookie-'));
  const dest = join(parent, 'chainguard');
  mkdirSync(dest);
  const skip = new Set(['node_modules', 'dist', 'dist-dryrun', '.wrangler', '.wrangler-state', '.git']);
  cpSync(root, dest, {
    recursive: true,
    filter: (src) => {
      const rel = src.slice(root.length).split(/[\\/]/).filter(Boolean);
      return !rel.some((part) => skip.has(part) || part.endsWith('.sqlite') || part.endsWith('.tgz'));
    }
  });
  const pnpmLaunch = resolvePnpmLaunch();
  const runPnpm = (args) =>
    spawnSync(pnpmLaunch.command, [...pnpmLaunch.prefix, ...args], {
      cwd: dest,
      encoding: 'utf8',
      shell: false,
      env: process.env
    });
  const describeSpawn = (result) =>
    result.stderr || result.stdout || result.error?.message || `spawn status=${result.status}`;
  const install = runPnpm(['install', '--frozen-lockfile', '--ignore-scripts']);
  assert.equal(install.status, 0, describeSpawn(install));
  assert.doesNotMatch(install.stderr ?? '', /DEP0190/);
  const typecheck = runPnpm(['run', 'typecheck']);
  assert.equal(typecheck.status, 0, describeSpawn(typecheck));
  assert.doesNotMatch(typecheck.stderr ?? '', /DEP0190/);
  const build = runPnpm(['run', 'build:prod']);
  assert.equal(build.status, 0, describeSpawn(build));
  assert.doesNotMatch(build.stderr ?? '', /DEP0190/);
  const demo = spawnSync(process.execPath, ['dist/cli.js', 'watch', '--demo'], {
    cwd: dest,
    encoding: 'utf8',
    env: process.env
  });
  assert.equal(demo.status, 0, demo.stderr || demo.stdout);
  assert.match(demo.stdout, /5 alert\(s\)/);
  const version = spawnSync(process.execPath, ['dist/cli.js', '--version'], { cwd: dest, encoding: 'utf8' });
  assert.equal(version.stdout.trim(), '1.0.0');
  rmSync(parent, { recursive: true, force: true });
});

