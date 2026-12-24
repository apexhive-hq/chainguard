import { readFileSync } from 'node:fs';
import { DEFAULT_BASE_RPC_URLS } from './rpc.js';
import { ADDRESS_RE, HexParseError, normalizeAddress, parseDecimalBigInt } from './hex.js';

export const BASE_CHAIN_ID = 8453n;
export const BASE_USDC_CONTRACT = '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913';

export interface ChainguardConfig {
  chainId: bigint;
  rpcUrls: string[];
  addresses: string[];
  usdcContract: string;
  usdcThresholdAtomic: bigint;
  minConfirmations: bigint;
  webhookUrl: string | null;
  webhookSecret: string | null;
  statePath: string;
  pollIntervalMs: number;
}

export const EXAMPLE_CONFIG = {
  chainId: '8453',
  rpcUrls: [...DEFAULT_BASE_RPC_URLS],
  addresses: ['0x0000000000000000000000000000000000000001'],
  usdc: {
    contract: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
    thresholdAtomic: '10000000000'
  },
  minConfirmations: '2',
  webhookUrl: null,
  statePath: 'chainguard-state.sqlite',
  pollIntervalMs: 12000
};

interface RawConfig {
  chainId?: unknown;
  rpcUrls?: unknown;
  addresses?: unknown;
  usdc?: { contract?: unknown; thresholdAtomic?: unknown };
  usdcContract?: unknown;
  usdcThresholdAtomic?: unknown;
  minConfirmations?: unknown;
  webhookUrl?: unknown;
  webhookSecret?: unknown;
  statePath?: unknown;
  pollIntervalMs?: unknown;
}

export function parseConfigObject(raw: RawConfig, env: NodeJS.ProcessEnv = process.env): ChainguardConfig {
  const chainId = parseDecimalBigInt(raw.chainId ?? '8453', 'chainId');
  const rpcUrls = Array.isArray(raw.rpcUrls) && raw.rpcUrls.length > 0
    ? raw.rpcUrls.map((u, i) => {
        if (typeof u !== 'string' || !u.startsWith('https://')) {
          throw new HexParseError(`rpcUrls[${i}] must be an https URL`);
        }
        return u;
      })
    : [...DEFAULT_BASE_RPC_URLS];
  if (!Array.isArray(raw.addresses) || raw.addresses.length === 0) {
    throw new HexParseError('addresses must be a non-empty array');
  }
  const addresses = raw.addresses.map((a) => {
    if (typeof a !== 'string' || !ADDRESS_RE.test(a)) throw new HexParseError('Invalid watch address');
    return normalizeAddress(a);
  });
  const usdcContract = normalizeAddress(
    String(raw.usdc?.contract ?? raw.usdcContract ?? BASE_USDC_CONTRACT)
  );
  const usdcThresholdAtomic = parseDecimalBigInt(
    raw.usdc?.thresholdAtomic ?? raw.usdcThresholdAtomic ?? '10000000000',
    'usdcThresholdAtomic'
  );
  const minConfirmations = parseDecimalBigInt(raw.minConfirmations ?? '2', 'minConfirmations');
  if (minConfirmations < 1n) throw new HexParseError('minConfirmations must be >= 1');
  const webhookUrl = typeof raw.webhookUrl === 'string' && raw.webhookUrl.length > 0 ? raw.webhookUrl : null;
  const webhookSecret = typeof raw.webhookSecret === 'string' && raw.webhookSecret.length > 0
    ? raw.webhookSecret
    : env.CHAINGUARD_WEBHOOK_SECRET ?? null;
  const statePath = typeof raw.statePath === 'string' && raw.statePath.length > 0 ? raw.statePath : ':memory:';
  const pollIntervalMsRaw = raw.pollIntervalMs ?? 12000;
  const pollIntervalMs = typeof pollIntervalMsRaw === 'number' && Number.isInteger(pollIntervalMsRaw) && pollIntervalMsRaw >= 1000
    ? pollIntervalMsRaw
    : typeof pollIntervalMsRaw === 'string' && /^(0|[1-9]\d*)$/.test(pollIntervalMsRaw)
      ? Number.parseInt(pollIntervalMsRaw, 10)
      : 12000;
  if (!Number.isInteger(pollIntervalMs) || pollIntervalMs < 1000) {
    throw new HexParseError('pollIntervalMs must be an integer >= 1000');
  }
  return {
    chainId,
    rpcUrls,
    addresses,
    usdcContract,
    usdcThresholdAtomic,
    minConfirmations,
    webhookUrl,
    webhookSecret,
    statePath,
    pollIntervalMs
  };
}

export function loadConfigFile(path: string, env: NodeJS.ProcessEnv = process.env): ChainguardConfig {
  const text = readFileSync(path, 'utf8');
  const raw = JSON.parse(text) as RawConfig;
  return parseConfigObject(raw, env);
}

export function exampleConfigJson(): string {
  return `${JSON.stringify(EXAMPLE_CONFIG, null, 2)}\n`;
}
