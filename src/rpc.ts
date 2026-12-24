import { parseStrictHexBigInt } from './hex.js';
import { redactSecrets } from './redact.js';
import { assertSafeHttpsTarget, type LookupFn } from './ssrf.js';

export const DEFAULT_BASE_RPC_URLS = [
  'https://mainnet.base.org',
  'https://base.drpc.org',
  'https://base-rpc.publicnode.com',
  'https://1rpc.io/base'
];

export class RpcUnavailableError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'RpcUnavailableError';
  }
}

export type FetchFn = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

export interface RpcClientOptions {
  rpcUrls: string[];
  fetch?: FetchFn;
  lookup?: LookupFn;
  timeoutMs?: number;
  skipUrlSafety?: boolean;
}

export interface JsonRpcLog {
  address: string;
  topics: string[];
  data: string;
  transactionHash: string;
  logIndex: string;
  blockNumber: string;
}

async function rpcCallSingle<T>(
  rpcUrl: string,
  method: string,
  params: unknown[],
  fetchFn: FetchFn,
  timeoutMs: number
): Promise<T> {
  let res: Response;
  try {
    res = await fetchFn(rpcUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
      signal: AbortSignal.timeout(timeoutMs),
      redirect: 'manual'
    });
  } catch (err) {
    throw new RpcUnavailableError(redactSecrets(err instanceof Error ? err.message : 'RPC fetch failed'));
  }
  if (res.status >= 300 && res.status < 400) {
    throw new RpcUnavailableError(`RPC HTTP redirect ${res.status} was not followed`);
  }
  if (!res.ok) {
    throw new RpcUnavailableError(`RPC HTTP ${res.status}`);
  }
  let json: { result?: T; error?: { message?: string } };
  try {
    json = (await res.json()) as { result?: T; error?: { message?: string } };
  } catch (err) {
    throw new RpcUnavailableError(redactSecrets(err instanceof Error ? err.message : 'Malformed RPC JSON'));
  }
  if (json.error) {
    throw new RpcUnavailableError(`RPC error: ${redactSecrets(json.error.message ?? 'unknown')}`);
  }
  if (!('result' in json)) {
    throw new RpcUnavailableError('RPC response missing result field');
  }
  return json.result as T;
}

export async function rpcCallWithFailover<T>(
  options: RpcClientOptions,
  method: string,
  params: unknown[]
): Promise<T> {
  if (!options.rpcUrls.length) {
    throw new RpcUnavailableError('No RPC URLs configured');
  }
  const errors: string[] = [];
  const fetchFn = options.fetch ?? fetch;
  const timeoutMs = options.timeoutMs ?? 3500;
  for (const url of options.rpcUrls) {
    let host = 'rpc';
    try {
      if (!options.skipUrlSafety) {
        const safe = await assertSafeHttpsTarget(url, options.lookup);
        host = safe.host;
      } else {
        host = new URL(url).host;
      }
      return await rpcCallSingle<T>(url, method, params, fetchFn, timeoutMs);
    } catch (err) {
      try {
        host = new URL(url).host;
      } catch {
        host = 'rpc';
      }
      errors.push(`${host}: ${redactSecrets(err instanceof Error ? err.message : 'unknown')}`);
    }
  }
  throw new RpcUnavailableError(`All RPC endpoints failed: ${errors.join(' | ')}`);
}

export async function getBlockNumber(options: RpcClientOptions): Promise<bigint> {
  const hex = await rpcCallWithFailover<string>(options, 'eth_blockNumber', []);
  return parseStrictHexBigInt(hex);
}

export async function getLogs(options: RpcClientOptions, filter: {
  fromBlock: bigint;
  toBlock: bigint;
  address: string[] | string;
  topics: Array<string | string[] | null>;
}): Promise<JsonRpcLog[]> {
  const logs = await rpcCallWithFailover<JsonRpcLog[]>(options, 'eth_getLogs', [
    {
      fromBlock: `0x${filter.fromBlock.toString(16)}`,
      toBlock: `0x${filter.toBlock.toString(16)}`,
      address: filter.address,
      topics: filter.topics
    }
  ]);
  if (!Array.isArray(logs)) {
    throw new RpcUnavailableError('eth_getLogs returned a non-array result');
  }
  return logs;
}
