import { decodeWatchedLog, replayId, WATCHED_TOPIC0_LIST, type Alert, type RawLog } from './events.js';
import { confirmationsOf, parseStrictHexBigInt } from './hex.js';
import { getBlockNumber, getLogs, type FetchFn, type RpcClientOptions } from './rpc.js';
import { type LookupFn } from './ssrf.js';
import { type ReplayStore } from './state.js';
import { deliverWebhook } from './webhook.js';
import { type ChainguardConfig } from './config.js';
import { redactUnknown } from './redact.js';

export interface WatchScanResult {
  fromBlock: string;
  toBlock: string;
  headBlock: string;
  alerts: Alert[];
  skippedReplays: number;
  webhook: { delivered: number; failed: number };
  errors: string[];
}

export async function scanRange(input: {
  config: ChainguardConfig;
  store: ReplayStore;
  fromBlock: bigint;
  toBlock: bigint;
  headBlock: bigint;
  fetch?: FetchFn;
  lookup?: LookupFn;
  skipUrlSafety?: boolean;
  deliver?: boolean;
}): Promise<WatchScanResult> {
  const { config, store, fromBlock, toBlock, headBlock } = input;
  const result: WatchScanResult = {
    fromBlock: fromBlock.toString(10),
    toBlock: toBlock.toString(10),
    headBlock: headBlock.toString(10),
    alerts: [],
    skippedReplays: 0,
    webhook: { delivered: 0, failed: 0 },
    errors: []
  };
  if (toBlock < fromBlock) return result;

  const rpcOptions: RpcClientOptions = {
    rpcUrls: config.rpcUrls,
    fetch: input.fetch,
    lookup: input.lookup,
    skipUrlSafety: input.skipUrlSafety
  };

  let logs: RawLog[] = [];
  try {
    const raw = await getLogs(rpcOptions, {
      fromBlock,
      toBlock,
      address: [...config.addresses, config.usdcContract],
      topics: [[...WATCHED_TOPIC0_LIST]]
    });
    logs = raw as RawLog[];
  } catch (err) {
    result.errors.push(redactUnknown(err));
    return result;
  }

  for (const log of logs) {
    try {
      const txBlock = parseStrictHexBigInt(log.blockNumber);
      const confs = confirmationsOf(headBlock, txBlock);
      if (confs < config.minConfirmations) continue;
      const alert = decodeWatchedLog({
        chainId: config.chainId,
        log,
        usdcContract: config.usdcContract,
        usdcThresholdAtomic: config.usdcThresholdAtomic
      });
      if (!alert) continue;
      const id = replayId(config.chainId, log);
      if (!store.claim(id)) {
        result.skippedReplays += 1;
        continue;
      }
      result.alerts.push(alert);
      if (input.deliver === false) continue;
      if (!config.webhookUrl || !config.webhookSecret) continue;
      const delivery = await deliverWebhook({
        url: config.webhookUrl,
        secret: config.webhookSecret,
        payload: { product: 'chainguard', version: '1.0.0', alert },
        fetch: input.fetch,
        lookup: input.lookup
      });
      if (delivery.ok) result.webhook.delivered += 1;
      else {
        result.webhook.failed += 1;
        result.errors.push(delivery.error);
      }
    } catch (err) {
      result.errors.push(redactUnknown(err));
    }
  }
  return result;
}

export async function scanOnce(input: {
  config: ChainguardConfig;
  store: ReplayStore;
  cursorBlock: bigint | null;
  fetch?: FetchFn;
  lookup?: LookupFn;
  skipUrlSafety?: boolean;
  deliver?: boolean;
}): Promise<{ result: WatchScanResult; nextCursor: bigint }> {
  const rpcOptions: RpcClientOptions = {
    rpcUrls: input.config.rpcUrls,
    fetch: input.fetch,
    lookup: input.lookup,
    skipUrlSafety: input.skipUrlSafety
  };
  const headBlock = await getBlockNumber(rpcOptions);
  const safeHead = headBlock >= input.config.minConfirmations - 1n
    ? headBlock - (input.config.minConfirmations - 1n)
    : 0n;
  const fromBlock = input.cursorBlock === null ? (safeHead > 0n ? safeHead : 0n) : input.cursorBlock + 1n;
  const toBlock = safeHead;
  const result = await scanRange({
    ...input,
    fromBlock,
    toBlock,
    headBlock
  });
  return { result, nextCursor: toBlock >= fromBlock ? toBlock : (input.cursorBlock ?? 0n) };
}
