import { ADDRESS_RE, parseStrictHexBigInt } from './lib.js';

export const TOPICS = {
  OwnershipTransferred: '0x8be0079c531659141344cd1fd0a4f28419497f9722a3daafe3b4186f6b6457e0',
  Upgraded: '0xbc7cd75a20ee27fd9adebab45166a528d07b9e11c5977441a5435c10cd81d57d',
  RoleGranted: '0x2f8788117e7eff1d82e926ec794901d17c78024a50270940304540a733656f0d',
  AdminChanged: '0x7e644d79422f17c01e4894b5f4f588d331b00032951e8482a65928363b74e170',
  Transfer: '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef'
} as const;

export const WATCHED_TOPIC0_LIST = [
  TOPICS.OwnershipTransferred,
  TOPICS.Upgraded,
  TOPICS.RoleGranted,
  TOPICS.AdminChanged,
  TOPICS.Transfer
] as const;

export type AlertType =
  | 'OwnershipTransferred'
  | 'Upgraded'
  | 'RoleGranted'
  | 'AdminChanged'
  | 'UsdcTransferThreshold';

export interface RawLog {
  address: string;
  topics: string[];
  data: string;
  transactionHash: string;
  logIndex: string;
  blockNumber: string;
}

export interface Alert {
  type: AlertType;
  chainId: string;
  address: string;
  txHash: string;
  logIndex: string;
  blockNumber: string;
  details: Record<string, string>;
}

export function normalizeAddress(value: string): string {
  const trimmed = value.trim();
  if (!ADDRESS_RE.test(trimmed)) {
    throw new Error('Malformed EVM address');
  }
  return trimmed.toLowerCase();
}

export function normalizeTopicAddress(topic: string): string {
  if (!/^0x[0-9a-fA-F]{64}$/.test(topic)) {
    throw new Error('Malformed indexed address topic');
  }
  return `0x${topic.slice(-40).toLowerCase()}`;
}

export function parseDecimalBigInt(value: unknown, label: string): bigint {
  if (typeof value === 'bigint') return value;
  if (typeof value === 'string' && /^(0|[1-9]\d*)$/.test(value)) return BigInt(value);
  throw new Error(`Malformed decimal ${label}`);
}

export function replayId(chainId: bigint, log: Pick<RawLog, 'transactionHash' | 'logIndex'>): string {
  const logIndex = parseStrictHexBigInt(log.logIndex);
  return `${chainId.toString(10)}:${log.transactionHash.toLowerCase()}:${logIndex.toString(10)}`;
}

export function decodeWatchedLog(input: {
  chainId: bigint;
  log: RawLog;
  usdcContract: string;
  usdcThresholdAtomic: bigint;
}): Alert | null {
  const { chainId, log, usdcContract, usdcThresholdAtomic } = input;
  const address = normalizeAddress(log.address);
  const t0 = log.topics[0];
  if (!t0) throw new Error('Log missing topic0');
  const topic0 = t0.toLowerCase();
  const txHash = log.transactionHash.toLowerCase();
  const logIndex = parseStrictHexBigInt(log.logIndex).toString(10);
  const blockNumber = parseStrictHexBigInt(log.blockNumber).toString(10);
  const base = { chainId: chainId.toString(10), address, txHash, logIndex, blockNumber };

  if (topic0 === TOPICS.OwnershipTransferred) {
    if (log.topics.length < 3) throw new Error('OwnershipTransferred log missing topics');
    return {
      type: 'OwnershipTransferred',
      ...base,
      details: {
        previousOwner: normalizeTopicAddress(log.topics[1]!),
        newOwner: normalizeTopicAddress(log.topics[2]!)
      }
    };
  }
  if (topic0 === TOPICS.Upgraded) {
    if (log.topics.length < 2) throw new Error('Upgraded log missing topics');
    return {
      type: 'Upgraded',
      ...base,
      details: { implementation: normalizeTopicAddress(log.topics[1]!) }
    };
  }
  if (topic0 === TOPICS.RoleGranted) {
    if (log.topics.length < 4) throw new Error('RoleGranted log missing topics');
    return {
      type: 'RoleGranted',
      ...base,
      details: {
        role: log.topics[1]!.toLowerCase(),
        account: normalizeTopicAddress(log.topics[2]!),
        sender: normalizeTopicAddress(log.topics[3]!)
      }
    };
  }
  if (topic0 === TOPICS.AdminChanged) {
    if (log.topics.length >= 3) {
      return {
        type: 'AdminChanged',
        ...base,
        details: {
          previousAdmin: normalizeTopicAddress(log.topics[1]!),
          newAdmin: normalizeTopicAddress(log.topics[2]!)
        }
      };
    }
    const data = log.data;
    if (!/^0x[0-9a-fA-F]{128}$/.test(data)) {
      throw new Error('AdminChanged log missing address data');
    }
    return {
      type: 'AdminChanged',
      ...base,
      details: {
        previousAdmin: normalizeAddress(`0x${data.slice(26, 66)}`),
        newAdmin: normalizeAddress(`0x${data.slice(90, 130)}`)
      }
    };
  }
  if (topic0 === TOPICS.Transfer) {
    if (address !== usdcContract) return null;
    if (log.topics.length < 3) throw new Error('Transfer log missing topics');
    const value = parseStrictHexBigInt(log.data);
    if (value < usdcThresholdAtomic) return null;
    return {
      type: 'UsdcTransferThreshold',
      ...base,
      details: {
        from: normalizeTopicAddress(log.topics[1]!),
        to: normalizeTopicAddress(log.topics[2]!),
        valueAtomic: value.toString(10),
        thresholdAtomic: usdcThresholdAtomic.toString(10)
      }
    };
  }
  return null;
}
