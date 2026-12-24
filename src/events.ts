import { HexParseError, normalizeAddress, normalizeTopicAddress, parseStrictHexBigInt, toDecimalString } from './hex.js';

/** keccak256 signatures of the watched OpenZeppelin / EIP-1967 events (canonical topic0). */
export const TOPICS = {
  OwnershipTransferred: '0x8be0079c531659141344cd1fd0a4f28419497f9722a3daafe3b4186f6b6457e0',
  Upgraded: '0xbc7cd75a20ee27fd9adebab45166a528d07b9e11c5977441a5435c10cd81d57d',
  RoleGranted: '0x2f8788117e7eff1d82e926ec794901d17c78024a50270940304540a733656f0d',
  AdminChanged: '0x7e644d79422f17c01e4894b5f4f588d331b00032951e8482a65928363b74e170',
  Transfer: '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef'
} as const;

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

function topic0(log: RawLog): string {
  const t0 = log.topics[0];
  if (!t0) throw new HexParseError('Log missing topic0');
  return t0.toLowerCase();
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
  const t0 = topic0(log);
  const txHash = log.transactionHash.toLowerCase();
  const logIndex = toDecimalString(parseStrictHexBigInt(log.logIndex));
  const blockNumber = toDecimalString(parseStrictHexBigInt(log.blockNumber));
  const base = { chainId: chainId.toString(10), address, txHash, logIndex, blockNumber };

  if (t0 === TOPICS.OwnershipTransferred) {
    if (log.topics.length < 3) throw new HexParseError('OwnershipTransferred log missing topics');
    return {
      type: 'OwnershipTransferred',
      ...base,
      details: {
        previousOwner: normalizeTopicAddress(log.topics[1]!),
        newOwner: normalizeTopicAddress(log.topics[2]!)
      }
    };
  }

  if (t0 === TOPICS.Upgraded) {
    if (log.topics.length < 2) throw new HexParseError('Upgraded log missing topics');
    return {
      type: 'Upgraded',
      ...base,
      details: { implementation: normalizeTopicAddress(log.topics[1]!) }
    };
  }

  if (t0 === TOPICS.RoleGranted) {
    if (log.topics.length < 4) throw new HexParseError('RoleGranted log missing topics');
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

  if (t0 === TOPICS.AdminChanged) {
    // AdminChanged(address previousAdmin, address newAdmin) — topics may be unindexed; decode data as two padded addresses.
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
      throw new HexParseError('AdminChanged log missing address data');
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

  if (t0 === TOPICS.Transfer) {
    if (address !== usdcContract) return null;
    if (log.topics.length < 3) throw new HexParseError('Transfer log missing topics');
    const value = parseStrictHexBigInt(log.data);
    if (value < usdcThresholdAtomic) return null;
    return {
      type: 'UsdcTransferThreshold',
      ...base,
      details: {
        from: normalizeTopicAddress(log.topics[1]!),
        to: normalizeTopicAddress(log.topics[2]!),
        valueAtomic: toDecimalString(value),
        thresholdAtomic: toDecimalString(usdcThresholdAtomic)
      }
    };
  }

  return null;
}

export const WATCHED_TOPIC0_LIST = [
  TOPICS.OwnershipTransferred,
  TOPICS.Upgraded,
  TOPICS.RoleGranted,
  TOPICS.AdminChanged,
  TOPICS.Transfer
] as const;
