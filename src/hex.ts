export const STRICT_HEX_RE = /^0x[0-9a-fA-F]+$/;
export const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
export const TX_HASH_RE = /^0x[0-9a-fA-F]{64}$/;
export const BYTES32_RE = /^0x[0-9a-fA-F]{64}$/;

export class HexParseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'HexParseError';
  }
}

/** Parse a 0x-prefixed hex string into BigInt. Fail closed on missing or non-hex input. Never use parseInt or Number for chain math. */
export function parseStrictHexBigInt(value: unknown): bigint {
  if (typeof value !== 'string' || !STRICT_HEX_RE.test(value)) {
    throw new HexParseError('Malformed or non-hex quantity');
  }
  return BigInt(value);
}

export function tryParseStrictHexBigInt(value: unknown): bigint | null {
  if (typeof value !== 'string' || !STRICT_HEX_RE.test(value)) return null;
  return BigInt(value);
}

export function normalizeAddress(value: string): string {
  const trimmed = value.trim();
  if (!ADDRESS_RE.test(trimmed)) {
    throw new HexParseError('Malformed EVM address');
  }
  return trimmed.toLowerCase();
}

export function normalizeTxHash(value: string): string {
  const trimmed = value.trim();
  if (!TX_HASH_RE.test(trimmed)) {
    throw new HexParseError('Malformed transaction hash');
  }
  return trimmed.toLowerCase();
}

export function normalizeTopicAddress(topic: string): string {
  if (!STRICT_HEX_RE.test(topic) || topic.length !== 66) {
    throw new HexParseError('Malformed indexed address topic');
  }
  return `0x${topic.slice(-40).toLowerCase()}`;
}

export function toDecimalString(value: bigint): string {
  return value.toString(10);
}

export function confirmationsOf(headBlock: bigint, txBlock: bigint): bigint {
  return headBlock >= txBlock ? headBlock - txBlock + 1n : 0n;
}

export function parseDecimalBigInt(value: unknown, label: string): bigint {
  if (typeof value === 'bigint') return value;
  if (typeof value === 'number' && Number.isInteger(value) && value >= 0 && Number.isSafeInteger(value)) {
    return BigInt(value);
  }
  if (typeof value === 'string' && /^(0|[1-9]\d*)$/.test(value)) {
    return BigInt(value);
  }
  throw new HexParseError(`Malformed decimal ${label}`);
}
