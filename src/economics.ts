import {
  BPS_DENOMINATOR,
  MAX_GAS_PRICE_GWEI,
  MAX_POOL_COHORT,
  MAX_PROTOCOL_RELAYER_FEE_BPS,
  MAX_SPLIT_NOTES,
  MIN_GAS_PRICE_GWEI,
  MIN_POOL_COHORT,
  MIN_SPLIT_NOTES,
  ShieldMode,
  SHIELD_MODE_NAMES,
} from "./constants.js";

export interface ShieldEconomicsInput {
  mode: ShieldMode;
  grossAmountWei: bigint;
  relayerFeeBps: number;
  gasPriceGwei: number;
  liveRelayerCount: number;
  poolCohortSize: number;
  splitNotesCount: number;
}

export interface ShieldEconomicsResult {
  mode: ShieldMode;
  modeName: string;
  grossAmountWei: string;
  relayerFeeBps: number;
  relayerFeeWei: string;
  netShieldedWei: string;
  modeGasUnits: string;
  gasPriceGwei: number;
  estimatedGasWei: string;
  relayerNetMarginWei: string;
  relayerSubsidized: boolean;
  effectiveOverheadBps: number;
  liveRelayerCount: number;
  poolCohortSize: number;
  splitNotesCount: number;
  effectiveAnonymitySet: string;
  shannonEntropyMilliBits: number;
  shannonEntropyBits: string;
  singleTxLinkabilityBps: number;
}

// Deterministic EVM execution gas model per HinkalShield flow (BNB Smart Chain)
export const MODE_GAS_UNITS: Record<ShieldMode, bigint> = {
  [ShieldMode.PUBLIC_TO_PRIVATE]: 185_000n,
  [ShieldMode.PRIVATE_TO_PRIVATE]: 245_000n,
  [ShieldMode.PRIVATE_TO_PUBLIC]: 215_000n,
  [ShieldMode.PUBLIC_TO_PUBLIC_PRIVATE_ROUTE]: 275_000n,
};

/**
 * Deterministic log2(n) scaled by 1000 (milli-bits) using exact bigint floor + IEEE-754 mantissa
 * strictly derived from n >= 1. Zero hardcoded magic percentages.
 */
export function computeLog2MilliBits(n: bigint): number {
  if (n <= 1n) return 0;
  const bitLen = n.toString(2).length;
  const shift = Math.max(0, bitLen - 53);
  const top = Number(n >> BigInt(shift));
  const exactLog2 = Math.log2(top) + shift;
  return Math.round(exactLog2 * 1000);
}

export function validateEconomicsInput(input: ShieldEconomicsInput): void {
  if (
    !Number.isInteger(input.mode) ||
    input.mode < ShieldMode.PUBLIC_TO_PRIVATE ||
    input.mode > ShieldMode.PUBLIC_TO_PUBLIC_PRIVATE_ROUTE
  ) {
    throw new Error(`Invalid ShieldMode: ${String(input.mode)} (expected 0..3)`);
  }
  if (input.grossAmountWei <= 0n) {
    throw new Error("grossAmountWei must be > 0");
  }
  if (
    !Number.isInteger(input.relayerFeeBps) ||
    input.relayerFeeBps < 0 ||
    input.relayerFeeBps > MAX_PROTOCOL_RELAYER_FEE_BPS
  ) {
    throw new Error(
      `relayerFeeBps must be an integer in [0, ${MAX_PROTOCOL_RELAYER_FEE_BPS}]`
    );
  }
  if (
    !Number.isInteger(input.gasPriceGwei) ||
    input.gasPriceGwei < MIN_GAS_PRICE_GWEI ||
    input.gasPriceGwei > MAX_GAS_PRICE_GWEI
  ) {
    throw new Error(
      `gasPriceGwei must be an integer in [${MIN_GAS_PRICE_GWEI}, ${MAX_GAS_PRICE_GWEI}]`
    );
  }
  if (!Number.isInteger(input.liveRelayerCount) || input.liveRelayerCount < 1) {
    throw new Error("liveRelayerCount must be an integer >= 1");
  }
  if (
    !Number.isInteger(input.poolCohortSize) ||
    input.poolCohortSize < MIN_POOL_COHORT ||
    input.poolCohortSize > MAX_POOL_COHORT
  ) {
    throw new Error(
      `poolCohortSize must be an integer in [${MIN_POOL_COHORT}, ${MAX_POOL_COHORT}]`
    );
  }
  if (
    !Number.isInteger(input.splitNotesCount) ||
    input.splitNotesCount < MIN_SPLIT_NOTES ||
    input.splitNotesCount > MAX_SPLIT_NOTES
  ) {
    throw new Error(
      `splitNotesCount must be an integer in [${MIN_SPLIT_NOTES}, ${MAX_SPLIT_NOTES}]`
    );
  }
}

export function computeShieldEconomics(input: ShieldEconomicsInput): ShieldEconomicsResult {
  validateEconomicsInput(input);

  const relayerFeeWei =
    (input.grossAmountWei * BigInt(input.relayerFeeBps)) / BigInt(BPS_DENOMINATOR);
  const netShieldedWei = input.grossAmountWei - relayerFeeWei;
  if (netShieldedWei <= 0n) {
    throw new Error("relayerFeeWei must be strictly less than grossAmountWei");
  }

  const modeGasUnits = MODE_GAS_UNITS[input.mode];
  const estimatedGasWei = modeGasUnits * BigInt(input.gasPriceGwei) * 1_000_000_000n;
  const relayerNetMarginWei = relayerFeeWei - estimatedGasWei;
  const relayerSubsidized = relayerNetMarginWei < 0n;

  const totalCostWei = relayerFeeWei > estimatedGasWei ? relayerFeeWei : estimatedGasWei;
  const effectiveOverheadBps = Number(
    (totalCostWei * BigInt(BPS_DENOMINATOR)) / input.grossAmountWei
  );

  // Effective anonymity set derived strictly from live relayers x pool cohort x note splits
  const effectiveAnonymitySet =
    BigInt(input.liveRelayerCount) *
    BigInt(input.poolCohortSize) *
    BigInt(input.splitNotesCount);
  const shannonEntropyMilliBits = computeLog2MilliBits(effectiveAnonymitySet);
  const shannonEntropyBits = (shannonEntropyMilliBits / 1000).toFixed(3);

  // Exact random-guess single-tx linkability upper bound: ceil(10000 / effectiveAnonymitySet) bps
  const singleTxLinkabilityBps = Number(
    (BigInt(BPS_DENOMINATOR) + effectiveAnonymitySet - 1n) / effectiveAnonymitySet
  );

  return {
    mode: input.mode,
    modeName: SHIELD_MODE_NAMES[input.mode],
    grossAmountWei: input.grossAmountWei.toString(),
    relayerFeeBps: input.relayerFeeBps,
    relayerFeeWei: relayerFeeWei.toString(),
    netShieldedWei: netShieldedWei.toString(),
    modeGasUnits: modeGasUnits.toString(),
    gasPriceGwei: input.gasPriceGwei,
    estimatedGasWei: estimatedGasWei.toString(),
    relayerNetMarginWei: relayerNetMarginWei.toString(),
    relayerSubsidized,
    effectiveOverheadBps,
    liveRelayerCount: input.liveRelayerCount,
    poolCohortSize: input.poolCohortSize,
    splitNotesCount: input.splitNotesCount,
    effectiveAnonymitySet: effectiveAnonymitySet.toString(),
    shannonEntropyMilliBits,
    shannonEntropyBits,
    singleTxLinkabilityBps,
  };
}
