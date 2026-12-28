import { getAddress, type Address, type Hex } from "viem";
import { BPS_DENOMINATOR, ShieldMode } from "./constants.js";

export interface PolicySnapshot {
  policyId: Hex;
  principal: Address;
  agent: Address;
  maxPerTxWei: bigint;
  maxWindowWei: bigint;
  windowSeconds: bigint;
  windowStart: bigint;
  windowSpentWei: bigint;
  maxRelayerFeeBps: number;
  allowedModeMask: number;
  escrowWei: bigint;
  revoked: boolean;
  agentGloballyRevoked: boolean;
  latestComplianceEpoch: bigint;
  latestComplianceRoot: Hex;
  latestHinkalRoot: Hex;
  allowedRelayers: Address[];
}

export interface PolicyEvalRequest {
  mode: ShieldMode;
  grossAmountWei: bigint;
  relayerFeeWei: bigint;
  relayer: Address;
  publicRecipient: Address;
  complianceEpoch: bigint;
  complianceRoot: Hex;
  hinkalPoolRoot: Hex;
  deadline: bigint;
  nowTimestamp: bigint;
}

export interface PolicyEvalResult {
  allowed: boolean;
  violations: string[];
  projectedWindowSpentWei: string;
  remainingEscrowWei: string;
  maxAllowedFeeWei: string;
}

export function evaluateAgentPolicy(
  policy: PolicySnapshot,
  req: PolicyEvalRequest
): PolicyEvalResult {
  const violations: string[] = [];
  const zeroAddr = "0x0000000000000000000000000000000000000000";

  if (policy.revoked) violations.push("PolicyRevoked");
  if (policy.agentGloballyRevoked) violations.push("AgentRevoked");
  if (req.nowTimestamp > req.deadline) violations.push("OrderExpired");
  if (req.complianceEpoch !== policy.latestComplianceEpoch) {
    violations.push("StaleComplianceEpoch");
  }
  if (req.complianceRoot.toLowerCase() !== policy.latestComplianceRoot.toLowerCase()) {
    violations.push("StaleComplianceRoot");
  }
  if (req.hinkalPoolRoot.toLowerCase() !== policy.latestHinkalRoot.toLowerCase()) {
    violations.push("StaleHinkalPoolRoot");
  }

  const normalizedRelayer = getAddress(req.relayer);
  const relayerSet = new Set(policy.allowedRelayers.map((a) => getAddress(a)));
  if (!relayerSet.has(normalizedRelayer)) {
    violations.push("RelayerNotAllowed");
  }

  if (
    !Number.isInteger(req.mode) ||
    req.mode < ShieldMode.PUBLIC_TO_PRIVATE ||
    req.mode > ShieldMode.PUBLIC_TO_PUBLIC_PRIVATE_ROUTE
  ) {
    violations.push("InvalidMode");
  } else {
    const bit = 1 << req.mode;
    if ((policy.allowedModeMask & bit) === 0) {
      violations.push("ModeNotAllowed");
    }
    const normalizedRecip = getAddress(req.publicRecipient);
    const isShielded =
      req.mode === ShieldMode.PUBLIC_TO_PRIVATE ||
      req.mode === ShieldMode.PRIVATE_TO_PRIVATE;
    if (isShielded && normalizedRecip !== zeroAddr) {
      violations.push("PublicRecipientMustBeZeroForShieldedMode");
    }
    if (!isShielded && normalizedRecip === zeroAddr) {
      violations.push("PublicRecipientRequiredForPublicMode");
    }
  }

  if (req.grossAmountWei <= 0n) violations.push("ZeroAmount");
  if (req.grossAmountWei > policy.maxPerTxWei) violations.push("ExceedsPerTxCap");
  if (req.grossAmountWei > policy.escrowWei) violations.push("InsufficientEscrow");
  if (req.relayerFeeWei >= req.grossAmountWei) violations.push("FeeMustBeLessThanGross");

  const maxAllowedFeeWei =
    (req.grossAmountWei * BigInt(policy.maxRelayerFeeBps)) / BigInt(BPS_DENOMINATOR);
  if (req.relayerFeeWei > maxAllowedFeeWei) {
    violations.push("RelayerFeeExceedsCap");
  }

  const windowElapsed = req.nowTimestamp >= policy.windowStart + policy.windowSeconds;
  const effectiveWindowSpent = windowElapsed ? 0n : policy.windowSpentWei;
  const projectedWindowSpent = effectiveWindowSpent + req.grossAmountWei;
  if (projectedWindowSpent > policy.maxWindowWei) {
    violations.push("ExceedsWindowCap");
  }

  const remainingEscrowWei =
    policy.escrowWei >= req.grossAmountWei ? policy.escrowWei - req.grossAmountWei : 0n;

  return {
    allowed: violations.length === 0,
    violations,
    projectedWindowSpentWei: projectedWindowSpent.toString(),
    remainingEscrowWei: remainingEscrowWei.toString(),
    maxAllowedFeeWei: maxAllowedFeeWei.toString(),
  };
}
