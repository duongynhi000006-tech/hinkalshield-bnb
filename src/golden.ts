import { getAddress, type Address, type Hex } from "viem";
import {
  BSC_TESTNET_CHAIN_ID,
  HINKAL_BSC_MAINNET_RELAYERS,
  ShieldMode,
} from "./constants.js";
import {
  computeCommitmentHash,
  computeDisclosureTag,
  computeEnvelopeHash,
  computeNullifierHash,
  computePolicyId,
  hashUtf8Label,
} from "./crypto.js";

// Deterministic 3-way Cross-Language Golden Vector (Solidity vm.etch == TypeScript viem == Browser pure-JS Keccak-256)
export const GOLDEN_INPUTS = {
  chainId: BigInt(BSC_TESTNET_CHAIN_ID), // 97
  guardAddress: getAddress("0x0000000000000000000000000000000000009009") as Address,
  principal: getAddress("0x1111111111111111111111111111111111111111") as Address,
  agent: getAddress("0x2222222222222222222222222222222222222222") as Address,
  policySalt:
    "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" as Hex,
  complianceEpoch: 1n,
  hinkalPoolRoot:
    "0x05d2f2a4df9c5b0632327d4bbd68391a0061ea037e429a605fea8f1cb685d562" as Hex,
  mode: ShieldMode.PRIVATE_TO_PUBLIC,
  grossAmountWei: 250_000_000_000_000_000n, // 0.25 BNB
  relayerFeeBps: 40, // 0.40%
  relayerFeeWei: 1_000_000_000_000_000n, // 0.001 BNB
  netAmountWei: 249_000_000_000_000_000n, // 0.249 BNB
  relayer: HINKAL_BSC_MAINNET_RELAYERS[0],
  publicRecipient: getAddress("0x3333333333333333333333333333333333333333") as Address,
  deadline: 1_800_000_000n,
  recipientLabel: "vendor:bnb-cloud-inference-node-01",
  invoiceId: "INV-2026-HINKAL-0009",
  viewingKeyCommitment:
    "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" as Hex,
  blindingSaltHex:
    "0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc" as Hex,
  nullifierSaltHex:
    "0xdddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd" as Hex,
} as const;

export interface GoldenVectorBundle {
  inputs: {
    chainId: string;
    guardAddress: Address;
    principal: Address;
    agent: Address;
    policySalt: Hex;
    complianceEpoch: string;
    hinkalPoolRoot: Hex;
    mode: ShieldMode;
    grossAmountWei: string;
    relayerFeeBps: number;
    relayerFeeWei: string;
    netAmountWei: string;
    relayer: Address;
    publicRecipient: Address;
    deadline: string;
    recipientLabel: string;
    invoiceId: string;
    viewingKeyCommitment: Hex;
    blindingSaltHex: Hex;
    nullifierSaltHex: Hex;
  };
  outputs: {
    policyId: Hex;
    recipientStealthHash: Hex;
    invoiceMemoHash: Hex;
    commitmentHash: Hex;
    disclosureTag: Hex;
    nullifierHash: Hex;
    envelopeHash: Hex;
  };
}

export function computeGoldenVector(): GoldenVectorBundle {
  const policyId = computePolicyId({
    chainId: GOLDEN_INPUTS.chainId,
    guardAddress: GOLDEN_INPUTS.guardAddress,
    principal: GOLDEN_INPUTS.principal,
    agent: GOLDEN_INPUTS.agent,
    policySalt: GOLDEN_INPUTS.policySalt,
  });
  const recipientStealthHash = hashUtf8Label(GOLDEN_INPUTS.recipientLabel);
  const invoiceMemoHash = hashUtf8Label(GOLDEN_INPUTS.invoiceId);
  const commitmentHash = computeCommitmentHash({
    mode: GOLDEN_INPUTS.mode,
    netAmountWei: GOLDEN_INPUTS.netAmountWei,
    recipientStealthHash,
    blindingSalt: GOLDEN_INPUTS.blindingSaltHex,
  });
  const disclosureTag = computeDisclosureTag({
    policyId,
    mode: GOLDEN_INPUTS.mode,
    netAmountWei: GOLDEN_INPUTS.netAmountWei,
    recipientStealthHash,
    invoiceMemoHash,
    viewingKeyCommitment: GOLDEN_INPUTS.viewingKeyCommitment,
    blindingSalt: GOLDEN_INPUTS.blindingSaltHex,
  });
  const nullifierHash = computeNullifierHash({
    chainId: GOLDEN_INPUTS.chainId,
    guardAddress: GOLDEN_INPUTS.guardAddress,
    policyId,
    complianceEpoch: GOLDEN_INPUTS.complianceEpoch,
    commitmentHash,
    nullifierSalt: GOLDEN_INPUTS.nullifierSaltHex,
  });
  const envelopeHash = computeEnvelopeHash({
    chainId: GOLDEN_INPUTS.chainId,
    guardAddress: GOLDEN_INPUTS.guardAddress,
    policyId,
    complianceEpoch: GOLDEN_INPUTS.complianceEpoch,
    hinkalPoolRoot: GOLDEN_INPUTS.hinkalPoolRoot,
    mode: GOLDEN_INPUTS.mode,
    grossAmountWei: GOLDEN_INPUTS.grossAmountWei,
    relayerFeeWei: GOLDEN_INPUTS.relayerFeeWei,
    relayer: GOLDEN_INPUTS.relayer,
    publicRecipient: GOLDEN_INPUTS.publicRecipient,
    deadline: GOLDEN_INPUTS.deadline,
    commitmentHash,
    disclosureTag,
    nullifierHash,
  });

  return {
    inputs: {
      chainId: GOLDEN_INPUTS.chainId.toString(),
      guardAddress: GOLDEN_INPUTS.guardAddress,
      principal: GOLDEN_INPUTS.principal,
      agent: GOLDEN_INPUTS.agent,
      policySalt: GOLDEN_INPUTS.policySalt,
      complianceEpoch: GOLDEN_INPUTS.complianceEpoch.toString(),
      hinkalPoolRoot: GOLDEN_INPUTS.hinkalPoolRoot,
      mode: GOLDEN_INPUTS.mode,
      grossAmountWei: GOLDEN_INPUTS.grossAmountWei.toString(),
      relayerFeeBps: GOLDEN_INPUTS.relayerFeeBps,
      relayerFeeWei: GOLDEN_INPUTS.relayerFeeWei.toString(),
      netAmountWei: GOLDEN_INPUTS.netAmountWei.toString(),
      relayer: GOLDEN_INPUTS.relayer,
      publicRecipient: GOLDEN_INPUTS.publicRecipient,
      deadline: GOLDEN_INPUTS.deadline.toString(),
      recipientLabel: GOLDEN_INPUTS.recipientLabel,
      invoiceId: GOLDEN_INPUTS.invoiceId,
      viewingKeyCommitment: GOLDEN_INPUTS.viewingKeyCommitment,
      blindingSaltHex: GOLDEN_INPUTS.blindingSaltHex,
      nullifierSaltHex: GOLDEN_INPUTS.nullifierSaltHex,
    },
    outputs: {
      policyId,
      recipientStealthHash,
      invoiceMemoHash,
      commitmentHash,
      disclosureTag,
      nullifierHash,
      envelopeHash,
    },
  };
}
