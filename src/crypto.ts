import { randomBytes } from "node:crypto";
import { encodeAbiParameters, getAddress, keccak256, toHex, type Address, type Hex } from "viem";
import {
  COMMITMENT_DOMAIN,
  DISCLOSURE_DOMAIN,
  ENVELOPE_DOMAIN,
  NULLIFIER_DOMAIN,
  PRIVACY_BOUNDARY_BY_MODE,
  ShieldMode,
  VIEWING_KEY_DOMAIN,
  type PrivacyBoundary,
} from "./constants.js";
import { computeShieldEconomics, type ShieldEconomicsResult } from "./economics.js";

const HEX32_RE = /^0x[0-9a-fA-F]{64}$/;

export function assertHex32(value: string, label: string): Hex {
  if (!HEX32_RE.test(value)) {
    throw new Error(`${label} must be a 32-byte 0x-prefixed hex string (64 hex chars)`);
  }
  return value.toLowerCase() as Hex;
}

export function generateRandomBytes32(): Hex {
  return `0x${randomBytes(32).toString("hex")}` as Hex;
}

export function hashUtf8Label(label: string): Hex {
  if (!label || label.trim().length === 0) {
    throw new Error("Label to hash must be non-empty");
  }
  return keccak256(toHex(label));
}

export function deriveViewingKeyCommitment(viewingSecretHex: Hex): Hex {
  const secret = assertHex32(viewingSecretHex, "viewingSecretHex");
  return keccak256(
    encodeAbiParameters(
      [{ type: "bytes32" }, { type: "bytes32" }],
      [VIEWING_KEY_DOMAIN, secret]
    )
  );
}

export function computePolicyId(params: {
  chainId: bigint;
  guardAddress: Address;
  principal: Address;
  agent: Address;
  policySalt: Hex;
}): Hex {
  return keccak256(
    encodeAbiParameters(
      [
        { type: "uint256" },
        { type: "address" },
        { type: "address" },
        { type: "address" },
        { type: "bytes32" },
      ],
      [
        params.chainId,
        getAddress(params.guardAddress),
        getAddress(params.principal),
        getAddress(params.agent),
        assertHex32(params.policySalt, "policySalt"),
      ]
    )
  );
}

export function computeCommitmentHash(params: {
  mode: ShieldMode;
  netAmountWei: bigint;
  recipientStealthHash: Hex;
  blindingSalt: Hex;
}): Hex {
  return keccak256(
    encodeAbiParameters(
      [
        { type: "bytes32" },
        { type: "uint8" },
        { type: "uint256" },
        { type: "bytes32" },
        { type: "bytes32" },
      ],
      [
        COMMITMENT_DOMAIN,
        params.mode,
        params.netAmountWei,
        assertHex32(params.recipientStealthHash, "recipientStealthHash"),
        assertHex32(params.blindingSalt, "blindingSalt"),
      ]
    )
  );
}

export function computeDisclosureTag(params: {
  policyId: Hex;
  mode: ShieldMode;
  netAmountWei: bigint;
  recipientStealthHash: Hex;
  invoiceMemoHash: Hex;
  viewingKeyCommitment: Hex;
  blindingSalt: Hex;
}): Hex {
  return keccak256(
    encodeAbiParameters(
      [
        { type: "bytes32" },
        { type: "bytes32" },
        { type: "uint8" },
        { type: "uint256" },
        { type: "bytes32" },
        { type: "bytes32" },
        { type: "bytes32" },
        { type: "bytes32" },
      ],
      [
        DISCLOSURE_DOMAIN,
        assertHex32(params.policyId, "policyId"),
        params.mode,
        params.netAmountWei,
        assertHex32(params.recipientStealthHash, "recipientStealthHash"),
        assertHex32(params.invoiceMemoHash, "invoiceMemoHash"),
        assertHex32(params.viewingKeyCommitment, "viewingKeyCommitment"),
        assertHex32(params.blindingSalt, "blindingSalt"),
      ]
    )
  );
}

export function computeNullifierHash(params: {
  chainId: bigint;
  guardAddress: Address;
  policyId: Hex;
  complianceEpoch: bigint;
  commitmentHash: Hex;
  nullifierSalt: Hex;
}): Hex {
  return keccak256(
    encodeAbiParameters(
      [
        { type: "bytes32" },
        { type: "uint256" },
        { type: "address" },
        { type: "bytes32" },
        { type: "uint64" },
        { type: "bytes32" },
        { type: "bytes32" },
      ],
      [
        NULLIFIER_DOMAIN,
        params.chainId,
        getAddress(params.guardAddress),
        assertHex32(params.policyId, "policyId"),
        params.complianceEpoch,
        assertHex32(params.commitmentHash, "commitmentHash"),
        assertHex32(params.nullifierSalt, "nullifierSalt"),
      ]
    )
  );
}

export function computeEnvelopeHash(params: {
  chainId: bigint;
  guardAddress: Address;
  policyId: Hex;
  complianceEpoch: bigint;
  hinkalPoolRoot: Hex;
  mode: ShieldMode;
  grossAmountWei: bigint;
  relayerFeeWei: bigint;
  relayer: Address;
  publicRecipient: Address;
  deadline: bigint;
  commitmentHash: Hex;
  disclosureTag: Hex;
  nullifierHash: Hex;
}): Hex {
  return keccak256(
    encodeAbiParameters(
      [
        { type: "bytes32" },
        { type: "uint256" },
        { type: "address" },
        { type: "bytes32" },
        { type: "uint64" },
        { type: "bytes32" },
        { type: "uint8" },
        { type: "uint256" },
        { type: "uint256" },
        { type: "address" },
        { type: "address" },
        { type: "uint64" },
        { type: "bytes32" },
        { type: "bytes32" },
        { type: "bytes32" },
      ],
      [
        ENVELOPE_DOMAIN,
        params.chainId,
        getAddress(params.guardAddress),
        assertHex32(params.policyId, "policyId"),
        params.complianceEpoch,
        assertHex32(params.hinkalPoolRoot, "hinkalPoolRoot"),
        params.mode,
        params.grossAmountWei,
        params.relayerFeeWei,
        getAddress(params.relayer),
        getAddress(params.publicRecipient),
        params.deadline,
        assertHex32(params.commitmentHash, "commitmentHash"),
        assertHex32(params.disclosureTag, "disclosureTag"),
        assertHex32(params.nullifierHash, "nullifierHash"),
      ]
    )
  );
}

export interface BuildEnvelopeParams {
  chainId: bigint;
  guardAddress: Address;
  policyId: Hex;
  complianceEpoch: bigint;
  hinkalPoolRoot: Hex;
  mode: ShieldMode;
  grossAmountWei: bigint;
  relayerFeeBps: number;
  gasPriceGwei: number;
  relayer: Address;
  publicRecipient: Address;
  deadline: bigint;
  recipientLabel: string;
  invoiceId: string;
  viewingKeyCommitment?: Hex;
  blindingSaltHex?: Hex;
  nullifierSaltHex?: Hex;
  liveRelayerCount?: number;
  poolCohortSize?: number;
  splitNotesCount?: number;
}

export interface ShieldedEnvelopeOutput {
  publicEnvelope: {
    chainId: string;
    guardAddress: Address;
    policyId: Hex;
    complianceEpoch: string;
    hinkalPoolRoot: Hex;
    mode: ShieldMode;
    grossAmountWei: string;
    relayerFeeWei: string;
    netAmountWei: string;
    relayer: Address;
    publicRecipient: Address;
    deadline: string;
    nullifierSalt: Hex;
    commitmentHash: Hex;
    disclosureTag: Hex;
    nullifierHash: Hex;
    envelopeHash: Hex;
    viewingKeyCommitment: Hex;
    saltSource: "csprng-256bit-dual" | "explicit-override";
  };
  auditorDisclosureHints: {
    blindingSaltHex: Hex;
    recipientStealthHash: Hex;
    invoiceMemoHash: Hex;
    note: string;
  };
  economics: ShieldEconomicsResult;
  privacyBoundary: PrivacyBoundary;
}

export function buildShieldedEnvelope(params: BuildEnvelopeParams): ShieldedEnvelopeOutput {
  const isShieldedMode =
    params.mode === ShieldMode.PUBLIC_TO_PRIVATE ||
    params.mode === ShieldMode.PRIVATE_TO_PRIVATE;
  const zeroAddr = "0x0000000000000000000000000000000000000000";
  const normalizedRecipient = getAddress(params.publicRecipient);
  if (isShieldedMode && normalizedRecipient !== zeroAddr) {
    throw new Error(
      "publicRecipient must be 0x0000000000000000000000000000000000000000 for shielded modes (0/1)"
    );
  }
  if (!isShieldedMode && normalizedRecipient === zeroAddr) {
    throw new Error("publicRecipient must be a non-zero address for public checkout modes (2/3)");
  }

  const economics = computeShieldEconomics({
    mode: params.mode,
    grossAmountWei: params.grossAmountWei,
    relayerFeeBps: params.relayerFeeBps,
    gasPriceGwei: params.gasPriceGwei,
    liveRelayerCount: params.liveRelayerCount ?? 2,
    poolCohortSize: params.poolCohortSize ?? 64,
    splitNotesCount: params.splitNotesCount ?? 2,
  });

  const netAmountWei = BigInt(economics.netShieldedWei);
  const relayerFeeWei = BigInt(economics.relayerFeeWei);

  // Dual independent 256-bit CSPRNG salts:
  // 1) blindingSaltHex stays strictly off-chain (blinds commitmentHash & disclosureTag)
  // 2) nullifierSaltHex is passed in public on-chain calldata (replays guard ONLY)
  const saltSource: "csprng-256bit-dual" | "explicit-override" =
    params.blindingSaltHex || params.nullifierSaltHex
      ? "explicit-override"
      : "csprng-256bit-dual";
  const blindingSaltHex = params.blindingSaltHex
    ? assertHex32(params.blindingSaltHex, "blindingSaltHex")
    : generateRandomBytes32();
  let nullifierSaltHex = params.nullifierSaltHex
    ? assertHex32(params.nullifierSaltHex, "nullifierSaltHex")
    : generateRandomBytes32();

  if (!params.nullifierSaltHex) {
    while (nullifierSaltHex === blindingSaltHex) {
      nullifierSaltHex = generateRandomBytes32();
    }
  }
  const zero32 = `0x${"0".repeat(64)}`;
  if (blindingSaltHex === zero32 || nullifierSaltHex === zero32) {
    throw new Error("blindingSaltHex and nullifierSaltHex must be non-zero 32-byte values");
  }
  if (blindingSaltHex === nullifierSaltHex) {
    throw new Error(
      "blindingSaltHex and nullifierSaltHex must be distinct 256-bit salts to prevent on-chain blinding leak"
    );
  }

  // Derive viewing key commitment cleanly without ever printing a raw viewing secret
  const viewingKeyCommitment = params.viewingKeyCommitment
    ? assertHex32(params.viewingKeyCommitment, "viewingKeyCommitment")
    : deriveViewingKeyCommitment(generateRandomBytes32());

  const recipientStealthHash = hashUtf8Label(params.recipientLabel);
  const invoiceMemoHash = hashUtf8Label(params.invoiceId);

  const commitmentHash = computeCommitmentHash({
    mode: params.mode,
    netAmountWei,
    recipientStealthHash,
    blindingSalt: blindingSaltHex,
  });

  const disclosureTag = computeDisclosureTag({
    policyId: params.policyId,
    mode: params.mode,
    netAmountWei,
    recipientStealthHash,
    invoiceMemoHash,
    viewingKeyCommitment,
    blindingSalt: blindingSaltHex,
  });

  const nullifierHash = computeNullifierHash({
    chainId: params.chainId,
    guardAddress: params.guardAddress,
    policyId: params.policyId,
    complianceEpoch: params.complianceEpoch,
    commitmentHash,
    nullifierSalt: nullifierSaltHex,
  });

  const envelopeHash = computeEnvelopeHash({
    chainId: params.chainId,
    guardAddress: params.guardAddress,
    policyId: params.policyId,
    complianceEpoch: params.complianceEpoch,
    hinkalPoolRoot: params.hinkalPoolRoot,
    mode: params.mode,
    grossAmountWei: params.grossAmountWei,
    relayerFeeWei,
    relayer: params.relayer,
    publicRecipient: normalizedRecipient,
    deadline: params.deadline,
    commitmentHash,
    disclosureTag,
    nullifierHash,
  });

  return {
    publicEnvelope: {
      chainId: params.chainId.toString(),
      guardAddress: getAddress(params.guardAddress),
      policyId: assertHex32(params.policyId, "policyId"),
      complianceEpoch: params.complianceEpoch.toString(),
      hinkalPoolRoot: assertHex32(params.hinkalPoolRoot, "hinkalPoolRoot"),
      mode: params.mode,
      grossAmountWei: params.grossAmountWei.toString(),
      relayerFeeWei: relayerFeeWei.toString(),
      netAmountWei: netAmountWei.toString(),
      relayer: getAddress(params.relayer),
      publicRecipient: normalizedRecipient,
      deadline: params.deadline.toString(),
      nullifierSalt: nullifierSaltHex,
      commitmentHash,
      disclosureTag,
      nullifierHash,
      envelopeHash,
      viewingKeyCommitment,
      saltSource,
    },
    auditorDisclosureHints: {
      blindingSaltHex,
      recipientStealthHash,
      invoiceMemoHash,
      note: "Raw viewing secret is omitted from stdout; blindingSaltHex stays strictly off-chain (never sent in req.nullifierSalt calldata) and is shared privately with authorized auditors.",
    },
    economics,
    privacyBoundary: PRIVACY_BOUNDARY_BY_MODE[params.mode],
  };
}

export interface SelectiveDisclosureVerification {
  valid: boolean;
  commitmentMatches: boolean;
  disclosureTagMatches: boolean;
  computedCommitmentHash: Hex;
  computedDisclosureTag: Hex;
}

export function verifySelectiveDisclosure(params: {
  policyId: Hex;
  mode: ShieldMode;
  netAmountWei: bigint;
  recipientLabel: string;
  invoiceId: string;
  viewingKeyCommitment: Hex;
  blindingSaltHex: Hex;
  expectedCommitmentHash: Hex;
  expectedDisclosureTag: Hex;
}): SelectiveDisclosureVerification {
  const recipientStealthHash = hashUtf8Label(params.recipientLabel);
  const invoiceMemoHash = hashUtf8Label(params.invoiceId);

  const computedCommitmentHash = computeCommitmentHash({
    mode: params.mode,
    netAmountWei: params.netAmountWei,
    recipientStealthHash,
    blindingSalt: params.blindingSaltHex,
  });

  const computedDisclosureTag = computeDisclosureTag({
    policyId: params.policyId,
    mode: params.mode,
    netAmountWei: params.netAmountWei,
    recipientStealthHash,
    invoiceMemoHash,
    viewingKeyCommitment: params.viewingKeyCommitment,
    blindingSalt: params.blindingSaltHex,
  });

  const commitmentMatches =
    computedCommitmentHash.toLowerCase() ===
    assertHex32(params.expectedCommitmentHash, "expectedCommitmentHash");
  const disclosureTagMatches =
    computedDisclosureTag.toLowerCase() ===
    assertHex32(params.expectedDisclosureTag, "expectedDisclosureTag");

  return {
    valid: commitmentMatches && disclosureTagMatches,
    commitmentMatches,
    disclosureTagMatches,
    computedCommitmentHash,
    computedDisclosureTag,
  };
}
