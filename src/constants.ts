import { getAddress, keccak256, toHex } from "viem";

export const PACKAGE_VERSION = "1.0.0";

export const BSC_MAINNET_CHAIN_ID = 56;
export const BSC_TESTNET_CHAIN_ID = 97;

export const DEFAULT_BSC_MAINNET_RPCS = [
  "https://bsc-dataseed.binance.org",
  "https://bsc-dataseed1.defibit.io",
  "https://bsc-dataseed1.ninicoin.io",
] as const;

export const DEFAULT_BSC_TESTNET_RPCS = [
  "https://data-seed-prebsc-1-s1.binance.org:8545",
  "https://data-seed-prebsc-2-s1.binance.org:8545",
] as const;

// Official Hinkal Protocol contracts verified live on BNB Smart Chain Mainnet (chainId 56)
export const HINKAL_BSC_MAINNET_CONTRACTS = {
  Hinkal: getAddress("0x7cb60446d7635C68EDf1c568cac74A1f98c1Cfa4"),
  HinkalHelper: getAddress("0x22EC8949E47795E01A8e42D60f7681075071fD95"),
  HinkalWrapper: getAddress("0x0fAb8C78cC588D2dc2B96971685747FC980c08fb"),
  HinkalWallet: getAddress("0xb34e79F356aBd059DF1B1ef0A136Db65f6659e49"),
  Emporium: getAddress("0x0AEcD18E04FB5263155476059fDcAA41a8efF0F9"),
} as const;

// Live authorized BSC Mainnet relayers read directly from HinkalHelper.getRelayStore()
export const HINKAL_BSC_MAINNET_RELAYERS = [
  getAddress("0xE6bDF21Ecd55358aF595D3f5Eea912A8e82ECA5e"),
  getAddress("0xB8D5E90d8Baf0650e5b9D6bb988c6dd206F4BaaD"),
] as const;

// Cryptographic Domain Separators (exact 3-way parity: Solidity == TypeScript == Browser)
export const ENVELOPE_DOMAIN_STR = "HINKALSHIELD_BNB_ENVELOPE_V1";
export const COMMITMENT_DOMAIN_STR = "HINKALSHIELD_BNB_COMMITMENT_V1";
export const NULLIFIER_DOMAIN_STR = "HINKALSHIELD_BNB_NULLIFIER_V1";
export const DISCLOSURE_DOMAIN_STR = "HINKALSHIELD_BNB_DISCLOSURE_V1";
export const VIEWING_KEY_DOMAIN_STR = "HINKALSHIELD_BNB_VIEWING_KEY_V1";

export const ENVELOPE_DOMAIN = keccak256(toHex(ENVELOPE_DOMAIN_STR));
export const COMMITMENT_DOMAIN = keccak256(toHex(COMMITMENT_DOMAIN_STR));
export const NULLIFIER_DOMAIN = keccak256(toHex(NULLIFIER_DOMAIN_STR));
export const DISCLOSURE_DOMAIN = keccak256(toHex(DISCLOSURE_DOMAIN_STR));
export const VIEWING_KEY_DOMAIN = keccak256(toHex(VIEWING_KEY_DOMAIN_STR));

// Protocol Hard Limits (exact parity with HinkalShieldGuard.sol and CLI --help)
export const MAX_PROTOCOL_RELAYER_FEE_BPS = 500;
export const BPS_DENOMINATOR = 10_000;
export const MIN_WINDOW_SECONDS = 60;
export const MIN_POOL_COHORT = 2;
export const MAX_POOL_COHORT = 1_000_000;
export const MIN_SPLIT_NOTES = 1;
export const MAX_SPLIT_NOTES = 8;
export const MIN_GAS_PRICE_GWEI = 1;
export const MAX_GAS_PRICE_GWEI = 500;

export enum ShieldMode {
  PUBLIC_TO_PRIVATE = 0,
  PRIVATE_TO_PRIVATE = 1,
  PRIVATE_TO_PUBLIC = 2,
  PUBLIC_TO_PUBLIC_PRIVATE_ROUTE = 3,
}

export const SHIELD_MODE_NAMES: Record<ShieldMode, string> = {
  [ShieldMode.PUBLIC_TO_PRIVATE]: "PUBLIC_TO_PRIVATE",
  [ShieldMode.PRIVATE_TO_PRIVATE]: "PRIVATE_TO_PRIVATE",
  [ShieldMode.PRIVATE_TO_PUBLIC]: "PRIVATE_TO_PUBLIC",
  [ShieldMode.PUBLIC_TO_PUBLIC_PRIVATE_ROUTE]: "PUBLIC_TO_PUBLIC_PRIVATE_ROUTE",
};

export interface PrivacyBoundary {
  mode: ShieldMode;
  modeName: string;
  flowSummary: string;
  staysPrivate: string[];
  remainsPublic: string[];
  complianceAndAudit: string;
}

export const PRIVACY_BOUNDARY_BY_MODE: Record<ShieldMode, PrivacyBoundary> = {
  [ShieldMode.PUBLIC_TO_PRIVATE]: {
    mode: ShieldMode.PUBLIC_TO_PRIVATE,
    modeName: "PUBLIC_TO_PRIVATE",
    flowSummary: "Agent escrowed treasury funds enter Hinkal shielded settlement sink as a private note commitment.",
    staysPrivate: [
      "Beneficiary stealth key / internal note owner (only recipientStealthHash committed inside commitmentHash)",
      "Off-chain invoice reference, vendor memo, and category metadata (bound inside disclosureTag)",
      "Post-deposit shielded balance and downstream spend graph inside Hinkal pool",
      "Auditor viewing key secret (never published on-chain; only viewingKeyCommitment stored)",
    ],
    remainsPublic: [
      "Policy identifier (policyId) and agent guardrail settlement event",
      "Gross deposit amount (grossAmountWei), relayer fee (relayerFeeWei), and netAmountWei entering the shielded sink",
      "Authorized relayer address, complianceEpoch, and pinned Hinkal pool root hash",
      "Unique nullifierHash, commitmentHash, and selective-disclosure tag (opaque 32-byte digests)",
    ],
    complianceAndAudit:
      "Enforces latest AccessToken complianceEpoch/complianceRoot (zero stale-root bypass); authorized auditor can verify invoice & recipient offline via viewingKeyCommitment + disclosureTag.",
  },
  [ShieldMode.PRIVATE_TO_PRIVATE]: {
    mode: ShieldMode.PRIVATE_TO_PRIVATE,
    modeName: "PRIVATE_TO_PRIVATE",
    flowSummary: "Shielded note-to-note agent/vendor settlement routed through Hinkal shielded sink with zero public recipient address.",
    staysPrivate: [
      "Recipient public address (enforced address(0) on-chain; hidden behind recipientStealthHash)",
      "Counterparty linkability between sender policy treasury and downstream unshielding address",
      "Invoice details, vendor identity, and off-chain contract terms (bound inside disclosureTag)",
      "Unspent internal note splits and auditor viewing secret",
    ],
    remainsPublic: [
      "Opaque policyId, nullifierHash, commitmentHash, disclosureTag, and envelopeHash",
      "Relayer address submitting the gasless EIP-191 signed envelope and relayerFeeWei",
      "Settlement amount and complianceEpoch required for deterministic on-chain budget cap enforcement",
    ],
    complianceAndAudit:
      "Breaks sender-to-recipient address graph while enforcing per-tx/window caps and revocable AccessToken epoch; full selective-disclosure receipt verifiable off-chain by auditors.",
  },
  [ShieldMode.PRIVATE_TO_PUBLIC]: {
    mode: ShieldMode.PRIVATE_TO_PUBLIC,
    modeName: "PRIVATE_TO_PUBLIC",
    flowSummary: "Private checkout or vendor payout unshielding net BNB to a public merchant address via an authorized Hinkal relayer.",
    staysPrivate: [
      "Originating shielded UTXO note set and full corporate treasury balance inside Hinkal pool",
      "Gas-paying identity of the agent/principal (relayer pays BNB gas via signed EIP-191 envelope)",
      "Line-item invoice memo and internal cost-center classification (hidden in disclosureTag)",
    ],
    remainsPublic: [
      "Destination merchant publicRecipient address receiving netAmountWei",
      "Exact netAmountWei settled to merchant and relayerFeeWei accrued by the Hinkal relayer",
      "Policy guardrail compliance check (policyId, complianceEpoch, hinkalPoolRoot, nullifierHash)",
    ],
    complianceAndAudit:
      "Merchant receives clean standard BNB transfer without seeing the payer's full treasury; recipient and deadline are cryptographically bound in envelopeHash to prevent relayer redirection.",
  },
  [ShieldMode.PUBLIC_TO_PUBLIC_PRIVATE_ROUTE]: {
    mode: ShieldMode.PUBLIC_TO_PUBLIC_PRIVATE_ROUTE,
    modeName: "PUBLIC_TO_PUBLIC_PRIVATE_ROUTE",
    flowSummary: "Public checkout settlement routed through Hinkal relayer + note commitment envelope with zero direct sender-to-merchant EOA tx.",
    staysPrivate: [
      "Principal EOA address (principal funds policy escrow separately; relayer executes checkout)",
      "Off-chain customer/vendor invoice metadata and internal payment routing memo",
      "Cross-invoice correlation across split note commitments when batched with pool cohort",
    ],
    remainsPublic: [
      "Escrow funding tx (separate block) and publicRecipient payout tx submitted by the Hinkal relayer",
      "Settlement grossAmountWei, netAmountWei, relayerFeeWei, and relayer address",
      "Opaque commitmentHash, disclosureTag, nullifierHash, and latest Hinkal root attestation",
    ],
    complianceAndAudit:
      "Eliminates direct EOA-to-EOA transaction linkability and enforces strict relayer fee caps + revocable compliance root; timing correlation trade-off is mitigated by cohort batching and split notes.",
  },
};
