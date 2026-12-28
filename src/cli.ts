#!/usr/bin/env node
import { getAddress, isAddress, parseEther, type Address, type Hex } from "viem";
import {
  BSC_TESTNET_CHAIN_ID,
  HINKAL_BSC_MAINNET_RELAYERS,
  MAX_GAS_PRICE_GWEI,
  MAX_POOL_COHORT,
  MAX_PROTOCOL_RELAYER_FEE_BPS,
  MAX_SPLIT_NOTES,
  MIN_GAS_PRICE_GWEI,
  MIN_POOL_COHORT,
  MIN_SPLIT_NOTES,
  PACKAGE_VERSION,
  ShieldMode,
} from "./constants.js";
import { assertHex32, buildShieldedEnvelope, verifySelectiveDisclosure } from "./crypto.js";
import { computeGoldenVector, GOLDEN_INPUTS } from "./golden.js";
import { runLiveHinkalVerification } from "./liveVerify.js";
import { evaluateAgentPolicy } from "./policy.js";

function printHelp(): void {
  console.log(`HinkalShield BNB CLI v${PACKAGE_VERSION}
Policy-enforced agentic private payment rail, 4-mode Hinkal relayer guard, and selective-disclosure audit verifier for BNB Chain.

Usage:
  npm run cli -- <command> [options]

Commands:
  verify-live         Read-only BSC Mainnet (56) + Testnet (97) probe ($0 gas) of live Hinkal contracts & RelayStore
                      Options:
                        --mainnet-rpc <url>       Override BSC Mainnet RPC
                        --testnet-rpc <url>       Override BSC Testnet RPC
                        --out <path>              Write signed JSON receipt
                        --mirror-docs <path>      Mirror bit-exact JSON receipt to docs/data/

  build-envelope      Build a deterministic HinkalShield 4-mode payment envelope + exact BigInt economics
                      Options:
                        --mode <0..3>             0=PUBLIC_TO_PRIVATE, 1=PRIVATE_TO_PRIVATE,
                                                  2=PRIVATE_TO_PUBLIC, 3=PUBLIC_TO_PUBLIC_PRIVATE_ROUTE (default: 2)
                        --amount-bnb <decimal>    Gross payment amount in BNB, > 0 (default: 0.25)
                        --fee-bps <0..${MAX_PROTOCOL_RELAYER_FEE_BPS}>         Relayer fee in bps (default: 40)
                        --gas-gwei <${MIN_GAS_PRICE_GWEI}..${MAX_GAS_PRICE_GWEI}>       BNB gas price in gwei (default: 3)
                        --pool-cohort <${MIN_POOL_COHORT}..${MAX_POOL_COHORT}> Hinkal pool cohort size (default: 64)
                        --split-notes <${MIN_SPLIT_NOTES}..${MAX_SPLIT_NOTES}>       Shielded note splits (default: 2)
                        --relayer <0xAddr>        Authorized relayer address (default: live Hinkal relayer #1)
                        --recipient <0xAddr>      Public recipient (must be 0x0 for modes 0/1, non-zero for modes 2/3)
                        --recipient-label <str>   Off-chain stealth recipient label (default: vendor:bnb-ai-node-01)
                        --invoice <str>           Off-chain invoice reference (default: INV-2026-HINKAL-0009)
                        --chain-id <int>          Target EVM chain ID, >= 1 (default: ${BSC_TESTNET_CHAIN_ID})
                        --guard <0xAddr>          HinkalShieldGuard contract address
                        --policy-id <0xHex32>     Registered 32-byte policyId
                        --epoch <int>             Compliance epoch, >= 1 (default: 1)
                        --pool-root <0xHex32>     Pinned Hinkal pool root hash
                        --deadline <int>          Unix deadline seconds, >= 1 (default: 1800000000)
                        --viewing-commit <0xHex32>   Optional auditor viewingKeyCommitment
                        --blinding-salt-hex <0xH32>  Optional private off-chain blinding salt (default: 256-bit CSPRNG)
                        --nullifier-salt-hex <0xH32> Optional public on-chain nullifier salt (default: distinct 256-bit CSPRNG)

  verify-disclosure   Verify off-chain auditor invoice & recipient disclosure against on-chain digests
                      Required Options:
                        --policy-id <0xHex32>
                        --mode <0..3>
                        --net-wei <bigint>
                        --recipient-label <str>
                        --invoice <str>
                        --viewing-commit <0xHex32>
                        --blinding-salt-hex <0xH32>
                        --expected-commitment <0xHex32>
                        --expected-disclosure <0xHex32>

  evaluate-policy     Run offline Agent Guardrail Engine check against policy caps, epoch & relayer allowlist
                      Options:
                        --mode <0..3>             Target ShieldMode (default: 2)
                        --amount-bnb <decimal>    Gross payment in BNB (default: 0.25)
                        --fee-bps <0..${MAX_PROTOCOL_RELAYER_FEE_BPS}>         Requested relayer fee bps (default: 40)
                        --max-tx-bnb <decimal>    Policy per-tx cap in BNB (default: 0.5)
                        --max-window-bnb <dec>    Policy rolling window cap in BNB (default: 2.0)
                        --window-spent-bnb <dec>  Already spent in window in BNB (default: 0.0)
                        --escrow-bnb <decimal>    Available policy escrow in BNB (default: 1.0)
                        --max-fee-bps <0..${MAX_PROTOCOL_RELAYER_FEE_BPS}>     Policy max relayer fee bps (default: 100)
                        --mode-mask <1..15>       Allowed ShieldMode bitmask (default: 15)
                        --epoch <int>             Provided compliance epoch (default: 1)
                        --current-epoch <int>     Latest on-chain compliance epoch (default: 1)
                        --relayer <0xAddr>        Relayer address (default: live Hinkal relayer #1)
                        --recipient <0xAddr>      Public recipient address
                        --revoked                 Simulate revoked policy

  golden-vector       Emit the pinned 3-way Solidity / TypeScript / Browser Keccak-256 golden vector

Global Options:
  --help, -h          Show this help text
  --version, -v       Print CLI version
`);
}

function parseFlags(args: string[]): { flags: Record<string, string | boolean>; positional: string[] } {
  const flags: Record<string, string | boolean> = {};
  const positional: string[] = [];
  for (let i = 0; i < args.length; i += 1) {
    const token = args[i];
    if (token.startsWith("--")) {
      const key = token.slice(2);
      const next = args[i + 1];
      if (!next || next.startsWith("--")) {
        flags[key] = true;
      } else {
        flags[key] = next;
        i += 1;
      }
    } else if (token === "-h") {
      flags.help = true;
    } else if (token === "-v") {
      flags.version = true;
    } else {
      positional.push(token);
    }
  }
  return { flags, positional };
}

function getStr(flags: Record<string, string | boolean>, key: string, fallback?: string): string {
  const v = flags[key];
  if (typeof v === "string") return v;
  if (fallback !== undefined) return fallback;
  throw new Error(`Missing required option --${key}`);
}

function getInt(
  flags: Record<string, string | boolean>,
  key: string,
  min: number,
  max: number,
  fallback: number
): number {
  const raw = flags[key];
  if (raw === undefined) return fallback;
  if (typeof raw !== "string" || !/^-?\d+$/.test(raw)) {
    throw new Error(`--${key} must be an integer in [${min}, ${max}]`);
  }
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n < min || n > max) {
    throw new Error(`--${key} out of range [${min}, ${max}]: ${raw}`);
  }
  return n;
}

function getBigIntPositive(
  flags: Record<string, string | boolean>,
  key: string,
  fallback: bigint
): bigint {
  const raw = flags[key];
  if (raw === undefined) return fallback;
  if (typeof raw !== "string" || !/^\d+$/.test(raw)) {
    throw new Error(`--${key} must be a positive integer`);
  }
  const val = BigInt(raw);
  if (val <= 0n) throw new Error(`--${key} must be >= 1`);
  return val;
}

function getAddressOpt(
  flags: Record<string, string | boolean>,
  key: string,
  fallback: Address
): Address {
  const raw = flags[key];
  if (raw === undefined) return fallback;
  if (typeof raw !== "string" || !isAddress(raw)) {
    throw new Error(`--${key} must be a valid EVM address`);
  }
  return getAddress(raw);
}

function getWeiFromBnb(
  flags: Record<string, string | boolean>,
  key: string,
  fallback: string,
  allowZero = false
): bigint {
  const raw = typeof flags[key] === "string" ? (flags[key] as string) : fallback;
  if (!/^\d+(\.\d+)?$/.test(raw)) {
    throw new Error(`--${key} must be a non-negative decimal BNB amount`);
  }
  const wei = parseEther(raw);
  if (!allowZero && wei <= 0n) {
    throw new Error(`--${key} must be > 0`);
  }
  return wei;
}

async function main(): Promise<void> {
  const { flags, positional } = parseFlags(process.argv.slice(2));
  if (flags.version) {
    console.log(PACKAGE_VERSION);
    return;
  }
  const cmd = positional[0];
  if (!cmd || flags.help) {
    printHelp();
    return;
  }

  if (cmd === "golden-vector") {
    console.log(JSON.stringify(computeGoldenVector(), null, 2));
    return;
  }

  if (cmd === "verify-live") {
    const receipt = await runLiveHinkalVerification({
      mainnetRpcUrl:
        typeof flags["mainnet-rpc"] === "string"
          ? flags["mainnet-rpc"]
          : process.env.BSC_MAINNET_RPC_URL,
      testnetRpcUrl:
        typeof flags["testnet-rpc"] === "string"
          ? flags["testnet-rpc"]
          : process.env.BSC_TESTNET_RPC_URL,
      outPath: typeof flags.out === "string" ? flags.out : undefined,
      mirrorDocsPath:
        typeof flags["mirror-docs"] === "string" ? flags["mirror-docs"] : undefined,
    });
    console.log(JSON.stringify(receipt, null, 2));
    return;
  }

  if (cmd === "build-envelope") {
    const mode = getInt(flags, "mode", 0, 3, ShieldMode.PRIVATE_TO_PUBLIC) as ShieldMode;
    const grossAmountWei = getWeiFromBnb(flags, "amount-bnb", "0.25");
    const relayerFeeBps = getInt(flags, "fee-bps", 0, MAX_PROTOCOL_RELAYER_FEE_BPS, 40);
    const gasPriceGwei = getInt(flags, "gas-gwei", MIN_GAS_PRICE_GWEI, MAX_GAS_PRICE_GWEI, 3);
    const poolCohortSize = getInt(flags, "pool-cohort", MIN_POOL_COHORT, MAX_POOL_COHORT, 64);
    const splitNotesCount = getInt(flags, "split-notes", MIN_SPLIT_NOTES, MAX_SPLIT_NOTES, 2);
    const chainId = getBigIntPositive(flags, "chain-id", BigInt(BSC_TESTNET_CHAIN_ID));
    const guardAddress = getAddressOpt(flags, "guard", GOLDEN_INPUTS.guardAddress);
    const golden = computeGoldenVector();
    const policyId = assertHex32(
      getStr(flags, "policy-id", golden.outputs.policyId),
      "policy-id"
    );
    const complianceEpoch = getBigIntPositive(flags, "epoch", 1n);
    const hinkalPoolRoot = assertHex32(
      getStr(flags, "pool-root", GOLDEN_INPUTS.hinkalPoolRoot),
      "pool-root"
    );
    const deadline = getBigIntPositive(flags, "deadline", GOLDEN_INPUTS.deadline);
    const relayer = getAddressOpt(flags, "relayer", HINKAL_BSC_MAINNET_RELAYERS[0]);
    const defaultRecipient: Address =
      mode === ShieldMode.PUBLIC_TO_PRIVATE || mode === ShieldMode.PRIVATE_TO_PRIVATE
        ? "0x0000000000000000000000000000000000000000"
        : GOLDEN_INPUTS.publicRecipient;
    const publicRecipient = getAddressOpt(flags, "recipient", defaultRecipient);
    const recipientLabel = getStr(flags, "recipient-label", GOLDEN_INPUTS.recipientLabel);
    const invoiceId = getStr(flags, "invoice", GOLDEN_INPUTS.invoiceId);
    const viewingKeyCommitment =
      typeof flags["viewing-commit"] === "string"
        ? assertHex32(flags["viewing-commit"], "viewing-commit")
        : undefined;
    const blindingSaltHex =
      typeof flags["blinding-salt-hex"] === "string"
        ? assertHex32(flags["blinding-salt-hex"], "blinding-salt-hex")
        : undefined;
    const nullifierSaltHex =
      typeof flags["nullifier-salt-hex"] === "string"
        ? assertHex32(flags["nullifier-salt-hex"], "nullifier-salt-hex")
        : undefined;

    const result = buildShieldedEnvelope({
      chainId,
      guardAddress,
      policyId,
      complianceEpoch,
      hinkalPoolRoot,
      mode,
      grossAmountWei,
      relayerFeeBps,
      gasPriceGwei,
      relayer,
      publicRecipient,
      deadline,
      recipientLabel,
      invoiceId,
      viewingKeyCommitment,
      blindingSaltHex,
      nullifierSaltHex,
      liveRelayerCount: HINKAL_BSC_MAINNET_RELAYERS.length,
      poolCohortSize,
      splitNotesCount,
    });
    console.log(JSON.stringify(result, null, 2));
    return;
  }

  if (cmd === "verify-disclosure") {
    const mode = getInt(flags, "mode", 0, 3, -1) as ShieldMode;
    if (mode < 0) throw new Error("Missing required option --mode <0..3>");
    if (flags["net-wei"] === undefined) {
      throw new Error("Missing required option --net-wei <bigint>");
    }
    const netWei = getBigIntPositive(flags, "net-wei", 1n);
    const verification = verifySelectiveDisclosure({
      policyId: assertHex32(getStr(flags, "policy-id"), "policy-id"),
      mode,
      netAmountWei: netWei,
      recipientLabel: getStr(flags, "recipient-label"),
      invoiceId: getStr(flags, "invoice"),
      viewingKeyCommitment: assertHex32(getStr(flags, "viewing-commit"), "viewing-commit"),
      blindingSaltHex: assertHex32(getStr(flags, "blinding-salt-hex"), "blinding-salt-hex"),
      expectedCommitmentHash: assertHex32(
        getStr(flags, "expected-commitment"),
        "expected-commitment"
      ),
      expectedDisclosureTag: assertHex32(
        getStr(flags, "expected-disclosure"),
        "expected-disclosure"
      ),
    });
    console.log(JSON.stringify(verification, null, 2));
    if (!verification.valid) {
      process.exitCode = 1;
    }
    return;
  }

  if (cmd === "evaluate-policy") {
    const mode = getInt(flags, "mode", 0, 3, ShieldMode.PRIVATE_TO_PUBLIC) as ShieldMode;
    const grossAmountWei = getWeiFromBnb(flags, "amount-bnb", "0.25");
    const relayerFeeBps = getInt(flags, "fee-bps", 0, MAX_PROTOCOL_RELAYER_FEE_BPS, 40);
    const maxPerTxWei = getWeiFromBnb(flags, "max-tx-bnb", "0.5");
    const maxWindowWei = getWeiFromBnb(flags, "max-window-bnb", "2.0");
    const windowSpentWei = getWeiFromBnb(flags, "window-spent-bnb", "0.0", true);
    const escrowWei = getWeiFromBnb(flags, "escrow-bnb", "1.0", true);
    const maxRelayerFeeBps = getInt(flags, "max-fee-bps", 0, MAX_PROTOCOL_RELAYER_FEE_BPS, 100);
    const allowedModeMask = getInt(flags, "mode-mask", 1, 15, 15);
    const epoch = getBigIntPositive(flags, "epoch", 1n);
    const currentEpoch = getBigIntPositive(flags, "current-epoch", 1n);
    const relayer = getAddressOpt(flags, "relayer", HINKAL_BSC_MAINNET_RELAYERS[0]);
    const defaultRecipient: Address =
      mode === ShieldMode.PUBLIC_TO_PRIVATE || mode === ShieldMode.PRIVATE_TO_PRIVATE
        ? "0x0000000000000000000000000000000000000000"
        : GOLDEN_INPUTS.publicRecipient;
    const publicRecipient = getAddressOpt(flags, "recipient", defaultRecipient);

    const golden = computeGoldenVector();
    const complianceRoot =
      "0x1111111111111111111111111111111111111111111111111111111111111111" as Hex;
    const relayerFeeWei = (grossAmountWei * BigInt(relayerFeeBps)) / 10_000n;

    const evalRes = evaluateAgentPolicy(
      {
        policyId: golden.outputs.policyId,
        principal: GOLDEN_INPUTS.principal,
        agent: GOLDEN_INPUTS.agent,
        maxPerTxWei,
        maxWindowWei,
        windowSeconds: 3600n,
        windowStart: 1_799_999_000n,
        windowSpentWei,
        maxRelayerFeeBps,
        allowedModeMask,
        escrowWei,
        revoked: flags.revoked === true,
        agentGloballyRevoked: false,
        latestComplianceEpoch: currentEpoch,
        latestComplianceRoot: complianceRoot,
        latestHinkalRoot: GOLDEN_INPUTS.hinkalPoolRoot,
        allowedRelayers: [...HINKAL_BSC_MAINNET_RELAYERS],
      },
      {
        mode,
        grossAmountWei,
        relayerFeeWei,
        relayer,
        publicRecipient,
        complianceEpoch: epoch,
        complianceRoot,
        hinkalPoolRoot: GOLDEN_INPUTS.hinkalPoolRoot,
        deadline: GOLDEN_INPUTS.deadline,
        nowTimestamp: 1_799_999_500n,
      }
    );
    console.log(JSON.stringify(evalRes, null, 2));
    if (!evalRes.allowed) {
      process.exitCode = 1;
    }
    return;
  }

  throw new Error(`Unknown command: ${cmd}. Run with --help to see available commands.`);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exitCode = 1;
});
