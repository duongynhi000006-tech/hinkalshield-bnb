import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import test from "node:test";
import {
  assertSafePublicHttpsUrl,
  buildShieldedEnvelope,
  computeGoldenVector,
  computeLog2MilliBits,
  computeShieldEconomics,
  evaluateAgentPolicy,
  GOLDEN_INPUTS,
  HINKAL_BSC_MAINNET_CONTRACTS,
  HINKAL_BSC_MAINNET_RELAYERS,
  PACKAGE_VERSION,
  ShieldMode,
  verifySelectiveDisclosure,
} from "../index.js";

const ROOT_DIR = resolve(process.cwd());
const CLI_PATH = resolve(ROOT_DIR, "dist/cli.js");

function runCli(args: string[]): { status: number; stdout: string; stderr: string } {
  try {
    const stdout = execFileSync(process.execPath, [CLI_PATH, ...args], {
      cwd: ROOT_DIR,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    return { status: 0, stdout, stderr: "" };
  } catch (err) {
    const e = err as { status?: number; stdout?: string; stderr?: string };
    return {
      status: e.status ?? 1,
      stdout: e.stdout ?? "",
      stderr: e.stderr ?? "",
    };
  }
}

test("1. Golden vector matches pinned 3-way Solidity/TS/Browser Keccak-256 constants", () => {
  const g = computeGoldenVector();
  assert.equal(
    g.outputs.policyId,
    "0xb28c2ad180f6bba0afb6bec7e0e527fade966f9ab467a7d04dc804fef3e6e519"
  );
  assert.equal(
    g.outputs.recipientStealthHash,
    "0xf6f333bcc3e357d03fbb9be2fb0b651d13c61d772684dc3732dbc4a84dc0f7ae"
  );
  assert.equal(
    g.outputs.invoiceMemoHash,
    "0xecd4557bfa422f20c2d7e25b870537558c456129d29928437f176af402683904"
  );
  assert.equal(
    g.outputs.commitmentHash,
    "0x4d017a803db64c18bc3a66511404f1ba29e14594bf7e6d6cbd0283667a37cbad"
  );
  assert.equal(
    g.outputs.disclosureTag,
    "0x59e6014a88a03f945b168546019c4c0c89eac48c92860081fb15fb8f743ead98"
  );
  assert.equal(
    g.outputs.nullifierHash,
    "0x33ecf2977937fa63953cfb62c70c68f91b6342cb77cf7f05e12658bb87cc4c34"
  );
  assert.equal(
    g.outputs.envelopeHash,
    "0x0043135256edcc7ef102331fa29f946383f9e8d5f8ceba74472e24ab8f7b4001"
  );
});

test("2. buildShieldedEnvelope uses dual independent 256-bit CSPRNG salts and rejects collision", () => {
  const g = computeGoldenVector();
  const baseParams = {
    chainId: GOLDEN_INPUTS.chainId,
    guardAddress: GOLDEN_INPUTS.guardAddress,
    policyId: g.outputs.policyId,
    complianceEpoch: GOLDEN_INPUTS.complianceEpoch,
    hinkalPoolRoot: GOLDEN_INPUTS.hinkalPoolRoot,
    mode: GOLDEN_INPUTS.mode,
    grossAmountWei: GOLDEN_INPUTS.grossAmountWei,
    relayerFeeBps: GOLDEN_INPUTS.relayerFeeBps,
    gasPriceGwei: 3,
    relayer: GOLDEN_INPUTS.relayer,
    publicRecipient: GOLDEN_INPUTS.publicRecipient,
    deadline: GOLDEN_INPUTS.deadline,
    recipientLabel: GOLDEN_INPUTS.recipientLabel,
    invoiceId: GOLDEN_INPUTS.invoiceId,
    viewingKeyCommitment: GOLDEN_INPUTS.viewingKeyCommitment,
  };

  const randA = buildShieldedEnvelope(baseParams);
  const randB = buildShieldedEnvelope(baseParams);
  assert.equal(randA.publicEnvelope.saltSource, "csprng-256bit-dual");
  assert.equal(randB.publicEnvelope.saltSource, "csprng-256bit-dual");
  assert.notEqual(
    randA.auditorDisclosureHints.blindingSaltHex,
    randA.publicEnvelope.nullifierSalt,
    "Off-chain blindingSaltHex MUST be distinct from public on-chain nullifierSalt"
  );
  assert.equal(
    "blindingSaltHex" in randA.publicEnvelope,
    false,
    "publicEnvelope MUST NEVER expose private off-chain blindingSaltHex"
  );
  assert.notEqual(
    randA.auditorDisclosureHints.blindingSaltHex,
    randB.auditorDisclosureHints.blindingSaltHex
  );
  assert.notEqual(randA.publicEnvelope.nullifierSalt, randB.publicEnvelope.nullifierSalt);
  assert.notEqual(randA.publicEnvelope.envelopeHash, randB.publicEnvelope.envelopeHash);
  assert.equal(
    JSON.stringify(randA).includes("viewingSecret"),
    false,
    "Must never emit raw viewing secret in output"
  );

  // Explicit collision between blindingSaltHex and nullifierSaltHex MUST throw
  assert.throws(() => {
    buildShieldedEnvelope({
      ...baseParams,
      blindingSaltHex: GOLDEN_INPUTS.blindingSaltHex,
      nullifierSaltHex: GOLDEN_INPUTS.blindingSaltHex,
    });
  }, /must be distinct 256-bit salts/);

  // Explicit dual golden override reproduces exact golden vector
  const deterministic = buildShieldedEnvelope({
    ...baseParams,
    blindingSaltHex: GOLDEN_INPUTS.blindingSaltHex,
    nullifierSaltHex: GOLDEN_INPUTS.nullifierSaltHex,
  });
  assert.equal(deterministic.publicEnvelope.saltSource, "explicit-override");
  assert.equal(deterministic.publicEnvelope.nullifierSalt, GOLDEN_INPUTS.nullifierSaltHex);
  assert.equal(deterministic.publicEnvelope.envelopeHash, g.outputs.envelopeHash);
  assert.equal(deterministic.publicEnvelope.commitmentHash, g.outputs.commitmentHash);
  assert.equal(deterministic.publicEnvelope.disclosureTag, g.outputs.disclosureTag);
  assert.equal(deterministic.publicEnvelope.nullifierHash, g.outputs.nullifierHash);

  // Changing nullifierSalt changes nullifierHash/envelopeHash WITHOUT changing commitmentHash/disclosureTag
  const altNullifier = buildShieldedEnvelope({
    ...baseParams,
    blindingSaltHex: GOLDEN_INPUTS.blindingSaltHex,
    nullifierSaltHex: "0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
  });
  assert.equal(altNullifier.publicEnvelope.commitmentHash, g.outputs.commitmentHash);
  assert.equal(altNullifier.publicEnvelope.disclosureTag, g.outputs.disclosureTag);
  assert.notEqual(altNullifier.publicEnvelope.nullifierHash, g.outputs.nullifierHash);
  assert.notEqual(altNullifier.publicEnvelope.envelopeHash, g.outputs.envelopeHash);
});

test("3. Selective-disclosure auditor verification accepts exact proof and rejects any tamper", () => {
  const g = computeGoldenVector();
  const ok = verifySelectiveDisclosure({
    policyId: g.outputs.policyId,
    mode: GOLDEN_INPUTS.mode,
    netAmountWei: GOLDEN_INPUTS.netAmountWei,
    recipientLabel: GOLDEN_INPUTS.recipientLabel,
    invoiceId: GOLDEN_INPUTS.invoiceId,
    viewingKeyCommitment: GOLDEN_INPUTS.viewingKeyCommitment,
    blindingSaltHex: GOLDEN_INPUTS.blindingSaltHex,
    expectedCommitmentHash: g.outputs.commitmentHash,
    expectedDisclosureTag: g.outputs.disclosureTag,
  });
  assert.equal(ok.valid, true);
  assert.equal(ok.commitmentMatches, true);
  assert.equal(ok.disclosureTagMatches, true);

  // Tamper invoiceId -> commitment still matches, disclosureTag MUST fail
  const tamperedInvoice = verifySelectiveDisclosure({
    policyId: g.outputs.policyId,
    mode: GOLDEN_INPUTS.mode,
    netAmountWei: GOLDEN_INPUTS.netAmountWei,
    recipientLabel: GOLDEN_INPUTS.recipientLabel,
    invoiceId: "INV-2026-HINKAL-TAMPERED",
    viewingKeyCommitment: GOLDEN_INPUTS.viewingKeyCommitment,
    blindingSaltHex: GOLDEN_INPUTS.blindingSaltHex,
    expectedCommitmentHash: g.outputs.commitmentHash,
    expectedDisclosureTag: g.outputs.disclosureTag,
  });
  assert.equal(tamperedInvoice.valid, false);
  assert.equal(tamperedInvoice.commitmentMatches, true);
  assert.equal(tamperedInvoice.disclosureTagMatches, false);

  // Tamper netAmountWei -> both MUST fail
  const tamperedAmount = verifySelectiveDisclosure({
    policyId: g.outputs.policyId,
    mode: GOLDEN_INPUTS.mode,
    netAmountWei: GOLDEN_INPUTS.netAmountWei + 1n,
    recipientLabel: GOLDEN_INPUTS.recipientLabel,
    invoiceId: GOLDEN_INPUTS.invoiceId,
    viewingKeyCommitment: GOLDEN_INPUTS.viewingKeyCommitment,
    blindingSaltHex: GOLDEN_INPUTS.blindingSaltHex,
    expectedCommitmentHash: g.outputs.commitmentHash,
    expectedDisclosureTag: g.outputs.disclosureTag,
  });
  assert.equal(tamperedAmount.valid, false);
  assert.equal(tamperedAmount.commitmentMatches, false);
  assert.equal(tamperedAmount.disclosureTagMatches, false);
});

test("4. Exact BigInt privacy and relayer economics engine has zero magic literals", () => {
  assert.equal(computeLog2MilliBits(256n), 8000);
  assert.equal(computeLog2MilliBits(1024n), 10000);

  const econSmall = computeShieldEconomics({
    mode: ShieldMode.PRIVATE_TO_PUBLIC,
    grossAmountWei: 250_000_000_000_000_000n, // 0.25 BNB
    relayerFeeBps: 40,
    gasPriceGwei: 3,
    liveRelayerCount: 2,
    poolCohortSize: 64,
    splitNotesCount: 2,
  });
  assert.equal(econSmall.relayerFeeWei, "1000000000000000");
  assert.equal(econSmall.netShieldedWei, "249000000000000000");
  assert.equal(econSmall.estimatedGasWei, "645000000000000"); // 215000 * 3 gwei
  assert.equal(econSmall.relayerNetMarginWei, "355000000000000");
  assert.equal(econSmall.relayerSubsidized, false);
  assert.equal(econSmall.effectiveAnonymitySet, "256");
  assert.equal(econSmall.shannonEntropyMilliBits, 8000);
  assert.equal(econSmall.shannonEntropyBits, "8.000");
  assert.equal(econSmall.singleTxLinkabilityBps, 40); // ceil(10000 / 256) = 40

  // Increasing pool cohort strictly raises entropy and reduces linkability risk
  const econLarge = computeShieldEconomics({
    mode: ShieldMode.PRIVATE_TO_PRIVATE,
    grossAmountWei: 250_000_000_000_000_000n,
    relayerFeeBps: 20,
    gasPriceGwei: 5,
    liveRelayerCount: 2,
    poolCohortSize: 256,
    splitNotesCount: 4,
  });
  assert.ok(econLarge.shannonEntropyMilliBits > econSmall.shannonEntropyMilliBits);
  assert.ok(econLarge.singleTxLinkabilityBps < econSmall.singleTxLinkabilityBps);
  assert.equal(econLarge.relayerSubsidized, true); // 0.0005 BNB fee < 245000 * 5 gwei (0.001225 BNB)
});

test("5. Offline Agent Guardrail Engine mirrors Solidity policy checks & rolling window", () => {
  const g = computeGoldenVector();
  const root = "0x1111111111111111111111111111111111111111111111111111111111111111" as const;
  const basePolicy = {
    policyId: g.outputs.policyId,
    principal: GOLDEN_INPUTS.principal,
    agent: GOLDEN_INPUTS.agent,
    maxPerTxWei: 500_000_000_000_000_000n,
    maxWindowWei: 1_000_000_000_000_000_000n,
    windowSeconds: 3600n,
    windowStart: 1_799_990_000n,
    windowSpentWei: 800_000_000_000_000_000n,
    maxRelayerFeeBps: 100,
    allowedModeMask: 0x0f,
    escrowWei: 1_000_000_000_000_000_000n,
    revoked: false,
    agentGloballyRevoked: false,
    latestComplianceEpoch: 2n,
    latestComplianceRoot: root,
    latestHinkalRoot: GOLDEN_INPUTS.hinkalPoolRoot,
    allowedRelayers: [...HINKAL_BSC_MAINNET_RELAYERS],
  };

  // Inside window -> exceeds 1.0 BNB window cap + stale epoch 1 != 2
  const blocked = evaluateAgentPolicy(basePolicy, {
    mode: ShieldMode.PRIVATE_TO_PUBLIC,
    grossAmountWei: 250_000_000_000_000_000n,
    relayerFeeWei: 1_000_000_000_000_000n,
    relayer: HINKAL_BSC_MAINNET_RELAYERS[0],
    publicRecipient: GOLDEN_INPUTS.publicRecipient,
    complianceEpoch: 1n,
    complianceRoot: root,
    hinkalPoolRoot: GOLDEN_INPUTS.hinkalPoolRoot,
    deadline: 1_800_000_000n,
    nowTimestamp: 1_799_991_000n,
  });
  assert.equal(blocked.allowed, false);
  assert.ok(blocked.violations.includes("StaleComplianceEpoch"));
  assert.ok(blocked.violations.includes("ExceedsWindowCap"));

  // After window elapses & epoch updated to 2 -> allowed!
  const allowedAfterRoll = evaluateAgentPolicy(basePolicy, {
    mode: ShieldMode.PRIVATE_TO_PUBLIC,
    grossAmountWei: 250_000_000_000_000_000n,
    relayerFeeWei: 1_000_000_000_000_000n,
    relayer: HINKAL_BSC_MAINNET_RELAYERS[0],
    publicRecipient: GOLDEN_INPUTS.publicRecipient,
    complianceEpoch: 2n,
    complianceRoot: root,
    hinkalPoolRoot: GOLDEN_INPUTS.hinkalPoolRoot,
    deadline: 1_800_000_000n,
    nowTimestamp: 1_799_994_000n,
  });
  assert.equal(allowedAfterRoll.allowed, true);
  assert.deepEqual(allowedAfterRoll.violations, []);
});

test("6. CLI positive & minimum-bound matrix executes cleanly", () => {
  const ver = runCli(["--version"]);
  assert.equal(ver.status, 0);
  assert.equal(ver.stdout.trim(), PACKAGE_VERSION);

  const help = runCli(["--help"]);
  assert.equal(help.status, 0);
  assert.ok(help.stdout.includes("verify-live"));
  assert.ok(help.stdout.includes("build-envelope"));
  assert.ok(help.stdout.includes("verify-disclosure"));

  // Exact minimum-bound CLI invocation matching --help bounds
  const minEnv = runCli([
    "build-envelope",
    "--mode",
    "0",
    "--amount-bnb",
    "0.01",
    "--fee-bps",
    "0",
    "--gas-gwei",
    "1",
    "--pool-cohort",
    "2",
    "--split-notes",
    "1",
    "--epoch",
    "1",
  ]);
  assert.equal(minEnv.status, 0, minEnv.stderr);
  const parsedMin = JSON.parse(minEnv.stdout);
  assert.equal(parsedMin.publicEnvelope.saltSource, "csprng-256bit-dual");
  assert.notEqual(
    parsedMin.publicEnvelope.nullifierSalt,
    parsedMin.auditorDisclosureHints.blindingSaltHex
  );
  assert.equal(parsedMin.publicEnvelope.publicRecipient, "0x0000000000000000000000000000000000000000");
  assert.equal(parsedMin.economics.relayerFeeWei, "0");

  // verify-disclosure positive
  const g = computeGoldenVector();
  const discOk = runCli([
    "verify-disclosure",
    "--policy-id",
    g.outputs.policyId,
    "--mode",
    "2",
    "--net-wei",
    GOLDEN_INPUTS.netAmountWei.toString(),
    "--recipient-label",
    GOLDEN_INPUTS.recipientLabel,
    "--invoice",
    GOLDEN_INPUTS.invoiceId,
    "--viewing-commit",
    GOLDEN_INPUTS.viewingKeyCommitment,
    "--blinding-salt-hex",
    GOLDEN_INPUTS.blindingSaltHex,
    "--expected-commitment",
    g.outputs.commitmentHash,
    "--expected-disclosure",
    g.outputs.disclosureTag,
  ]);
  assert.equal(discOk.status, 0, discOk.stderr);
  assert.equal(JSON.parse(discOk.stdout).valid, true);
});

test("7. CLI negative boundary, salt collision, & security tamper cases exit non-zero", () => {
  const cases: string[][] = [
    ["unknown-subcommand"],
    ["build-envelope", "--mode", "4"],
    ["build-envelope", "--fee-bps", "501"],
    ["build-envelope", "--gas-gwei", "0"],
    ["build-envelope", "--pool-cohort", "1"],
    ["build-envelope", "--split-notes", "9"],
    ["build-envelope", "--amount-bnb", "0"],
    ["build-envelope", "--mode", "0", "--recipient", GOLDEN_INPUTS.publicRecipient],
    ["build-envelope", "--mode", "2", "--recipient", "0x0000000000000000000000000000000000000000"],
    [
      "build-envelope",
      "--blinding-salt-hex",
      GOLDEN_INPUTS.blindingSaltHex,
      "--nullifier-salt-hex",
      GOLDEN_INPUTS.blindingSaltHex,
    ],
    ["evaluate-policy", "--epoch", "1", "--current-epoch", "2"],
    ["evaluate-policy", "--revoked"],
  ];

  for (const args of cases) {
    const res = runCli(args);
    assert.notEqual(res.status, 0, `Expected non-zero exit for: ${args.join(" ")}`);
  }

  // Tampered selective disclosure must exit 1
  const g = computeGoldenVector();
  const discBad = runCli([
    "verify-disclosure",
    "--policy-id",
    g.outputs.policyId,
    "--mode",
    "2",
    "--net-wei",
    GOLDEN_INPUTS.netAmountWei.toString(),
    "--recipient-label",
    GOLDEN_INPUTS.recipientLabel,
    "--invoice",
    "TAMPERED-INV",
    "--viewing-commit",
    GOLDEN_INPUTS.viewingKeyCommitment,
    "--blinding-salt-hex",
    GOLDEN_INPUTS.blindingSaltHex,
    "--expected-commitment",
    g.outputs.commitmentHash,
    "--expected-disclosure",
    g.outputs.disclosureTag,
  ]);
  assert.equal(discBad.status, 1);
  assert.equal(JSON.parse(discBad.stdout).valid, false);
});

test("9. RPC URL validator blocks SSRF private/loopback/metadata/userinfo URLs", () => {
  assert.equal(
    assertSafePublicHttpsUrl("https://bsc-dataseed.binance.org", "rpc"),
    "https://bsc-dataseed.binance.org/"
  );
  const badUrls = [
    "http://bsc-dataseed.binance.org",
    "http://169.254.169.254/latest/meta-data/",
    "https://169.254.169.254/latest/meta-data/",
    "https://127.0.0.1:8545",
    "https://localhost:8545",
    "https://10.0.0.1",
    "https://192.168.1.1",
    "https://[::1]/",
    "https://user:pass@bsc-dataseed.binance.org",
  ];
  for (const u of badUrls) {
    assert.throws(() => assertSafePublicHttpsUrl(u, "rpc"), `Expected reject for ${u}`);
  }
});

test("8. Verified live BSC Mainnet & Testnet receipt integrity and bit-exact docs mirror", () => {
  const reportRaw = readFileSync(
    resolve(ROOT_DIR, "reports/hinkalshield_bnb_verified_receipt.json"),
    "utf8"
  );
  const docsRaw = readFileSync(
    resolve(ROOT_DIR, "docs/data/verified_hinkal_receipt.json"),
    "utf8"
  );
  assert.equal(reportRaw, docsRaw, "reports receipt and docs/data mirror must be bit-exact");

  const receipt = JSON.parse(reportRaw);
  const { receiptSha256, ...unsigned } = receipt;
  const recomputed = createHash("sha256").update(JSON.stringify(unsigned)).digest("hex");
  assert.equal(receiptSha256, recomputed, "receiptSha256 mismatch");
  assert.equal(receipt.bscMainnet.chainId, 56);
  assert.equal(receipt.bscTestnet.chainId, 97);
  assert.equal(receipt.bscMainnet.bidirectionalPointerVerified, true);
  assert.equal(receipt.bscMainnet.walletToEmporiumVerified, true);
  assert.equal(receipt.bscMainnet.contracts.length, 5);
  for (const c of receipt.bscMainnet.contracts) {
    assert.equal(c.deployed, true, `Contract ${c.name} must be deployed live`);
    assert.ok(c.bytecodeBytes > 0, `Contract ${c.name} bytecode must be > 0`);
  }
  assert.equal(receipt.bscMainnet.contracts[0].address, HINKAL_BSC_MAINNET_CONTRACTS.Hinkal);
  assert.ok(receipt.bscMainnet.liveRelayStoreCount >= 2);
  assert.ok(receipt.verifiedAtVn.includes("+07:00 (gio VN)"));
  assert.equal(/\b(UTC|ICT|PST)\b/.test(reportRaw), false, "Timestamp must use gio VN only");
});
