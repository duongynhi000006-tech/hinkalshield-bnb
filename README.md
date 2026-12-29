# HinkalShield BNB v1.0.0

**Policy-Enforced Agentic Private Payment Rail, 4-Mode Hinkal Relayer Guard, and Selective-Disclosure Auditor Studio for Hinkal Protocol on BNB Chain**

Built for the **HackQuest — BNB Chain Privacy Hackathon (Hinkal Track: Private Transactions on BNB Chain)**.

> **Live Interactive Studio (GitHub Pages)**: [https://duongynhi000006-tech.github.io/hinkalshield-bnb/](https://duongynhi000006-tech.github.io/hinkalshield-bnb/) · **Demo Video**: [https://youtu.be/qyMPz64PjGA](https://youtu.be/qyMPz64PjGA) · **X Launch Post**: [https://x.com/chutuoc18/status/2137538659499041055](https://x.com/chutuoc18/status/2137538659499041055)

> **Live On-Chain Status**: Read-only BNB Smart Chain Mainnet (`56`) and BSC Testnet (`97`) RPC verification (`$0` gas, zero private keys) confirms all five deployed Hinkal Protocol contracts, their live bidirectional pointers, live BN254 shielded Merkle pool root, and both live authorized BSC relayers. Custom `HinkalShieldGuard.sol` has not yet been deployed to BSC Mainnet (`$0` capital policy); all contract invariants are verified offline via Foundry (`20/20 PASS`) and cross-verified bit-for-bit against the TypeScript SDK (`9/9 PASS`) and browser studio.

---

## 1. Real-World Problem & Target Users

Autonomous AI agents, on-chain treasury bots, and merchant payout pipelines operating on BNB Chain face a sharp privacy-versus-control paradox:

1. **Public Ledger Exposure**: Executing agentic API/inference payouts or vendor settlements from a public BSC EOA leaks the payer's full treasury balance, payment cadence, and vendor counterparty graph to competitors and MEV observers.
2. **Unconstrained Privacy Risk**: Handing an AI agent raw spending authority over an unguarded private wallet is unacceptable to CFOs and compliance officers: a prompt-injection bug or rogue relayer could drain the pool, overpay relayer fees, bypass a revoked compliance status, or break regulatory auditability.

**HinkalShield BNB v1.0.0** bridges both sides by anchoring an on-chain **Agent Guardrail Engine + 4-Mode Hinkal Relayer Router + Selective-Disclosure Audit Envelope** directly to Hinkal Protocol's live BNB Smart Chain infrastructure.

---

## 2. Live Verified Hinkal Protocol Infrastructure on BSC Mainnet (56)

Captured via `npm run verify:live` (`reports/hinkalshield_bnb_verified_receipt.json` bit-identical to `docs/data/verified_hinkal_receipt.json`):

- **Verified At**: `2026-12-28 19:20:10 UTC+7`
- **BSC Mainnet (`56`) Block**: `#141,982,898` (`https://bsc-dataseed.binance.org`)
- **BSC Testnet (`97`) Block**: `#151,109,003` (`https://data-seed-prebsc-1-s1.binance.org:8545`)
- **Bidirectional Pointer Verified**: `Hinkal.hinkalHelper() == HinkalHelper` and `HinkalHelper.hinkalAddress() == Hinkal` (`true`)
- **Wallet-to-Emporium Pointer Verified**: `HinkalWallet.emporium() == Emporium` (`true`)
- **Live Hinkal Pool Root (`Hinkal.getRootHash()`)**: `0x05d2f2a4df9c5b0632327d4bbd68391a0061ea037e429a605fea8f1cb685d562`
- **Live Authorized BSC Relayers (`HinkalHelper.getRelayStore()`)**: `2` active relayers (`1,403` combined live BSC Mainnet relayed transactions):
  - Relayer #1: `0xE6bDF21Ecd55358aF595D3f5Eea912A8e82ECA5e` (`0.187326897576285922 BNB`, `595` txs)
  - Relayer #2: `0xB8D5E90d8Baf0650e5b9D6bb988C6dd206F4BaaD` (`0.104516746071438541 BNB`, `808` txs)
- **Receipt SHA-256**: `ca59fff6b974cef3bd54d1c47e33c511f548f22db8fc088a9e21e0c8276dd272`

| Hinkal Contract | BSC Mainnet (56) Address | Live Bytecode | On-Chain Balance |
| --- | --- | --- | --- |
| `Hinkal` (Core Pool) | `0x7cb60446d7635C68EDf1c568cac74A1f98c1Cfa4` | `22,454 B` | `0.548052934533696781 BNB` |
| `HinkalHelper` | `0x22EC8949E47795E01A8e42D60f7681075071fD95` | `14,428 B` | `0 BNB` |
| `HinkalWrapper` | `0x0fAb8C78cC588D2dc2B96971685747FC980c08fb` | `5,611 B` | `0 BNB` |
| `HinkalWallet` | `0xb34e79F356aBd059DF1B1ef0A136Db65f6659e49` | `3,589 B` | `0 BNB` |
| `Emporium` | `0x0AEcD18E04FB5263155476059fDcAA41a8efF0F9` | `2,227 B` | `0 BNB` |

---

## 3. Architecture & Cryptographic Specification

### 3.1 Four Complete Hinkal Transaction Modes (`ShieldMode`)

| Mode | Name | Routing Destination | Public Recipient Rule |
| --- | --- | --- | --- |
| `0` | `PUBLIC_TO_PRIVATE` | `shieldedSettlementSink` | Enforced `address(0)` |
| `1` | `PRIVATE_TO_PRIVATE` | `shieldedSettlementSink` | Enforced `address(0)` |
| `2` | `PRIVATE_TO_PUBLIC` | `req.publicRecipient` | Enforced non-zero address |
| `3` | `PUBLIC_TO_PUBLIC_PRIVATE_ROUTE` | `req.publicRecipient` | Enforced non-zero address |

### 3.2 Exact Privacy Boundary Matrix (What Stays Private vs What Remains Public)

| Mode | What Stays Private (Shielded / Off-Chain) | What Remains Public (BNB Ledger) |
| --- | --- | --- |
| `0` `PUBLIC_TO_PRIVATE` | Beneficiary stealth identity (`recipientStealthHash`), invoice memo, downstream Hinkal spend graph, auditor viewing secret | `policyId`, gross/fee/net amounts, relayer, `complianceEpoch`, `hinkalPoolRoot`, opaque 32-byte digests |
| `1` `PRIVATE_TO_PRIVATE` | Recipient public address (enforced `0x0`), counterparty graph, invoice terms, internal note splits, viewing secret | Opaque `policyId`, `nullifierHash`, `commitmentHash`, `disclosureTag`, `envelopeHash`, relayer & cap accounting |
| `2` `PRIVATE_TO_PUBLIC` | Originating shielded note set, full corporate treasury balance, gas-paying identity of agent/principal, invoice line items | Destination merchant `publicRecipient`, `netAmountWei`, `relayerFeeWei`, `relayer`, policy compliance attestation |
| `3` `PUBLIC_TO_PUBLIC_PRIVATE_ROUTE` | Principal EOA identity (funded in separate tx), off-chain invoice metadata, cross-invoice routing memo | Separate escrow funding tx, relayer checkout tx to `publicRecipient`, gross/net/fee amounts, opaque digests |

*Trade-off Transparency*: On-chain budget enforcement (`maxPerTxWei`, `maxWindowWei`, `maxRelayerFeeBps`) intentionally keeps settlement amounts visible to `HinkalShieldGuard` so a compromised AI agent cannot exceed treasury caps; timing correlation across funding and checkout is mitigated by cohort batching and split notes (`1..8`).

### 3.3 Exact Domain-Separated Keccak-256 Formulas (3-Way Solidity == TS == Browser Parity)

All hashes use static 32-byte ABI word encoding (`abi.encode` / `encodeAbiParameters` / pure-JS 32-byte word packing) and **cryptographically separate two independent 256-bit CSPRNG salts** (`blindingSalt !== nullifierSalt`) so plaintext on-chain `req.nullifierSalt` calldata can NEVER enable offline dictionary attacks against `commitmentHash` or `disclosureTag`:

- `ENVELOPE_DOMAIN = keccak256("HINKALSHIELD_BNB_ENVELOPE_V1")`
- `COMMITMENT_DOMAIN = keccak256("HINKALSHIELD_BNB_COMMITMENT_V1")`
- `NULLIFIER_DOMAIN = keccak256("HINKALSHIELD_BNB_NULLIFIER_V1")`
- `DISCLOSURE_DOMAIN = keccak256("HINKALSHIELD_BNB_DISCLOSURE_V1")`
- `policyId = keccak256(abi.encode(chainId, guardAddress, principal, agent, policySalt))`
- `commitmentHash = keccak256(abi.encode(COMMITMENT_DOMAIN, mode, netAmountWei, recipientStealthHash, blindingSalt))` *(private off-chain `blindingSalt`)*
- `disclosureTag = keccak256(abi.encode(DISCLOSURE_DOMAIN, policyId, mode, netAmountWei, recipientStealthHash, invoiceMemoHash, viewingKeyCommitment, blindingSalt))` *(private off-chain `blindingSalt`)*
- `nullifierHash = keccak256(abi.encode(NULLIFIER_DOMAIN, chainId, guardAddress, policyId, complianceEpoch, commitmentHash, nullifierSalt))` *(independent public on-chain `nullifierSalt`)*
- `envelopeHash = keccak256(abi.encode(ENVELOPE_DOMAIN, chainId, guardAddress, policyId, complianceEpoch, hinkalPoolRoot, mode, grossAmountWei, relayerFeeWei, relayer, publicRecipient, deadline, commitmentHash, disclosureTag, nullifierHash))`

### 3.4 Security & Zero-Lock Guarantees (`HinkalShieldGuard.sol`)

1. **Strict Latest-Root Compliance & Pool Root**: `rotateComplianceRoot(newRoot)` increments `complianceEpoch` and overwrites `latestComplianceRoot`; any settlement referencing a superseded epoch or root reverts (`StaleComplianceEpoch` / `StaleComplianceRoot`).
2. **Gasless Relayer Anti-Tampering (Low-S EIP-191 ECDSA)**: Authorized relayers submit on behalf of agents only with a low-`s` (`s <= SECP256K1_HALF_ORDER`) ECDSA signature from `policy.agent` over `envelopeHash`, binding `relayer`, `publicRecipient`, `deadline`, `chainId`, and `guardAddress`.
3. **Zero Permanently Locked Funds**: Bare native transfers revert (`DirectNativeDepositDisabled`). Every wei deposited into `policy.escrowWei` is either settled, returned to `principal` via `withdrawUnusedEscrow` (works even after `revokePolicy`), or accrued in pull-payment `pendingRelayerFees[relayer]` (claimable via `claimRelayerFees` even after relayer delisting). Invariant `address(guard).balance == totalEscrowWei + totalPendingRelayerFeesWei` drains cleanly to `0 wei`.
4. **CEI + Non-Reentrant**: All state updates precede external `.call{value: ...}("")` transfers, guarded by `nonReentrant` (`ReentrancyBlocked()`).

### 3.5 Deterministic Exact-`BigInt` Relayer & Anonymity Economics

Zero hardcoded magic percentages:

- `relayerFeeWei = (grossAmountWei * relayerFeeBps) / 10_000`
- `netShieldedWei = grossAmountWei - relayerFeeWei`
- `estimatedGasWei = modeGasUnits(mode) * gasPriceGwei * 10^9` (`185k / 245k / 215k / 275k` gas for modes `0 / 1 / 2 / 3`)
- `relayerNetMarginWei = relayerFeeWei - estimatedGasWei`
- `effectiveAnonymitySet = liveRelayerCount * poolCohortSize * splitNotesCount`
- `shannonEntropyMilliBits = round(log2(effectiveAnonymitySet) * 1000)`
- `singleTxLinkabilityBps = ceil(10_000 / effectiveAnonymitySet)`

### 3.6 Hinkal SDK, API, WaaS & MCP Agentic Integration Surface

HinkalShield BNB is designed as a drop-in **CFO policy guardrail & MCP tool layer** sitting directly above **Hinkal SDK / API / WaaS** and Hinkal's live BSC contracts (`IHinkalCore`, `IHinkalHelper`, `IHinkalWallet`):

| Integration Layer | Concrete Surface in HinkalShield BNB | Role in Agentic Private Payments |
| :--- | :--- | :--- |
| **Hinkal On-Chain Core & Relayer API** | `syncFromLiveHinkal()` reads live `Hinkal.getRootHash()` (`0x05d2f2...`) and `HinkalHelper.getRelayStore()` (`2` live BSC relayers, `1,403` relayed txs) | Anchors every shielded settlement envelope to real BSC Hinkal state and live relayer allowlists |
| **Hinkal SDK / WaaS Guardrail Wrapper** | `HinkalShieldGuard.sol` + TypeScript SDK (`src/policy.ts`, `src/crypto.ts`, `src/economics.ts`) enforcing `maxPerTxWei`, `maxWindowWei`, `maxRelayerFeeBps`, and 4-mode routing (`0..3`) | Lets WaaS / corporate treasury wallets delegate bounded private spending to AI agents without exposing principal treasury keys |
| **MCP (Model Context Protocol) Tool Schema** | Deterministic CLI commands (`verify-live`, `build-envelope`, `golden`) map `1:1` to 4 read/prepare MCP tools: `hinkal_quote_shielded_payment`, `hinkal_build_dual_salt_envelope`, `hinkal_verify_policy_limits`, and `hinkal_audit_selective_disclosure` | Gives Claude / Cursor / autonomous treasury agents structured, schema-validated private BSC payment preparation where private `blindingSalt` and viewing secrets stay strictly off-chain |

---

## 4. Verified Contract Sizes, Gas Report & Test Matrix (`29 / 29 PASS`)

### 4.1 Exact Foundry Contract Sizes (`forge build --offline --sizes`, Solc `0.8.24`, `via_ir = false`)

| Contract | Runtime Size (EIP-170) | Runtime Margin | Initcode Size (EIP-3860) | Initcode Margin |
| --- | --- | --- | --- | --- |
| `HinkalShieldGuard` | **`13,783 B`** (`56.1%` of `24,576 B`) | `10,793 B` | **`14,844 B`** (`30.2%` of `49,152 B`) | `34,308 B` |

*Note*: Foundry `--gas-report` reports total deployment transaction payload (initcode + ABI constructor arguments) as `15,132 B` (`3,208,110 gas`).

### 4.2 Measured Gas Profile (`forge test --offline -vv --gas-report`, `20/20 PASS` in `163.43 ms`)

| Function | Min Gas | Avg Gas | Median Gas | Max Gas |
| --- | --- | --- | --- | --- |
| `registerAgentPolicy` | `223,026` | `239,176` | `240,126` | `240,126` |
| `fundPolicy` | `38,666` | `38,666` | `38,666` | `38,666` |
| `executeShieldedPayment` | `53,011` | `250,142` | `93,660` | `491,464` |
| `withdrawUnusedEscrow` | `66,907` | `66,907` | `66,907` | `66,907` |
| `claimRelayerFees` | `63,224` | `65,415` | `63,224` | `71,990` |
| `syncFromLiveHinkal` | `34,061` | `49,565` | `49,565` | `65,069` |
| `rotateComplianceRoot` | `35,592` | `35,592` | `35,592` | `35,592` |
| `revokePolicy` | `30,977` | `39,527` | `39,527` | `48,077` |

### 4.3 Pinned 3-Way Cross-Language Golden Vector (`chainId = 97`, `guard = 0x0000...9009`)

Verified identically across Solidity (`vm.etch` in `test_CrossLanguageTsSolidityGoldenVectorParity`), TypeScript (`viem`), and Browser (`docs/app.js` pure-JS `BigInt` Keccak-256) using independent dual salts (`blindingSalt = 0xcccc...`, `nullifierSalt = 0xdddd...`):

- `policyId`: `0xb28c2ad180f6bba0afb6bec7e0e527fade966f9ab467a7d04dc804fef3e6e519`
- `commitmentHash`: `0x4d017a803db64c18bc3a66511404f1ba29e14594bf7e6d6cbd0283667a37cbad`
- `disclosureTag`: `0x59e6014a88a03f945b168546019c4c0c89eac48c92860081fb15fb8f743ead98`
- `nullifierHash`: `0x33ecf2977937fa63953cfb62c70c68f91b6342cb77cf7f05e12658bb87cc4c34`
- `envelopeHash`: `0x0043135256edcc7ef102331fa29f946383f9e8d5f8ceba74472e24ab8f7b4001`

---

## 5. Quickstart (Reproduce Everything Locally)

```bash
# 1. Install dependencies (Node.js >= 20)
npm install --ignore-scripts

# 2. Build TypeScript SDK & run all 9 TypeScript + CLI integration tests
npm run check

# 3. Inspect CLI help & bounds
npm run cli -- --help

# 4. Run live read-only BNB Smart Chain (56 + 97) Hinkal verification ($0 gas)
npm run verify:live

# 5. Build a dual-256-bit CSPRNG shielded envelope (private blindingSalt stays off-chain; raw viewing secret omitted)
npm run cli -- build-envelope --mode 2 --amount-bnb 0.25 --fee-bps 40 --gas-gwei 3 --pool-cohort 64 --split-notes 2

# 6. Emit the pinned 3-way Solidity / TypeScript / Browser golden vector
npm run golden

# 7. Run offline Foundry smart contract suite (20 tests + sizes, zero external libs)
cd contracts
forge test --offline -vv --gas-report
forge build --offline --sizes
```

### Live GitHub Pages Studio (`docs/`)

Open the live deployment at [https://duongynhi000006-tech.github.io/hinkalshield-bnb/](https://duongynhi000006-tech.github.io/hinkalshield-bnb/) (or serve `docs/` locally with any static server):

- Zero external CDN scripts, strict Content-Security-Policy (`default-src 'self'; script-src 'self'; style-src 'self'`), inline SVG favicon, zero horizontal overflow across `1440x900` desktop and `390x844` mobile viewports.

---

## 6. Repository Structure

- `contracts/src/interfaces/IHinkalProtocol.sol` — Live BSC Hinkal interfaces (`IHinkalCore`, `IHinkalHelper`, `IHinkalWallet`) and shared guardrail types.
- `contracts/src/HinkalShieldGuard.sol` — Solidity `0.8.24` non-custodial zero-lock guardrail, 4-mode relayer router, revocable compliance verifier, and selective-disclosure registry.
- `contracts/test/HinkalShieldGuard.t.sol` — `20` offline Foundry unit, security, dual-salt, reentrancy, zero-lock, and 3-way golden parity tests.
- `src/` — TypeScript SDK (`constants.ts`, `crypto.ts`, `economics.ts`, `policy.ts`, `golden.ts`, `liveVerify.ts`, `cli.ts`) and `src/test/hinkalshield.test.ts` (`9` tests).
- `reports/hinkalshield_bnb_verified_receipt.json` & `docs/data/verified_hinkal_receipt.json` — Bit-exact live read-only BSC Mainnet (`56`) + Testnet (`97`) verification receipt.
- `docs/` — Strict-CSP static web studio (`index.html`, `styles.css`, `app.js`), `DEMO_VIDEO_SCRIPT_3MIN.md`, and `X_POST_DRAFT.md`.

---

## 7. License

MIT License — see [LICENSE](./LICENSE).
