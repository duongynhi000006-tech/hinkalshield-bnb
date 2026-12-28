# HinkalShield BNB v1.0.0 — 3-Minute Demo Video Script

Target duration: 2 minutes 35 seconds (strictly under the 3-minute HackQuest Hinkal Track cap).
Audience: Hinkal Protocol and BNB Chain Privacy Hackathon judges.

---

## Segment 1 — The Problem and Real-World Motivation (0:00 to 0:30)

- Visual: Open the HinkalShield BNB Studio home view with the live BSC Mainnet verification banner at the top.
- Narration:
  "Autonomous AI agents and on-chain treasury bots on BNB Chain face a privacy paradox. On public BSC, every vendor payment or inference payout exposes the full corporate treasury balance, payment cadence, and supplier graph to competitors and MEV bots. Yet handing an AI agent an unconstrained private wallet is equally dangerous: a rogue prompt or compromised relayer could drain funds, overpay fees, or break regulatory auditability."

## Segment 2 — Live BNB Smart Chain Hinkal Infrastructure Proof (0:30 to 1:05)

- Visual: Scroll to Section 1 showing the read-only BSC Mainnet (56) and BSC Testnet (97) verification table.
- Narration:
  "HinkalShield BNB anchors directly to Hinkal Protocol's live BNB Smart Chain Mainnet infrastructure. Using read-only zero-gas RPC verification, our CLI probes all five deployed Hinkal contracts on Chain ID 56: Hinkal core pool, HinkalHelper, HinkalWrapper, HinkalWallet, and Emporium. It cross-verifies the live bidirectional pointer between Hinkal and HinkalHelper, reads the active BN254 Merkle pool root, and loads both live authorized BSC relayers from getRelayStore, which have already settled over 1,400 mainnet transactions."

## Segment 3 — Four-Mode Hinkal Flows, Agent Guardrails, and Zero-Lock Solidity (1:05 to 1:50)

- Visual: Switch through all four modes in Section 2 (PUBLIC_TO_PRIVATE, PRIVATE_TO_PRIVATE, PRIVATE_TO_PUBLIC, and PUBLIC_TO_PUBLIC_PRIVATE_ROUTE), click Generate Dual 256-Bit CSPRNG Salts, then click Load 3-Way Golden Vector.
- Narration:
  "Our Solidity 0.8.24 HinkalShieldGuard contract enforces per-transaction caps, rolling spending windows, allowed flow bitmasks, strict latest-root AccessToken compliance epochs with zero stale-root bypass, and EIP-191 low-s ECDSA relayer signatures that bind recipient and deadline against tampering. Crucially, our cryptographic envelope strictly separates an off-chain 256-bit blinding salt from the public on-chain nullifier salt so on-chain calldata can never be used to dictionary-attack recipient labels or invoices. Every deposited BNB remains non-custodial with zero lock: principals can revoke a policy and withdraw 100 percent of unused escrow, and relayers can always claim earned fees down to zero wei. Clicking Load 3-Way Golden Vector computes pure-JavaScript Keccak-256 hashes right in the browser that match our TypeScript SDK and our offline Foundry vm.etch tests bit for bit."

## Segment 4 — Privacy Boundaries and Auditor Selective Disclosure (1:50 to 2:35)

- Visual: Scroll to Section 3 showing What Stays Private vs What Remains Public, click Verify Matching Auditor Disclosure (green pass), then click Simulate Tampered Invoice (red reject). Finish on terminal showing 20 Foundry tests and 9 TypeScript tests passing.
- Narration:
  "Section 3 explicitly maps what stays private versus what remains public for each Hinkal mode. Finally, compliance auditors verify off-chain invoice and vendor records against the on-chain disclosureTag without ever exposing raw viewing secrets. A matching invoice passes deterministically, while even a one-character tamper fails immediately. Backed by 20 offline Foundry tests, 9 TypeScript and CLI tests, and a live read-only BSC verification receipt, HinkalShield BNB brings compliant, policy-guarded agentic private payments to BNB Chain."
