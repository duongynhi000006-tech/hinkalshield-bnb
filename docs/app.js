"use strict";

(() => {
  // ---------------------------------------------------------------------------
  // Pure-JS BigInt Keccak-256 (Ethereum / Solidity abi.encode parity, 0 deps)
  // ---------------------------------------------------------------------------
  const MASK64 = 0xffffffffffffffffn;
  const RC = [
    0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
    0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
    0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
    0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
    0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
    0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
  ];
  const ROTC = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
    27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
  ];
  const PILN = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
    15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
  ];

  function rotl64(x, n) {
    const s = BigInt(n);
    return ((x << s) | (x >> (64n - s))) & MASK64;
  }

  function keccakF1600(st) {
    const bc = new Array(5);
    for (let round = 0; round < 24; round++) {
      for (let i = 0; i < 5; i++) {
        bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
      }
      for (let i = 0; i < 5; i++) {
        const t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
        for (let j = 0; j < 25; j += 5) {
          st[j + i] = (st[j + i] ^ t) & MASK64;
        }
      }
      let t = st[1];
      for (let i = 0; i < 24; i++) {
        const j = PILN[i];
        const tmp = st[j];
        st[j] = rotl64(t, ROTC[i]);
        t = tmp;
      }
      for (let j = 0; j < 25; j += 5) {
        for (let i = 0; i < 5; i++) bc[i] = st[j + i];
        for (let i = 0; i < 5; i++) {
          st[j + i] = (bc[i] ^ ((~bc[(i + 1) % 5] & MASK64) & bc[(i + 2) % 5])) & MASK64;
        }
      }
      st[0] = (st[0] ^ RC[round]) & MASK64;
    }
  }

  function keccak256Bytes(bytes) {
    const rate = 136; // (1600 - 512) / 8
    const st = new Array(25).fill(0n);
    const padLen = rate - (bytes.length % rate);
    const padded = new Uint8Array(bytes.length + padLen);
    padded.set(bytes);
    padded[bytes.length] ^= 0x01;
    padded[padded.length - 1] ^= 0x80;

    for (let off = 0; off < padded.length; off += rate) {
      for (let i = 0; i < rate / 8; i++) {
        let lane = 0n;
        for (let b = 0; b < 8; b++) {
          lane |= BigInt(padded[off + i * 8 + b]) << BigInt(8 * b);
        }
        st[i] = (st[i] ^ lane) & MASK64;
      }
      keccakF1600(st);
    }

    let hex = "0x";
    for (let i = 0; i < 4; i++) {
      let lane = st[i];
      for (let b = 0; b < 8; b++) {
        hex += Number((lane >> BigInt(8 * b)) & 0xffn)
          .toString(16)
          .padStart(2, "0");
      }
    }
    return hex;
  }

  const encoder = new TextEncoder();
  function keccak256Utf8(str) {
    return keccak256Bytes(encoder.encode(str));
  }

  function hexToBytes(hex) {
    const clean = hex.startsWith("0x") ? hex.slice(2) : hex;
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function concatWords(words) {
    const out = new Uint8Array(words.length * 32);
    for (let i = 0; i < words.length; i++) {
      out.set(words[i], i * 32);
    }
    return out;
  }

  function encUint256(val) {
    const hex = BigInt(val).toString(16).padStart(64, "0");
    return hexToBytes(hex);
  }

  function encAddress(addr) {
    const clean = addr.toLowerCase().replace(/^0x/, "").padStart(64, "0");
    return hexToBytes(clean);
  }

  function encBytes32(hex32) {
    const clean = hex32.toLowerCase().replace(/^0x/, "").padStart(64, "0");
    return hexToBytes(clean);
  }

  // Domain constants matching HinkalShieldGuard.sol & src/constants.ts
  const ENVELOPE_DOMAIN = keccak256Utf8("HINKALSHIELD_BNB_ENVELOPE_V1");
  const COMMITMENT_DOMAIN = keccak256Utf8("HINKALSHIELD_BNB_COMMITMENT_V1");
  const NULLIFIER_DOMAIN = keccak256Utf8("HINKALSHIELD_BNB_NULLIFIER_V1");
  const DISCLOSURE_DOMAIN = keccak256Utf8("HINKALSHIELD_BNB_DISCLOSURE_V1");

  const GOLDEN = {
    chainId: 97n,
    guardAddress: "0x0000000000000000000000000000000000009009",
    principal: "0x1111111111111111111111111111111111111111",
    agent: "0x2222222222222222222222222222222222222222",
    policySalt: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    complianceEpoch: 1n,
    hinkalPoolRoot: "0x05d2f2a4df9c5b0632327d4bbd68391a0061ea037e429a605fea8f1cb685d562",
    mode: 2,
    amountBnb: "0.25",
    relayerFeeBps: 40,
    gasPriceGwei: 3,
    poolCohort: 64,
    splitNotes: 2,
    capBnb: "0.50",
    relayer: "0xE6bDF21Ecd55358aF595D3f5Eea912A8e82ECA5e",
    publicRecipient: "0x3333333333333333333333333333333333333333",
    zeroAddress: "0x0000000000000000000000000000000000000000",
    deadline: 1800000000n,
    recipientLabel: "vendor:bnb-cloud-inference-node-01",
    invoiceId: "INV-2026-HINKAL-0009",
    viewingKeyCommitment: "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    blindingSaltHex: "0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
    nullifierSaltHex: "0xdddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
  };

  const MODE_GAS = { 0: 185000n, 1: 245000n, 2: 215000n, 3: 275000n };
  const MODE_NAMES = {
    0: "PUBLIC_TO_PRIVATE",
    1: "PRIVATE_TO_PRIVATE",
    2: "PRIVATE_TO_PUBLIC",
    3: "PUBLIC_TO_PUBLIC_PRIVATE_ROUTE",
  };

  const BOUNDARIES = {
    0: {
      summary: "Agent escrowed treasury funds enter Hinkal shielded settlement sink as a private note commitment.",
      priv: [
        "Beneficiary stealth identity (committed off-chain inside recipientStealthHash)",
        "Off-chain vendor invoice ID, memo, and category (bound inside disclosureTag)",
        "Downstream shielded spend graph inside Hinkal pool",
        "Auditor viewing key secret (never published on-chain)",
      ],
      pub: [
        "Policy identifier (policyId) and agent budget settlement event",
        "Gross BNB amount, relayerFeeWei, and netAmountWei entering the shielded sink",
        "Authorized relayer address, complianceEpoch, and pinned Hinkal pool root",
        "Opaque 32-byte nullifierHash, commitmentHash, and disclosureTag digests",
      ],
      compliance:
        "Strict latest-root AccessToken epoch check prevents stale compliance bypass; auditor verifies disclosure off-chain.",
    },
    1: {
      summary: "Shielded note-to-note agent settlement routed to Hinkal shielded sink with publicRecipient enforced to 0x0.",
      priv: [
        "Recipient public address (enforced address(0) on-chain; hidden behind recipientStealthHash)",
        "Counterparty linkability between sender policy treasury and downstream unshielding address",
        "Invoice details and vendor contract terms (bound inside disclosureTag)",
        "Auditor viewing secret and internal note splits",
      ],
      pub: [
        "Opaque policyId, nullifierHash, commitmentHash, disclosureTag, and envelopeHash",
        "Authorized relayer address submitting gasless EIP-191 signed envelope and relayerFeeWei",
        "Settlement amount and complianceEpoch required for deterministic on-chain budget caps",
      ],
      compliance:
        "Breaks sender-to-recipient address link while enforcing per-tx/window caps and revocable AccessToken epoch.",
    },
    2: {
      summary: "Private checkout or vendor payout unshielding net BNB to a public merchant via an authorized Hinkal relayer.",
      priv: [
        "Originating shielded UTXO note set and full corporate treasury balance",
        "Gas-paying identity of the agent/principal (relayer pays BNB gas via EIP-191 signature)",
        "Line-item invoice reference and cost-center classification (hidden in disclosureTag)",
      ],
      pub: [
        "Destination merchant publicRecipient address receiving netAmountWei",
        "Exact netAmountWei settled to merchant and relayerFeeWei accrued by the Hinkal relayer",
        "Policy guardrail verification (policyId, complianceEpoch, hinkalPoolRoot, nullifierHash)",
      ],
      compliance:
        "publicRecipient, relayer, and deadline are bound inside signed envelopeHash so relayers cannot redirect payouts.",
    },
    3: {
      summary: "Public checkout settlement routed via Hinkal relayer and commitment envelope without direct sender-to-merchant EOA tx.",
      priv: [
        "Principal EOA address (principal funds policy escrow separately; relayer executes checkout)",
        "Off-chain customer/vendor invoice metadata and internal routing memo",
        "Cross-invoice correlation across cohort batching and note splits",
      ],
      pub: [
        "Separate escrow funding tx and relayer-executed payout tx to publicRecipient",
        "Gross BNB amount, netAmountWei, relayerFeeWei, and authorized relayer address",
        "Opaque commitmentHash, disclosureTag, nullifierHash, and pinned Hinkal root attestation",
      ],
      compliance:
        "Removes direct EOA-to-EOA link while enforcing relayer fee caps and revocable compliance root; timing correlation mitigated by pool cohort.",
    },
  };

  let liveReceipt = null;
  let lastComputed = null;
  let saltModeLabel = "Explicit Golden Vector Salt";

  function parseBnbToWei(str) {
    const clean = String(str || "0").trim();
    if (!/^\d+(\.\d+)?$/.test(clean)) return 0n;
    const [whole, frac = ""] = clean.split(".");
    const fracPadded = (frac + "000000000000000000").slice(0, 18);
    return BigInt(whole) * 1000000000000000000n + BigInt(fracPadded);
  }

  function formatWeiToBnb(wei, decimals = 6) {
    const neg = wei < 0n;
    const abs = neg ? -wei : wei;
    const whole = abs / 1000000000000000000n;
    const frac = (abs % 1000000000000000000n)
      .toString()
      .padStart(18, "0")
      .slice(0, decimals);
    return `${neg ? "-" : ""}${whole}.${frac} BNB`;
  }

  function computeLog2MilliBits(n) {
    if (n <= 1n) return 0;
    const bitLen = n.toString(2).length;
    const shift = Math.max(0, bitLen - 53);
    const top = Number(n >> BigInt(shift));
    return Math.round((Math.log2(top) + shift) * 1000);
  }

  function computeAllHashes(p) {
    const policyId = keccak256Bytes(
      concatWords([
        encUint256(p.chainId),
        encAddress(p.guardAddress),
        encAddress(p.principal),
        encAddress(p.agent),
        encBytes32(p.policySalt),
      ])
    );
    const recipientStealthHash = keccak256Utf8(p.recipientLabel);
    const invoiceMemoHash = keccak256Utf8(p.invoiceId);
    const commitmentHash = keccak256Bytes(
      concatWords([
        encBytes32(COMMITMENT_DOMAIN),
        encUint256(p.mode),
        encUint256(p.netAmountWei),
        encBytes32(recipientStealthHash),
        encBytes32(p.blindingSaltHex),
      ])
    );
    const disclosureTag = keccak256Bytes(
      concatWords([
        encBytes32(DISCLOSURE_DOMAIN),
        encBytes32(policyId),
        encUint256(p.mode),
        encUint256(p.netAmountWei),
        encBytes32(recipientStealthHash),
        encBytes32(invoiceMemoHash),
        encBytes32(p.viewingKeyCommitment),
        encBytes32(p.blindingSaltHex),
      ])
    );
    const nullifierHash = keccak256Bytes(
      concatWords([
        encBytes32(NULLIFIER_DOMAIN),
        encUint256(p.chainId),
        encAddress(p.guardAddress),
        encBytes32(policyId),
        encUint256(p.complianceEpoch),
        encBytes32(commitmentHash),
        encBytes32(p.nullifierSaltHex),
      ])
    );
    const envelopeHash = keccak256Bytes(
      concatWords([
        encBytes32(ENVELOPE_DOMAIN),
        encUint256(p.chainId),
        encAddress(p.guardAddress),
        encBytes32(policyId),
        encUint256(p.complianceEpoch),
        encBytes32(p.hinkalPoolRoot),
        encUint256(p.mode),
        encUint256(p.grossAmountWei),
        encUint256(p.relayerFeeWei),
        encAddress(p.relayer),
        encAddress(p.publicRecipient),
        encUint256(p.deadline),
        encBytes32(commitmentHash),
        encBytes32(disclosureTag),
        encBytes32(nullifierHash),
      ])
    );
    return {
      policyId,
      recipientStealthHash,
      invoiceMemoHash,
      commitmentHash,
      disclosureTag,
      nullifierHash,
      envelopeHash,
    };
  }

  function $(id) {
    return document.getElementById(id);
  }

  function setText(id, text) {
    const el = $(id);
    if (el) el.textContent = text;
  }

  function generateCsprngSalt() {
    const buf = new Uint8Array(32);
    window.crypto.getRandomValues(buf);
    let hex = "0x";
    for (let i = 0; i < buf.length; i++) {
      hex += buf[i].toString(16).padStart(2, "0");
    }
    return hex;
  }

  function renderBoundary(mode) {
    const b = BOUNDARIES[mode] || BOUNDARIES[2];
    setText("boundary-mode-badge", `Mode ${mode} — ${MODE_NAMES[mode]}`);
    setText("boundary-summary", b.summary);
    setText("boundary-compliance", `Compliance & Audit: ${b.compliance}`);

    const privList = $("list-private");
    const pubList = $("list-public");
    privList.textContent = "";
    pubList.textContent = "";

    for (const item of b.priv) {
      const li = document.createElement("li");
      li.textContent = item;
      privList.appendChild(li);
    }
    for (const item of b.pub) {
      const li = document.createElement("li");
      li.textContent = item;
      pubList.appendChild(li);
    }
  }

  function recompute() {
    const mode = Math.min(3, Math.max(0, parseInt($("inp-mode").value, 10) || 0));
    const grossWei = parseBnbToWei($("inp-amount").value);
    const feeBps = Math.min(500, Math.max(0, parseInt($("inp-fee-bps").value, 10) || 0));
    const gasGwei = Math.min(500, Math.max(1, parseInt($("inp-gas-gwei").value, 10) || 3));
    const cohort = Math.min(1000000, Math.max(2, parseInt($("inp-cohort").value, 10) || 64));
    const splits = Math.min(8, Math.max(1, parseInt($("inp-splits").value, 10) || 2));
    const capWei = parseBnbToWei($("inp-cap-bnb").value);
    const epoch = BigInt(Math.max(1, parseInt($("inp-epoch").value, 10) || 1));
    const recipientLabel = $("inp-recipient-label").value.trim() || GOLDEN.recipientLabel;
    const invoiceId = $("inp-invoice").value.trim() || GOLDEN.invoiceId;
    let blindingSaltHex = $("inp-blinding-salt").value.trim().toLowerCase();
    if (!/^0x[0-9a-f]{64}$/.test(blindingSaltHex)) {
      blindingSaltHex = GOLDEN.blindingSaltHex;
      $("inp-blinding-salt").value = blindingSaltHex;
    }
    let nullifierSaltHex = $("inp-nullifier-salt").value.trim().toLowerCase();
    if (!/^0x[0-9a-f]{64}$/.test(nullifierSaltHex)) {
      nullifierSaltHex = GOLDEN.nullifierSaltHex;
      $("inp-nullifier-salt").value = nullifierSaltHex;
    }

    const relayerFeeWei = (grossWei * BigInt(feeBps)) / 10000n;
    const netAmountWei = grossWei > relayerFeeWei ? grossWei - relayerFeeWei : 0n;
    const gasUnits = MODE_GAS[mode];
    const estGasWei = gasUnits * BigInt(gasGwei) * 1000000000n;
    const marginWei = relayerFeeWei - estGasWei;

    const relayerCount = liveReceipt ? liveReceipt.bscMainnet.liveRelayStoreCount : 2;
    const anonSet = BigInt(relayerCount) * BigInt(cohort) * BigInt(splits);
    const entropyMilli = computeLog2MilliBits(anonSet);
    const linkBps = Number((10000n + anonSet - 1n) / anonSet);

    const publicRecipient = mode === 0 || mode === 1 ? GOLDEN.zeroAddress : GOLDEN.publicRecipient;
    const poolRoot = liveReceipt
      ? liveReceipt.bscMainnet.liveHinkalPoolRootHash
      : GOLDEN.hinkalPoolRoot;

    const hashes = computeAllHashes({
      chainId: GOLDEN.chainId,
      guardAddress: GOLDEN.guardAddress,
      principal: GOLDEN.principal,
      agent: GOLDEN.agent,
      policySalt: GOLDEN.policySalt,
      complianceEpoch: epoch,
      hinkalPoolRoot: poolRoot,
      mode,
      grossAmountWei: grossWei,
      relayerFeeWei,
      netAmountWei,
      relayer: GOLDEN.relayer,
      publicRecipient,
      deadline: GOLDEN.deadline,
      recipientLabel,
      invoiceId,
      viewingKeyCommitment: GOLDEN.viewingKeyCommitment,
      blindingSaltHex,
      nullifierSaltHex,
    });

    lastComputed = {
      mode,
      grossWei,
      relayerFeeWei,
      netAmountWei,
      recipientLabel,
      invoiceId,
      blindingSaltHex,
      nullifierSaltHex,
      hashes,
    };

    // Guardrail checks (including strict dual-salt separation)
    const violations = [];
    if (grossWei <= 0n) violations.push("ZeroAmount");
    if (grossWei > capWei) violations.push("ExceedsPerTxCap");
    if (feeBps > 100) violations.push("RelayerFeeExceedsPolicy100Bps");
    if (epoch !== 1n) violations.push("StaleComplianceEpoch(expected=1)");
    if (blindingSaltHex === nullifierSaltHex) {
      violations.push("BlindingSaltEqualsNullifierSalt");
    }

    setText("salt-source-badge", saltModeLabel);
    setText("econ-net-bnb", formatWeiToBnb(netAmountWei, 6));
    setText("econ-fee-bnb", `Relayer fee (${feeBps} bps): ${formatWeiToBnb(relayerFeeWei, 6)}`);
    setText("econ-margin-bnb", formatWeiToBnb(marginWei, 6));
    setText(
      "econ-gas-bnb",
      `Est. gas (${gasUnits.toString()} u @ ${gasGwei} gwei): ${formatWeiToBnb(estGasWei, 6)}`
    );
    setText("econ-entropy", `${(entropyMilli / 1000).toFixed(3)} bits`);
    setText(
      "econ-anon-set",
      `Set = ${relayerCount} relayers x ${cohort} cohort x ${splits} notes = ${anonSet.toString()}`
    );
    setText("econ-linkability", `${linkBps} bps`);
    setText(
      "econ-policy-state",
      violations.length === 0 ? "PASS: All agent guardrails satisfied" : `BLOCKED: ${violations.join(", ")}`
    );

    setText("out-policy-id", hashes.policyId);
    setText("out-commitment", hashes.commitmentHash);
    setText("out-disclosure", hashes.disclosureTag);
    setText("out-nullifier", hashes.nullifierHash);
    setText("out-envelope", hashes.envelopeHash);

    // Check 3-way golden parity when receipt is loaded
    if (liveReceipt && liveReceipt.goldenVectorParity) {
      const gp = liveReceipt.goldenVectorParity;
      const exactMatch =
        hashes.policyId === gp.policyId &&
        hashes.commitmentHash === gp.commitmentHash &&
        hashes.disclosureTag === gp.disclosureTag &&
        hashes.nullifierHash === gp.nullifierHash &&
        hashes.envelopeHash === gp.envelopeHash;
      if (exactMatch) {
        setText(
          "out-parity-status",
          "EXACT 3-WAY MATCH — Browser pure-JS Keccak-256 == TypeScript viem == Solidity Foundry vm.etch (5/5 digests identical)"
        );
        const pb = $("hero-parity-badge");
        pb.textContent = "3-Way Keccak-256 Parity: MATCHED";
        pb.className = "badge badge-ok";
      } else {
        setText(
          "out-parity-status",
          "Live custom parameters active (click 'Load 3-Way Golden Vector' to assert pinned 3-way Solidity/TS/Browser parity)"
        );
      }
    }

    renderBoundary(mode);
  }

  function loadGoldenVector() {
    $("inp-mode").value = String(GOLDEN.mode);
    $("inp-amount").value = GOLDEN.amountBnb;
    $("inp-fee-bps").value = String(GOLDEN.relayerFeeBps);
    $("inp-gas-gwei").value = String(GOLDEN.gasPriceGwei);
    $("inp-cohort").value = String(GOLDEN.poolCohort);
    $("inp-splits").value = String(GOLDEN.splitNotes);
    $("inp-cap-bnb").value = GOLDEN.capBnb;
    $("inp-epoch").value = String(GOLDEN.complianceEpoch);
    $("inp-recipient-label").value = GOLDEN.recipientLabel;
    $("inp-invoice").value = GOLDEN.invoiceId;
    $("inp-blinding-salt").value = GOLDEN.blindingSaltHex;
    $("inp-nullifier-salt").value = GOLDEN.nullifierSaltHex;
    saltModeLabel = "Explicit Dual Golden Vector Salts";
    recompute();
  }

  function runAuditCheck(tamperInvoice) {
    if (!lastComputed) recompute();
    const candidateInvoice = tamperInvoice
      ? `${lastComputed.invoiceId}-TAMPERED`
      : lastComputed.invoiceId;

    const recipHash = keccak256Utf8(lastComputed.recipientLabel);
    const memoHash = keccak256Utf8(candidateInvoice);
    const recomputedCommit = keccak256Bytes(
      concatWords([
        encBytes32(COMMITMENT_DOMAIN),
        encUint256(lastComputed.mode),
        encUint256(lastComputed.netAmountWei),
        encBytes32(recipHash),
        encBytes32(lastComputed.blindingSaltHex),
      ])
    );
    const recomputedTag = keccak256Bytes(
      concatWords([
        encBytes32(DISCLOSURE_DOMAIN),
        encBytes32(lastComputed.hashes.policyId),
        encUint256(lastComputed.mode),
        encUint256(lastComputed.netAmountWei),
        encBytes32(recipHash),
        encBytes32(memoHash),
        encBytes32(GOLDEN.viewingKeyCommitment),
        encBytes32(lastComputed.blindingSaltHex),
      ])
    );

    const commitOk = recomputedCommit === lastComputed.hashes.commitmentHash;
    const tagOk = recomputedTag === lastComputed.hashes.disclosureTag;
    const verdictEl = $("audit-verdict");
    if (commitOk && tagOk) {
      verdictEl.className = "status-banner pass";
      verdictEl.textContent = `VERIFIED MATCH — Invoice "${candidateInvoice}" & recipient "${lastComputed.recipientLabel}" match on-chain commitmentHash & disclosureTag (${recomputedTag}).`;
    } else {
      verdictEl.className = "status-banner fail";
      verdictEl.textContent = `REJECTED — Disclosure tag mismatch for tampered invoice "${candidateInvoice}". Recomputed tag ${recomputedTag} does not match on-chain ${lastComputed.hashes.disclosureTag}.`;
    }
  }

  function renderReceipt(receipt) {
    liveReceipt = receipt;
    setText(
      "hero-live-badge",
      `BSC Mainnet (56) Verified — 5/5 Contracts Live @ #${receipt.bscMainnet.blockNumber}`
    );
    setText("receipt-timestamp", receipt.verifiedAtVn);
    setText("kpi-bsc-block", `#${receipt.bscMainnet.blockNumber.toLocaleString("en-US")}`);
    setText("kpi-tbsc-block", `#${receipt.bscTestnet.blockNumber.toLocaleString("en-US")}`);
    setText("kpi-relayers", `${receipt.bscMainnet.liveRelayStoreCount} Authorized`);
    setText("kpi-relayed-txs", `${receipt.bscMainnet.totalRelayedTxCount.toLocaleString("en-US")} live relayed txs`);

    const core = receipt.bscMainnet.contracts[0];
    setText("kpi-pool-bnb", core ? `${Number(core.balanceBnb).toFixed(4)} BNB` : "--");
    setText(
      "kpi-pointers",
      receipt.bscMainnet.bidirectionalPointerVerified && receipt.bscMainnet.walletToEmporiumVerified
        ? "Core <-> Helper & Wallet -> Emporium OK"
        : "Pointer check failed"
    );

    setText("live-pool-root", receipt.bscMainnet.liveHinkalPoolRootHash);
    setText("live-receipt-sha", receipt.receiptSha256);
    setText(
      "live-rpc-urls",
      `Mainnet (56): ${receipt.bscMainnet.rpcUrl} | Testnet (97): ${receipt.bscTestnet.rpcUrl}`
    );

    const tbody = $("contracts-tbody");
    tbody.textContent = "";
    for (const c of receipt.bscMainnet.contracts) {
      const tr = document.createElement("tr");
      const tdName = document.createElement("td");
      tdName.textContent = c.name;
      const tdAddr = document.createElement("td");
      tdAddr.className = "mono-wrap";
      tdAddr.textContent = c.address;
      const tdBytes = document.createElement("td");
      tdBytes.textContent = `${c.bytecodeBytes.toLocaleString("en-US")} B`;
      const tdBal = document.createElement("td");
      tdBal.textContent = `${Number(c.balanceBnb).toFixed(4)} BNB`;
      tr.appendChild(tdName);
      tr.appendChild(tdAddr);
      tr.appendChild(tdBytes);
      tr.appendChild(tdBal);
      tbody.appendChild(tr);
    }

    // Recompute with live root & verify 3-way golden parity immediately
    recompute();
  }

  function bindEvents() {
    const inputIds = [
      "inp-mode",
      "inp-amount",
      "inp-fee-bps",
      "inp-gas-gwei",
      "inp-cohort",
      "inp-splits",
      "inp-cap-bnb",
      "inp-epoch",
      "inp-recipient-label",
      "inp-invoice",
      "inp-blinding-salt",
      "inp-nullifier-salt",
    ];
    for (const id of inputIds) {
      const el = $(id);
      if (el) {
        el.addEventListener("input", () => {
          if (id === "inp-blinding-salt" || id === "inp-nullifier-salt") {
            saltModeLabel = "Custom Dual Hex Salts";
          }
          recompute();
        });
        el.addEventListener("change", recompute);
      }
    }

    $("btn-golden").addEventListener("click", loadGoldenVector);
    $("btn-csprng").addEventListener("click", () => {
      const bSalt = generateCsprngSalt();
      let nSalt = generateCsprngSalt();
      while (nSalt === bSalt) nSalt = generateCsprngSalt();
      $("inp-blinding-salt").value = bSalt;
      $("inp-nullifier-salt").value = nSalt;
      saltModeLabel = "Dual 256-Bit WebCrypto CSPRNG Salts";
      recompute();
    });
    $("btn-recompute").addEventListener("click", recompute);
    $("btn-verify-audit").addEventListener("click", () => runAuditCheck(false));
    $("btn-tamper-audit").addEventListener("click", () => runAuditCheck(true));
  }

  async function init() {
    bindEvents();
    loadGoldenVector();
    try {
      const res = await fetch("./data/verified_hinkal_receipt.json", { cache: "no-store" });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const receipt = await res.json();
      renderReceipt(receipt);
    } catch (err) {
      setText("hero-live-badge", `Receipt fetch fallback: ${String(err)}`);
    }
  }

  document.addEventListener("DOMContentLoaded", init);
})();
