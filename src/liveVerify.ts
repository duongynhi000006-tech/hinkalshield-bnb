import { createHash } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import { dirname } from "node:path";
import {
  createPublicClient,
  formatEther,
  getAddress,
  http,
  keccak256,
  parseAbi,
  type Address,
  type Hex,
} from "viem";
import { bsc, bscTestnet } from "viem/chains";
import {
  BSC_MAINNET_CHAIN_ID,
  BSC_TESTNET_CHAIN_ID,
  DEFAULT_BSC_MAINNET_RPCS,
  DEFAULT_BSC_TESTNET_RPCS,
  HINKAL_BSC_MAINNET_CONTRACTS,
  PACKAGE_VERSION,
} from "./constants.js";
import { computeGoldenVector } from "./golden.js";

const HINKAL_CORE_ABI = parseAbi([
  "function getRootHash() view returns (bytes32)",
  "function hinkalHelper() view returns (address)",
  "function owner() view returns (address)",
]);

const HINKAL_HELPER_ABI = parseAbi([
  "function hinkalAddress() view returns (address)",
  "function getRelayStore() view returns (address[])",
  "function owner() view returns (address)",
]);

const HINKAL_OWNER_ABI = parseAbi(["function owner() view returns (address)"]);
const HINKAL_WALLET_ABI = parseAbi(["function emporium() view returns (address)"]);

export interface VerifiedContractProbe {
  name: string;
  address: Address;
  deployed: boolean;
  bytecodeBytes: number;
  codeHash: Hex;
  balanceWei: string;
  balanceBnb: string;
  owner: Address | null;
}

export interface VerifiedRelayerProbe {
  address: Address;
  balanceWei: string;
  balanceBnb: string;
  txCount: number;
}

export interface LiveHinkalReceipt {
  schema: "hinkalshield-bnb-live-receipt/v1";
  version: string;
  verifiedAtVn: string;
  mode: "read-only-live-rpc-zero-gas";
  bscMainnet: {
    chainId: number;
    rpcUrl: string;
    blockNumber: number;
    gasPriceWei: string;
    bidirectionalPointerVerified: boolean;
    walletToEmporiumVerified: boolean;
    liveHinkalPoolRootHash: Hex;
    contracts: VerifiedContractProbe[];
    liveRelayStoreCount: number;
    liveRelayers: VerifiedRelayerProbe[];
    totalRelayedTxCount: number;
  };
  bscTestnet: {
    chainId: number;
    rpcUrl: string;
    blockNumber: number;
    gasPriceWei: string;
  };
  goldenVectorParity: {
    chainId: string;
    guardAddress: Address;
    policyId: Hex;
    commitmentHash: Hex;
    disclosureTag: Hex;
    nullifierHash: Hex;
    envelopeHash: Hex;
  };
  receiptSha256: string;
}

export function formatVietnamTimestamp(date: Date): string {
  // Always format strictly in Vietnam Time (+07:00, gio VN)
  const vnMs = date.getTime() + 7 * 60 * 60 * 1000;
  const d = new Date(vnMs);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(
    d.getUTCHours()
  )}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())} +07:00 (gio VN)`;
}

async function connectWithFallback<T>(
  urls: readonly string[],
  fn: (rpcUrl: string) => Promise<T>
): Promise<{ rpcUrl: string; value: T }> {
  const errs: string[] = [];
  for (const rpcUrl of urls) {
    try {
      const value = await fn(rpcUrl);
      return { rpcUrl, value };
    } catch (err) {
      errs.push(`${rpcUrl}: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  throw new Error(`All RPC endpoints failed:\n${errs.join("\n")}`);
}

export function assertSafePublicHttpsUrl(rawUrl: string, label: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`${label} must be a valid URL`);
  }
  if (parsed.protocol !== "https:") {
    throw new Error(`${label} must use https:// (got ${parsed.protocol})`);
  }
  if (parsed.username || parsed.password) {
    throw new Error(`${label} must not contain embedded userinfo credentials`);
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (
    !host ||
    host === "localhost" ||
    host === "0.0.0.0" ||
    host === "::1" ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.includes("metadata") ||
    /^127\./.test(host) ||
    /^10\./.test(host) ||
    /^169\.254\./.test(host) ||
    /^192\.168\./.test(host) ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(host) ||
    /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(host) ||
    /^(fe80|fc|fd|::ffff:)/i.test(host) ||
    /^\d+$/.test(host) ||
    !host.includes(".")
  ) {
    throw new Error(`${label} points to a disallowed private/loopback/metadata host: ${host}`);
  }
  return parsed.toString();
}

export async function runLiveHinkalVerification(options?: {
  mainnetRpcUrl?: string;
  testnetRpcUrl?: string;
  outPath?: string;
  mirrorDocsPath?: string;
}): Promise<LiveHinkalReceipt> {
  const mainnetUrls = options?.mainnetRpcUrl
    ? [assertSafePublicHttpsUrl(options.mainnetRpcUrl, "mainnetRpcUrl"), ...DEFAULT_BSC_MAINNET_RPCS]
    : [...DEFAULT_BSC_MAINNET_RPCS];
  const testnetUrls = options?.testnetRpcUrl
    ? [assertSafePublicHttpsUrl(options.testnetRpcUrl, "testnetRpcUrl"), ...DEFAULT_BSC_TESTNET_RPCS]
    : [...DEFAULT_BSC_TESTNET_RPCS];

  const mainnetRes = await connectWithFallback(mainnetUrls, async (rpcUrl) => {
    const client = createPublicClient({
      chain: bsc,
      transport: http(rpcUrl, { timeout: 15_000, retryCount: 1 }),
    });

    const [chainId, blockNumber, gasPriceWei] = await Promise.all([
      client.getChainId(),
      client.getBlockNumber(),
      client.getGasPrice(),
    ]);
    if (chainId !== BSC_MAINNET_CHAIN_ID) {
      throw new Error(`Unexpected BSC Mainnet chainId ${chainId}`);
    }

    const [
      liveHinkalPoolRootHash,
      helperFromCore,
      coreFromHelper,
      rawRelayers,
      emporiumFromWallet,
    ] = await Promise.all([
      client.readContract({
        address: HINKAL_BSC_MAINNET_CONTRACTS.Hinkal,
        abi: HINKAL_CORE_ABI,
        functionName: "getRootHash",
      }),
      client.readContract({
        address: HINKAL_BSC_MAINNET_CONTRACTS.Hinkal,
        abi: HINKAL_CORE_ABI,
        functionName: "hinkalHelper",
      }),
      client.readContract({
        address: HINKAL_BSC_MAINNET_CONTRACTS.HinkalHelper,
        abi: HINKAL_HELPER_ABI,
        functionName: "hinkalAddress",
      }),
      client.readContract({
        address: HINKAL_BSC_MAINNET_CONTRACTS.HinkalHelper,
        abi: HINKAL_HELPER_ABI,
        functionName: "getRelayStore",
      }),
      client.readContract({
        address: HINKAL_BSC_MAINNET_CONTRACTS.HinkalWallet,
        abi: HINKAL_WALLET_ABI,
        functionName: "emporium",
      }),
    ]);

    const bidirectionalPointerVerified =
      getAddress(helperFromCore) === HINKAL_BSC_MAINNET_CONTRACTS.HinkalHelper &&
      getAddress(coreFromHelper) === HINKAL_BSC_MAINNET_CONTRACTS.Hinkal;
    const walletToEmporiumVerified =
      getAddress(emporiumFromWallet) === HINKAL_BSC_MAINNET_CONTRACTS.Emporium;

    const contractEntries: Array<{ name: string; address: Address; hasOwner: boolean }> = [
      { name: "Hinkal", address: HINKAL_BSC_MAINNET_CONTRACTS.Hinkal, hasOwner: true },
      { name: "HinkalHelper", address: HINKAL_BSC_MAINNET_CONTRACTS.HinkalHelper, hasOwner: true },
      { name: "HinkalWrapper", address: HINKAL_BSC_MAINNET_CONTRACTS.HinkalWrapper, hasOwner: true },
      { name: "HinkalWallet", address: HINKAL_BSC_MAINNET_CONTRACTS.HinkalWallet, hasOwner: false },
      { name: "Emporium", address: HINKAL_BSC_MAINNET_CONTRACTS.Emporium, hasOwner: false },
    ];

    const contracts: VerifiedContractProbe[] = await Promise.all(
      contractEntries.map(async (entry) => {
        const [bytecode, balance] = await Promise.all([
          client.getCode({ address: entry.address }),
          client.getBalance({ address: entry.address }),
        ]);
        const hexCode = (bytecode && bytecode !== "0x" ? bytecode : "0x") as Hex;
        const bytecodeBytes = hexCode === "0x" ? 0 : (hexCode.length - 2) / 2;
        let owner: Address | null = null;
        if (entry.hasOwner && bytecodeBytes > 0) {
          owner = getAddress(
            await client.readContract({
              address: entry.address,
              abi: HINKAL_OWNER_ABI,
              functionName: "owner",
            })
          );
        }
        return {
          name: entry.name,
          address: entry.address,
          deployed: bytecodeBytes > 0,
          bytecodeBytes,
          codeHash: keccak256(hexCode),
          balanceWei: balance.toString(),
          balanceBnb: formatEther(balance),
          owner,
        };
      })
    );

    const liveRelayers: VerifiedRelayerProbe[] = await Promise.all(
      rawRelayers.map(async (r) => {
        const addr = getAddress(r);
        const [bal, nonce] = await Promise.all([
          client.getBalance({ address: addr }),
          client.getTransactionCount({ address: addr }),
        ]);
        return {
          address: addr,
          balanceWei: bal.toString(),
          balanceBnb: formatEther(bal),
          txCount: nonce,
        };
      })
    );

    const totalRelayedTxCount = liveRelayers.reduce((acc, r) => acc + r.txCount, 0);

    return {
      chainId,
      blockNumber: Number(blockNumber),
      gasPriceWei: gasPriceWei.toString(),
      bidirectionalPointerVerified,
      walletToEmporiumVerified,
      liveHinkalPoolRootHash,
      contracts,
      liveRelayStoreCount: liveRelayers.length,
      liveRelayers,
      totalRelayedTxCount,
    };
  });

  const testnetRes = await connectWithFallback(testnetUrls, async (rpcUrl) => {
    const client = createPublicClient({
      chain: bscTestnet,
      transport: http(rpcUrl, { timeout: 15_000, retryCount: 1 }),
    });
    const [chainId, blockNumber, gasPriceWei] = await Promise.all([
      client.getChainId(),
      client.getBlockNumber(),
      client.getGasPrice(),
    ]);
    if (chainId !== BSC_TESTNET_CHAIN_ID) {
      throw new Error(`Unexpected BSC Testnet chainId ${chainId}`);
    }
    return {
      chainId,
      blockNumber: Number(blockNumber),
      gasPriceWei: gasPriceWei.toString(),
    };
  });

  const golden = computeGoldenVector();

  const unsignedReceipt = {
    schema: "hinkalshield-bnb-live-receipt/v1" as const,
    version: PACKAGE_VERSION,
    verifiedAtVn: formatVietnamTimestamp(new Date()),
    mode: "read-only-live-rpc-zero-gas" as const,
    bscMainnet: {
      chainId: mainnetRes.value.chainId,
      rpcUrl: mainnetRes.rpcUrl,
      blockNumber: mainnetRes.value.blockNumber,
      gasPriceWei: mainnetRes.value.gasPriceWei,
      bidirectionalPointerVerified: mainnetRes.value.bidirectionalPointerVerified,
      walletToEmporiumVerified: mainnetRes.value.walletToEmporiumVerified,
      liveHinkalPoolRootHash: mainnetRes.value.liveHinkalPoolRootHash,
      contracts: mainnetRes.value.contracts,
      liveRelayStoreCount: mainnetRes.value.liveRelayStoreCount,
      liveRelayers: mainnetRes.value.liveRelayers,
      totalRelayedTxCount: mainnetRes.value.totalRelayedTxCount,
    },
    bscTestnet: {
      chainId: testnetRes.value.chainId,
      rpcUrl: testnetRes.rpcUrl,
      blockNumber: testnetRes.value.blockNumber,
      gasPriceWei: testnetRes.value.gasPriceWei,
    },
    goldenVectorParity: {
      chainId: golden.inputs.chainId,
      guardAddress: golden.inputs.guardAddress,
      policyId: golden.outputs.policyId,
      commitmentHash: golden.outputs.commitmentHash,
      disclosureTag: golden.outputs.disclosureTag,
      nullifierHash: golden.outputs.nullifierHash,
      envelopeHash: golden.outputs.envelopeHash,
    },
  };

  const receiptSha256 = createHash("sha256")
    .update(JSON.stringify(unsignedReceipt))
    .digest("hex");

  const receipt: LiveHinkalReceipt = {
    ...unsignedReceipt,
    receiptSha256,
  };

  const serialized = `${JSON.stringify(receipt, null, 2)}\n`;

  if (options?.outPath) {
    await mkdir(dirname(options.outPath), { recursive: true });
    await writeFile(options.outPath, serialized, "utf8");
  }
  if (options?.mirrorDocsPath) {
    await mkdir(dirname(options.mirrorDocsPath), { recursive: true });
    await writeFile(options.mirrorDocsPath, serialized, "utf8");
  }

  return receipt;
}
