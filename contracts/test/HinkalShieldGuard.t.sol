// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {HinkalShieldGuard} from "../src/HinkalShieldGuard.sol";
import {
    IHinkalCore,
    IHinkalHelper,
    IHinkalShieldTypes
} from "../src/interfaces/IHinkalProtocol.sol";

interface Vm {
    function prank(address) external;
    function startPrank(address) external;
    function stopPrank() external;
    function deal(address, uint256) external;
    function warp(uint256) external;
    function chainId(uint256) external;
    function addr(uint256 privateKey) external pure returns (address);
    function sign(uint256 privateKey, bytes32 digest) external pure returns (uint8 v, bytes32 r, bytes32 s);
    function etch(address target, bytes calldata newRuntimeBytecode) external;
    function expectRevert(bytes4 selector) external;
    function expectRevert(bytes calldata revertData) external;
}

contract MockHinkalCore is IHinkalCore {
    bytes32 public rootHash;
    address public helper;
    address public ownerAddr;

    constructor(bytes32 _root, address _helper) {
        rootHash = _root;
        helper = _helper;
        ownerAddr = msg.sender;
    }

    function setRootHash(bytes32 _root) external {
        rootHash = _root;
    }

    function setHelper(address _helper) external {
        helper = _helper;
    }

    function getRootHash() external view returns (bytes32) {
        return rootHash;
    }

    function hinkalHelper() external view returns (address) {
        return helper;
    }

    function owner() external view returns (address) {
        return ownerAddr;
    }
}

contract MockHinkalHelper is IHinkalHelper {
    address public core;
    address[] private _relayers;
    address public ownerAddr;

    constructor(address _core, address[] memory relayers_) {
        core = _core;
        _relayers = relayers_;
        ownerAddr = msg.sender;
    }

    function setCore(address _core) external {
        core = _core;
    }

    function hinkalAddress() external view returns (address) {
        return core;
    }

    function getRelayStore() external view returns (address[] memory) {
        return _relayers;
    }

    function owner() external view returns (address) {
        return ownerAddr;
    }
}

contract SinkVault {
    uint256 public totalReceived;
    receive() external payable {
        totalReceived += msg.value;
    }
}

contract ReentrantMerchant {
    HinkalShieldGuard public guard;
    bytes32 public targetPolicyId;
    bool public attackWithdraw;
    bool public attackClaim;
    bool public reentryRevertedWithLock;

    constructor(HinkalShieldGuard _guard) {
        guard = _guard;
    }

    function armWithdraw(bytes32 policyId) external {
        targetPolicyId = policyId;
        attackWithdraw = true;
        attackClaim = false;
    }

    function armClaim() external {
        attackWithdraw = false;
        attackClaim = true;
    }

    receive() external payable {
        if (attackWithdraw) {
            attackWithdraw = false;
            try guard.withdrawUnusedEscrow(targetPolicyId, 1, payable(address(this))) {} catch (bytes memory err) {
                if (bytes4(err) == HinkalShieldGuard.ReentrancyBlocked.selector) {
                    reentryRevertedWithLock = true;
                }
            }
        } else if (attackClaim) {
            attackClaim = false;
            try guard.claimRelayerFees(payable(address(this))) {} catch (bytes memory err) {
                if (bytes4(err) == HinkalShieldGuard.ReentrancyBlocked.selector) {
                    reentryRevertedWithLock = true;
                }
            }
        }
    }
}

contract HinkalShieldGuardTest {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 internal constant SECP256K1_N =
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    // Pinned 3-way Cross-Language Golden Vector constants (matches src/golden.ts & docs/app.js)
    address internal constant GOLDEN_GUARD = address(0x0000000000000000000000000000000000009009);
    address internal constant GOLDEN_PRINCIPAL = address(0x1111111111111111111111111111111111111111);
    address internal constant GOLDEN_AGENT = address(0x2222222222222222222222222222222222222222);
    address internal constant GOLDEN_RECIPIENT = address(0x3333333333333333333333333333333333333333);
    address internal constant LIVE_HINKAL_RELAYER_1 = 0xE6bDF21Ecd55358aF595D3f5Eea912A8e82ECA5e;
    address internal constant LIVE_HINKAL_RELAYER_2 = 0xB8D5E90d8Baf0650e5b9D6bb988c6dd206F4BaaD;

    bytes32 internal constant LIVE_HINKAL_ROOT =
        0x05d2f2a4df9c5b0632327d4bbd68391a0061ea037e429a605fea8f1cb685d562;
    bytes32 internal constant INITIAL_COMPLIANCE_ROOT =
        0x1111111111111111111111111111111111111111111111111111111111111111;
    bytes32 internal constant VIEWING_COMMIT =
        0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb;

    uint256 internal constant AGENT_PRIV_KEY = 0xA11CE00000000000000000000000000000000000000000000000000000000001;
    address internal principal = address(0xBEEF01);
    address internal agent;
    address payable internal merchant = payable(address(0xCAFE02));

    MockHinkalCore internal mockCore;
    MockHinkalHelper internal mockHelper;
    SinkVault internal sink;
    HinkalShieldGuard internal guard;

    function setUp() public {
        vm.chainId(97);
        vm.warp(1_799_990_000);
        agent = vm.addr(AGENT_PRIV_KEY);
        sink = new SinkVault();

        address[] memory relayers = new address[](2);
        relayers[0] = LIVE_HINKAL_RELAYER_1;
        relayers[1] = LIVE_HINKAL_RELAYER_2;

        mockCore = new MockHinkalCore(LIVE_HINKAL_ROOT, address(0));
        mockHelper = new MockHinkalHelper(address(mockCore), relayers);
        mockCore.setHelper(address(mockHelper));

        guard = new HinkalShieldGuard(
            address(mockCore),
            address(mockHelper),
            payable(address(sink)),
            INITIAL_COMPLIANCE_ROOT,
            LIVE_HINKAL_ROOT,
            relayers
        );

        vm.deal(principal, 20 ether);
        vm.deal(agent, 2 ether);
        vm.deal(LIVE_HINKAL_RELAYER_1, 2 ether);
    }

    function _registerDefaultPolicy(uint256 escrowWei) internal returns (bytes32 policyId) {
        vm.prank(principal);
        policyId = guard.registerAgentPolicy{value: escrowWei}(
            agent,
            bytes32(uint256(101)),
            0.5 ether, // maxPerTxWei
            1.0 ether, // maxWindowWei
            3600,      // windowSeconds
            100,       // maxRelayerFeeBps = 1.00%
            0x0F,      // all 4 modes allowed
            VIEWING_COMMIT
        );
    }

    function _buildReq(
        bytes32 policyId,
        uint8 mode,
        uint256 grossWei,
        uint256 feeWei,
        address relayer,
        address payable pubRecipient,
        bytes32 salt,
        bool signByAgent
    ) internal view returns (IHinkalShieldTypes.ShieldSettlementRequest memory req) {
        req.policyId = policyId;
        req.mode = mode;
        req.grossAmountWei = grossWei;
        req.relayerFeeWei = feeWei;
        req.relayer = relayer;
        req.publicRecipient = pubRecipient;
        req.nullifierSalt = salt;
        req.hinkalPoolRoot = guard.latestHinkalRoot();
        req.complianceRoot = guard.latestComplianceRoot();
        req.complianceEpoch = guard.complianceEpoch();
        req.deadline = uint64(block.timestamp + 600);

        {
            uint256 netWei = grossWei - feeWei;
            bytes32 recipientHash = keccak256("vendor:bnb-cloud-node");
            // Distinct off-chain blinding salt (NEVER passed in req.nullifierSalt calldata)
            bytes32 blindingSalt = keccak256(abi.encode("OFFCHAIN_BLINDING_SALT_V1", salt));
            req.commitmentHash = guard.computeCommitmentHash(mode, netWei, recipientHash, blindingSalt);
            req.disclosureTag = guard.computeDisclosureTag(
                policyId,
                mode,
                netWei,
                recipientHash,
                keccak256("INV-2026-0001"),
                VIEWING_COMMIT,
                blindingSalt
            );
            req.nullifierHash = guard.computeNullifierHash(
                block.chainid,
                address(guard),
                policyId,
                req.complianceEpoch,
                req.commitmentHash,
                salt
            );
        }

        if (signByAgent) {
            req.agentSignature = _signRequest(req);
        }
    }

    function _signRequest(
        IHinkalShieldTypes.ShieldSettlementRequest memory req
    ) internal view returns (bytes memory) {
        bytes32 envHash = guard.computeEnvelopeHash(
            IHinkalShieldTypes.EnvelopeHashInput({
                chainId: block.chainid,
                guardAddress: address(guard),
                policyId: req.policyId,
                complianceEpoch: req.complianceEpoch,
                hinkalPoolRoot: req.hinkalPoolRoot,
                mode: req.mode,
                grossAmountWei: req.grossAmountWei,
                relayerFeeWei: req.relayerFeeWei,
                relayer: req.relayer,
                publicRecipient: req.publicRecipient,
                deadline: req.deadline,
                commitmentHash: req.commitmentHash,
                disclosureTag: req.disclosureTag,
                nullifierHash: req.nullifierHash
            })
        );
        bytes32 ethHash = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", envHash));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(AGENT_PRIV_KEY, ethHash);
        return abi.encodePacked(r, s, v);
    }

    // 1. Live Hinkal Bidirectional Sync & Mismatch Protection
    function test_SyncFromLiveHinkalMockAndBidirectionalPointer() public {
        bytes32 rotatedRoot = keccak256("HINKAL_NEXT_MERKLE_ROOT");
        mockCore.setRootHash(rotatedRoot);
        (bytes32 syncedRoot, uint256 syncedCount) = guard.syncFromLiveHinkal();
        require(syncedRoot == rotatedRoot, "synced root mismatch");
        require(syncedCount == 2, "expected 2 synced relayers");
        require(guard.latestHinkalRoot() == rotatedRoot, "stored root mismatch");
        require(guard.hinkalRootEpoch() == 2, "epoch increment mismatch");

        mockHelper.setCore(address(0xDEAD));
        vm.expectRevert(HinkalShieldGuard.HinkalPointerMismatch.selector);
        guard.syncFromLiveHinkal();
    }

    // 2. Mode 0: PUBLIC_TO_PRIVATE Direct Agent Submission
    function test_Mode0_PublicToPrivateDirectAgentSettlement() public {
        bytes32 policyId = _registerDefaultPolicy(1 ether);
        IHinkalShieldTypes.ShieldSettlementRequest memory req = _buildReq(
            policyId,
            0,
            0.25 ether,
            0.001 ether,
            LIVE_HINKAL_RELAYER_1,
            payable(address(0)),
            bytes32(uint256(1)),
            false
        );

        vm.prank(agent);
        bytes32 envHash = guard.executeShieldedPayment(req);
        require(envHash != bytes32(0), "empty envelope hash");
        require(sink.totalReceived() == 0.249 ether, "sink net mismatch");
        require(guard.pendingRelayerFees(LIVE_HINKAL_RELAYER_1) == 0.001 ether, "fee mismatch");
        require(guard.getPolicy(policyId).escrowWei == 0.75 ether, "escrow mismatch");
        require(guard.getReceipt(req.nullifierHash).envelopeHash == envHash, "receipt mismatch");
    }

    // 3. Mode 1: PRIVATE_TO_PRIVATE Gasless Hinkal Relayer with ECDSA Signature
    function test_Mode1_PrivateToPrivateGaslessRelayerECDSASignature() public {
        bytes32 policyId = _registerDefaultPolicy(1 ether);
        IHinkalShieldTypes.ShieldSettlementRequest memory req = _buildReq(
            policyId,
            1,
            0.2 ether,
            0.002 ether,
            LIVE_HINKAL_RELAYER_1,
            payable(address(0)),
            bytes32(uint256(2)),
            true
        );

        vm.prank(LIVE_HINKAL_RELAYER_1);
        guard.executeShieldedPayment(req);
        require(sink.totalReceived() == 0.198 ether, "shielded sink mismatch");
        require(guard.pendingRelayerFees(LIVE_HINKAL_RELAYER_1) == 0.002 ether, "relayer fee mismatch");
    }

    // 4. Mode 2: PRIVATE_TO_PUBLIC Merchant Checkout Settlement
    function test_Mode2_PrivateToPublicVendorCheckoutSettlement() public {
        bytes32 policyId = _registerDefaultPolicy(1 ether);
        uint256 merchantBefore = merchant.balance;
        IHinkalShieldTypes.ShieldSettlementRequest memory req = _buildReq(
            policyId,
            2,
            0.3 ether,
            0.0015 ether,
            LIVE_HINKAL_RELAYER_1,
            merchant,
            bytes32(uint256(3)),
            true
        );

        vm.prank(LIVE_HINKAL_RELAYER_1);
        guard.executeShieldedPayment(req);
        require(merchant.balance - merchantBefore == 0.2985 ether, "merchant payout mismatch");
    }

    // 5. Mode 3: PUBLIC_TO_PUBLIC_PRIVATE_ROUTE Checkout
    function test_Mode3_PublicToPublicPrivateRouteSettlement() public {
        bytes32 policyId = _registerDefaultPolicy(1 ether);
        uint256 merchantBefore = merchant.balance;
        IHinkalShieldTypes.ShieldSettlementRequest memory req = _buildReq(
            policyId,
            3,
            0.15 ether,
            0.0005 ether,
            LIVE_HINKAL_RELAYER_2,
            merchant,
            bytes32(uint256(4)),
            true
        );

        vm.prank(LIVE_HINKAL_RELAYER_2);
        guard.executeShieldedPayment(req);
        require(merchant.balance - merchantBefore == 0.1495 ether, "mode3 payout mismatch");
    }

    // 6. Security: Relayer CANNOT Redirect Public Recipient or Tamper Deadline
    function test_RevertOnRelayerTamperingRecipientOrDeadline() public {
        bytes32 policyId = _registerDefaultPolicy(1 ether);
        IHinkalShieldTypes.ShieldSettlementRequest memory req = _buildReq(
            policyId,
            2,
            0.2 ether,
            0.001 ether,
            LIVE_HINKAL_RELAYER_1,
            merchant,
            bytes32(uint256(5)),
            true
        );

        // Tamper publicRecipient to relayer's own address
        req.publicRecipient = payable(LIVE_HINKAL_RELAYER_1);
        vm.prank(LIVE_HINKAL_RELAYER_1);
        vm.expectRevert(HinkalShieldGuard.InvalidAgentSignature.selector);
        guard.executeShieldedPayment(req);

        // Restore recipient, tamper deadline
        req.publicRecipient = merchant;
        req.deadline += 1;
        vm.prank(LIVE_HINKAL_RELAYER_1);
        vm.expectRevert(HinkalShieldGuard.InvalidAgentSignature.selector);
        guard.executeShieldedPayment(req);
    }

    // 7. Security: High-S ECDSA Malleability Rejected
    function test_RevertOnECDSASignatureMalleabilityHighS() public {
        bytes32 policyId = _registerDefaultPolicy(1 ether);
        IHinkalShieldTypes.ShieldSettlementRequest memory req = _buildReq(
            policyId,
            2,
            0.1 ether,
            0.0005 ether,
            LIVE_HINKAL_RELAYER_1,
            merchant,
            bytes32(uint256(6)),
            true
        );

        bytes32 r;
        bytes32 s;
        uint8 v;
        bytes memory sig = req.agentSignature;
        assembly {
            r := mload(add(sig, 32))
            s := mload(add(sig, 64))
            v := byte(0, mload(add(sig, 96)))
        }
        bytes32 highS = bytes32(SECP256K1_N - uint256(s));
        uint8 flippedV = v == 27 ? 28 : 27;
        req.agentSignature = abi.encodePacked(r, highS, flippedV);

        vm.prank(LIVE_HINKAL_RELAYER_1);
        vm.expectRevert(HinkalShieldGuard.InvalidAgentSignature.selector);
        guard.executeShieldedPayment(req);
    }

    // 8. Compliance: Strict Latest-Root AccessToken Enforcement (Zero Stale-Root Bypass)
    function test_RevertOnStaleComplianceEpochAndRootAfterRotation() public {
        bytes32 policyId = _registerDefaultPolicy(1 ether);
        IHinkalShieldTypes.ShieldSettlementRequest memory staleReq = _buildReq(
            policyId,
            0,
            0.1 ether,
            0.0005 ether,
            LIVE_HINKAL_RELAYER_1,
            payable(address(0)),
            bytes32(uint256(7)),
            false
        );

        bytes32 newComplianceRoot = keccak256("COMPLIANCE_EPOCH_2");
        guard.rotateComplianceRoot(newComplianceRoot);

        vm.prank(agent);
        vm.expectRevert(
            abi.encodeWithSelector(HinkalShieldGuard.StaleComplianceEpoch.selector, uint64(1), uint64(2))
        );
        guard.executeShieldedPayment(staleReq);

        // Passing new epoch but old root must also revert
        staleReq.complianceEpoch = 2;
        vm.prank(agent);
        vm.expectRevert(
            abi.encodeWithSelector(
                HinkalShieldGuard.StaleComplianceRoot.selector,
                INITIAL_COMPLIANCE_ROOT,
                newComplianceRoot
            )
        );
        guard.executeShieldedPayment(staleReq);

        // Fresh request bound to epoch 2 succeeds
        IHinkalShieldTypes.ShieldSettlementRequest memory freshReq = _buildReq(
            policyId,
            0,
            0.1 ether,
            0.0005 ether,
            LIVE_HINKAL_RELAYER_1,
            payable(address(0)),
            bytes32(uint256(8)),
            false
        );
        vm.prank(agent);
        guard.executeShieldedPayment(freshReq);
        require(guard.getReceipt(freshReq.nullifierHash).complianceEpoch == 2, "epoch 2 receipt mismatch");
    }

    // 9. Stale Hinkal Pool Root Rejected
    function test_RevertOnStaleHinkalPoolRoot() public {
        bytes32 policyId = _registerDefaultPolicy(1 ether);
        IHinkalShieldTypes.ShieldSettlementRequest memory req = _buildReq(
            policyId,
            0,
            0.1 ether,
            0.0005 ether,
            LIVE_HINKAL_RELAYER_1,
            payable(address(0)),
            bytes32(uint256(9)),
            false
        );

        bytes32 newPoolRoot = keccak256("HINKAL_POOL_ROOT_V2");
        guard.setHinkalRoot(newPoolRoot);

        vm.prank(agent);
        vm.expectRevert(
            abi.encodeWithSelector(
                HinkalShieldGuard.StaleHinkalPoolRoot.selector,
                LIVE_HINKAL_ROOT,
                newPoolRoot
            )
        );
        guard.executeShieldedPayment(req);
    }

    // 10. Revoked Policy Blocks Execution Yet Preserves 100% Principal Zero-Lock Exit
    function test_RevertOnRevokedPolicyAndZeroLockEscrowExit() public {
        bytes32 policyId = _registerDefaultPolicy(1.5 ether);
        vm.prank(principal);
        guard.revokePolicy(policyId);

        IHinkalShieldTypes.ShieldSettlementRequest memory req = _buildReq(
            policyId,
            0,
            0.1 ether,
            0.0005 ether,
            LIVE_HINKAL_RELAYER_1,
            payable(address(0)),
            bytes32(uint256(10)),
            false
        );

        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(HinkalShieldGuard.PolicyRevoked.selector, policyId));
        guard.executeShieldedPayment(req);

        uint256 balBefore = principal.balance;
        vm.prank(principal);
        guard.withdrawUnusedEscrow(policyId, 1.5 ether, payable(principal));
        require(principal.balance - balBefore == 1.5 ether, "full escrow exit failed");
        require(address(guard).balance == 0, "guard balance must be 0");
    }

    // 11. Globally Revoked Agent Blocked Immediately
    function test_RevertOnGloballyRevokedAgent() public {
        bytes32 policyId = _registerDefaultPolicy(1 ether);
        guard.setAgentRevoked(agent, true);

        IHinkalShieldTypes.ShieldSettlementRequest memory req = _buildReq(
            policyId,
            0,
            0.1 ether,
            0.0005 ether,
            LIVE_HINKAL_RELAYER_1,
            payable(address(0)),
            bytes32(uint256(11)),
            false
        );

        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(HinkalShieldGuard.AgentRevoked.selector, agent));
        guard.executeShieldedPayment(req);
    }

    // 12. Per-Tx Cap, Rolling Window Cap, and Window Rollover
    function test_PerTxCapWindowCapAndWindowRollover() public {
        bytes32 policyId = _registerDefaultPolicy(2 ether);

        // Exceeds per-tx cap (0.6 > 0.5)
        IHinkalShieldTypes.ShieldSettlementRequest memory tooBig = _buildReq(
            policyId,
            0,
            0.6 ether,
            0.001 ether,
            LIVE_HINKAL_RELAYER_1,
            payable(address(0)),
            bytes32(uint256(12)),
            false
        );
        vm.prank(agent);
        vm.expectRevert(
            abi.encodeWithSelector(HinkalShieldGuard.ExceedsPerTxCap.selector, 0.6 ether, 0.5 ether)
        );
        guard.executeShieldedPayment(tooBig);

        // Two 0.5 ether payments fill the 1.0 ether window
        IHinkalShieldTypes.ShieldSettlementRequest memory w1 = _buildReq(
            policyId,
            0,
            0.5 ether,
            0.001 ether,
            LIVE_HINKAL_RELAYER_1,
            payable(address(0)),
            bytes32(uint256(13)),
            false
        );
        vm.prank(agent);
        guard.executeShieldedPayment(w1);

        IHinkalShieldTypes.ShieldSettlementRequest memory w2 = _buildReq(
            policyId,
            0,
            0.5 ether,
            0.001 ether,
            LIVE_HINKAL_RELAYER_1,
            payable(address(0)),
            bytes32(uint256(14)),
            false
        );
        vm.prank(agent);
        guard.executeShieldedPayment(w2);

        // Third payment inside same window reverts ExceedsWindowCap
        IHinkalShieldTypes.ShieldSettlementRequest memory overWindow = _buildReq(
            policyId,
            0,
            0.1 ether,
            0.0005 ether,
            LIVE_HINKAL_RELAYER_1,
            payable(address(0)),
            bytes32(uint256(15)),
            false
        );
        vm.prank(agent);
        vm.expectRevert(
            abi.encodeWithSelector(HinkalShieldGuard.ExceedsWindowCap.selector, 1.1 ether, 1.0 ether)
        );
        guard.executeShieldedPayment(overWindow);

        // Warp past windowSeconds (3600s) -> window resets cleanly
        vm.warp(block.timestamp + 3601);
        IHinkalShieldTypes.ShieldSettlementRequest memory afterRoll = _buildReq(
            policyId,
            0,
            0.2 ether,
            0.001 ether,
            LIVE_HINKAL_RELAYER_1,
            payable(address(0)),
            bytes32(uint256(16)),
            false
        );
        vm.prank(agent);
        guard.executeShieldedPayment(afterRoll);
        require(guard.getPolicy(policyId).windowSpentWei == 0.2 ether, "window reset mismatch");
    }

    // 13. Relayer Allowlist, Fee Cap, and Delisted Relayer Zero-Lock Fee Claim
    function test_RelayerAllowlistFeeCapAndDelistedFeeClaim() public {
        bytes32 policyId = _registerDefaultPolicy(1 ether);

        // Unlisted relayer rejected
        address rogueRelayer = address(0xBAD01);
        IHinkalShieldTypes.ShieldSettlementRequest memory badRelayerReq = _buildReq(
            policyId,
            0,
            0.1 ether,
            0.0005 ether,
            rogueRelayer,
            payable(address(0)),
            bytes32(uint256(17)),
            false
        );
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(HinkalShieldGuard.RelayerNotAllowed.selector, rogueRelayer));
        guard.executeShieldedPayment(badRelayerReq);

        // Fee above policy cap (200 bps > 100 bps cap) rejected
        IHinkalShieldTypes.ShieldSettlementRequest memory highFeeReq = _buildReq(
            policyId,
            0,
            0.1 ether,
            0.002 ether,
            LIVE_HINKAL_RELAYER_1,
            payable(address(0)),
            bytes32(uint256(18)),
            false
        );
        vm.prank(agent);
        vm.expectRevert(
            abi.encodeWithSelector(HinkalShieldGuard.RelayerFeeExceedsCap.selector, 0.002 ether, 0.001 ether)
        );
        guard.executeShieldedPayment(highFeeReq);

        // Earn fee, then delist relayer -> relayer MUST still be able to withdraw earned fee
        IHinkalShieldTypes.ShieldSettlementRequest memory earnReq = _buildReq(
            policyId,
            0,
            0.2 ether,
            0.001 ether,
            LIVE_HINKAL_RELAYER_1,
            payable(address(0)),
            bytes32(uint256(19)),
            false
        );
        vm.prank(agent);
        guard.executeShieldedPayment(earnReq);
        guard.setRelayerAllowed(LIVE_HINKAL_RELAYER_1, false);

        uint256 beforeBal = LIVE_HINKAL_RELAYER_1.balance;
        vm.prank(LIVE_HINKAL_RELAYER_1);
        uint256 claimed = guard.claimRelayerFees(payable(LIVE_HINKAL_RELAYER_1));
        require(claimed == 0.001 ether, "delisted fee claim amount mismatch");
        require(LIVE_HINKAL_RELAYER_1.balance - beforeBal == 0.001 ether, "delisted fee transfer failed");
    }

    // 14. Nullifier Replay and Cross-Chain Domain Isolation (56 vs 97)
    function test_NullifierReplayAndCrossChainDomainProtection() public {
        bytes32 policyId = _registerDefaultPolicy(1 ether);
        IHinkalShieldTypes.ShieldSettlementRequest memory req = _buildReq(
            policyId,
            0,
            0.1 ether,
            0.0005 ether,
            LIVE_HINKAL_RELAYER_1,
            payable(address(0)),
            bytes32(uint256(20)),
            false
        );

        vm.prank(agent);
        guard.executeShieldedPayment(req);

        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(HinkalShieldGuard.NullifierAlreadyUsed.selector, req.nullifierHash));
        guard.executeShieldedPayment(req);

        bytes32 n97 = guard.computeNullifierHash(97, address(guard), policyId, 1, req.commitmentHash, req.nullifierSalt);
        bytes32 n56 = guard.computeNullifierHash(56, address(guard), policyId, 1, req.commitmentHash, req.nullifierSalt);
        require(n97 != n56, "cross-chain nullifier collision");
    }

    // 15. Mode Bitmask and Public Recipient Parity Guards
    function test_ModeMaskAndPublicRecipientParityEnforcement() public {
        // Register policy allowing ONLY Mode 0 (mask = 0x01)
        vm.prank(principal);
        bytes32 mode0Policy = guard.registerAgentPolicy{value: 0.5 ether}(
            agent,
            bytes32(uint256(202)),
            0.5 ether,
            0.5 ether,
            3600,
            100,
            0x01,
            VIEWING_COMMIT
        );

        // Mode 2 disallowed
        IHinkalShieldTypes.ShieldSettlementRequest memory reqMode2 = _buildReq(
            mode0Policy,
            2,
            0.1 ether,
            0.0005 ether,
            LIVE_HINKAL_RELAYER_1,
            merchant,
            bytes32(uint256(21)),
            false
        );
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(HinkalShieldGuard.ModeNotAllowed.selector, uint8(2), uint8(0x01)));
        guard.executeShieldedPayment(reqMode2);

        // Mode 0 with non-zero public recipient rejected
        IHinkalShieldTypes.ShieldSettlementRequest memory badZero = _buildReq(
            mode0Policy,
            0,
            0.1 ether,
            0.0005 ether,
            LIVE_HINKAL_RELAYER_1,
            merchant,
            bytes32(uint256(22)),
            false
        );
        vm.prank(agent);
        vm.expectRevert(HinkalShieldGuard.PublicRecipientMustBeZeroForShieldedMode.selector);
        guard.executeShieldedPayment(badZero);

        // Mode 2 with zero public recipient rejected on full-mask policy
        bytes32 fullPolicy = _registerDefaultPolicy(0.5 ether);
        IHinkalShieldTypes.ShieldSettlementRequest memory missingRecip = _buildReq(
            fullPolicy,
            2,
            0.1 ether,
            0.0005 ether,
            LIVE_HINKAL_RELAYER_1,
            payable(address(0)),
            bytes32(uint256(23)),
            false
        );
        vm.prank(agent);
        vm.expectRevert(HinkalShieldGuard.PublicRecipientRequiredForPublicMode.selector);
        guard.executeShieldedPayment(missingRecip);
    }

    // 16. Bare Native Deposits Rejected (Zero Accidental Stranded Funds)
    function test_DirectNativeDepositRejected() public {
        vm.prank(principal);
        (bool ok, bytes memory err) = payable(address(guard)).call{value: 0.1 ether}("");
        require(!ok, "bare deposit must fail");
        require(bytes4(err) == HinkalShieldGuard.DirectNativeDepositDisabled.selector, "wrong error selector");
    }

    // 17. Reentrancy Protection Across Execution, Escrow Exit, and Relayer Fee Claim
    function test_ReentrancyBlockedOnMerchantPayoutAndFeeClaim() public {
        ReentrantMerchant attacker = new ReentrantMerchant(guard);
        bytes32 policyId = _registerDefaultPolicy(1 ether);

        // 17a. Reentrant merchant during Mode 2 checkout tries withdrawUnusedEscrow
        attacker.armWithdraw(policyId);
        IHinkalShieldTypes.ShieldSettlementRequest memory req = _buildReq(
            policyId,
            2,
            0.2 ether,
            0.001 ether,
            LIVE_HINKAL_RELAYER_1,
            payable(address(attacker)),
            bytes32(uint256(24)),
            false
        );
        vm.prank(agent);
        guard.executeShieldedPayment(req);
        require(attacker.reentryRevertedWithLock(), "reentrancy lock did not trigger on checkout");

        // 17b. Allow attacker as relayer, earn fee, attempt reentry on claimRelayerFees
        guard.setRelayerAllowed(address(attacker), true);
        IHinkalShieldTypes.ShieldSettlementRequest memory relayerReq = _buildReq(
            policyId,
            0,
            0.1 ether,
            0.001 ether,
            address(attacker),
            payable(address(0)),
            bytes32(uint256(25)),
            false
        );
        vm.prank(agent);
        guard.executeShieldedPayment(relayerReq);
        attacker.armClaim();
        vm.prank(address(attacker));
        guard.claimRelayerFees(payable(address(attacker)));
        require(attacker.reentryRevertedWithLock(), "reentrancy lock did not trigger on fee claim");
    }

    // 18. Full Zero-Lock Accounting Invariant (Drain to Literally 0 Wei)
    function test_FullZeroLockAccountingInvariantDrainToZeroWei() public {
        bytes32 policyId = _registerDefaultPolicy(1 ether);
        vm.prank(principal);
        guard.fundPolicy{value: 0.5 ether}(policyId);
        require(address(guard).balance == 1.5 ether, "initial escrow balance mismatch");

        // Execute across all 4 modes
        IHinkalShieldTypes.ShieldSettlementRequest memory m0 = _buildReq(
            policyId, 0, 0.2 ether, 0.001 ether, LIVE_HINKAL_RELAYER_1, payable(address(0)), bytes32(uint256(30)), false
        );
        vm.prank(agent);
        guard.executeShieldedPayment(m0);

        IHinkalShieldTypes.ShieldSettlementRequest memory m1 = _buildReq(
            policyId, 1, 0.2 ether, 0.001 ether, LIVE_HINKAL_RELAYER_1, payable(address(0)), bytes32(uint256(31)), true
        );
        vm.prank(LIVE_HINKAL_RELAYER_1);
        guard.executeShieldedPayment(m1);

        IHinkalShieldTypes.ShieldSettlementRequest memory m2 = _buildReq(
            policyId, 2, 0.2 ether, 0.001 ether, LIVE_HINKAL_RELAYER_2, merchant, bytes32(uint256(32)), true
        );
        vm.prank(LIVE_HINKAL_RELAYER_2);
        guard.executeShieldedPayment(m2);

        IHinkalShieldTypes.ShieldSettlementRequest memory m3 = _buildReq(
            policyId, 3, 0.2 ether, 0.001 ether, LIVE_HINKAL_RELAYER_2, merchant, bytes32(uint256(33)), true
        );
        vm.prank(LIVE_HINKAL_RELAYER_2);
        guard.executeShieldedPayment(m3);

        // Invariant before drain
        require(
            address(guard).balance == guard.totalEscrowWei() + guard.totalPendingRelayerFeesWei(),
            "accounting invariant violated"
        );

        // Principal revokes policy and withdraws 100% remaining escrow (0.7 ether)
        vm.startPrank(principal);
        guard.revokePolicy(policyId);
        guard.withdrawUnusedEscrow(policyId, 0.7 ether, payable(principal));
        vm.stopPrank();

        // Both relayers claim 100% accrued fees
        vm.prank(LIVE_HINKAL_RELAYER_1);
        guard.claimRelayerFees(payable(LIVE_HINKAL_RELAYER_1));
        vm.prank(LIVE_HINKAL_RELAYER_2);
        guard.claimRelayerFees(payable(LIVE_HINKAL_RELAYER_2));

        require(guard.totalEscrowWei() == 0, "escrow not zero");
        require(guard.totalPendingRelayerFeesWei() == 0, "pending fees not zero");
        require(address(guard).balance == 0, "contract balance must drain to 0 wei");
    }

    // 19. Dual-Salt Independence & Zero NullifierSalt Hard Reject
    function test_DualSaltIndependenceAndZeroNullifierSaltRejected() public {
        bytes32 policyId = _registerDefaultPolicy(1 ether);
        bytes32 blindingSalt = 0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc;
        bytes32 nullifierSaltA = 0xdddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd;
        bytes32 nullifierSaltB = 0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee;

        bytes32 recipientHash = keccak256("vendor:bnb-cloud-inference-node-01");
        bytes32 commit = guard.computeCommitmentHash(2, 0.249 ether, recipientHash, blindingSalt);
        bytes32 nA = guard.computeNullifierHash(block.chainid, address(guard), policyId, 1, commit, nullifierSaltA);
        bytes32 nB = guard.computeNullifierHash(block.chainid, address(guard), policyId, 1, commit, nullifierSaltB);
        require(nA != nB, "distinct nullifier salts must produce distinct nullifiers");

        // Zero nullifierSalt must revert ZeroBytes32()
        IHinkalShieldTypes.ShieldSettlementRequest memory req = _buildReq(
            policyId,
            0,
            0.1 ether,
            0.0005 ether,
            LIVE_HINKAL_RELAYER_1,
            payable(address(0)),
            bytes32(uint256(40)),
            false
        );
        req.nullifierSalt = bytes32(0);
        vm.prank(agent);
        vm.expectRevert(HinkalShieldGuard.ZeroBytes32.selector);
        guard.executeShieldedPayment(req);
    }

    // 20. True 3-Way Cross-Language Golden Vector Parity (Solidity == TypeScript viem == Browser JS)
    function test_CrossLanguageTsSolidityGoldenVectorParity() public {
        vm.chainId(97);
        vm.etch(GOLDEN_GUARD, address(guard).code);
        HinkalShieldGuard pinned = HinkalShieldGuard(payable(GOLDEN_GUARD));

        bytes32 policySalt = 0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;
        bytes32 blindingSalt = 0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc;
        bytes32 nullifierSalt = 0xdddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd;

        bytes32 policyId = pinned.computePolicyId(97, GOLDEN_GUARD, GOLDEN_PRINCIPAL, GOLDEN_AGENT, policySalt);
        require(
            policyId == 0xb28c2ad180f6bba0afb6bec7e0e527fade966f9ab467a7d04dc804fef3e6e519,
            "policyId parity mismatch"
        );

        bytes32 recipientStealthHash = keccak256("vendor:bnb-cloud-inference-node-01");
        require(
            recipientStealthHash == 0xf6f333bcc3e357d03fbb9be2fb0b651d13c61d772684dc3732dbc4a84dc0f7ae,
            "recipientStealthHash parity mismatch"
        );

        bytes32 invoiceMemoHash = keccak256("INV-2026-HINKAL-0009");
        require(
            invoiceMemoHash == 0xecd4557bfa422f20c2d7e25b870537558c456129d29928437f176af402683904,
            "invoiceMemoHash parity mismatch"
        );

        bytes32 commitmentHash = pinned.computeCommitmentHash(2, 249_000_000_000_000_000, recipientStealthHash, blindingSalt);
        require(
            commitmentHash == 0x4d017a803db64c18bc3a66511404f1ba29e14594bf7e6d6cbd0283667a37cbad,
            "commitmentHash parity mismatch"
        );

        bytes32 disclosureTag = pinned.computeDisclosureTag(
            policyId,
            2,
            249_000_000_000_000_000,
            recipientStealthHash,
            invoiceMemoHash,
            VIEWING_COMMIT,
            blindingSalt
        );
        require(
            disclosureTag == 0x59e6014a88a03f945b168546019c4c0c89eac48c92860081fb15fb8f743ead98,
            "disclosureTag parity mismatch"
        );

        bytes32 nullifierHash = pinned.computeNullifierHash(97, GOLDEN_GUARD, policyId, 1, commitmentHash, nullifierSalt);
        require(
            nullifierHash == 0x33ecf2977937fa63953cfb62c70c68f91b6342cb77cf7f05e12658bb87cc4c34,
            "nullifierHash parity mismatch"
        );

        bytes32 envelopeHash = pinned.computeEnvelopeHash(
            IHinkalShieldTypes.EnvelopeHashInput({
                chainId: 97,
                guardAddress: GOLDEN_GUARD,
                policyId: policyId,
                complianceEpoch: 1,
                hinkalPoolRoot: LIVE_HINKAL_ROOT,
                mode: 2,
                grossAmountWei: 250_000_000_000_000_000,
                relayerFeeWei: 1_000_000_000_000_000,
                relayer: LIVE_HINKAL_RELAYER_1,
                publicRecipient: GOLDEN_RECIPIENT,
                deadline: 1_800_000_000,
                commitmentHash: commitmentHash,
                disclosureTag: disclosureTag,
                nullifierHash: nullifierHash
            })
        );
        require(
            envelopeHash == 0x0043135256edcc7ef102331fa29f946383f9e8d5f8ceba74472e24ab8f7b4001,
            "envelopeHash parity mismatch"
        );
    }
}
