// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {
    IHinkalCore,
    IHinkalHelper,
    IHinkalShieldTypes
} from "./interfaces/IHinkalProtocol.sol";

/// @title HinkalShieldGuard
/// @notice Non-custodial, zero-lock agentic private payment guardrail, 4-mode Hinkal relayer router,
///         revocable latest-root AccessToken compliance verifier, and selective-disclosure audit registry
///         for Hinkal Protocol on BNB Chain.
contract HinkalShieldGuard is IHinkalShieldTypes {
    // -------------------------------------------------------------------------
    // Cryptographic Domain Constants (3-way parity: Solidity == TypeScript == Browser)
    // -------------------------------------------------------------------------
    bytes32 public constant ENVELOPE_DOMAIN = keccak256("HINKALSHIELD_BNB_ENVELOPE_V1");
    bytes32 public constant COMMITMENT_DOMAIN = keccak256("HINKALSHIELD_BNB_COMMITMENT_V1");
    bytes32 public constant NULLIFIER_DOMAIN = keccak256("HINKALSHIELD_BNB_NULLIFIER_V1");
    bytes32 public constant DISCLOSURE_DOMAIN = keccak256("HINKALSHIELD_BNB_DISCLOSURE_V1");

    /// @notice Upper half of secp256k1 curve order (prevents ECDSA signature malleability)
    uint256 internal constant SECP256K1_HALF_ORDER =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    /// @notice Hard protocol cap on relayer fee (500 bps = 5.00%)
    uint16 public constant MAX_PROTOCOL_RELAYER_FEE_BPS = 500;
    uint16 public constant BPS_DENOMINATOR = 10_000;
    uint64 public constant MIN_WINDOW_SECONDS = 60;
    uint8 public constant MAX_MODE_MASK = 0x0F; // bits 0..3

    // -------------------------------------------------------------------------
    // Custom Errors
    // -------------------------------------------------------------------------
    error ZeroAddress();
    error ZeroAmount();
    error ZeroBytes32();
    error UnauthorizedAdmin();
    error UnauthorizedPrincipal();
    error UnauthorizedCaller();
    error ReentrancyBlocked();
    error DirectNativeDepositDisabled();
    error InvalidPolicyParams();
    error PolicyAlreadyExists(bytes32 policyId);
    error PolicyNotFound(bytes32 policyId);
    error PolicyRevoked(bytes32 policyId);
    error AgentRevoked(address agent);
    error StaleComplianceEpoch(uint64 provided, uint64 current);
    error StaleComplianceRoot(bytes32 provided, bytes32 current);
    error StaleHinkalPoolRoot(bytes32 provided, bytes32 current);
    error RelayerNotAllowed(address relayer);
    error InvalidMode(uint8 mode);
    error ModeNotAllowed(uint8 mode, uint8 allowedMask);
    error PublicRecipientMustBeZeroForShieldedMode();
    error PublicRecipientRequiredForPublicMode();
    error OrderExpired(uint64 deadline, uint256 currentTime);
    error ExceedsPerTxCap(uint256 grossAmountWei, uint256 maxPerTxWei);
    error ExceedsWindowCap(uint256 projectedSpentWei, uint256 maxWindowWei);
    error InsufficientEscrow(uint256 requestedWei, uint256 availableWei);
    error RelayerFeeExceedsCap(uint256 feeWei, uint256 maxFeeWei);
    error FeeMustBeLessThanGross(uint256 feeWei, uint256 grossWei);
    error NullifierMismatch(bytes32 provided, bytes32 expected);
    error NullifierAlreadyUsed(bytes32 nullifierHash);
    error InvalidAgentSignature();
    error HinkalPointerMismatch();
    error NativeTransferFailed();

    // -------------------------------------------------------------------------
    // Events (Privacy-Minimizing: NEVER emits recipientStealthHash, invoiceMemo, or viewing salt)
    // -------------------------------------------------------------------------
    event ComplianceRootRotated(uint64 indexed epoch, bytes32 indexed newRoot);
    event HinkalStateSynced(uint64 indexed rootEpoch, bytes32 indexed poolRoot, uint256 relayersSynced);
    event RelayerAllowlistUpdated(address indexed relayer, bool allowed);
    event AgentRevocationUpdated(address indexed agent, bool revoked);
    event PolicyRegistered(
        bytes32 indexed policyId,
        address indexed principal,
        address indexed agent,
        uint256 maxPerTxWei,
        uint256 maxWindowWei,
        uint64 windowSeconds,
        uint16 maxRelayerFeeBps,
        uint8 allowedModeMask,
        bytes32 viewingKeyCommitment
    );
    event PolicyFunded(bytes32 indexed policyId, address indexed funder, uint256 amountWei, uint256 newEscrowWei);
    event PolicyEscrowWithdrawn(
        bytes32 indexed policyId,
        address indexed principal,
        address indexed recipient,
        uint256 amountWei,
        uint256 remainingEscrowWei
    );
    event PolicyRevokedEvent(bytes32 indexed policyId, address indexed principal);
    event ShieldedPaymentSettled(
        bytes32 indexed policyId,
        bytes32 indexed nullifierHash,
        uint8 indexed mode,
        bytes32 commitmentHash,
        bytes32 disclosureTag,
        bytes32 hinkalPoolRoot,
        uint64 complianceEpoch,
        uint256 netAmountWei,
        uint256 relayerFeeWei,
        address relayer,
        bytes32 envelopeHash
    );
    event RelayerFeesClaimed(address indexed relayer, address indexed recipient, uint256 amountWei);

    // -------------------------------------------------------------------------
    // Storage State
    // -------------------------------------------------------------------------
    address public admin;
    address public immutable hinkalCore;
    address public immutable hinkalHelper;
    address payable public immutable shieldedSettlementSink;

    bytes32 public latestComplianceRoot;
    uint64 public complianceEpoch;

    bytes32 public latestHinkalRoot;
    uint64 public hinkalRootEpoch;

    uint256 public totalEscrowWei;
    uint256 public totalPendingRelayerFeesWei;

    uint256 private _reentrancyLock;

    mapping(address => bool) public allowedRelayers;
    mapping(address => bool) public revokedAgents;
    mapping(bytes32 => AgentPolicy) private _policies;
    mapping(bytes32 => bool) public usedNullifiers;
    mapping(bytes32 => ShieldReceipt) private _receipts;
    mapping(address => uint256) public pendingRelayerFees;

    // -------------------------------------------------------------------------
    // Modifiers
    // -------------------------------------------------------------------------
    modifier onlyAdmin() {
        if (msg.sender != admin) revert UnauthorizedAdmin();
        _;
    }

    modifier nonReentrant() {
        if (_reentrancyLock == 1) revert ReentrancyBlocked();
        _reentrancyLock = 1;
        _;
        _reentrancyLock = 0;
    }

    // -------------------------------------------------------------------------
    // Constructor
    // -------------------------------------------------------------------------
    constructor(
        address _hinkalCore,
        address _hinkalHelper,
        address payable _shieldedSettlementSink,
        bytes32 _initialComplianceRoot,
        bytes32 _initialHinkalRoot,
        address[] memory _initialRelayers
    ) {
        if (_hinkalCore == address(0) || _hinkalHelper == address(0) || _shieldedSettlementSink == address(0)) {
            revert ZeroAddress();
        }
        if (_initialComplianceRoot == bytes32(0) || _initialHinkalRoot == bytes32(0)) {
            revert ZeroBytes32();
        }
        admin = msg.sender;
        hinkalCore = _hinkalCore;
        hinkalHelper = _hinkalHelper;
        shieldedSettlementSink = _shieldedSettlementSink;
        latestComplianceRoot = _initialComplianceRoot;
        complianceEpoch = 1;
        latestHinkalRoot = _initialHinkalRoot;
        hinkalRootEpoch = 1;

        uint256 len = _initialRelayers.length;
        for (uint256 i = 0; i < len; ++i) {
            address r = _initialRelayers[i];
            if (r == address(0)) revert ZeroAddress();
            allowedRelayers[r] = true;
            emit RelayerAllowlistUpdated(r, true);
        }
        emit ComplianceRootRotated(1, _initialComplianceRoot);
        emit HinkalStateSynced(1, _initialHinkalRoot, len);
    }

    /// @notice Reject bare native transfers so ETH/BNB can never become stranded outside policy accounting.
    receive() external payable {
        revert DirectNativeDepositDisabled();
    }

    // -------------------------------------------------------------------------
    // Pure / View Deterministic Cryptographic Helpers (3-Way Golden Vector Parity)
    // -------------------------------------------------------------------------
    /// @notice Computes the off-chain shielded note commitment using a private 256-bit blindingSalt
    ///         that MUST NEVER be passed as req.nullifierSalt in on-chain calldata.
    function computeCommitmentHash(
        uint8 mode,
        uint256 netAmountWei,
        bytes32 recipientStealthHash,
        bytes32 blindingSalt
    ) public pure returns (bytes32) {
        return keccak256(abi.encode(COMMITMENT_DOMAIN, mode, netAmountWei, recipientStealthHash, blindingSalt));
    }

    /// @notice Computes the selective-disclosure auditor tag bound to the private off-chain blindingSalt.
    function computeDisclosureTag(
        bytes32 policyId,
        uint8 mode,
        uint256 netAmountWei,
        bytes32 recipientStealthHash,
        bytes32 invoiceMemoHash,
        bytes32 viewingKeyCommitment,
        bytes32 blindingSalt
    ) public pure returns (bytes32) {
        bytes memory head = abi.encode(
            DISCLOSURE_DOMAIN,
            policyId,
            mode,
            netAmountWei
        );
        bytes memory tail = abi.encode(
            recipientStealthHash,
            invoiceMemoHash,
            viewingKeyCommitment,
            blindingSalt
        );
        return keccak256(bytes.concat(head, tail));
    }

    /// @notice Computes the replay-preventing nullifier using a public on-chain nullifierSalt
    ///         domain-separated and cryptographically independent from the off-chain blindingSalt.
    function computeNullifierHash(
        uint256 chainId,
        address guardAddress,
        bytes32 policyId,
        uint64 _complianceEpoch,
        bytes32 commitmentHash,
        bytes32 nullifierSalt
    ) public pure returns (bytes32) {
        return keccak256(
            abi.encode(
                NULLIFIER_DOMAIN,
                chainId,
                guardAddress,
                policyId,
                _complianceEpoch,
                commitmentHash,
                nullifierSalt
            )
        );
    }

    function computeEnvelopeHash(EnvelopeHashInput memory input) public pure returns (bytes32) {
        bytes memory head = abi.encode(
            ENVELOPE_DOMAIN,
            input.chainId,
            input.guardAddress,
            input.policyId,
            input.complianceEpoch
        );
        bytes memory mid = abi.encode(
            input.hinkalPoolRoot,
            input.mode,
            input.grossAmountWei,
            input.relayerFeeWei,
            input.relayer
        );
        bytes memory tail = abi.encode(
            input.publicRecipient,
            input.deadline,
            input.commitmentHash,
            input.disclosureTag,
            input.nullifierHash
        );
        return keccak256(bytes.concat(head, mid, tail));
    }

    function computePolicyId(
        uint256 chainId,
        address guardAddress,
        address principal,
        address agent,
        bytes32 policySalt
    ) public pure returns (bytes32) {
        return keccak256(abi.encode(chainId, guardAddress, principal, agent, policySalt));
    }

    function getPolicy(bytes32 policyId) external view returns (AgentPolicy memory) {
        return _policies[policyId];
    }

    function getReceipt(bytes32 nullifierHash) external view returns (ShieldReceipt memory) {
        return _receipts[nullifierHash];
    }

    // -------------------------------------------------------------------------
    // Hinkal Live Protocol Sync & Latest-Root Compliance Governance
    // -------------------------------------------------------------------------

    /// @notice Synchronizes latest shielded Merkle root and authorized relayers directly from
    ///         Hinkal Core and HinkalHelper contracts, verifying their bidirectional on-chain pointer.
    function syncFromLiveHinkal() external onlyAdmin returns (bytes32 newRoot, uint256 syncedCount) {
        if (IHinkalCore(hinkalCore).hinkalHelper() != hinkalHelper) revert HinkalPointerMismatch();
        if (IHinkalHelper(hinkalHelper).hinkalAddress() != hinkalCore) revert HinkalPointerMismatch();

        newRoot = IHinkalCore(hinkalCore).getRootHash();
        if (newRoot == bytes32(0)) revert ZeroBytes32();

        latestHinkalRoot = newRoot;
        unchecked {
            hinkalRootEpoch += 1;
        }

        address[] memory relayers = IHinkalHelper(hinkalHelper).getRelayStore();
        syncedCount = relayers.length;
        for (uint256 i = 0; i < syncedCount; ++i) {
            address r = relayers[i];
            if (r != address(0)) {
                allowedRelayers[r] = true;
                emit RelayerAllowlistUpdated(r, true);
            }
        }
        emit HinkalStateSynced(hinkalRootEpoch, newRoot, syncedCount);
    }

    /// @notice Rotates the AccessToken / compliance screening root and increments complianceEpoch.
    ///         Strictly invalidates all prior epochs (zero stale-root bypass).
    function rotateComplianceRoot(bytes32 newRoot) external onlyAdmin {
        if (newRoot == bytes32(0)) revert ZeroBytes32();
        latestComplianceRoot = newRoot;
        unchecked {
            complianceEpoch += 1;
        }
        emit ComplianceRootRotated(complianceEpoch, newRoot);
    }

    /// @notice Manually updates latest Hinkal shielded pool root (for testnet or staged syncs).
    function setHinkalRoot(bytes32 newRoot) external onlyAdmin {
        if (newRoot == bytes32(0)) revert ZeroBytes32();
        latestHinkalRoot = newRoot;
        unchecked {
            hinkalRootEpoch += 1;
        }
        emit HinkalStateSynced(hinkalRootEpoch, newRoot, 0);
    }

    function setRelayerAllowed(address relayer, bool allowed) external onlyAdmin {
        if (relayer == address(0)) revert ZeroAddress();
        allowedRelayers[relayer] = allowed;
        emit RelayerAllowlistUpdated(relayer, allowed);
    }

    function setAgentRevoked(address agent, bool revoked) external onlyAdmin {
        if (agent == address(0)) revert ZeroAddress();
        revokedAgents[agent] = revoked;
        emit AgentRevocationUpdated(agent, revoked);
    }

    // -------------------------------------------------------------------------
    // Agent Policy Lifecycle (Principal Non-Custodial Escrow & Guardrails)
    // -------------------------------------------------------------------------
    function registerAgentPolicy(
        address agent,
        bytes32 policySalt,
        uint256 maxPerTxWei,
        uint256 maxWindowWei,
        uint64 windowSeconds,
        uint16 maxRelayerFeeBps,
        uint8 allowedModeMask,
        bytes32 viewingKeyCommitment
    ) external payable returns (bytes32 policyId) {
        if (agent == address(0)) revert ZeroAddress();
        if (revokedAgents[agent]) revert AgentRevoked(agent);
        if (viewingKeyCommitment == bytes32(0)) revert ZeroBytes32();
        if (
            maxPerTxWei == 0 ||
            maxWindowWei < maxPerTxWei ||
            windowSeconds < MIN_WINDOW_SECONDS ||
            maxRelayerFeeBps > MAX_PROTOCOL_RELAYER_FEE_BPS ||
            allowedModeMask == 0 ||
            allowedModeMask > MAX_MODE_MASK
        ) {
            revert InvalidPolicyParams();
        }

        policyId = computePolicyId(block.chainid, address(this), msg.sender, agent, policySalt);
        if (_policies[policyId].principal != address(0)) {
            revert PolicyAlreadyExists(policyId);
        }

        _policies[policyId] = AgentPolicy({
            principal: msg.sender,
            agent: agent,
            maxPerTxWei: maxPerTxWei,
            maxWindowWei: maxWindowWei,
            windowSeconds: windowSeconds,
            windowStart: uint64(block.timestamp),
            windowSpentWei: 0,
            maxRelayerFeeBps: maxRelayerFeeBps,
            allowedModeMask: allowedModeMask,
            viewingKeyCommitment: viewingKeyCommitment,
            escrowWei: msg.value,
            totalSettledWei: 0,
            txCount: 0,
            revoked: false
        });

        if (msg.value > 0) {
            totalEscrowWei += msg.value;
        }

        emit PolicyRegistered(
            policyId,
            msg.sender,
            agent,
            maxPerTxWei,
            maxWindowWei,
            windowSeconds,
            maxRelayerFeeBps,
            allowedModeMask,
            viewingKeyCommitment
        );
        if (msg.value > 0) {
            emit PolicyFunded(policyId, msg.sender, msg.value, msg.value);
        }
    }

    function fundPolicy(bytes32 policyId) external payable {
        if (msg.value == 0) revert ZeroAmount();
        AgentPolicy storage p = _policies[policyId];
        if (p.principal == address(0)) revert PolicyNotFound(policyId);
        if (p.revoked) revert PolicyRevoked(policyId);

        p.escrowWei += msg.value;
        totalEscrowWei += msg.value;
        emit PolicyFunded(policyId, msg.sender, msg.value, p.escrowWei);
    }

    /// @notice Immediately revokes an agent policy. Principal can still withdraw 100% of unused escrow.
    function revokePolicy(bytes32 policyId) external {
        AgentPolicy storage p = _policies[policyId];
        if (p.principal == address(0)) revert PolicyNotFound(policyId);
        if (msg.sender != p.principal) revert UnauthorizedPrincipal();
        if (!p.revoked) {
            p.revoked = true;
            emit PolicyRevokedEvent(policyId, msg.sender);
        }
    }

    /// @notice Non-custodial zero-lock withdrawal of unused escrow (works for both active & revoked policies).
    function withdrawUnusedEscrow(
        bytes32 policyId,
        uint256 amountWei,
        address payable recipient
    ) external nonReentrant {
        if (amountWei == 0) revert ZeroAmount();
        if (recipient == address(0)) revert ZeroAddress();
        AgentPolicy storage p = _policies[policyId];
        if (p.principal == address(0)) revert PolicyNotFound(policyId);
        if (msg.sender != p.principal) revert UnauthorizedPrincipal();
        if (amountWei > p.escrowWei) revert InsufficientEscrow(amountWei, p.escrowWei);

        p.escrowWei -= amountWei;
        totalEscrowWei -= amountWei;

        emit PolicyEscrowWithdrawn(policyId, msg.sender, recipient, amountWei, p.escrowWei);

        (bool ok,) = recipient.call{value: amountWei}("");
        if (!ok) revert NativeTransferFailed();
    }

    // -------------------------------------------------------------------------
    // Core 4-Mode Shielded Payment Settlement + Relayer Guard
    // -------------------------------------------------------------------------
    function executeShieldedPayment(
        ShieldSettlementRequest calldata req
    ) external nonReentrant returns (bytes32 envelopeHash) {
        AgentPolicy storage p = _policies[req.policyId];
        _validatePolicyAndRoots(p, req);
        _validateModeAndCaps(p, req);

        uint256 netAmountWei = req.grossAmountWei - req.relayerFeeWei;

        envelopeHash = _verifyNullifierAndAuth(p, req);

        // Effects (CEI strictly before any external native transfer)
        usedNullifiers[req.nullifierHash] = true;
        p.escrowWei -= req.grossAmountWei;
        totalEscrowWei -= req.grossAmountWei;
        p.windowSpentWei += req.grossAmountWei;
        p.totalSettledWei += netAmountWei;
        unchecked {
            p.txCount += 1;
        }

        if (req.relayerFeeWei > 0) {
            pendingRelayerFees[req.relayer] += req.relayerFeeWei;
            totalPendingRelayerFeesWei += req.relayerFeeWei;
        }

        _receipts[req.nullifierHash] = ShieldReceipt({
            policyId: req.policyId,
            mode: req.mode,
            netAmountWei: netAmountWei,
            relayerFeeWei: req.relayerFeeWei,
            relayer: req.relayer,
            commitmentHash: req.commitmentHash,
            disclosureTag: req.disclosureTag,
            hinkalPoolRoot: req.hinkalPoolRoot,
            complianceEpoch: req.complianceEpoch,
            settledAt: uint64(block.timestamp),
            envelopeHash: envelopeHash
        });

        emit ShieldedPaymentSettled(
            req.policyId,
            req.nullifierHash,
            req.mode,
            req.commitmentHash,
            req.disclosureTag,
            req.hinkalPoolRoot,
            req.complianceEpoch,
            netAmountWei,
            req.relayerFeeWei,
            req.relayer,
            envelopeHash
        );

        // Interactions: route netAmountWei to shielded pool sink (modes 0/1) or public checkout recipient (modes 2/3)
        address payable destination = (req.mode == uint8(ShieldMode.PUBLIC_TO_PRIVATE) ||
            req.mode == uint8(ShieldMode.PRIVATE_TO_PRIVATE))
            ? shieldedSettlementSink
            : req.publicRecipient;

        (bool ok,) = destination.call{value: netAmountWei}("");
        if (!ok) revert NativeTransferFailed();
    }

    /// @notice Pull-payment relayer fee claim. Works even if a relayer is later delisted so earned fees never lock.
    function claimRelayerFees(address payable recipient) external nonReentrant returns (uint256 claimedWei) {
        if (recipient == address(0)) revert ZeroAddress();
        claimedWei = pendingRelayerFees[msg.sender];
        if (claimedWei == 0) revert ZeroAmount();

        pendingRelayerFees[msg.sender] = 0;
        totalPendingRelayerFeesWei -= claimedWei;

        emit RelayerFeesClaimed(msg.sender, recipient, claimedWei);

        (bool ok,) = recipient.call{value: claimedWei}("");
        if (!ok) revert NativeTransferFailed();
    }

    // -------------------------------------------------------------------------
    // Internal Validation & Signature Helpers (Lexically Split for Zero Stack-Too-Deep)
    // -------------------------------------------------------------------------
    function _validatePolicyAndRoots(
        AgentPolicy storage p,
        ShieldSettlementRequest calldata req
    ) internal view {
        if (p.principal == address(0)) revert PolicyNotFound(req.policyId);
        if (p.revoked) revert PolicyRevoked(req.policyId);
        if (revokedAgents[p.agent]) revert AgentRevoked(p.agent);
        if (block.timestamp > req.deadline) revert OrderExpired(req.deadline, block.timestamp);

        // Strict latest-root compliance & pool-root enforcement (zero stale-root replay)
        if (req.complianceEpoch != complianceEpoch) {
            revert StaleComplianceEpoch(req.complianceEpoch, complianceEpoch);
        }
        if (req.complianceRoot != latestComplianceRoot) {
            revert StaleComplianceRoot(req.complianceRoot, latestComplianceRoot);
        }
        if (req.hinkalPoolRoot != latestHinkalRoot) {
            revert StaleHinkalPoolRoot(req.hinkalPoolRoot, latestHinkalRoot);
        }
        if (!allowedRelayers[req.relayer]) {
            revert RelayerNotAllowed(req.relayer);
        }
        if (req.commitmentHash == bytes32(0) || req.disclosureTag == bytes32(0) || req.nullifierSalt == bytes32(0)) {
            revert ZeroBytes32();
        }
    }

    function _validateModeAndCaps(
        AgentPolicy storage p,
        ShieldSettlementRequest calldata req
    ) internal {
        if (req.mode > uint8(ShieldMode.PUBLIC_TO_PUBLIC_PRIVATE_ROUTE)) {
            revert InvalidMode(req.mode);
        }
        uint8 modeBit = uint8(1 << req.mode);
        if ((p.allowedModeMask & modeBit) == 0) {
            revert ModeNotAllowed(req.mode, p.allowedModeMask);
        }

        if (
            req.mode == uint8(ShieldMode.PUBLIC_TO_PRIVATE) ||
            req.mode == uint8(ShieldMode.PRIVATE_TO_PRIVATE)
        ) {
            if (req.publicRecipient != address(0)) revert PublicRecipientMustBeZeroForShieldedMode();
        } else {
            if (req.publicRecipient == address(0)) revert PublicRecipientRequiredForPublicMode();
        }

        if (req.grossAmountWei == 0) revert ZeroAmount();
        if (req.grossAmountWei > p.maxPerTxWei) {
            revert ExceedsPerTxCap(req.grossAmountWei, p.maxPerTxWei);
        }
        if (req.grossAmountWei > p.escrowWei) {
            revert InsufficientEscrow(req.grossAmountWei, p.escrowWei);
        }
        if (req.relayerFeeWei >= req.grossAmountWei) {
            revert FeeMustBeLessThanGross(req.relayerFeeWei, req.grossAmountWei);
        }
        uint256 maxAllowedFeeWei = (req.grossAmountWei * uint256(p.maxRelayerFeeBps)) / BPS_DENOMINATOR;
        if (req.relayerFeeWei > maxAllowedFeeWei) {
            revert RelayerFeeExceedsCap(req.relayerFeeWei, maxAllowedFeeWei);
        }

        // Roll spending window forward when elapsed
        if (block.timestamp >= uint256(p.windowStart) + uint256(p.windowSeconds)) {
            p.windowStart = uint64(block.timestamp);
            p.windowSpentWei = 0;
        }
        uint256 projectedSpent = p.windowSpentWei + req.grossAmountWei;
        if (projectedSpent > p.maxWindowWei) {
            revert ExceedsWindowCap(projectedSpent, p.maxWindowWei);
        }
    }

    function _verifyNullifierAndAuth(
        AgentPolicy storage p,
        ShieldSettlementRequest calldata req
    ) internal view returns (bytes32 envelopeHash) {
        bytes32 expectedNullifier = computeNullifierHash(
            block.chainid,
            address(this),
            req.policyId,
            req.complianceEpoch,
            req.commitmentHash,
            req.nullifierSalt
        );
        if (req.nullifierHash != expectedNullifier) {
            revert NullifierMismatch(req.nullifierHash, expectedNullifier);
        }
        if (usedNullifiers[req.nullifierHash]) {
            revert NullifierAlreadyUsed(req.nullifierHash);
        }

        envelopeHash = computeEnvelopeHash(
            EnvelopeHashInput({
                chainId: block.chainid,
                guardAddress: address(this),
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

        if (msg.sender == p.agent) {
            return envelopeHash;
        }
        if (msg.sender == req.relayer) {
            address signer = _recoverEthSignedSigner(envelopeHash, req.agentSignature);
            if (signer != p.agent) revert InvalidAgentSignature();
            return envelopeHash;
        }
        revert UnauthorizedCaller();
    }

    function _recoverEthSignedSigner(
        bytes32 digest,
        bytes calldata signature
    ) internal pure returns (address) {
        if (signature.length != 65) revert InvalidAgentSignature();
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := calldataload(signature.offset)
            s := calldataload(add(signature.offset, 32))
            v := byte(0, calldataload(add(signature.offset, 64)))
        }
        if (v < 27) {
            v += 27;
        }
        if (v != 27 && v != 28) revert InvalidAgentSignature();
        if (uint256(s) > SECP256K1_HALF_ORDER) revert InvalidAgentSignature();

        bytes32 ethHash = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", digest));
        address recovered = ecrecover(ethHash, v, r, s);
        if (recovered == address(0)) revert InvalidAgentSignature();
        return recovered;
    }
}
