// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title IHinkalCore
/// @notice Minimal read-only interface matching Hinkal Protocol core pool deployed on BNB Smart Chain (56)
///         at 0x7cb60446d7635C68EDf1c568cac74A1f98c1Cfa4.
interface IHinkalCore {
    function getRootHash() external view returns (bytes32);
    function hinkalHelper() external view returns (address);
    function owner() external view returns (address);
}

/// @title IHinkalHelper
/// @notice Minimal read-only interface matching HinkalHelper deployed on BNB Smart Chain (56)
///         at 0x22EC8949E47795E01A8e42D60f7681075071fD95.
interface IHinkalHelper {
    function hinkalAddress() external view returns (address);
    function getRelayStore() external view returns (address[] memory);
    function owner() external view returns (address);
}

/// @title IHinkalWallet
/// @notice Minimal read-only interface matching HinkalWallet deployed on BNB Smart Chain (56)
///         at 0xb34e79F356aBd059DF1B1ef0A136Db65f6659e49.
interface IHinkalWallet {
    function emporium() external view returns (address);
}

/// @title IHinkalShieldTypes
/// @notice Canonical types for HinkalShield BNB v1.0.0 agentic private payment policy & selective disclosure.
interface IHinkalShieldTypes {
    enum ShieldMode {
        PUBLIC_TO_PRIVATE,
        PRIVATE_TO_PRIVATE,
        PRIVATE_TO_PUBLIC,
        PUBLIC_TO_PUBLIC_PRIVATE_ROUTE
    }

    struct AgentPolicy {
        address principal;
        address agent;
        uint256 maxPerTxWei;
        uint256 maxWindowWei;
        uint64 windowSeconds;
        uint64 windowStart;
        uint256 windowSpentWei;
        uint16 maxRelayerFeeBps;
        uint8 allowedModeMask;
        bytes32 viewingKeyCommitment;
        uint256 escrowWei;
        uint256 totalSettledWei;
        uint64 txCount;
        bool revoked;
    }

    struct EnvelopeHashInput {
        uint256 chainId;
        address guardAddress;
        bytes32 policyId;
        uint64 complianceEpoch;
        bytes32 hinkalPoolRoot;
        uint8 mode;
        uint256 grossAmountWei;
        uint256 relayerFeeWei;
        address relayer;
        address publicRecipient;
        uint64 deadline;
        bytes32 commitmentHash;
        bytes32 disclosureTag;
        bytes32 nullifierHash;
    }

    struct ShieldSettlementRequest {
        bytes32 policyId;
        uint8 mode;
        uint256 grossAmountWei;
        uint256 relayerFeeWei;
        address relayer;
        address payable publicRecipient;
        bytes32 commitmentHash;
        bytes32 disclosureTag;
        bytes32 nullifierHash;
        bytes32 nullifierSalt;
        bytes32 hinkalPoolRoot;
        bytes32 complianceRoot;
        uint64 complianceEpoch;
        uint64 deadline;
        bytes agentSignature;
    }

    struct ShieldReceipt {
        bytes32 policyId;
        uint8 mode;
        uint256 netAmountWei;
        uint256 relayerFeeWei;
        address relayer;
        bytes32 commitmentHash;
        bytes32 disclosureTag;
        bytes32 hinkalPoolRoot;
        uint64 complianceEpoch;
        uint64 settledAt;
        bytes32 envelopeHash;
    }
}
