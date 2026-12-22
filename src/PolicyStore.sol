// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IKeystoreVerifier, MaybeBytes32, PublicInputs} from "./interfaces/IKeystoreVerifier.sol";
import {KeystoreHash} from "./lib/KeystoreHash.sol";

/// @title Policy store from the draft ERC "Private Policy Keystore"
/// @notice Teaching code, not audited. No owner, no upgrade path.
contract PolicyStore {
    /// @dev Must stay the first storage variable: programs prove slot KECCAK256(A, 0).
    mapping(bytes32 policyKey => bytes32 commitment) public policyCommitments;
    mapping(bytes32 policyKey => uint64 nonce) public nonces;

    IKeystoreVerifier public immutable verifier;

    event PolicySet(bytes32 indexed policyKey, bytes32 newCommitment, uint64 nonce);

    error ZeroCommitment();
    error InvalidProof();

    constructor(IKeystoreVerifier verifier_) {
        verifier = verifier_;
    }

    /// @notice Replaces the policy at `policyKey`. Anyone may submit; the policy in force must approve.
    function set(bytes32 policyKey, bytes32 newCommitment, bytes calldata proof) external {
        // Zero would put the default policy, whose keys may be retired, back in force.
        if (newCommitment == bytes32(0)) revert ZeroCommitment();

        uint64 nonce = nonces[policyKey];
        PublicInputs memory inputs = PublicInputs({
            senderCommitment: KeystoreHash.senderCommitment(address(this)),
            sighash: KeystoreHash.updateSighash(address(this), policyKey, nonce, newCommitment),
            root: bytes32(0),
            senderPolicyHash: MaybeBytes32(false, bytes32(0)),
            policyKeyPublic: MaybeBytes32(true, policyKey),
            policyHashPublic: MaybeBytes32(true, policyCommitments[policyKey])
        });
        if (!verifier.verify(inputs, proof)) revert InvalidProof();

        policyCommitments[policyKey] = newCommitment;
        nonces[policyKey] = nonce + 1;
        emit PolicySet(policyKey, newCommitment, nonce);
    }
}
