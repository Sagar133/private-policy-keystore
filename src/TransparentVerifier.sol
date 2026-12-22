// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IKeystoreVerifier, PublicInputs} from "./interfaces/IKeystoreVerifier.sol";
import {KeystoreHash} from "./lib/KeystoreHash.sol";
import {MerklePatricia} from "./lib/MerklePatricia.sol";
import {ThresholdPolicy} from "./lib/ThresholdPolicy.sol";

/// @title POLICY_KEYSTORE_PROGRAM, run in the open
/// @notice NOT PRIVATE. The "proof" is the witness itself, so secret, policy and policy key are all
/// published in calldata. It exists to pin down what the program must accept and reject. A real
/// deployment replaces this contract with a zero-knowledge verifier behind the same interface.
contract TransparentVerifier is IKeystoreVerifier {
    /// @notice The program's private parameters.
    struct Witness {
        bytes32 policyKey;
        bytes32 secret;
        bytes32 salt;
        bytes32 policyHash;
        bytes[] accountProof; // `branch`, part 1: state root to the policy store's account
        bytes[] storageProof; // `branch`, part 2: storage root to the entry
        bytes policy;
        bytes signature;
    }

    /// @notice POLICY_STORE_ADDRESS, a constant of the program.
    address public immutable policyStore;

    error SenderPolicyHashMismatch();
    error PublicPairMismatch();
    error PublicPolicyMismatch();
    error StoreAccountMissing();
    error BranchValueMismatch();
    error PolicyCommitmentMismatch();
    error PolicyRejected();

    constructor(address policyStore_) {
        policyStore = policyStore_;
    }

    function verify(PublicInputs calldata inputs, bytes calldata proof) external view returns (bool) {
        Witness memory w = abi.decode(proof, (Witness));

        // 1. The account committed to this policy key, or this is an update.
        bool isUpdate = !inputs.senderPolicyHash.isSome;
        if (!isUpdate && inputs.senderPolicyHash.value != KeystoreHash.senderPolicyHash(w.salt, w.policyKey)) {
            revert SenderPolicyHashMismatch();
        }

        // 2. policy_hash is what the store holds, read in the clear or proven against the root.
        if (inputs.policyKeyPublic.isSome != inputs.policyHashPublic.isSome) revert PublicPairMismatch();
        if (inputs.policyKeyPublic.isSome) {
            if (inputs.policyKeyPublic.value != w.policyKey || inputs.policyHashPublic.value != w.policyHash) {
                revert PublicPolicyMismatch();
            }
        } else if (_readStore(inputs.root, w) != w.policyHash) {
            revert BranchValueMismatch();
        }

        // 3. The revealed policy is the one in force. An empty entry means the key is the policy.
        bytes32 expected = w.policyHash == bytes32(0) ? w.policyKey : w.policyHash;
        if (KeystoreHash.policyCommitment(w.secret, keccak256(w.policy)) != expected) {
            revert PolicyCommitmentMismatch();
        }

        // 4. That policy approves.
        if (!ThresholdPolicy.approves(w.policy, inputs.sighash, isUpdate, w.signature)) revert PolicyRejected();
        return true;
    }

    /// @dev root => (POLICY_STORE_ADDRESS, policy_key) => value, or zero if the slot is proven absent.
    function _readStore(bytes32 root, Witness memory w) private view returns (bytes32) {
        bytes memory account =
            MerklePatricia.get(root, keccak256(abi.encodePacked(policyStore)), w.accountProof);
        // A root from before the store existed says nothing about policies in it.
        if (account.length == 0) revert StoreAccountMissing();
        MerklePatricia.Item[] memory fields = MerklePatricia.list(account);
        if (fields.length != 4 || fields[2].isList || fields[2].len != 32) revert MerklePatricia.BadProof();
        bytes32 storageRoot = bytes32(MerklePatricia.payload(account, fields[2]));

        bytes32 path = keccak256(abi.encodePacked(KeystoreHash.commitmentSlot(w.policyKey)));
        bytes memory value = MerklePatricia.get(storageRoot, path, w.storageProof);
        if (value.length == 0) return bytes32(0);
        // Storage values are RLP with leading zero bytes removed, so pad them back on the left.
        MerklePatricia.Item memory it = MerklePatricia.item(value);
        if (it.isList || it.len > 32) revert MerklePatricia.BadProof();
        return bytes32(uint256(bytes32(MerklePatricia.payload(value, it))) >> (8 * (32 - it.len)));
    }
}
