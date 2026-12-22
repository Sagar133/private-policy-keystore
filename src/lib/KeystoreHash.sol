// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice Every hash the ERC defines, in one place. All inputs are fixed width and packed.
library KeystoreHash {
    /// KECCAK256(secret, policy)
    function policyCommitment(bytes32 secret, bytes32 policy) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(secret, policy));
    }

    /// KECCAK256(salt, A)
    function senderPolicyHash(bytes32 salt, bytes32 policyKey) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(salt, policyKey));
    }

    /// KECCAK256(bytes8(chainid), address_or_note_hash). An address is left-padded to 32 bytes, so
    /// addresses and note hashes have the same width. The ERC does not state the width.
    function senderCommitment(address account) internal view returns (bytes32) {
        return keccak256(abi.encodePacked(uint64(block.chainid), bytes32(uint256(uint160(account)))));
    }

    /// KECCAK256(bytes8(chainid), POLICY_STORE_ADDRESS, A, nonces[A], new_commitment)
    function updateSighash(address store, bytes32 policyKey, uint64 nonce, bytes32 newCommitment)
        internal
        view
        returns (bytes32)
    {
        return keccak256(abi.encodePacked(uint64(block.chainid), store, policyKey, nonce, newCommitment));
    }

    /// Storage slot of policyCommitments[A]: KECCAK256(A, 0)
    function commitmentSlot(bytes32 policyKey) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(policyKey, uint256(0)));
    }
}
