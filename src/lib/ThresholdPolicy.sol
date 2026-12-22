// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice Stand-in for the LeanVM `policy` program: k-of-n ECDSA, with its own threshold for updates.
/// The policy hash is keccak256 of the encoded parameters. ECDSA keeps the example small; it is not
/// post-quantum, and the ERC recommends leanSPHINCS keys.
library ThresholdPolicy {
    bytes32 internal constant TAG = keccak256("private-policy-keystore.threshold-policy.v1");
    uint256 private constant HALF_N = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;

    /// @dev `isUpdate` is signed, so an approval to spend can never be replayed as one to rotate.
    function digest(bytes32 sighash, bool isUpdate) internal pure returns (bytes32) {
        return keccak256(abi.encode(TAG, isUpdate, sighash));
    }

    /// @param policy abi.encode(uint256 spendThreshold, uint256 updateThreshold, address[] signers)
    /// @param signature 65-byte r|s|v signatures, ordered by ascending signer address
    function approves(bytes memory policy, bytes32 sighash, bool isUpdate, bytes memory signature)
        internal
        pure
        returns (bool)
    {
        (uint256 spendThreshold, uint256 updateThreshold, address[] memory signers) =
            abi.decode(policy, (uint256, uint256, address[]));
        uint256 threshold = isUpdate ? updateThreshold : spendThreshold;
        uint256 count = signature.length / 65;
        if (threshold == 0 || count < threshold || signature.length % 65 != 0) return false;

        bytes32 hash = digest(sighash, isUpdate);
        address last;
        for (uint256 i; i < count; i++) {
            bytes32 r;
            bytes32 s;
            uint8 v;
            assembly ("memory-safe") {
                let p := add(add(signature, 32), mul(i, 65))
                r := mload(p)
                s := mload(add(p, 32))
                v := byte(0, mload(add(p, 64)))
            }
            if (uint256(s) > HALF_N) return false;
            address signer = ecrecover(hash, v, r, s);
            if (signer <= last || !_contains(signers, signer)) return false; // also rejects address(0)
            last = signer;
        }
        return true;
    }

    function _contains(address[] memory list, address who) private pure returns (bool) {
        for (uint256 i; i < list.length; i++) {
            if (list[i] == who) return true;
        }
        return false;
    }
}
