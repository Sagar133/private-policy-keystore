// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice `OR[Bytes32, NULL]` from the ERC. The flag is explicit because an unset store entry is a
/// real value of zero, so zero cannot also stand for NULL. See docs/OPEN-QUESTIONS.md.
struct MaybeBytes32 {
    bool isSome;
    bytes32 value;
}

/// @notice The public parameters of POLICY_KEYSTORE_PROGRAM, in the order the ERC lists them.
struct PublicInputs {
    bytes32 senderCommitment;
    bytes32 sighash;
    bytes32 root;
    MaybeBytes32 senderPolicyHash;
    MaybeBytes32 policyKeyPublic;
    MaybeBytes32 policyHashPublic;
}

/// @notice Checks a proof that POLICY_KEYSTORE_PROGRAM accepted `inputs`.
/// The caller must build `inputs` itself from state, never from what the sender supplied.
interface IKeystoreVerifier {
    function verify(PublicInputs calldata inputs, bytes calldata proof) external view returns (bool);
}
