// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IKeystoreVerifier, MaybeBytes32, PublicInputs} from "./interfaces/IKeystoreVerifier.sol";
import {KeystoreHash} from "./lib/KeystoreHash.sol";
import {MerklePatricia} from "./lib/MerklePatricia.sol";
import {PolicyStore} from "./PolicyStore.sol";

/// @title An account controlled by a policy held in the store
/// @notice Teaching code, not audited. The ERC assumes EIP-8141 frames and EIP-8272 recent roots,
/// which are not live. This account runs on today's EVM: it takes the root from a block header that
/// it checks with BLOCKHASH, and counts age in blocks where the ERC counts slots.
contract KeystoreAccount {
    uint256 public constant MAX_ROOT_AGE = 64;
    bytes32 private constant SPEND_TAG = keccak256("private-policy-keystore.spend.v1");

    PolicyStore public immutable store;
    /// @notice KECCAK256(salt, A). Immutable: a replaced policy may still spend for MAX_ROOT_AGE
    /// blocks, and must not be able to rebind the account in that window.
    bytes32 public immutable senderPolicyHash;
    uint256 public nonce;

    error InvalidProof();
    error BadHeader();
    error StaleRoot();

    constructor(PolicyStore store_, bytes32 senderPolicyHash_) payable {
        store = store_;
        senderPolicyHash = senderPolicyHash_;
    }

    receive() external payable {}

    /// @notice Spends against a recent state root. Nothing here names the policy key.
    function execute(address to, uint256 value, bytes calldata data, bytes calldata header, bytes calldata proof)
        external
        returns (bytes memory)
    {
        MaybeBytes32 memory none;
        return _execute(to, value, data, _recentStateRoot(header), none, none, proof);
    }

    /// @notice The escape hatch: names the policy key and reads the store directly. Works even if
    /// the state tree changes shape, but links this account to `policyKey` in public.
    function executeWithPublicKey(
        address to,
        uint256 value,
        bytes calldata data,
        bytes32 policyKey,
        bytes calldata proof
    ) external returns (bytes memory) {
        return _execute(
            to,
            value,
            data,
            bytes32(0),
            MaybeBytes32(true, policyKey),
            MaybeBytes32(true, store.policyCommitments(policyKey)),
            proof
        );
    }

    function spendSighash(address to, uint256 value, bytes calldata data) public view returns (bytes32) {
        return keccak256(abi.encode(SPEND_TAG, block.chainid, address(this), nonce, to, value, keccak256(data)));
    }

    function _execute(
        address to,
        uint256 value,
        bytes calldata data,
        bytes32 root,
        MaybeBytes32 memory policyKeyPublic,
        MaybeBytes32 memory policyHashPublic,
        bytes calldata proof
    ) internal returns (bytes memory) {
        PublicInputs memory inputs = PublicInputs({
            senderCommitment: KeystoreHash.senderCommitment(address(this)),
            sighash: spendSighash(to, value, data),
            root: root,
            senderPolicyHash: MaybeBytes32(true, senderPolicyHash),
            policyKeyPublic: policyKeyPublic,
            policyHashPublic: policyHashPublic
        });
        if (!store.verifier().verify(inputs, proof)) revert InvalidProof();

        nonce++;
        (bool ok, bytes memory result) = to.call{value: value}(data);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(result, 32), mload(result))
            }
        }
        return result;
    }

    function _recentStateRoot(bytes calldata header) private view returns (bytes32) {
        bytes memory h = header;
        MerklePatricia.Item[] memory fields = MerklePatricia.list(h);
        if (fields.length < 9 || fields[3].len != 32 || fields[8].isList || fields[8].len > 8) revert BadHeader();
        uint256 number;
        for (uint256 i; i < fields[8].len; i++) {
            number = (number << 8) | uint8(h[fields[8].data + i]);
        }
        if (number >= block.number || block.number - number > MAX_ROOT_AGE) revert StaleRoot();
        if (blockhash(number) != keccak256(h)) revert BadHeader();
        return bytes32(MerklePatricia.payload(h, fields[3]));
    }
}
