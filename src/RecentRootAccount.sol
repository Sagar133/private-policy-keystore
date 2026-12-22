// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {MaybeBytes32} from "./interfaces/IKeystoreVerifier.sol";
import {KeystoreAccount} from "./KeystoreAccount.sol";
import {PolicyStore} from "./PolicyStore.sol";

/// @title A keystore account that takes its root from EIP-8272, as the draft intends
/// @notice Teaching code, not audited. The recent root contract is the EIP's own bytecode. It needs the SLOTNUM
/// opcode (EIP-7843), so it runs on a fork that has it and not on mainnet today. The draft reads the root from a
/// frame of an EIP-8141 transaction. This account calls the contract itself instead, which checks the same thing.
contract RecentRootAccount is KeystoreAccount {
    address public constant RECENT_ROOT_ADDRESS = 0x8272D9679689Ea2f307140CdF9002D27dC00Ffff;

    /// @notice Who writes state roots, and under which salt. The draft says "the source under which the protocol
    /// writes state roots" and does not name one yet.
    bytes32 public immutable rootSource;
    address private immutable slotClock;

    error RootNotRecent();

    constructor(PolicyStore store_, bytes32 senderPolicyHash_, address rootWriter, bytes32 rootSalt)
        payable
        KeystoreAccount(store_, senderPolicyHash_)
    {
        rootSource = keccak256(abi.encodePacked(rootWriter, rootSalt));
        // Solidity 0.8.28 has no word for SLOTNUM. This contract is only: SLOTNUM PUSH0 MSTORE PUSH1 32 PUSH0 RETURN.
        bytes memory init = hex"664b5f5260205ff35f5260076019f3";
        address clock;
        assembly ("memory-safe") {
            clock := create(0, add(init, 32), mload(init))
        }
        require(clock != address(0));
        slotClock = clock;
    }

    function currentSlot() public view returns (uint64) {
        (, bytes memory slot) = slotClock.staticcall("");
        return abi.decode(slot, (uint64));
    }

    /// @notice Spends against the state root that was written in `slot`.
    function executeAtSlot(
        address to,
        uint256 value,
        bytes calldata data,
        uint64 slot,
        bytes32 root,
        bytes calldata proof
    ) external returns (bytes memory) {
        // EIP-8272 accepts roots up to 8191 slots old and has no age parameter, so the account applies its own limit.
        uint64 current = currentSlot();
        if (slot >= current || current - slot > MAX_ROOT_AGE) revert StaleRoot();
        (bool ok,) = RECENT_ROOT_ADDRESS.staticcall(abi.encodePacked(rootSource, slot, root));
        if (!ok || RECENT_ROOT_ADDRESS.code.length == 0) revert RootNotRecent();
        MaybeBytes32 memory none;
        return _execute(to, value, data, root, none, none, proof);
    }
}
