// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {IKeystoreVerifier, MaybeBytes32, PublicInputs} from "../src/interfaces/IKeystoreVerifier.sol";
import {KeystoreAccount} from "../src/KeystoreAccount.sol";
import {KeystoreHash} from "../src/lib/KeystoreHash.sol";
import {PolicyStore} from "../src/PolicyStore.sol";
import {RecentRootAccount} from "../src/RecentRootAccount.sol";

/// Accepts one set of public inputs, whatever the proof.
contract OneStatement is IKeystoreVerifier {
    bytes32 public accepted;

    function accept(bytes32 statement) external {
        accepted = statement;
    }

    function verify(PublicInputs calldata inputs, bytes calldata) external view returns (bool) {
        return KeystoreHash.statement(inputs) == accepted;
    }
}

/// The recent root contract's own bytecode from EIP-8272, with SLOTNUM.
contract RecentRootTest is Test {
    bytes constant CODE =
        hex"346100ba57366040146100c05736604836066100ba5780156100ba5761048081116100ba574b60005b602081013560c01c828110156100ba5780830361200011156100ba577f8f42481679c8e6fefa040974b3c905e0ce3f2e464ba93acdb074a41181617efc60005260488260203760686000207fbdc897da2177d260ff5f4be5d4b2aad43f89c3347a305b584fa5a2546d053daa60005290611fff1660c01b60405260486000205414156100ba5760480182811061002857005b60006000fd5b33600052602060006020376034600c20807f8f42481679c8e6fefa040974b3c905e0ce3f2e464ba93acdb074a41181617efc6040524b606852606052602060206088376068604020817fbdc897da2177d260ff5f4be5d4b2aad43f89c3347a305b584fa5a2546d053daa60a852611fff4b1660d05260c852604860a8205500";
    bytes32 constant SALT = keccak256("state roots");
    bytes32 constant SENDER = keccak256("sender policy hash");
    bytes32 constant ROOT = keccak256("root");
    address constant TO = address(0xBEEF);

    RecentRootAccount account;
    OneStatement verifier;
    address recent;

    function setUp() public {
        vm.setEvmVersion("amsterdam");
        vm.rollSlot(10_000);
        verifier = new OneStatement();
        account = new RecentRootAccount{value: 1 ether}(new PolicyStore(verifier), SENDER, address(this), SALT);
        recent = account.RECENT_ROOT_ADDRESS();
        vm.etch(recent, CODE);
        _write(ROOT);
    }

    function test_readsTheSlot() public {
        assertEq(account.currentSlot(), 10_000);
        vm.rollSlot(10_001);
        assertEq(account.currentSlot(), 10_001);
    }

    function test_spendsWithARecentRoot() public {
        vm.rollSlot(10_001);
        _accept(ROOT);
        account.executeAtSlot(TO, 1, "", 10_000, ROOT, "");
        assertEq(TO.balance, 1);
        assertEq(account.nonce(), 1);
    }

    function test_ageLimitIsExact() public {
        _accept(ROOT);
        vm.rollSlot(10_064);
        account.executeAtSlot(TO, 1, "", 10_000, ROOT, "");
        _accept(ROOT);
        vm.rollSlot(10_065);
        // EIP-8272 itself still accepts this root. Only the account's own limit refuses it.
        (bool ok,) = recent.staticcall(abi.encodePacked(account.rootSource(), uint64(10_000), ROOT));
        assertTrue(ok);
        vm.expectRevert(KeystoreAccount.StaleRoot.selector);
        account.executeAtSlot(TO, 1, "", 10_000, ROOT, "");
    }

    function test_refusesARootFromThisSlot() public {
        _accept(ROOT);
        vm.expectRevert(KeystoreAccount.StaleRoot.selector);
        account.executeAtSlot(TO, 1, "", 10_000, ROOT, "");
    }

    function test_refusesARootNobodyWrote() public {
        vm.rollSlot(10_001);
        bytes32 other = keccak256("other");
        _accept(other);
        vm.expectRevert(RecentRootAccount.RootNotRecent.selector);
        account.executeAtSlot(TO, 1, "", 10_000, other, "");
    }

    function test_refusesARootFromAnotherSource() public {
        bytes32 other = keccak256("other");
        vm.prank(address(0xBAD));
        (bool ok,) = recent.call(abi.encodePacked(SALT, other));
        assertTrue(ok);
        vm.rollSlot(10_001);
        _accept(other);
        vm.expectRevert(RecentRootAccount.RootNotRecent.selector);
        account.executeAtSlot(TO, 1, "", 10_000, other, "");
    }

    function test_refusesWhenTheContractIsMissing() public {
        vm.rollSlot(10_001);
        _accept(ROOT);
        vm.etch(recent, "");
        vm.expectRevert(RecentRootAccount.RootNotRecent.selector);
        account.executeAtSlot(TO, 1, "", 10_000, ROOT, "");
    }

    /// The root the account passes on is the one that was checked.
    function test_theProofMustBeForThatRoot() public {
        vm.rollSlot(10_001);
        _accept(keccak256("other"));
        vm.expectRevert(KeystoreAccount.InvalidProof.selector);
        account.executeAtSlot(TO, 1, "", 10_000, ROOT, "");
    }

    function _write(bytes32 root) private {
        (bool ok,) = recent.call(abi.encodePacked(SALT, root));
        assertTrue(ok);
    }

    function _accept(bytes32 root) private {
        MaybeBytes32 memory none;
        verifier.accept(
            KeystoreHash.statement(
                PublicInputs({
                    senderCommitment: KeystoreHash.senderCommitment(address(account)),
                    sighash: account.spendSighash(TO, 1, ""),
                    root: root,
                    senderPolicyHash: MaybeBytes32(true, SENDER),
                    policyKeyPublic: none,
                    policyHashPublic: none
                })
            )
        );
    }
}
