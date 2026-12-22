// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {KeystoreAccount} from "../src/KeystoreAccount.sol";
import {KeystoreHash} from "../src/lib/KeystoreHash.sol";
import {ThresholdPolicy} from "../src/lib/ThresholdPolicy.sol";
import {PolicyStore} from "../src/PolicyStore.sol";
import {TransparentVerifier} from "../src/TransparentVerifier.sol";

contract PolicyStoreTest is Test {
    PolicyStore store;
    bytes32 constant SECRET = keccak256("secret");
    uint256 constant OLD = 0xA11CE;
    uint256 constant NEW = 0xB0B;
    bytes oldPolicy;
    bytes newPolicy;
    bytes32 key; // A, the commitment to oldPolicy
    bytes32 next; // the commitment to newPolicy

    function setUp() public {
        address predicted = vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + 1);
        store = new PolicyStore(new TransparentVerifier(predicted));
        assertEq(address(store), predicted);
        oldPolicy = _policy(vm.addr(OLD));
        newPolicy = _policy(vm.addr(NEW));
        key = KeystoreHash.policyCommitment(SECRET, keccak256(oldPolicy));
        next = KeystoreHash.policyCommitment(SECRET, keccak256(newPolicy));
    }

    function test_defaultPolicyMakesTheFirstChange() public {
        store.set(key, next, _update(OLD, oldPolicy, next));
        assertEq(store.policyCommitments(key), next);
        assertEq(store.nonces(key), 1);
        // The slot is part of the standard: programs prove it against the state root.
        assertEq(vm.load(address(store), KeystoreHash.commitmentSlot(key)), next);
    }

    function test_replacedPolicyCannotUpdate() public {
        store.set(key, next, _update(OLD, oldPolicy, next));
        bytes memory proof = _update(OLD, oldPolicy, key);
        vm.expectRevert(TransparentVerifier.PolicyCommitmentMismatch.selector);
        store.set(key, key, proof);
    }

    function test_updateCannotBeReplayed() public {
        bytes memory toNext = _update(OLD, oldPolicy, next);
        store.set(key, next, toNext);
        store.set(key, key, _update(NEW, newPolicy, key));
        // The old policy is in force again and the witness claims so, but its signature is for nonce 0.
        bytes memory sig = _sign(OLD, KeystoreHash.updateSighash(address(store), key, 0, next), true);
        bytes memory replay = _witness(bytes32(0), oldPolicy, sig);
        vm.expectRevert(TransparentVerifier.PolicyRejected.selector);
        store.set(key, next, replay);
    }

    function test_updateIsBoundToTheChain() public {
        bytes memory proof = _update(OLD, oldPolicy, next);
        vm.chainId(999);
        vm.expectRevert(TransparentVerifier.PolicyRejected.selector);
        store.set(key, next, proof);
    }

    function test_zeroIsRefused() public {
        bytes memory proof = _update(OLD, oldPolicy, bytes32(0));
        vm.expectRevert(PolicyStore.ZeroCommitment.selector);
        store.set(key, bytes32(0), proof);
    }

    /// The draft bans zero so that a retired default policy cannot return. set(A, A) has that effect.
    function test_setBackToKeyRestoresTheDefaultPolicy() public {
        store.set(key, next, _update(OLD, oldPolicy, next));
        store.set(key, key, _update(NEW, newPolicy, key));
        store.set(key, next, _update(OLD, oldPolicy, next)); // the default policy is in charge again
        assertEq(store.nonces(key), 3);
    }

    function test_onePolicyChangeMovesEveryAccount() public {
        KeystoreAccount[3] memory accounts;
        for (uint64 i; i < 3; i++) {
            accounts[i] = new KeystoreAccount{value: 1 ether}(store, KeystoreHash.senderPolicyHash(_salt(i), key));
            for (uint64 j; j < i; j++) {
                assertNotEq(accounts[i].senderPolicyHash(), accounts[j].senderPolicyHash());
            }
        }
        address to = makeAddr("to");
        store.set(key, next, _update(OLD, oldPolicy, next));
        for (uint64 i; i < 3; i++) {
            bytes32 sighash = accounts[i].spendSighash(to, 0.1 ether, "");
            bytes memory stale = _spend(i, OLD, oldPolicy, sighash);
            vm.expectRevert(TransparentVerifier.PolicyCommitmentMismatch.selector);
            accounts[i].executeWithPublicKey(to, 0.1 ether, "", key, stale);
            accounts[i].executeWithPublicKey(to, 0.1 ether, "", key, _spend(i, NEW, newPolicy, sighash));
        }
        assertEq(to.balance, 0.3 ether);
    }

    function test_spendCannotBeReplayed() public {
        KeystoreAccount account =
            new KeystoreAccount{value: 1 ether}(store, KeystoreHash.senderPolicyHash(_salt(0), key));
        address to = makeAddr("to");
        bytes memory proof = _spend(0, OLD, oldPolicy, account.spendSighash(to, 1, ""));
        account.executeWithPublicKey(to, 1, "", key, proof);
        vm.expectRevert(TransparentVerifier.PolicyRejected.selector);
        account.executeWithPublicKey(to, 1, "", key, proof);
    }

    function _policy(address signer) private pure returns (bytes memory) {
        address[] memory signers = new address[](1);
        signers[0] = signer;
        return abi.encode(uint256(1), uint256(1), signers);
    }

    function _salt(uint64 index) private pure returns (bytes32) {
        return keccak256(abi.encodePacked(SECRET, index));
    }

    function _sign(uint256 pk, bytes32 sighash, bool isUpdate) private pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, ThresholdPolicy.digest(sighash, isUpdate));
        return abi.encodePacked(r, s, v);
    }

    function _update(uint256 pk, bytes memory policy, bytes32 to) private view returns (bytes memory) {
        bytes32 sighash = KeystoreHash.updateSighash(address(store), key, store.nonces(key), to);
        return _witness(bytes32(0), policy, _sign(pk, sighash, true));
    }

    function _spend(uint64 index, uint256 pk, bytes memory policy, bytes32 sighash)
        private
        view
        returns (bytes memory)
    {
        return _witness(_salt(index), policy, _sign(pk, sighash, false));
    }

    function _witness(bytes32 salt, bytes memory policy, bytes memory signature) private view returns (bytes memory) {
        TransparentVerifier.Witness memory w;
        w.policyKey = key;
        w.secret = SECRET;
        w.salt = salt;
        w.policyHash = store.policyCommitments(key);
        w.policy = policy;
        w.signature = signature;
        return abi.encode(w);
    }
}
