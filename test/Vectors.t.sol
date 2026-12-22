// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {PublicInputs} from "../src/interfaces/IKeystoreVerifier.sol";
import {KeystoreHash} from "../src/lib/KeystoreHash.sol";
import {MerklePatricia} from "../src/lib/MerklePatricia.sol";
import {TransparentVerifier} from "../src/TransparentVerifier.sol";

/// Runs the vectors the TypeScript reference wrote. The two share no code.
contract VectorsTest is Test {
    function test_program() public {
        string memory json = vm.readFile("vectors/program.json");
        TransparentVerifier verifier = new TransparentVerifier(vm.parseJsonAddress(json, ".policyStore"));
        uint256 count = vm.parseJsonUint(json, ".count");
        assertGt(count, 30);
        for (uint256 i; i < count; i++) {
            string memory at = string.concat(".vectors[", vm.toString(i), "]");
            string memory name = vm.parseJsonString(json, string.concat(at, ".name"));
            string memory expected = vm.parseJsonString(json, string.concat(at, ".expect"));
            PublicInputs memory inputs =
                abi.decode(vm.parseJsonBytes(json, string.concat(at, ".encodedInputs")), (PublicInputs));
            bytes memory witness = vm.parseJsonBytes(json, string.concat(at, ".encodedWitness"));

            string memory got = "accept";
            try verifier.verify(inputs, witness) returns (bool ok) {
                assertTrue(ok, name);
            } catch (bytes memory err) {
                got = _errorName(bytes4(err));
            }
            assertEq(got, expected, name);
        }
    }

    function test_trie() public view {
        string memory json = vm.readFile("vectors/trie.json");
        uint256 count = vm.parseJsonUint(json, ".count");
        assertGt(count, 80);
        for (uint256 i; i < count; i++) {
            string memory at = string.concat(".vectors[", vm.toString(i), "]");
            bytes memory value = this.read(
                vm.parseJsonBytes32(json, string.concat(at, ".root")),
                vm.parseJsonBytes32(json, string.concat(at, ".path")),
                vm.parseJsonBytesArray(json, string.concat(at, ".proof"))
            );
            assertEq(
                value,
                vm.parseJsonBytes(json, string.concat(at, ".value")),
                vm.parseJsonString(json, string.concat(at, ".name"))
            );
        }
    }

    /// Flipping any byte of any proof node must never change what the proof says.
    function testFuzz_trieTamper(uint256 pick, uint256 node, uint256 pos, uint8 flip) public {
        string memory json = vm.readFile("vectors/trie.json");
        string memory at =
            string.concat(".vectors[", vm.toString(bound(pick, 0, vm.parseJsonUint(json, ".count") - 1)), "]");
        bytes[] memory proof = vm.parseJsonBytesArray(json, string.concat(at, ".proof"));
        vm.assume(proof.length > 0 && flip != 0);
        node = bound(node, 0, proof.length - 1);
        pos = bound(pos, 0, proof[node].length - 1);
        proof[node][pos] = proof[node][pos] ^ bytes1(flip);
        bytes32 root = vm.parseJsonBytes32(json, string.concat(at, ".root"));
        bytes32 path = vm.parseJsonBytes32(json, string.concat(at, ".path"));
        vm.expectRevert(MerklePatricia.BadProof.selector);
        this.read(root, path, proof);
    }

    function test_hashes() public {
        string memory j = vm.readFile("vectors/hashes.json");
        vm.chainId(vm.parseJsonUint(j, ".chainId"));
        bytes32 secret = vm.parseJsonBytes32(j, ".secret");
        bytes32 key = vm.parseJsonBytes32(j, ".policyKey");
        bytes32 salt = keccak256(abi.encodePacked(secret, uint64(vm.parseJsonUint(j, ".index"))));
        address store = vm.parseJsonAddress(j, ".policyStore");
        assertEq(salt, vm.parseJsonBytes32(j, ".salt"));
        assertEq(KeystoreHash.policyCommitment(secret, vm.parseJsonBytes32(j, ".policyHash")), key);
        assertEq(KeystoreHash.senderPolicyHash(salt, key), vm.parseJsonBytes32(j, ".senderPolicyHash"));
        assertEq(
            KeystoreHash.senderCommitment(vm.parseJsonAddress(j, ".account")),
            vm.parseJsonBytes32(j, ".senderCommitment")
        );
        assertEq(KeystoreHash.commitmentSlot(key), vm.parseJsonBytes32(j, ".commitmentSlot"));
        assertEq(
            KeystoreHash.updateSighash(
                store, key, uint64(vm.parseJsonUint(j, ".nonce")), vm.parseJsonBytes32(j, ".newCommitment")
            ),
            vm.parseJsonBytes32(j, ".updateSighash")
        );
    }

    /// The Rust program and this library hash the public inputs to the same statement.
    function test_leanvmStatements() public {
        string memory json = vm.readFile("vectors/leanvm.json");
        uint256 count = vm.parseJsonUint(json, ".count");
        assertGt(count, 30);
        for (uint256 i; i < count; i++) {
            string memory at = string.concat(".vectors[", vm.toString(i), "]");
            PublicInputs memory inputs =
                abi.decode(vm.parseJsonBytes(json, string.concat(at, ".encodedInputs")), (PublicInputs));
            if (inputs.policyKeyPublic.isSome != inputs.policyHashPublic.isSome) {
                vm.expectRevert();
                this.statement(inputs);
            } else {
                assertEq(this.statement(inputs), vm.parseJsonBytes32(json, string.concat(at, ".statement")));
            }
        }
    }

    function statement(PublicInputs memory inputs) external pure returns (bytes32) {
        return KeystoreHash.statement(inputs);
    }

    function read(bytes32 root, bytes32 path, bytes[] memory proof) external pure returns (bytes memory) {
        return MerklePatricia.get(root, path, proof);
    }

    function _errorName(bytes4 s) private pure returns (string memory) {
        if (s == TransparentVerifier.SenderPolicyHashMismatch.selector) return "SenderPolicyHashMismatch";
        if (s == TransparentVerifier.PublicPairMismatch.selector) return "PublicPairMismatch";
        if (s == TransparentVerifier.PublicPolicyMismatch.selector) return "PublicPolicyMismatch";
        if (s == TransparentVerifier.StoreAccountMissing.selector) return "StoreAccountMissing";
        if (s == TransparentVerifier.BranchValueMismatch.selector) return "BranchValueMismatch";
        if (s == TransparentVerifier.PolicyCommitmentMismatch.selector) return "PolicyCommitmentMismatch";
        if (s == TransparentVerifier.PolicyRejected.selector) return "PolicyRejected";
        if (s == MerklePatricia.BadProof.selector) return "BadProof";
        return "unknown";
    }
}
