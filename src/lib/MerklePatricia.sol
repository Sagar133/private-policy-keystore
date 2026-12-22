// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice Reads one 32-byte path from a hexary Merkle Patricia trie. Unlike most onchain verifiers
/// it also proves absence, which the ERC needs: a policy that was never set is an absent slot.
library MerklePatricia {
    /// keccak256(rlp(""))
    bytes32 internal constant EMPTY_ROOT = 0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421;

    error BadProof();

    struct Item {
        bool isList;
        uint256 start; // offset of the header
        uint256 data; // offset of the payload
        uint256 len; // payload length
    }

    /// @return value the leaf's RLP payload, or empty bytes if the path is proven absent.
    /// Reverts if the proof establishes neither.
    function get(bytes32 root, bytes32 path, bytes[] memory proof) internal pure returns (bytes memory value) {
        if (proof.length == 0) {
            if (root != EMPTY_ROOT) revert BadProof();
            return "";
        }
        bytes memory node = proof[0];
        if (keccak256(node) != root) revert BadProof();
        uint256 used = 1;
        uint256 depth;

        while (true) {
            Item[] memory items = list(node);
            if (items.length == 17) {
                if (depth == 64) revert BadProof();
                Item memory child = items[nibble(path, depth)];
                depth++;
                if (!child.isList && child.len == 0) break; // absent
                (node, used) = _child(node, child, proof, used);
            } else if (items.length == 2) {
                if (items[0].isList) revert BadProof();
                bytes memory enc = payload(node, items[0]);
                (bool isLeaf, bool matches, uint256 count) = _comparePath(enc, path, depth);
                if (isLeaf) {
                    if (depth + count != 64) revert BadProof();
                    if (matches) value = payload(node, items[1]);
                    break;
                }
                if (!matches) break; // absent
                depth += count;
                (node, used) = _child(node, items[1], proof, used);
            } else {
                revert BadProof();
            }
        }
        if (used != proof.length) revert BadProof();
    }

    /// @dev A child shorter than 32 bytes is embedded in its parent instead of referenced by hash.
    function _child(bytes memory node, Item memory ref, bytes[] memory proof, uint256 used)
        private
        pure
        returns (bytes memory, uint256)
    {
        if (ref.isList) return (slice(node, ref.start, ref.data + ref.len - ref.start), used);
        if (ref.len != 32 || used == proof.length) revert BadProof();
        if (bytes32(payload(node, ref)) != keccak256(proof[used])) revert BadProof();
        return (proof[used], used + 1);
    }

    function _comparePath(bytes memory enc, bytes32 path, uint256 depth)
        private
        pure
        returns (bool isLeaf, bool matches, uint256 count)
    {
        if (enc.length == 0) revert BadProof();
        uint8 first = uint8(enc[0]);
        uint8 flag = first >> 4;
        if (flag > 3) revert BadProof();
        bool odd = flag & 1 == 1;
        if (!odd && first & 0x0f != 0) revert BadProof();
        isLeaf = flag & 2 == 2;
        count = (enc.length - 1) * 2 + (odd ? 1 : 0);
        if (depth + count > 64 || (!isLeaf && count == 0)) revert BadProof();
        matches = true;
        uint256 offset = odd ? 1 : 2;
        for (uint256 i; i < count; i++) {
            uint8 b = uint8(enc[(i + offset) / 2]);
            uint8 n = (i + offset) % 2 == 0 ? b >> 4 : b & 0x0f;
            if (n != nibble(path, depth + i)) return (isLeaf, false, count);
        }
    }

    function nibble(bytes32 path, uint256 i) internal pure returns (uint8) {
        uint8 b = uint8(path[i / 2]);
        return i % 2 == 0 ? b >> 4 : b & 0x0f;
    }

    /// @notice Splits an RLP list into its items. The list must fill `data` exactly.
    function list(bytes memory data) internal pure returns (Item[] memory items) {
        Item memory outer = _item(data, 0);
        uint256 end = outer.data + outer.len;
        if (!outer.isList || end != data.length) revert BadProof();
        uint256 n;
        for (uint256 p = outer.data; p < end; n++) {
            Item memory it = _item(data, p);
            p = it.data + it.len;
            if (p > end) revert BadProof();
        }
        items = new Item[](n);
        uint256 q = outer.data;
        for (uint256 i; i < n; i++) {
            items[i] = _item(data, q);
            q = items[i].data + items[i].len;
        }
    }

    function item(bytes memory data) internal pure returns (Item memory it) {
        it = _item(data, 0);
        if (it.data + it.len != data.length) revert BadProof();
    }

    function _item(bytes memory data, uint256 p) private pure returns (Item memory it) {
        if (p >= data.length) revert BadProof();
        uint8 b = uint8(data[p]);
        it.start = p;
        it.isList = b >= 0xc0;
        if (b < 0x80) {
            it.data = p;
            it.len = 1;
        } else {
            uint256 short = b - (it.isList ? 0xc0 : 0x80);
            if (short <= 55) {
                it.data = p + 1;
                it.len = short;
            } else {
                uint256 lenBytes = short - 55;
                // Four bytes of length is already far beyond anything that fits in a transaction.
                if (lenBytes > 4 || p + 1 + lenBytes > data.length) revert BadProof();
                for (uint256 i; i < lenBytes; i++) {
                    it.len = (it.len << 8) | uint8(data[p + 1 + i]);
                }
                it.data = p + 1 + lenBytes;
            }
        }
        if (it.data + it.len > data.length) revert BadProof();
    }

    function payload(bytes memory data, Item memory it) internal pure returns (bytes memory) {
        return slice(data, it.data, it.len);
    }

    function slice(bytes memory data, uint256 start, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        assembly ("memory-safe") {
            mcopy(add(out, 32), add(add(data, 32), start), len)
        }
    }
}
