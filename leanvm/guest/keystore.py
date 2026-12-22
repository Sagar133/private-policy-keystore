# POLICY_KEYSTORE_PROGRAM from the draft ERC "Private Policy Keystore", as a leanVM program (zkDSL, not Python).
# The build joins this file to sphincs.py and fills in every *_PLACEHOLDER (src/guest.rs).
#
# Two conventions run through it. A 32-byte word is two cells of 16 bytes. A count, an index or a byte that is computed
# with travels in the exponent, as GEN ** n, so adding numbers is multiplying cells and a range check is `assert log`.
# Values from `hint_witness` are the prover's choice until something below pins them.
MAX_SIGNERS = MAX_SIGNERS_PLACEHOLDER
SIGNER_CELLS = 5
STATEMENT_TAG = STATEMENT_TAG_PLACEHOLDER
POLICY_TAG = POLICY_TAG_PLACEHOLDER
MESSAGE_TAG = MESSAGE_TAG_PLACEHOLDER
SIGNER_TAG = SIGNER_TAG_PLACEHOLDER
# KECCAK256(POLICY_STORE_ADDRESS), the store's path in the state trie.
STORE_PATH_0 = STORE_PATH_0_PLACEHOLDER
STORE_PATH_1 = STORE_PATH_1_PLACEHOLDER
EMPTY_TRIE_0 = EMPTY_TRIE_0_PLACEHOLDER
EMPTY_TRIE_1 = EMPTY_TRIE_1_PLACEHOLDER

# A trie node is at most 532 bytes, four Keccak blocks once padded.
NODE_BLOCKS = 4
BLOCK_BYTES = 136
NODE_BYTES = 544
MAX_DEPTH = 65

# Lookup tables over a byte n, read at GEN ** n: its bits, its two hex digits, the RLP item it starts (whole length, how
# far its content is from its first byte, and the content's length; zero where a trie node cannot use it).
T_HI = 256
T_LO = 512
T_ITEM = 768
T_SHIFT = 1024
T_CONTENT = 1280
TABLES = 1536
RLP_ITEM = RLP_ITEM_PLACEHOLDER
RLP_SHIFT = RLP_SHIFT_PLACEHOLDER
RLP_CONTENT = RLP_CONTENT_PLACEHOLDER

# A trie walk keeps one record a node: the hash to open next, the hex digits used so far, a status, and where the value is.
WALK = 8
W_POS = 2
W_STATUS = 3
W_NODE = 4
W_ITEM = 5
W_END = 6
OPEN = 1
FOUND = 2
ABSENT = 4


def main():
    tabs = byte_tables()

    # The public inputs. The proof's public input is their hash, so all of them are bound, sender_commitment included.
    st = StackBuf(14)
    st[0] = STATEMENT_TAG
    hint_witness(st[2:14], "statement")
    flags = StackBuf(2)
    hint_witness(flags, "flags")
    is_update = flags[0]
    key_is_public = flags[1]
    assert is_update == is_update * is_update
    assert key_is_public == key_is_public * key_is_public
    st[1] = is_update + 256 * key_is_public
    digest = StackBuf(2)
    keccak_cells(st, digest)
    p = GEN ** 0
    p[1] = digest[0]
    p[GEN] = digest[1]

    # The private inputs: policy_key, secret, salt, policy_hash.
    w = StackBuf(8)
    hint_witness(w, "private")

    # sender_policy_hash = KECCAK256(salt, policy_key), or NULL for an update.
    sender = StackBuf(2)
    keccak(w[4:6], w[0:2], sender)
    assert st[8] == (1 + is_update) * sender[0]
    assert st[9] == (1 + is_update) * sender[1]

    # policy_key_public and policy_hash_public are both the real values, or both NULL.
    for k in unroll(0, 2):
        assert st[10 + k] == key_is_public * w[k]
        assert st[12 + k] == key_is_public * w[6 + k]

    # expected_policy_hash: policy_key if policy_hash is zero, else policy_hash. `unset` is one exactly when it is zero:
    # one forces both halves to zero, and zero needs a combination of them that is one.
    z = StackBuf(3)
    hint_witness(z, "unset")
    unset = z[0]
    assert unset * w[6] == 0
    assert unset * w[7] == 0
    assert w[6] * z[1] + w[7] * z[2] + unset == 1

    policy = HeapBuf(2)
    message = StackBuf(2)
    keccak([MESSAGE_TAG, is_update], st[4:6], message)
    check_policy(policy, message[0], message[1], is_update, tabs)
    commitment = StackBuf(2)
    keccak(w[2:4], policy[0:2], commitment)
    assert commitment[0] == w[6] + unset * w[0]
    assert commitment[1] == w[7] + unset * w[1]

    # Without the public pair, the branch ties policy_hash to the state root.
    if key_is_public == 0:
        check_branch(st[6], st[7], w[0], w[1], w[6], w[7], tabs)
    return


# ------------------------------------------------------------------------------------------ the policy: k of n leanSPHINCS


def check_policy(out, message_0, message_1, is_update, tabs):
    # Writes the policy's hash to `out` and checks that enough of its signers signed the message. A policy is a tag, a
    # cell of three byte counts (to spend, to update, signers), then 48 bytes a signer: root, seed, SIGNER_TAG. A
    # signature covers SIGNER_TAG | message, which leanSPHINCS's 40-byte message holds exactly.
    encoded = HeapBuf(2 + 3 * MAX_SIGNERS)
    signers = HeapBuf(SIGNER_CELLS * MAX_SIGNERS)
    after = HeapBuf(MAX_SIGNERS + 1)
    counts = StackBuf(4)
    hint_witness(counts, "policy_counts")
    spend = counts[0]
    update = counts[1]
    n = counts[2]
    m = counts[3]
    assert log(spend) < 256
    assert log(update) < 256
    last = n / GEN
    assert log(last) < MAX_SIGNERS
    encoded[1] = POLICY_TAG
    encoded[GEN] = tabs[spend] + 256 * tabs[update] + 65536 * tabs[n]
    for i in unroll(0, MAX_SIGNERS):
        hint_witness(encoded[3 * i + 2:3 * i + 5], "policy_signer")
        for j in unroll(0, 3):
            signers[GEN ** (SIGNER_CELLS * i + j)] = encoded[GEN ** (3 * i + 2 + j)]
        signers[GEN ** (SIGNER_CELLS * i + 3)] = message_0
        signers[GEN ** (SIGNER_CELLS * i + 4)] = message_1
    h0, h1 = match(log(last), range(0, MAX_SIGNERS), lambda k: policy_hash(encoded, k))
    out[1] = h0
    out[GEN] = h1

    # At least the threshold, and never a threshold of zero.
    threshold = (1 + is_update) * spend + is_update * update
    assert threshold != 1
    assert log(m) < const(MAX_SIGNERS + 1)
    extra = m / threshold
    assert log(extra) < const(MAX_SIGNERS + 1)

    # Signers are taken in the policy's order, each after the one before, so none counts twice.
    after[1] = 1
    for i in mul_range(1, m):
        gap = hint_witness("signer_gap")
        assert log(gap) < MAX_SIGNERS
        s = after[i] * gap
        assert log(s) < log(n)
        after[i * GEN] = s * GEN
        check_signature(signers * s ** SIGNER_CELLS, tabs)
    return


def policy_hash(encoded, k: Const):
    # The hash of a policy of k + 1 signers.
    for i in unroll(0, k + 1):
        tail = encoded[GEN ** (3 * i + 4)] + SIGNER_TAG
        assert_in_k(tail, tail)
    out = StackBuf(2)
    keccak_cells(encoded[0:3 * k + 5], out)
    return out[0], out[1]


def check_signature(signer, tabs):
    verify_lean_sphincs(signer, tabs)
    return


# ---------------------------------------------------------------------- the branch: root => (store, policy_key) => policy_hash


def check_branch(root_0, root_1, key_0, key_1, value_0, value_1, tabs):
    account_path = HeapBuf(64)
    slot_path = HeapBuf(64)
    account = HeapBuf(4)
    entry = HeapBuf(4)
    storage_root = HeapBuf(2)
    empty = hint_witness("storage_empty")

    hex_digits(STORE_PATH_0, STORE_PATH_1, account_path, tabs)
    walk(root_0, root_1, account_path, account, tabs)
    # A store that does not exist yet is not an unset policy.
    assert account[1] == FOUND
    account_storage_root(account[GEN], account[GEN ** 2], account[GEN ** 3], storage_root, tabs)

    if empty == 1:
        assert storage_root[1] == EMPTY_TRIE_0
        assert storage_root[GEN] == EMPTY_TRIE_1
        assert value_0 == 0
        assert value_1 == 0
    else:
        slot = StackBuf(2)
        keccak([key_0, key_1], [0, 0], slot)
        path = StackBuf(2)
        keccak(slot, [0, 0], path, len=32)
        hex_digits(path[0], path[1], slot_path, tabs)
        walk(storage_root[1], storage_root[GEN], slot_path, entry, tabs)
        if entry[1] == FOUND:
            storage_word(entry[GEN], entry[GEN ** 2], entry[GEN ** 3], value_0, value_1, tabs)
        else:
            assert entry[1] == ABSENT
            assert value_0 == 0
            assert value_1 == 0
    return


def walk(root_0, root_1, path, out, tabs):
    # Opens nodes from the root towards `path`. Writes whether a value is there, and where: node, item and node end.
    rec = HeapBuf(WALK * (MAX_DEPTH + 1))
    n = hint_witness("walk_nodes")
    assert log(n) < const(MAX_DEPTH + 1)
    rec[1] = root_0
    rec[GEN] = root_1
    rec[GEN ** W_POS] = 1
    rec[GEN ** W_STATUS] = OPEN
    rec[GEN ** W_NODE] = 0
    rec[GEN ** W_ITEM] = 0
    rec[GEN ** W_END] = 0
    for i in mul_range(1, n):
        open_node(rec * i ** WALK, path, tabs)
    end = rec * n ** WALK
    out[1] = end[GEN ** W_STATUS]
    out[GEN] = end[GEN ** W_NODE]
    out[GEN ** 2] = end[GEN ** W_ITEM]
    out[GEN ** 3] = end[GEN ** W_END]
    return


@inline
def go_on(rec, node, item, pos, tabs):
    # The next record: open the node whose hash is the 32-byte string `item`. A child under 32 bytes is embedded in its
    # parent instead of hashed, and is refused here: see docs/LEANVM.md.
    assert node[item] == GEN ** 160
    h0, h1 = pack_32(node * item * GEN, tabs)
    rec[GEN ** WALK] = h0
    rec[GEN ** (WALK + 1)] = h1
    rec[GEN ** (WALK + W_POS)] = pos
    rec[GEN ** (WALK + W_STATUS)] = OPEN
    rec[GEN ** (WALK + W_NODE)] = 0
    rec[GEN ** (WALK + W_ITEM)] = 0
    rec[GEN ** (WALK + W_END)] = 0
    return


@inline
def stop(rec, status, node, item, end):
    # The last record. Nothing can be opened after it.
    rec[GEN ** WALK] = 0
    rec[GEN ** (WALK + 1)] = 0
    rec[GEN ** (WALK + W_POS)] = 0
    rec[GEN ** (WALK + W_STATUS)] = status
    rec[GEN ** (WALK + W_NODE)] = node
    rec[GEN ** (WALK + W_ITEM)] = item
    rec[GEN ** (WALK + W_END)] = end
    return


def open_node(rec, path, tabs):
    node = HeapBuf(NODE_BYTES)
    states = HeapBuf(KECCAK_STATE * (NODE_BLOCKS + 1))
    head = HeapBuf(2)
    assert rec[GEN ** W_STATUS] == OPEN
    hint_witness(node[0:NODE_BYTES], "node")
    blocks = hint_witness("node_blocks")
    assert log(blocks / GEN) < NODE_BLOCKS

    # The node's bytes, padded, hash to the hash its parent names. Every byte of its blocks is range checked here.
    for k in unroll(0, KECCAK_STATE):
        states[GEN ** k] = 0
    for i in mul_range(1, blocks):
        absorb(node * i ** BLOCK_BYTES, states * i ** KECCAK_STATE, tabs)
    done = states * blocks ** KECCAK_STATE
    assert done[1] == rec[1]
    assert done[GEN] == rec[GEN]

    # Its list header: where the first item is and where the list ends. The padding starts exactly there.
    b0 = node[1]
    if b0 == GEN ** 249:
        head[1] = GEN ** 3
        head[GEN] = GEN ** 3 * node[GEN] ** 256 * node[GEN ** 2]
    elif b0 == GEN ** 248:
        head[1] = GEN ** 2
        head[GEN] = GEN ** 2 * node[GEN]
    else:
        short = b0 / GEN ** 192
        assert log(short) < 56
        head[1] = GEN
        head[GEN] = GEN * short
    end = head[GEN]
    check_padding(node, end, blocks ** BLOCK_BYTES)

    kind = hint_witness("node_kind")
    if kind == 1:
        branch_node(rec, node, head[1], end, path, tabs)
    else:
        short_node(rec, node, head[1], end, path, tabs)
    return


def absorb(block, state, tabs):
    # One Keccak block of 136 bytes, eight cells and a half, into the state before it. The next state follows it in memory.
    c = StackBuf(9)
    for k in unroll(0, 9):
        acc = state[GEN ** k]
        for i in unroll(0, 16 - 8 * (k // 8)):
            b = block[GEN ** (16 * k + i)]
            assert log(b) < 256
            acc = acc + tabs[b] * const(2 ** (8 * i))
        c[k] = acc
    capacity = StackBuf(4)
    for k in unroll(0, 4):
        capacity[k] = state[GEN ** (9 + k)]
    out = StackBuf(KECCAK_STATE)
    keccak_row([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7], c[8]], out, cap=capacity[0:4], state=1)
    for k in unroll(0, KECCAK_STATE):
        state[GEN ** (KECCAK_STATE + k)] = out[k]
    return


def check_padding(node, end, total):
    # Keccak's padding, 0x01 then zeros then 0x80, or 0x81 when one byte is left.
    pad = total / end
    assert log(pad) < const(BLOCK_BYTES + 1)
    assert pad != 1
    if pad == GEN:
        assert node[end] == GEN ** 129
    else:
        assert node[end] == GEN
        assert node[total / GEN] == GEN ** 128
        for j in mul_range(GEN, pad / GEN):
            assert node[end * j] == 1
    return


def branch_node(rec, node, first, end, path, tabs):
    # Seventeen items that fill the list exactly, which no other node has.
    items = HeapBuf(17)
    at = first
    for k in unroll(0, 17):
        items[GEN ** k] = at
        assert log(at) < log(end)
        at = at * tabs[GEN ** T_ITEM * node[at]]
    assert at == end
    pos = rec[GEN ** W_POS]
    assert log(pos) < 64
    child = items[path[pos]]
    if node[child] == GEN ** 128:
        stop(rec, ABSENT, 0, 0, 0)
    else:
        go_on(rec, node, child, pos * GEN, tabs)
    return


def flag_kind(k: Const):
    # A short node's flag: how many digits its first byte holds, in the exponent, and whether it is a leaf.
    return GEN ** (k % 2), const(k // 2)


def short_node(rec, node, first, end, path, tabs):
    # A leaf or an extension: two items that fill the list exactly, a run of path digits and a value or a child.
    assert log(first) < log(end)
    b = node[first]
    digits = first * tabs[GEN ** T_SHIFT * b]
    count = tabs[GEN ** T_CONTENT * b]
    item = digits * count
    assert log(item) < log(end)
    b = node[item]
    size = HeapBuf(1)
    if b == GEN ** 184:
        size[1] = GEN ** 2 * node[item * GEN]
    else:
        size[1] = tabs[GEN ** T_ITEM * b]
    assert item * size[1] == end

    f = node[digits]
    flag = tabs[GEN ** T_HI * f]
    low = tabs[GEN ** T_LO * f]
    assert log(flag) < 4
    odd, is_leaf = match(log(flag), range(0, 4), lambda k: flag_kind(k))
    if odd == 1:
        assert low == 1

    # A leaf uses every digit left; an extension uses at least one and leaves some.
    pos = rec[GEN ** W_POS]
    nxt = pos * count * count * odd / GEN ** 2
    if is_leaf == 1:
        assert nxt == GEN ** 64
    else:
        assert log(nxt) < 64
        assert nxt != pos

    same = hint_witness("node_match")
    if same == 1:
        same_digits(node * digits, count, odd, low, path * pos, tabs)
        if is_leaf == 1:
            stop(rec, FOUND, node, item, end)
        else:
            go_on(rec, node, item, nxt, tabs)
    else:
        other_digits(node * digits, count, odd, low, path * pos, tabs)
        stop(rec, ABSENT, 0, 0, 0)
    return


def same_digits(digits, count, odd, low, path, tabs):
    if odd == GEN:
        assert low == path[1]
    for j in mul_range(GEN, count):
        b = digits[j]
        at = path * odd * (j / GEN) ** 2
        assert at[1] == tabs[GEN ** T_HI * b]
        assert at[GEN] == tabs[GEN ** T_LO * b]
    return


def other_digits(digits, count, odd, low, path, tabs):
    # One digit that differs is enough. The prover says which: the first byte's own, or a half of byte j.
    where = StackBuf(2)
    hint_witness(where, "node_differs")
    j = where[0]
    if j == 1:
        assert odd == GEN
        assert low != path[1]
    else:
        assert log(j) < log(count)
        b = digits[j]
        at = path * odd * (j / GEN) ** 2
        if where[1] == 1:
            assert at[1] != tabs[GEN ** T_HI * b]
        else:
            assert at[GEN] != tabs[GEN ** T_LO * b]
    return


def account_storage_root(node, item, end, out, tabs):
    # The third field of an account, whose leaf value is the string b8 LL holding the list f8 MM.
    assert node[item] == GEN ** 184
    inner = item * GEN ** 2
    assert node[inner] == GEN ** 248
    at = inner * GEN ** 2
    assert at * node[inner * GEN] == end
    for k in unroll(0, 2):
        assert log(at) < log(end)
        at = at * tabs[GEN ** T_ITEM * node[at]]
    assert at * GEN ** 66 == end
    assert node[at] == GEN ** 160
    assert node[at * GEN ** 33] == GEN ** 160
    h0, h1 = pack_32(node * at * GEN, tabs)
    out[1] = h0
    out[GEN] = h1
    return


def storage_word(node, item, end, value_0, value_1, tabs):
    # A storage leaf's value is a string holding a string. The trie drops a word's leading zero bytes, put back here.
    word = HeapBuf(32)
    b = node[item]
    assert tabs[GEN ** T_SHIFT * b] == GEN
    c = node[item * GEN]
    assert tabs[GEN ** T_SHIFT * c] == GEN
    size = tabs[GEN ** T_CONTENT * c]
    assert tabs[GEN ** T_CONTENT * b] == size * GEN
    zeros = GEN ** 32 / size
    assert log(zeros) < 33
    for i in mul_range(1, zeros):
        word[i] = 1
    for i in mul_range(1, size):
        word[zeros * i] = node[item * GEN ** 2 * i]
    a, b2 = pack_32(word, tabs)
    assert a == value_0
    assert b2 == value_1
    return


# --------------------------------------------------------------------------------------------------------------- bytes


def byte_tables():
    tabs = HeapBuf(TABLES)
    for n in unroll(0, 256):
        tabs[GEN ** n] = const(n)
        tabs[GEN ** (T_HI + n)] = GEN ** (n // 16)
        tabs[GEN ** (T_LO + n)] = GEN ** (n % 16)
        tabs[GEN ** (T_ITEM + n)] = RLP_ITEM[n]
        tabs[GEN ** (T_SHIFT + n)] = RLP_SHIFT[n]
        tabs[GEN ** (T_CONTENT + n)] = RLP_CONTENT[n]
    return tabs


def pack_32(bytes, tabs):
    # Thirty-two range-checked bytes as a word's two cells.
    lo = 0
    hi = 0
    for i in unroll(0, 16):
        lo = lo + tabs[bytes[GEN ** i]] * const(2 ** (8 * i))
        hi = hi + tabs[bytes[GEN ** (16 + i)]] * const(2 ** (8 * i))
    return lo, hi


def hex_digits(word_0, word_1, path, tabs):
    # A word's 64 hex digits in the exponent, from its bytes, hinted, range checked and packed back.
    bytes = HeapBuf(32)
    hint_witness(bytes[0:32], "path")
    for i in unroll(0, 32):
        b = bytes[GEN ** i]
        assert log(b) < 256
        path[GEN ** (2 * i)] = tabs[GEN ** T_HI * b]
        path[GEN ** (2 * i + 1)] = tabs[GEN ** T_LO * b]
    lo, hi = pack_32(bytes, tabs)
    assert lo == word_0
    assert hi == word_1
    return
