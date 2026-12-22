# leanSPHINCS signature checking in zkDSL, taken from leanVM's aggregation guest without changes to the code:
# https://github.com/leanEthereum/leanVM/blob/9c35d83/guests/lean_ethereum.py
# Copyright (c) 2026 leanEthereum, MIT or Apache-2.0. See LICENSE-leanVM in this folder.
# `verify_lean_sphincs` checks one signature and writes its claim, root | seed | message, into `signer`.
Y_TOWER = Y_TOWER_PLACEHOLDER
BYTE_VALUES = 256
KECCAK_STATE = KECCAK_STATE_PLACEHOLDER
PAD_NODE = 2 ** 16
CLOSE = 2 ** 63
GRID0 = GRID0_PLACEHOLDER
GRID_AT = GRID0 - 1
W2_AT = 2 ** 40
W3_AT = 2 ** 72
X32 = GEN ** 32
CLAIM_HINT = CLAIM_HINT_PLACEHOLDER
SP_FRAME0 = SP_FRAME0_PLACEHOLDER
SP_FRAME = SP_FRAME_PLACEHOLDER
SP_TARGET_SUM = SP_TARGET_SUM_PLACEHOLDER
SP_V = SP_V_PLACEHOLDER
SP_CHAIN_STEPS = SP_CHAIN_STEPS_PLACEHOLDER
SP_CHAIN_LENGTH = SP_CHAIN_STEPS + 1
SP_FORS_TREES = SP_FORS_TREES_PLACEHOLDER
SP_FORS_HEIGHT = SP_FORS_HEIGHT_PLACEHOLDER
SP_FORS_HALF = SP_FORS_HEIGHT // 2
SP_FORS_ARMS = 2 ** SP_FORS_HALF
SP_CELL_BITS = 128
SP_PK_TYPE = SP_PK_TYPE_PLACEHOLDER
SP_TREE_TYPE = SP_TREE_TYPE_PLACEHOLDER
SP_FORS_TYPE = SP_FORS_TYPE_PLACEHOLDER
SP_ROOTS_TYPE = SP_ROOTS_TYPE_PLACEHOLDER
SP_ENC_TYPE = SP_ENC_TYPE_PLACEHOLDER
SP_LAST = SP_LAST_PLACEHOLDER
SP_WOTS_BLOCKS = SP_WOTS_BLOCKS_PLACEHOLDER
SP_ROOTS_LAST = SP_ROOTS_LAST_PLACEHOLDER
SP_TOP_HEIGHT = 20
SP_TOP_WINDOWS = 3
SP_INDEX_PARTS = 14
SP_TOP_Q = 21


@inline
def range_row(a, ka: Const, b, kb: Const, c2):
    # One KECCAK row whose reads bound values, its output unused. A value slot's bytes 20 to 32 are zero, so the second
    # cell of each slot, a[ka + 1] and b[kb + 1], read in place, is (v, 0, 0) for a v below 2^32: in K, with no
    # assert_in_k. Message cell 2 is zero from byte 42, so c2 = Y_TOWER u for u in K is u below 2^16.
    spare = StackBuf(2)
    keccak_row([0, 0, c2, 0, 0, 0, 0, 0, 0], spare, x0=a[ka:ka + 2], x1=b[kb:kb + 2], val=1, place=0)
    return


@inline
def claim_cells(signer, h, r, dg, frame0, tail):
    # Writes the claim's cells into `signer` and the digest input's cells 1, 2, 3, 5, 6 and 7 into dg, from the claim's
    # hint h, R's last four bytes r, FRAME's first four bytes frame0 (at bit 32) and the input's bytes after the
    # message, `tail`. Returns the hashes' first cell, P[0..16].
    q = h[3] + X32 * h[4]
    dg[1] = r + X32 * h[0] + Y_TOWER * (h[1] + X32 * h[2])
    dg[2] = q + Y_TOWER * h[6]
    dg[3] = h[7] + Y_TOWER * (h[5] + frame0)
    dg[5] = h[8] + Y_TOWER * h[9]
    dg[6] = h[10] + Y_TOWER * h[11]
    dg[7] = h[12] + Y_TOWER * tail
    signer[GEN ** 0] = h[6] + Y_TOWER * h[7]
    signer[GEN] = dg[1] + r + h[5]
    signer[GEN ** 2] = q + Y_TOWER * h[8]
    signer[GEN ** 3] = h[9] + Y_TOWER * h[10]
    signer[GEN ** 4] = h[11] + Y_TOWER * h[12]
    return h[0] + X32 * h[1] + Y_TOWER * (h[2] + X32 * h[3])


@inline
def adrs_words(w2: Const, w3: Const):
    # The address words w2 and w3 where cell 2 holds them, one constant: w2's last byte at bit 40, BE32(w3)'s first two
    # bytes at bits 48 to 64 and its last two at 64 to 80.
    return const(w2 * W2_AT + (w3 // 2 ** 24) % 256 * 2 ** 48 + (w3 // 2 ** 16) % 256 * 2 ** 56 + (w3 // 2 ** 8) % 256 * 2 ** 64 + w3 % 256 * W3_AT)


@inline
def byte_value(tabs, e):
    # A byte hinted in the exponent, range checked, as the K value of its bits: the window table's entry.
    assert log(e) < BYTE_VALUES
    return tabs[e]


@inline
def th_value(c0, t, a, src, out, k: Const, at: Const, place: Const):
    # The hash of one value, the slot src[2 k..2 k + 2], under the address cells t and a: its value written at byte
    # `place` of out's cells from `at`, two, three when `place` is 14.
    keccak_row([c0, t, a, 0, 0, 0, 0, 0, CLOSE], out[at:at + 2 + place // 14], x0=src[2 * k:2 * k + 2], x1=[1, 0], val=1, place=place)
    return


@inline
def chain_end(c0, tc, a, src, vals, grid, k: Const, i: Const):
    # A chain's last step, from the slot src[2 k..2 k + 2], its end the key's input value i: the slot vals[2 i..2 i + 2]
    # for the first two, else the bytes 42 + 20 i on of the key's stream, where grid cell 0 is stream cell GRID_AT.
    if const(i // 2 == 0):
        th_value(c0, tc, a, src, vals, k, 2 * i, 0)
    else:
        th_value(c0, tc, a, src, grid, k, (42 + 20 * i) // 16 - GRID_AT, (42 + 20 * i) % 16)
    return


@inline
def step_words(ja, kp, steps: Const):
    # Writes ja[j], a chain step's address cell 2 but for the chain's word w2: the key pair's last bytes kp plus the
    # step's word w3 = j, for each of the `steps` steps.
    ja[0] = kp
    for j in unroll(1, steps):
        ja[j] = kp + adrs_words(0, j)
    return


@inline
def wots_chain(c0, tc, ja, grid, vals, starts, i: Const, d: Const, steps: Const):
    # Chain i, either scheme's, from digit d to its end: step j hashes the slot the step before wrote, the first the
    # hinted start starts[2 i..2 i + 2], under the address cells tc and ja[j] (`step_words`) plus the word w2 = i, the
    # last writing the end (`chain_end`). A chain at the top digit is its own end, the hinted start.
    if const(d == steps):
        if const(i // 2 == 0):
            vals[2 * i] = starts[2 * i]
            vals[2 * i + 1] = starts[2 * i + 1]
    else:
        src = starts
        k = i
        for j in unroll(d, steps):
            a = ja[j]
            if const(i != 0):
                a = ja[j] + adrs_words(i, 0)
            if const(j + 1 == steps):
                chain_end(c0, tc, a, src, vals, grid, k, i)
            else:
                nxt = StackBuf(2)
                th_value(c0, tc, a, src, nxt, k, 0, 0)
                src = nxt
                k = 0
    return


@inline
def stream_hash(c0, t, kp, vals, grid, states, out, last: Const, blocks: Const):
    # Th(P, A, stream) over `blocks` blocks, the address A's cells t and kp, the stream's values 0 and 1 the slots vals
    # and its cells from GRID_AT to `last` the grid's, zero past it. Block 0 reads the values by `val`; block b > 0
    # reads its nine cells from stream cell 17 b // 2 in the layout of its parity, each XORed into the cell of the state
    # the block before wrote in that layout, then that state's capacity. The last block, an even one, adds the closing
    # byte and writes the hash into the slot `out`, the blocks before it their states into `states`.
    keccak_row([c0, t, kp, 0, grid[0], grid[1], grid[2], grid[3], grid[4]], states[0:KECCAK_STATE], x0=vals[0:2], x1=vals[2:4], val=1, state=1, out_odd=1)
    for b in unroll(1, blocks):
        m = const(17 * b // 2)
        at = const(KECCAK_STATE * (b - 1))
        x = StackBuf(9)
        for j in unroll(0, 9):
            if const((m + j) // (last + 1) == 0):
                x[j] = grid[m + j - GRID_AT] + states[at + j]
            else:
                if const(j == 8):
                    if const(b + 1 == blocks):
                        x[j] = states[at + j] + CLOSE
                    else:
                        x[j] = states[at + j]
                else:
                    x[j] = states[at + j]
        # Cells 4 to 7 wholly past the stream's end are the state's own run, read in place.
        tail = x
        k = 4
        if const((m + 4) // (last + 1) != 0):
            tail = states
            k = const(at + 4)
        if const(b + 1 == blocks):
            keccak_row([x[0], x[1], x[2], x[3], tail[k], tail[k + 1], tail[k + 2], tail[k + 3], x[8]], out[0:2], cap=states[at + 9:at + KECCAK_STATE], odd=b % 2, place=0)
        else:
            keccak_row([x[0], x[1], x[2], x[3], tail[k], tail[k + 1], tail[k + 2], tail[k + 3], x[8]], states[at + KECCAK_STATE:at + 2 * KECCAK_STATE], cap=states[at + 9:at + KECCAK_STATE], odd=b % 2, state=1, out_odd=(b + 1) % 2)
    return


@inline
def th_node(c0, t, a, node_tail, cur, sib, out, z: Const, bit: Const, at: Const, place: Const):
    # Node z of a tree, over node z - 1 (the slot cur[2 z - 2..2 z]) and its sibling's slot in sib, the left one by
    # `bit`, under the address cells t and a, its message cells 4 to 7 node_tail: its value written at byte `place` of
    # out's cells from `at`, two, three when `place` is 14.
    if const(bit == 0):
        keccak_row([c0, t, a, 0, node_tail[0], node_tail[1], node_tail[2], node_tail[3], CLOSE], out[at:at + 2 + place // 14], x0=cur[2 * z - 2:2 * z], x1=sib[2 * z - 2:2 * z], val=1, place=place)
    else:
        keccak_row([c0, t, a, 0, node_tail[0], node_tail[1], node_tail[2], node_tail[3], CLOSE], out[at:at + 2 + place // 14], x0=sib[2 * z - 2:2 * z], x1=cur[2 * z - 2:2 * z], val=1, place=place)
    return


@inline
def node_tail_run():
    # A node's message cells 4 to 7, `th_node`'s node_tail: zero but for the padding's first byte after its two values.
    run = StackBuf(4)
    run[0] = 0
    run[1] = PAD_NODE
    run[2] = 0
    run[3] = 0
    return run


@inline
def sp_md_bits(acc, ch: Const, w: Const, k: Const, q: Const):
    # acc plus the bits digest cell q holds of FORS leaf ch's half w (0 the low one) at value k. A leaf's bits run most
    # significant first from digest bit SP_FORS_HEIGHT ch (base_2b), so the half's lowest is digest bit p and the
    # others below it: in p's byte from bit 7 - p % 8 up, then in the byte before from bit 0 up.
    p = const(SP_FORS_HEIGHT * ch + SP_FORS_HEIGHT - 1 - SP_FORS_HALF * w)
    n = const(p % 8 + 1)
    v = 0
    if const(n // SP_FORS_HALF != 0):
        if const(p // SP_CELL_BITS == q):
            v = const(k * 2 ** (8 * (p // 8 % 16) + 7 - p % 8))
    else:
        if const(p // SP_CELL_BITS == q):
            v = const(k % 2 ** n * 2 ** (8 * (p // 8 % 16) + 7 - p % 8))
        if const((p // 8 - 1) // 16 == q):
            v = const(v + k // 2 ** n * 2 ** (8 * ((p // 8 - 1) % 16)))
    return acc + v


@inline
def sp_fors_low(c0, tf, kp, node_tail, sec, cur, sib, fq, acc, ch: Const, b: Const, q: Const):
    # FORS tree ch's leaf, over its hinted secret, and its nodes 1 to SP_FORS_HALF, node z's children ordered by bit
    # z - 1 of b, the leaf index's low half. Node z's address words are (z, (ch, index) >> z): the arm's constant for z,
    # ch and b, plus kp and fq[z], the high half's, which its arm pins. Returns acc with b's bits, digest cell q's.
    for z in unroll(0, SP_FORS_HALF + 1):
        a = kp + fq[z] + adrs_words(z, const(ch * 2 ** (SP_FORS_HEIGHT - z) + b // 2 ** z))
        if const(z == 0):
            th_value(c0, tf, a, sec, cur, 0, 0, 0)
        else:
            th_node(c0, tf, a, node_tail, cur, sib, cur, z, b // 2 ** (z - 1) % 2, 2 * z, 0)
    return sp_md_bits(acc, ch, 0, b, q)


@inline
def sp_fors_low2(c0, tf, kp, node_tail, sec, cur, sib, fq, acc, acc_next, ch: Const, b: Const, q: Const):
    # `sp_fors_low` for a half across digest cells q and q + 1.
    return sp_fors_low(c0, tf, kp, node_tail, sec, cur, sib, fq, acc, ch, b, q), sp_md_bits(acc_next, ch, 0, b, q + 1)


@inline
def sp_fors_high(c0, tf, kp, node_tail, cur, sib, fq, rv, rgrid, acc, ch: Const, hb: Const, q: Const):
    # FORS tree ch's nodes from SP_FORS_HALF + 1 up, ordered by the bits of hb, the leaf index's high half, their
    # address words kp and the arm's constants. The top node writes the root, the FORS key's input value ch: the slot
    # rv[2 ch..2 ch + 2] for the first two, else the bytes 42 + 20 ch on of the key's stream. Pins fq, the high half's
    # part of the low nodes' address words, and returns acc with its bits.
    for z in unroll(0, SP_FORS_HALF + 1):
        pin = adrs_words(0, const(hb * 2 ** (SP_FORS_HALF - z)))
        fq[z] = pin
    for z in unroll(SP_FORS_HALF + 1, SP_FORS_HEIGHT + 1):
        a = kp + adrs_words(z, const(ch * 2 ** (SP_FORS_HEIGHT - z) + hb // 2 ** (z - SP_FORS_HALF)))
        bit = const(hb // 2 ** (z - 1 - SP_FORS_HALF) % 2)
        if const(z == SP_FORS_HEIGHT):
            if const(ch // 2 == 0):
                th_node(c0, tf, a, node_tail, cur, sib, rv, z, bit, 2 * ch, 0)
            else:
                th_node(c0, tf, a, node_tail, cur, sib, rgrid, z, bit, (42 + 20 * ch) // 16 - GRID_AT, (42 + 20 * ch) % 16)
        else:
            th_node(c0, tf, a, node_tail, cur, sib, cur, z, bit, 2 * z, 0)
    return sp_md_bits(acc, ch, 1, hb, q)


@inline
def sp_fors_tree(c0, tf, kp, node_tail, fw, rv, rgrid, acc, acc_next, ch: Const):
    # FORS tree ch, its leaf index's two halves dispatched in turn. The leaf's bits are digest cell acc's, the low
    # half's reaching into acc_next's for one tree a cell.
    sec = StackBuf(2)
    hint_witness(sec, "sp_fors")
    sib = StackBuf(2 * SP_FORS_HEIGHT)
    hint_witness(sib, "sp_fors_sibs")
    fq = StackBuf(SP_FORS_HALF + 1)
    hint_witness(fq, "sp_fors_q")
    cur = StackBuf(2 * SP_FORS_HEIGHT)
    if const((SP_FORS_HEIGHT * ch + SP_FORS_HEIGHT - 1) // SP_CELL_BITS == SP_FORS_HEIGHT * ch // SP_CELL_BITS):
        acc = match(log(fw[2 * ch]), range(0, SP_FORS_ARMS), lambda b: sp_fors_low(c0, tf, kp, node_tail, sec, cur, sib, fq, acc, ch, b, SP_FORS_HEIGHT * ch // SP_CELL_BITS))
    else:
        acc, acc_next = match(log(fw[2 * ch]), range(0, SP_FORS_ARMS), lambda b: sp_fors_low2(c0, tf, kp, node_tail, sec, cur, sib, fq, acc, acc_next, ch, b, SP_FORS_HEIGHT * ch // SP_CELL_BITS))
    acc = match(log(fw[2 * ch + 1]), range(0, SP_FORS_ARMS), lambda hb: sp_fors_high(c0, tf, kp, node_tail, cur, sib, fq, rv, rgrid, acc, ch, hb, SP_FORS_HEIGHT * ch // SP_CELL_BITS))
    return acc, acc_next


@inline
def sp_digit(c0, tc, ja, grid, vals, starts, encoded, i: Const, v: Const):
    # Chain i of the encoding at its digit v. Folds v into `encoded` where the encoding's cell i // 32 holds digit i:
    # byte i // 2, its high nibble for an even i.
    wots_chain(c0, tc, ja, grid, vals, starts, i, v, SP_CHAIN_STEPS)
    return encoded + const(v * 2 ** (8 * (i // 2 % 16) + 4 * (1 - i % 2)))


def sp_layer(c0, t, kp, signed: StackBuf(2), tabs, last_lo, last_w):
    # One layer's key, its hashes' cell 1 t (P's last bytes, the layer, the tree and the key pair's first bytes) and kp
    # (the key pair's last bytes), on the slot `signed` the hash below wrote. The encoding reads it, then the
    # slot of the counter's four hinted bytes and the padding; its digits are dispatched one at a time (`sp_digit`),
    # their sum the target and their nibbles its output's; the key hashes its stream of chain ends, each walked chain's
    # last step writing its end, the stream's last cell from last_lo and last_w. Returns the key, the tree's leaf, a
    # slot.
    ctr = StackBuf(4)
    hint_witness(ctr, "sp_ctr")
    counter = byte_value(tabs, ctr[0]) + byte_value(tabs, ctr[1]) * GEN ** 8
    cs = StackBuf(2)
    cs[0] = counter + byte_value(tabs, ctr[2]) * GEN ** 16 + byte_value(tabs, ctr[3]) * GEN ** 24 + X32
    cs[1] = 0
    enc = StackBuf(2)
    keccak_row([c0, t + SP_ENC_TYPE, kp, 0, 0, 0, 0, 0, CLOSE], enc, x0=signed, x1=cs, val=1, place=0)
    grid = StackBuf(SP_LAST - GRID_AT + 1)
    grid[0] = 0
    hint_witness(grid[1:SP_LAST - GRID_AT], "sp_stream")
    grid[SP_LAST - GRID_AT] = last_lo + Y_TOWER * (last_w + GEN ** 16)
    digits = StackBuf(SP_V)
    hint_witness(digits, "sp_digits")
    starts = StackBuf(2 * SP_V)
    hint_witness(starts, "wots_chain")
    vals = StackBuf(4)
    # Each digit is g^v, its arm's v, so their product is g to their sum.
    digit_product = digits[0]
    for i in unroll(0, SP_V):
        assert log(digits[i]) < SP_CHAIN_LENGTH
        if const(i != 0):
            digit_product = digit_product * digits[i]
    assert digit_product == GEN ** SP_TARGET_SUM
    ja = StackBuf(SP_CHAIN_STEPS)
    step_words(ja, kp, SP_CHAIN_STEPS)
    encoded_lo = 0
    encoded_hi = 0
    for i in unroll(0, 32):
        encoded_lo = match(log(digits[i]), range(0, SP_CHAIN_LENGTH), lambda v: sp_digit(c0, t, ja, grid, vals, starts, encoded_lo, i, v))
    for i in unroll(32, SP_V):
        encoded_hi = match(log(digits[i]), range(0, SP_CHAIN_LENGTH), lambda v: sp_digit(c0, t, ja, grid, vals, starts, encoded_hi, i, v))
    enc[0] = encoded_lo
    enc[1] = encoded_hi
    leaf = StackBuf(2)
    states = StackBuf(KECCAK_STATE * (SP_WOTS_BLOCKS - 1))
    stream_hash(c0, t + SP_PK_TYPE, kp, vals, grid, states, leaf, SP_LAST, SP_WOTS_BLOCKS)
    return leaf


@inline
def sp_low_path(c0, t, node_tail, cur, sib, out, acc, at: Const, b: Const):
    # A lower layer's path, its 5 levels one window: node z's children ordered by bit z - 1 of b, its leaf, digest bit
    # `at` of acc's on; node z's address words (z, leaf >> z) the arm's constants. The root writes the slot out,
    # the next layer's signed value. Returns the leaf and acc with b.
    for z in unroll(1, 6):
        a = adrs_words(z, const(b // 2 ** z))
        if const(z == 5):
            th_node(c0, t, a, node_tail, cur, sib, out, z, b // 2 ** (z - 1) % 2, 0, 0)
        else:
            th_node(c0, t, a, node_tail, cur, sib, cur, z, b // 2 ** (z - 1) % 2, 2 * z, 0)
    return const(b), acc + const(b * 2 ** at)


@inline
def be_tree(v: Const):
    # BE32(v) where cell 1's high limb holds a tree's last four bytes: its bits 8 to 40.
    return const((v // 2 ** 24) % 256 * 2 ** 8 + (v // 2 ** 16) % 256 * 2 ** 16 + (v // 2 ** 8) % 256 * 2 ** 24 + v % 256 * 2 ** 32)


@inline
def top_fold(b: Const, lo: Const, n: Const):
    # The digest bits of the top leaf's bits lo to lo + n - 1, b's: top leaf bit k is the bottom tree's bit k + 5, in
    # digest byte 25 - (k + 5) // 8 at its bit (k + 5) % 8, the second digest cell's bit
    # 8 (9 - (k + 5) // 8) + (k + 5) % 8.
    f = 0
    for r in unroll(0, n):
        f = const(f + b // 2 ** r % 2 * 2 ** (8 * (9 - (lo + r + 5) // 8) + (lo + r + 5) % 8))
    return f


@inline
def sp_top_window(c0, t, node_tail, cur, sib, q, hx, dg, acc, w: Const, b: Const):
    # Window w of the top layer's path, its leaf's bits lo to lo + n - 1 b's: node z = lo + r + 1, its children ordered
    # by bit r of b. Its address words are (z, leaf >> z): the arm's constant plus, below the top window, q's cells of
    # the windows above. The top node writes the root into the digest input's cells 2 and 3. Pins the window's parts of
    # the addresses (hx) and its q cells, its part of the address words of the nodes below it. Returns acc with b.
    lo = const(7 * w)
    n = const(7 - w // 2)
    for r in unroll(0, n):
        z = const(lo + r + 1)
        a = adrs_words(z, const(b // 2 ** (r + 1)))
        for u in unroll(w + 1, SP_TOP_WINDOWS):
            a = a + q[const((u - 1) * 7 + z - 1)]
        if const(z == SP_TOP_HEIGHT):
            th_node(c0, t, a, node_tail, cur, sib, dg, z, b // 2 ** r % 2, 2, 8)
        else:
            th_node(c0, t, a, node_tail, cur, sib, cur, z, b // 2 ** r % 2, 2 * z, 0)
    v = const(b * 2 ** lo)
    pin_bottom = be_tree(const(b * 2 ** (lo + 5)))
    hx[2 + 4 * w] = pin_bottom
    pin_middle = be_tree(const(b * 2 ** lo))
    hx[3 + 4 * w] = pin_middle
    pin_hi = const((v // 2 ** 16) % 256 * 2 ** 56)
    hx[4 + 4 * w] = pin_hi
    pin_lo = const((v // 2 ** 8) % 256 + v % 256 * 2 ** 8)
    hx[5 + 4 * w] = pin_lo
    if const(w != 0):
        for z in unroll(1, lo + 1):
            pin = adrs_words(0, const(b * 2 ** (lo - z)))
            q[const((w - 1) * 7 + z - 1)] = pin
    return acc + top_fold(b, lo, n)


@inline
def verify_lean_sphincs(signer, tabs):
    # `signer` is one entry of the leanSPHINCS coverage table, written from the claim's hint (`claim_cells`).
    h = StackBuf(CLAIM_HINT)
    hint_witness(h, "sp_claim")
    rnd = StackBuf(2)
    hint_witness(rnd, "sp_rand")
    # The digest's bits no window reads: bytes 27 to 30 in K, then in the exponent byte 31, byte 21's low 6 bits, byte
    # 22's high 7 and byte 26's high 3.
    junk = StackBuf(5)
    hint_witness(junk, "sp_junk")
    # The FORS key's stream's last cell: its low limb and the last root's last six bytes; then each layer's key's: its
    # low limb and the last value's last two bytes.
    edges = StackBuf(8)
    hint_witness(edges, "sp_edges")
    # The hint's 32-bit words h[0..6], rnd[1] and junk[0], each the second cell of a slot (`range_row`); the rest in K.
    for k in unroll(3, CLAIM_HINT // 2):
        assert_in_k(h[2 * k], h[2 * k + 1])
    assert_in_k(h[CLAIM_HINT - 1], edges[0])
    for k in unroll(0, 3):
        assert_in_k(edges[2 * k + 1], edges[2 * k + 2])
    assert_in_k(edges[7], edges[7])
    first = [0, h[0]]
    lone = [0, junk[0]]
    # `range_row`, its message cell 5 also zero below byte 82: x^16 edges[1] for edges[1] in K is edges[1] below 2^48.
    spare = StackBuf(2)
    keccak_row([0, 0, Y_TOWER * edges[3], 0, 0, GEN ** 16 * edges[1], 0, 0, 0], spare, x0=h[0:2], x1=h[1:3], val=1, place=0)
    range_row(h, 2, h, 3, Y_TOWER * edges[5])
    range_row(h, 4, first, 0, Y_TOWER * edges[7])
    range_row(rnd, 0, lone, 0, 0)
    assert log(junk[1]) < 256
    assert log(junk[2]) < 64
    assert log(junk[3]) < 128
    assert log(junk[4]) < 8

    dg = StackBuf(KECCAK_STATE)
    dg[4] = SP_FRAME
    dg[8] = CLOSE
    c0 = claim_cells(signer, h, rnd[1], dg, SP_FRAME0, 1)
    # H_msg's 32 bytes, the output's first two cells.
    d = StackBuf(2)
    keccak_row([rnd[0], dg[1], dg[2], dg[3], dg[4], dg[5], dg[6], dg[7], dg[8]], d, two=1)
    node_tail = node_tail_run()

    # The index's parts (`sp_top_window`): the bottom and middle leaves, then per top window its part of the bottom
    # tree's and the middle tree's big-endian bytes and of the top key pair's, pinned by its arm. Its windows in the
    # exponent: the bottom leaf, the middle leaf, then the top leaf's.
    hx = StackBuf(SP_INDEX_PARTS)
    hint_witness(hx, "sp_index")
    wins = StackBuf(5)
    hint_witness(wins, "sp_index_windows")
    assert log(wins[0]) < 32
    assert log(wins[1]) < 32
    assert log(wins[2]) < 128
    assert log(wins[3]) < 128
    assert log(wins[4]) < 64
    # Each layer's hashes' cell 1: P's last bytes, the layer, the tree, a type added per hash, and the key pair's first
    # bytes; and its key pair's last bytes. The bottom tree is the index from bit 5, the middle one the top leaf.
    tree0 = hx[2] + hx[6] + hx[10] + X32 * hx[1]
    t0 = h[4] + Y_TOWER * tree0
    kp0 = GEN ** 8 * hx[0]
    t1 = h[4] + 2 ** 32 + Y_TOWER * (hx[3] + hx[7] + hx[11])
    kp1 = GEN ** 8 * hx[1]
    t2 = h[4] + 2 ** 33 + Y_TOWER * (hx[4] + hx[8] + hx[12])
    kp2 = hx[5] + hx[9] + hx[13]

    # FORS: each tree from its leaf to its root, the roots the FORS key's input, then its three rows.
    fw = StackBuf(2 * SP_FORS_TREES)
    hint_witness(fw, "sp_fors_windows")
    for i in unroll(0, 2 * SP_FORS_TREES):
        assert log(fw[i]) < SP_FORS_ARMS
    rv = StackBuf(4)
    rgrid = StackBuf(SP_ROOTS_LAST - GRID_AT + 1)
    rgrid[0] = 0
    hint_witness(rgrid[1:SP_ROOTS_LAST - GRID_AT], "sp_roots")
    rgrid[SP_ROOTS_LAST - GRID_AT] = edges[0] + Y_TOWER * (edges[1] + GEN ** 48)
    tf = t0 + SP_FORS_TYPE
    acc0 = 0
    acc1 = 0
    for ch in unroll(0, SP_FORS_TREES):
        if const(SP_FORS_HEIGHT * ch // SP_CELL_BITS == 0):
            acc0, acc1 = sp_fors_tree(c0, tf, kp0, node_tail, fw, rv, rgrid, acc0, acc1, ch)
        if const(SP_FORS_HEIGHT * ch // SP_CELL_BITS == 1):
            acc1, none = sp_fors_tree(c0, tf, kp0, node_tail, fw, rv, rgrid, acc1, 0, ch)
    signed0 = StackBuf(2)
    rstates = StackBuf(KECCAK_STATE * 2)
    stream_hash(c0, t0 + SP_ROOTS_TYPE, kp0, rv, rgrid, rstates, signed0, SP_ROOTS_LAST, 3)

    # The hypertree, bottom up: each layer's key signs what the layer below wrote (`sp_layer`), then its path over the
    # hinted siblings, from the key's leaf. The bottom leaf is digest byte 26's low 5 bits, the middle one byte 25's.
    sib0 = StackBuf(10)
    hint_witness(sib0, "sp_sibs")
    cur0 = StackBuf(10)
    leaf0 = sp_layer(c0, t0, kp0, signed0, tabs, edges[2], edges[3])
    cur0[0] = leaf0[0]
    cur0[1] = leaf0[1]
    signed1 = StackBuf(2)
    hx[0], acc1 = match(log(wins[0]), range(0, 32), lambda b: sp_low_path(c0, t0 + SP_TREE_TYPE, node_tail, cur0, sib0, signed1, acc1, 80, b))
    sib1 = StackBuf(10)
    hint_witness(sib1, "sp_sibs")
    cur1 = StackBuf(10)
    leaf1 = sp_layer(c0, t1, kp1, signed1, tabs, edges[4], edges[5])
    cur1[0] = leaf1[0]
    cur1[1] = leaf1[1]
    signed2 = StackBuf(2)
    hx[1], acc1 = match(log(wins[1]), range(0, 32), lambda b: sp_low_path(c0, t1 + SP_TREE_TYPE, node_tail, cur1, sib1, signed2, acc1, 72, b))
    sib2 = StackBuf(2 * SP_TOP_HEIGHT)
    hint_witness(sib2, "sp_sibs")
    cur2 = StackBuf(2 * SP_TOP_HEIGHT)
    leaf2 = sp_layer(c0, t2, kp2, signed2, tabs, edges[6], edges[7])
    cur2[0] = leaf2[0]
    cur2[1] = leaf2[1]
    # The top windows' parts of the address words below them: window u's for nodes 1 to 7 u, from 7 (u - 1). The top
    # tree is 0 and its nodes' key pair 0.
    q = StackBuf(SP_TOP_Q)
    hint_witness(q, "sp_top_q")
    tt2 = h[4] + 2 ** 33 + SP_TREE_TYPE
    acc1 = match(log(wins[2]), range(0, 128), lambda b: sp_top_window(c0, tt2, node_tail, cur2, sib2, q, hx, dg, acc1, 0, b))
    acc1 = match(log(wins[3]), range(0, 128), lambda b: sp_top_window(c0, tt2, node_tail, cur2, sib2, q, hx, dg, acc1, 1, b))
    acc1 = match(log(wins[4]), range(0, 64), lambda b: sp_top_window(c0, tt2, node_tail, cur2, sib2, q, hx, dg, acc1, 2, b))

    # The digest: what the windows spell, and the bits no window reads.
    d[0] = acc0
    d[1] = acc1 + tabs[junk[2]] * 2 ** 40 + tabs[junk[3]] * 2 ** 49 + Y_TOWER * (tabs[junk[4]] * 2 ** 21 + junk[0] * 2 ** 24 + tabs[junk[1]] * 2 ** 56)
    return
