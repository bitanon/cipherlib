# Copyright (c) 2026, Sudipto Chandra
# All rights reserved. Check LICENSE file for details.

"""Writes lib/src/algorithms/xmss/sha256_64bit.dart: the SHA-256 kernel of
XMSS for the VM, with the compression function written out for each kind
of block, and the parts of a block that do not change run once.

Run it from the root of the repository, then format the file:

    python tool/xmss_sha256_gen.py lib/src/algorithms/xmss/sha256_64bit.dart
    dart format lib/src/algorithms/xmss/sha256_64bit.dart

That gives the committed file, byte for byte.
"""
import sys
from collections import defaultdict

K = [
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1,
    0x923F82A4, 0xAB1C5ED5, 0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
    0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174, 0xE49B69C1, 0xEFBE4786,
    0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147,
    0x06CA6351, 0x14292967, 0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
    0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85, 0xA2BFE8A1, 0xA81A664B,
    0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A,
    0x5B9CCA4F, 0x682E6FF3, 0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
    0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
]
IV = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
      0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]
NAMES = 'abcdefgh'
M = 0xFFFFFFFF


def rotr(x, k):
    return ((x >> k) | (x << (32 - k))) & M


def s0v(x):
    return rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3)


def s1v(x):
    return rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10)


def roles(r):
    return [NAMES[(k - r) % 8] for k in range(8)]


class V:
    """A word that is known only when the code runs: a local of the code of
    its level, which a higher level reads from a field."""

    def __init__(self, name, level, field=None):
        self.name, self.level, self.field = name, level, field


class Emit:
    def __init__(self, tag):
        self.tag = tag
        self.code = defaultdict(list)
        self.imports = defaultdict(list)
        self.exports = defaultdict(list)

    def ref(self, ent, level):
        assert ent.level <= level, (ent.name, ent.level, level)
        if ent.level < level:
            if ent not in self.imports[level]:
                self.imports[level].append(ent)
            if ent.field is None and ent not in self.exports[ent.level]:
                self.exports[ent.level].append(ent)
        return ent.name

    def field(self, ent):
        return ent.field or f'_{self.tag}{ent.name}'

    def loads(self, level):
        return [f'final int {e.name} = {self.field(e)};'
                for e in self.imports[level]]

    def stores(self, level):
        return [f'{self.field(e)} = {e.name};' for e in self.exports[level]]

    def fields(self):
        return [self.field(e) for lv in sorted(self.exports)
                for e in self.exports[lv]]


def sum_lines(em, name, terms, c, level):
    lines, parts = [], []
    tmp = iter(['t', 'u'])
    for fn, w in terms:
        nm = em.ref(w, level)
        if fn == 'id':
            parts.append(nm)
            continue
        tv = next(tmp)
        if fn == 's1':
            lines.append(f'{tv} = ({nm} >>> 17) ^ ({nm} << 15) ^ ({nm} >>> 19);')
            lines.append(f'{tv} ^= ({nm} << 13) ^ ({nm} >>> 10);')
        else:
            lines.append(f'{tv} = ({nm} >>> 7) ^ ({nm} << 25) ^ ({nm} >>> 18);')
            lines.append(f'{tv} ^= ({nm} << 14) ^ ({nm} >>> 3);')
        parts.append(tv)
    if c:
        parts.append(f'0x{c:08X}')
    lines.append(f'final int {name} = ({" + ".join(parts)}) & m;')
    return lines


def schedule_word(em, W, r):
    """Word r of the schedule: a number where its four terms are numbers,
    else a local of the highest level of its terms. The terms of the lower
    levels are added up there, once."""
    c, vt = 0, []
    for fn, w in (('s1', W[r - 2]), ('id', W[r - 7]), ('s0', W[r - 15]),
                  ('id', W[r - 16])):
        if isinstance(w, int):
            c += s1v(w) if fn == 's1' else s0v(w) if fn == 's0' else w
        else:
            vt.append((fn, w))
    c &= M
    if not vt:
        return c
    top = max(w.level for _, w in vt)
    low = [(fn, w) for fn, w in vt if w.level < top]
    if low and (len(low) >= 2 or low[0][0] != 'id'):
        pl = max(w.level for _, w in low)
        part = V(f'y{r}', pl)
        em.code[pl] += sum_lines(em, part.name, low, c, pl)
        vt = [('id', part)] + [(fn, w) for fn, w in vt if w.level == top]
        c = 0
    x = V(f'x{r}', top)
    em.code[top] += sum_lines(em, x.name, vt, c, top)
    return x


def round_const(st, r, w):
    a, b, c, d, e, f, g, h = st
    t1 = (h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25))
          + (g ^ (e & (f ^ g))) + K[r] + w) & M
    t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22))
          + ((a & b) | (c & (a | b)))) & M
    return [(t1 + t2) & M, a, b, c, (d + t1) & M, e, f, g]


def round_lines(em, r, w, level):
    A, B, C, D, E, F, G, H = roles(r)
    if isinstance(w, int):
        k = f'0x{(K[r] + w) & M:08X}'
    else:
        k = f'0x{K[r]:08X} + {em.ref(w, level)}'
    return [
        f'// round {r}',
        f't = ({E} >>> 6) ^ ({E} << 26) ^ ({E} >>> 11) ^ ({E} << 21);',
        f't = (t ^ ({E} >>> 25) ^ ({E} << 7)) & m;',
        f't += {H} + ({G} ^ ({E} & ({F} ^ {G}))) + {k};',
        f'{D} = ({D} + t) & m;',
        f'{H} = ({A} >>> 2) ^ ({A} << 30) ^ ({A} >>> 13) ^ ({A} << 19);',
        f'{H} = ({H} ^ ({A} >>> 22) ^ ({A} << 10)) & m;',
        f'{H} = (t + {H} + (({A} & {B}) | ({C} & ({A} | {B})))) & m;',
    ]


def block(em, words, round_level, init=None):
    """The 64 rounds of a block of the 16 [words], each a number or a V.
    Round r goes to the code of the level round_level(r). With [init], the
    state it starts from is those 8 numbers, and the rounds before the first
    word that is not a number are worked out here."""
    W = list(words)
    state = list(init) if init else None
    for r in range(64):
        if r >= 16:
            W.append(schedule_word(em, W, r))
        w = W[r]
        level = round_level(r)
        if state is not None and isinstance(w, int):
            state = round_const(state, r, w)
            continue
        if state is not None:
            for nm, val in sorted(zip(roles(r), state)):
                em.code[level].append(f'{nm} = 0x{val:08X};')
            state = None
        em.code[level] += round_lines(em, r, w, level)
    assert state is None


def body(lines, ind='    '):
    return [ind + s for s in lines]


def temps(lines):
    """The declaration of the temporaries the [lines] use."""
    used = [nm for nm in ('t', 'u') if any(s.startswith(nm + ' = ')
                                           for s in lines)]
    return f'int {", ".join(used)};'


def be(buf, p, i):
    q = f'{p} + {4 * i}' if i else p
    return (f'({buf}[{q}] << 24) | ({buf}[{q} + 1] << 16) | '
            f'({buf}[{q} + 2] << 8) | {buf}[{q} + 3]')


def put(buf, p, i, x):
    q = f'{p} + {4 * i}' if i else p
    return [f'{buf}[{q}] = {x} >>> 24;', f'{buf}[{q} + 1] = {x} >>> 16;',
            f'{buf}[{q} + 2] = {x} >>> 8;', f'{buf}[{q} + 3] = {x};']


VARS = 'int a, b, c, d, e, f, g, h;'
FIELDS = set()


def load_vars(prefix):
    return [f'int {nm} = _{prefix}{nm};' for nm in NAMES]


def store_vars(prefix):
    return [f'_{prefix}{nm} = {nm};' for nm in NAMES]


# ---- hash values of 32 bytes ------------------------------------------------

def prf32():
    """The second block of PRF: the address, then the padding of 96 bytes.
    Words 0 to 5 are the same for a chain or a node: level 1."""
    em = Emit('p')
    words = [V('x0', 1, '_a0'), V('x1', 1, '_a1'), V('x2', 1, '_a2'),
             V('x3', 1), V('x4', 1), V('x5', 1), V('x6', 2), V('x7', 2),
             0x80000000, 0, 0, 0, 0, 0, 0, 768]
    block(em, words, lambda r: 1 if r < 6 else 2)
    FIELDS.update(em.fields())
    o = []
    o.append('  /// Starts the PRFs of one chain or node, with hash values of 32')
    o.append('  /// bytes: the rounds of the words 0 to 5 of the address, of which')
    o.append('  /// [x3], [x4] and [x5] are the last, and the parts of the schedule')
    o.append('  /// they give.')
    o.append('  void _prefix32(int x3, int x4, int x5) {')
    o.append('    const int m = _mask32;')
    o.append('    final int x0 = _a0, x1 = _a1, x2 = _a2;')
    o += body([f'int {nm} = _m{i};' for i, nm in enumerate(NAMES)]
              + [temps(em.code[1])] + em.code[1]
              + store_vars('p') + em.stores(1))
    o.append('  }')
    o.append('')
    o.append('  /// Ends a PRF that [_prefix32] started, with the words [x6] and')
    o.append('  /// [x7] of the address: the other 58 rounds. Leaves the value in')
    o.append('  /// [_o0] to [_o7].')
    o.append('  void _tail32(int x6, int x7) {')
    o.append('    const int m = _mask32;')
    o += body(em.loads(2) + load_vars('p') + [temps(em.code[2])] + em.code[2]
              + [f'_o{i} = (_m{i} + {nm}) & m;' for i, nm in enumerate(NAMES)])
    o.append('  }')
    return o


def key32():
    """The first block of F and of H: the domain number in 32 bytes, 0 or
    1, then the key."""
    em = Emit('k')
    words = [0] * 7 + [V(f'x{i}', 0) for i in range(7, 16)]
    block(em, words, lambda r: 0, IV)
    o = []
    o.append('  /// Starts F or H with hash values of 32 bytes: the block of the')
    o.append('  /// domain number [x7] and the key in [_o0] to [_o7]. Its first 7')
    o.append('  /// words are 0, so the state after their rounds is in the code.')
    o.append('  void _key32(int x7) {')
    o.append('    const int m = _mask32;')
    o += body([f'final int x{8 + i} = _o{i};' for i in range(8)]
              + [VARS, temps(em.code[0])] + em.code[0]
              + [f'_h{i} = ({nm} + 0x{IV[i]:08X}) & m;'
                 for i, nm in enumerate(NAMES)])
    o.append('  }')
    return o


def pad32():
    """A block of 8 words, then the padding of 96 bytes: the last of F."""
    em = Emit('f')
    words = [V(f'x{i}', 0) for i in range(8)] + [0x80000000] + [0] * 6 + [768]
    block(em, words, lambda r: 0)
    o = []
    o.append('  /// Ends F with hash values of 32 bytes: the block of the value')
    o.append('  /// under its mask, 8 words, and the padding.')
    o.append('  void _pad32(')
    o += [f'    int x{i},' for i in range(8)]
    o.append('  ) {')
    o.append('    const int m = _mask32;')
    o += body(load_vars('h_') + [temps(em.code[0])] + em.code[0]
              + [f'_h{i} = (_h{i} + {nm}) & m;' for i, nm in enumerate(NAMES)])
    o.append('  }')
    return [s.replace('_h_a', '_h0').replace('_h_b', '_h1')
            .replace('_h_c', '_h2').replace('_h_d', '_h3')
            .replace('_h_e', '_h4').replace('_h_f', '_h5')
            .replace('_h_g', '_h6').replace('_h_h', '_h7') for s in o]


# ---- hash values of 24 bytes ------------------------------------------------

def prf24():
    """PRF: the number 3 in 4 bytes, SEED and the address in one block, then
    a block of padding alone. Words 1 to 6 are SEED: level 0. Words 7 to 12
    are the same for a chain or a node: level 1."""
    em = Emit('p')
    words = ([3] + [V(f'x{i}', 0, f'_m{i - 1}') for i in range(1, 7)]
             + [V('x7', 1, '_a0'), V('x8', 1, '_a1'), V('x9', 1, '_a2'),
                V('x10', 1), V('x11', 1), V('x12', 1), V('x13', 2),
                V('x14', 2), 0x80000000])
    block(em, words, lambda r: 0 if r < 7 else 1 if r < 13 else 2, IV)
    FIELDS.update(em.fields())
    # the second block: 60 bytes of message are 480 bits
    pad = Emit('z')
    block(pad, [0] * 15 + [480], lambda r: 0)
    o = []
    o.append('  /// Starts every PRF of a key with hash values of 24 bytes: the')
    o.append('  /// rounds of the number 3 and SEED, the words 0 to 6 of its first')
    o.append('  /// block, and the parts of the schedule they give.')
    o.append('  void _seed24() {')
    o.append('    const int m = _mask32;')
    o += body([f'final int x{i} = _m{i - 1};' for i in range(1, 7)]
              + [VARS, temps(em.code[0])] + em.code[0]
              + store_vars('k') + em.stores(0))
    o.append('  }')
    o.append('')
    o.append('  /// Starts the PRFs of one chain or node, with hash values of 24')
    o.append('  /// bytes: the rounds of the words 0 to 5 of the address, of which')
    o.append('  /// [x10], [x11] and [x12] are the last.')
    o.append('  void _prefix24(int x10, int x11, int x12) {')
    o.append('    const int m = _mask32;')
    o.append('    final int x7 = _a0, x8 = _a1, x9 = _a2;')
    o += body(em.loads(1) + load_vars('k') + [temps(em.code[1])] + em.code[1]
              + store_vars('p') + em.stores(1))
    o.append('  }')
    o.append('')
    o.append('  /// Ends a PRF that [_prefix24] started, with the words [x13] and')
    o.append('  /// [x14] of the address: the other rounds of its block, then the')
    o.append('  /// block of the padding, whose schedule is in the code. Leaves the')
    o.append('  /// value in [_o0] to [_o5].')
    o.append('  void _tail24(int x13, int x14) {')
    o.append('    const int m = _mask32;')
    mid = []
    for i, nm in enumerate(NAMES):
        mid.append(f'{nm} = ({nm} + 0x{IV[i]:08X}) & m;')
    mid.append('final int s0 = a, s1 = b, s2 = c, s3 = d;')
    mid.append('final int s4 = e, s5 = f;')
    o += body(em.loads(2) + load_vars('p') + [temps(em.code[2])] + em.code[2]
              + mid + pad.code[0]
              + [f'_o{i} = (s{i} + {nm}) & m;'
                 for i, nm in list(enumerate(NAMES))[:6]])
    o.append('  }')
    return o


def f24():
    """F in one block: the number 0 in 4 bytes, the key and the value, then
    the padding of 52 bytes."""
    em = Emit('g')
    words = [0] + [V(f'x{i}', 0) for i in range(1, 13)] + [0x80000000, 0, 416]
    block(em, words, lambda r: 0, IV)
    o = []
    o.append('  /// F with hash values of 24 bytes: one block of the key, [x1] to')
    o.append('  /// [x6], the value under its mask, [x7] to [x12], and the padding.')
    o.append('  /// Leaves the value in [_h0] to [_h5].')
    o.append('  void _f24(')
    o += [f'    int x{i},' for i in range(1, 13)]
    o.append('  ) {')
    o.append('    const int m = _mask32;')
    o += body([VARS, temps(em.code[0])] + em.code[0]
              + [f'_h{i} = ({nm} + 0x{IV[i]:08X}) & m;'
                 for i, nm in list(enumerate(NAMES))[:6]])
    o.append('  }')
    return o


# ---- the general block, chains and nodes -----------------------------------

def v(i):
    return 'w' + '0123456789abcdef'[i % 16]


def block_method():
    o = []
    o.append('  /// Takes a block of 16 words into the chaining state.')
    o.append('  void _block(')
    for i in range(16):
        o.append(f'    int {v(i)},')
    o.append('  ) {')
    o.append('    const int m = _mask32;')
    o.append('    int a = _h0, b = _h1, c = _h2, d = _h3;')
    o.append('    int e = _h4, f = _h5, g = _h6, h = _h7;')
    o.append('    int t, x;')
    for r in range(64):
        if r >= 16:
            o.append(f'    t = ({v(r - 2)} >>> 17) ^ ({v(r - 2)} << 15) ^ '
                     f'({v(r - 2)} >>> 19);')
            o.append(f'    t ^= ({v(r - 2)} << 13) ^ ({v(r - 2)} >>> 10);')
            o.append(f'    x = ({v(r - 15)} >>> 7) ^ ({v(r - 15)} << 25) ^ '
                     f'({v(r - 15)} >>> 18);')
            o.append(f'    x ^= ({v(r - 15)} << 14) ^ ({v(r - 15)} >>> 3);')
            o.append(f'    {v(r)} = ({v(r)} + t + {v(r - 7)} + x) & m;')
        A, B, C, D, E, F, G, H = roles(r)
        o += body([
            f'// round {r}',
            f't = ({E} >>> 6) ^ ({E} << 26) ^ ({E} >>> 11) ^ ({E} << 21);',
            f't = (t ^ ({E} >>> 25) ^ ({E} << 7)) & m;',
            f't += {H} + ({G} ^ ({E} & ({F} ^ {G}))) + 0x{K[r]:08X} + {v(r)};',
            f'{D} = ({D} + t) & m;',
            f'{H} = ({A} >>> 2) ^ ({A} << 30) ^ ({A} >>> 13) ^ ({A} << 19);',
            f'{H} = ({H} ^ ({A} >>> 22) ^ ({A} << 10)) & m;',
            f'{H} = (t + {H} + (({A} & {B}) | ({C} & ({A} | {B})))) & m;',
        ])
    for i, nm in enumerate(NAMES):
        o.append(f'    _h{i} = (_h{i} + {nm}) & m;')
    o.append('  }')
    return o


def chain_method(n):
    c = n // 4
    o = []
    o.append(f'  /// [chain] with hash values of {n} bytes, and a step to take.')
    o.append(f'  void _chain{n}(')
    for s in ['Uint8List out', 'int o', 'Uint8List inp', 'int p', 'int leaf',
              'int i', 'int from', 'int end']:
        o.append(f'    {s},')
    o.append('  ) {')
    if n == 24:
        o.append(f'    int {", ".join(f"k{j}" for j in range(c))};')
    for j in range(c):
        o.append(f'    int v{j} = {be("inp", "p", j)};')
    o.append('    // the type of the address is 0, and the step its seventh word')
    o.append(f'    _prefix{n}(0, leaf, i);')
    o.append('    for (; from < end; from++) {')
    o.append('      // the key, then the value under the mask')
    o.append(f'      _tail{n}(from, 0);')
    if n == 32:
        o.append('      _key32(0);')
        o.append('      _tail32(from, 1);')
        o.append('      _pad32(')
        o += [f'        v{j} ^ _o{j},' for j in range(8)]
        o.append('      );')
    else:
        for j in range(c):
            o.append(f'      k{j} = _o{j};')
        o.append('      _tail24(from, 1);')
        o.append('      _f24(')
        o += [f'        k{j},' for j in range(6)]
        o += [f'        v{j} ^ _o{j},' for j in range(6)]
        o.append('      );')
    for j in range(c):
        o.append(f'      v{j} = _h{j};')
    o.append('    }')
    for j in range(c):
        o += body(put('out', 'o', j, f'v{j}'))
    o.append('  }')
    return o


def node_method(n):
    c = n // 4
    o = []
    o.append(f'  /// [node] with hash values of {n} bytes.')
    o.append(f'  void _node{n}(')
    for s in ['Uint8List out', 'int o', 'Uint8List left', 'int l',
              'Uint8List right', 'int r', 'int type', 'int a', 'int height',
              'int index']:
        o.append(f'    {s},')
    o.append('  ) {')
    o.append('    // the key, then each node under its mask')
    o.append(f'    _prefix{n}(type, a, height);')
    o.append(f'    _tail{n}(index, 0);')
    if n == 32:
        o.append('    _key32(1);')
    else:
        for j in range(c):
            o.append(f'    final int k{j} = _o{j};')
    o.append(f'    _tail{n}(index, 1);')
    for j in range(c):
        o.append(f'    final int x{j} = ({be("left", "l", j)}) ^ _o{j};')
    o.append(f'    _tail{n}(index, 2);')
    for j in range(c):
        o.append(f'    final int y{j} = ({be("right", "r", j)}) ^ _o{j};')
    xs = ', '.join(f'x{j}' for j in range(c))
    if n == 32:
        ys = ', '.join(f'y{j}' for j in range(c))
        o.append(f'    _block({xs}, {ys});')
        o.append('    // the padding of 128 bytes')
        o.append('    _block(0x80000000, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, '
                 '0, 1024);')
    else:
        ks = ', '.join(f'k{j}' for j in range(c))
        o.append('    // the number 1 in 4 bytes, the key and the nodes, then the')
        o.append('    // padding of 76 bytes')
        o.append('    _reset();')
        o.append(f'    _block(1, {ks}, {xs}, y0, y1, y2);')
        o.append('    _block(y3, y4, y5, 0x80000000, 0, 0, 0, 0, 0, 0, 0, 0, 0, '
                 '0, 0, 608);')
    for j in range(c):
        o += body(put('out', 'o', j, f'_h{j}'))
    o.append('  }')
    return o


HEAD = r'''// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// The SHA-256 family of XMSS for the VM: SHA-256 (RFC 8391, section 5.1),
// and SHA-256/192, its first 24 bytes (NIST SP 800-208, section 5.2).
//
// The compression function of SHA-256 (FIPS 180-4, section 6.2.2) is written
// out here: its schedule words and 8 working variables are locals and its
// constants are in the code, which the VM compiles to 32-bit arithmetic in
// registers. A round adds T1 to the variable that holds d and writes
// T1 + T2 into the one that holds h, so the roles rotate by one a round and
// are back in place after eight. Ch(e, f, g) is g ^ (e & (f ^ g)), and
// Maj(a, b, c) is (a & b) | (c & (a | b)).
//
// Every hash of a signature but that of the message has a fixed length, so
// its blocks are put together from words: a value stays words from one hash
// to the next, and bytes are touched only where a chain or a node starts
// and ends. Each kind of block has its own rounds, written by
// tool/xmss_sha256_gen.py, which knows which of its words are numbers and
// which change when:
//
// - A word of padding is a number, so it goes into the round constant, and
//   a schedule word of numbers alone is one too. The block of the padding
//   alone has no schedule left.
// - Rounds that take only numbers from the initial state are worked out by
//   the script: F and H start with a domain number in zeros.
// - With hash values of 32 bytes the first block of PRF is the domain
//   number and SEED, the same for a whole key: its state is kept. With 24,
//   they are the first 7 words of its block: their rounds run once a key.
// - The PRFs of a chain differ in the last two words of the address, and
//   those of a node in the last: the rounds of the six words before run
//   once a chain or a node, with the parts of the schedule they give.

import 'dart:typed_data';

import 'package:hashlib/hashlib.dart' show sha256;

import 'hash.dart';

const int _mask32 = 0xFFFFFFFF;

/// SHA-256 when [n] is 32, and SHA-256/192 when it is 24.
final class $XmssSha256 extends $XmssHash {
  $XmssSha256(super.n);

  /// The chaining state of the hash in progress
  int _h0 = 0, _h1 = 0, _h2 = 0, _h3 = 0, _h4 = 0, _h5 = 0, _h6 = 0, _h7 = 0;

  /// With hash values of 32 bytes, the state after the first block of PRF;
  /// with 24, the words of SEED in the first six
  int _m0 = 0, _m1 = 0, _m2 = 0, _m3 = 0, _m4 = 0, _m5 = 0, _m6 = 0, _m7 = 0;

  /// The layer and the tree of the address
  int _a0 = 0, _a1 = 0, _a2 = 0;

  /// The value of the last PRF
  int _o0 = 0, _o1 = 0, _o2 = 0, _o3 = 0, _o4 = 0, _o5 = 0, _o6 = 0, _o7 = 0;

  /// The working variables of PRF after the rounds of SEED, with hash
  /// values of 24 bytes
  int _ka = 0, _kb = 0, _kc = 0, _kd = 0, _ke = 0, _kf = 0, _kg = 0, _kh = 0;

  /// The working variables of PRF after the rounds of the words of the
  /// address that a chain or a node shares
  int _pa = 0, _pb = 0, _pc = 0, _pd = 0, _pe = 0, _pf = 0, _pg = 0, _ph = 0;

  /// The schedule words of PRF, and the parts of them, that SEED and the
  /// shared words of the address give
@@FIELDS@@

  /// Starts a hash: the initial state of SHA-256.
  @pragma('vm:prefer-inline')
  void _reset() {
    _h0 = 0x6A09E667;
    _h1 = 0xBB67AE85;
    _h2 = 0x3C6EF372;
    _h3 = 0xA54FF53A;
    _h4 = 0x510E527F;
    _h5 = 0x9B05688C;
    _h6 = 0x1F83D9AB;
    _h7 = 0x5BE0CD19;
  }

  @override
  void start(Uint8List key, int o) {
    _m0 = (key[o] << 24) | (key[o + 1] << 16) | (key[o + 2] << 8) | key[o + 3];
    _m1 = (key[o + 4] << 24) |
        (key[o + 5] << 16) |
        (key[o + 6] << 8) |
        key[o + 7];
    _m2 = (key[o + 8] << 24) |
        (key[o + 9] << 16) |
        (key[o + 10] << 8) |
        key[o + 11];
    _m3 = (key[o + 12] << 24) |
        (key[o + 13] << 16) |
        (key[o + 14] << 8) |
        key[o + 15];
    _m4 = (key[o + 16] << 24) |
        (key[o + 17] << 16) |
        (key[o + 18] << 8) |
        key[o + 19];
    _m5 = (key[o + 20] << 24) |
        (key[o + 21] << 16) |
        (key[o + 22] << 8) |
        key[o + 23];
    if (n == 32) {
      _m6 = (key[o + 24] << 24) |
          (key[o + 25] << 16) |
          (key[o + 26] << 8) |
          key[o + 27];
      _m7 = (key[o + 28] << 24) |
          (key[o + 29] << 16) |
          (key[o + 30] << 8) |
          key[o + 31];
      // the number 3 in 32 bytes, then SEED
      _reset();
      _block(0, 0, 0, 0, 0, 0, 0, 3, _m0, _m1, _m2, _m3, _m4, _m5, _m6, _m7);
      _m0 = _h0;
      _m1 = _h1;
      _m2 = _h2;
      _m3 = _h3;
      _m4 = _h4;
      _m5 = _h5;
      _m6 = _h6;
      _m7 = _h7;
    } else {
      _seed24();
    }
  }

  @override
  void message(
    Uint8List out,
    Uint8List sig,
    int idxLen,
    Uint8List key,
    List<int> message,
    int start,
    int end,
  ) {
    final s = sha256.createSink();
    final int p = n == 32 ? 32 : 4;
    // the number 2, r, the root, and the leaf number in n bytes
    final head = Uint8List(p + 3 * n);
    int j;
    head[p - 1] = 2;
    for (j = 0; j < n; j++) {
      head[p + j] = sig[idxLen + j];
      head[p + n + j] = key[4 + j];
    }
    for (j = 0; j < idxLen; j++) {
      head[p + 3 * n - idxLen + j] = sig[j];
    }
    s.add(head);
    s.add(message, start, end);
    final d = s.digest().bytes;
    for (j = 0; j < n; j++) {
      out[j] = d[j];
    }
  }

  @override
  void tree(int layer, int treeHi, int treeLo) {
    _a0 = layer;
    _a1 = treeHi;
    _a2 = treeLo;
  }

  @override
  void chain(
    Uint8List out,
    int o,
    Uint8List inp,
    int p,
    int leaf,
    int i,
    int from,
    int end,
  ) {
    if (from >= end) {
      for (int j = 0; j < n; j++) {
        out[o + j] = inp[p + j];
      }
    } else if (n == 32) {
      _chain32(out, o, inp, p, leaf, i, from, end);
    } else {
      _chain24(out, o, inp, p, leaf, i, from, end);
    }
  }

  @override
  void node(
    Uint8List out,
    int o,
    Uint8List left,
    int l,
    Uint8List right,
    int r,
    int type,
    int a,
    int height,
    int index,
  ) {
    if (n == 32) {
      _node32(out, o, left, l, right, r, type, a, height, index);
    } else {
      _node24(out, o, left, l, right, r, type, a, height, index);
    }
  }
'''


def main():
    parts = [chain_method(32), chain_method(24), node_method(32),
             node_method(24), prf32(), key32(), pad32(), prf24(), f24(),
             block_method()]
    names = sorted(FIELDS, key=lambda s: (s[2], int(s[3:])))
    decl = []
    for i in range(0, len(names), 6):
        decl.append('  int ' + ', '.join(f'{nm} = 0' for nm in names[i:i + 6])
                    + ';')
    o = [HEAD.rstrip('\n').replace('@@FIELDS@@', '\n'.join(decl)), '']
    for part in parts:
        o += part
        o.append('')
    o[-1] = '}'
    with open(sys.argv[1], 'w', newline='\n', encoding='utf-8') as fh:
        fh.write('\n'.join(o) + '\n')


main()
