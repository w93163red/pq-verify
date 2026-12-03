"""XMSS and XMSS^MT written from RFC 8391 with the SP 800-208 parameter sets. hashlib only.

Algorithm numbers refer to RFC 8391; primed numbers (10', 12') and Sections 5.x, 6.2, 7.2 refer to
SP 800-208. Key generation has two WOTS+ secret-key derivations:
  'sp800-208'  sk[j] = PRFkeygen(S_XMSS, SEED || ADRS)                      (Alg 10', Section 6.2)
  'rfc8391'    S_ots[i] = PRF(S, toByte(i, 32)); sk[j] = PRF(S_ots[i], toByte(j, 32))
               (Sections 3.1.7, 4.1.11), with S[x][y] = PRF(PRF(S_MT, toByte(y, 32)), toByte(x, 32))
               for tree x on layer y of XMSS^MT (Section 4.2.6)
"""
import hashlib
from dataclasses import dataclass

W = 16
LOG_W = 4


def to_byte(x, y):
    return x.to_bytes(y, 'big')


def _sha256(n):
    return lambda d: hashlib.sha256(d).digest()[:n]


def _sha512(d):
    return hashlib.sha512(d).digest()


def _shake128(n):
    return lambda d: hashlib.shake_128(d).digest(n)


def _shake256(n):
    return lambda d: hashlib.shake_256(d).digest(n)


# hash family: (n, padding length of toByte(x, .), function). RFC 8391 Section 5.1; SP 800-208 Sections 5.1-5.4.
HASHES = {
    'SHA2_256': (32, 32, _sha256(32)),
    'SHA2_512': (64, 64, _sha512),
    'SHAKE_256': (32, 32, _shake128(32)),       # RFC 8391: SHAKE128 with n = 32
    'SHAKE_512': (64, 64, _shake256(64)),       # RFC 8391: SHAKE256 with n = 64
    'SHA2_192': (24, 4, _sha256(24)),           # SP 800-208 5.2: T192(SHA-256(toByte(x, 4) || ...))
    'SHAKE256_256': (32, 32, _shake256(32)),    # SP 800-208 5.3
    'SHAKE256_192': (24, 4, _shake256(24)),     # SP 800-208 5.4
}
APPROVED_HASHES = ('SHA2_256', 'SHA2_192', 'SHAKE256_256', 'SHAKE256_192')  # SP 800-208 Section 5


@dataclass(frozen=True)
class Params:
    name: str
    family: str      # 'XMSS' or 'XMSSMT'
    oid: int
    hash: str
    h: int
    d: int

    @property
    def n(self):
        return HASHES[self.hash][0]

    @property
    def pad(self):
        return HASHES[self.hash][1]

    @property
    def approved(self):
        return self.hash in APPROVED_HASHES

    @property
    def len1(self):
        return -(-8 * self.n // LOG_W)

    @property
    def len2(self):
        return ((self.len1 * (W - 1)).bit_length() - 1) // LOG_W + 1  # floor(lg(len1 (w-1)) / lg w) + 1

    @property
    def len(self):
        return self.len1 + self.len2

    @property
    def tree_h(self):
        return self.h // self.d

    @property
    def idx_bytes(self):
        return 4 if self.family == 'XMSS' else -(-self.h // 8)

    @property
    def sig_bytes(self):
        return self.idx_bytes + self.n + self.d * (self.len + self.tree_h) * self.n

    @property
    def pk_bytes(self):
        return 4 + 2 * self.n

    def core(self, x, key, m):
        return HASHES[self.hash][2](to_byte(x, self.pad) + key + m)

    def F(self, key, m):
        return self.core(0, key, m)

    def H(self, key, m):
        return self.core(1, key, m)

    def H_msg(self, key, m):
        return self.core(2, key, m)

    def PRF(self, key, m):
        return self.core(3, key, m)

    def PRF_keygen(self, key, m):
        # SP 800-208 Sections 5.1-5.4 define it for the approved sets only; for the RFC 8391-only sets
        # the same pattern with that set's padding is an extension (as in xmss-reference).
        return self.core(4, key, m)


def _build_params():
    out = []
    # RFC 8391 Section 5.3 / IANA XMSS table
    for k, hsh in enumerate(('SHA2_256', 'SHA2_512', 'SHAKE_256', 'SHAKE_512')):
        bits = HASHES[hsh][0] * 8
        for j, h in enumerate((10, 16, 20)):
            out.append(Params(f'XMSS-{hsh.split("_")[0]}_{h}_{bits}', 'XMSS', 1 + 3 * k + j, hsh, h, 1))
    # SP 800-208 Tables 12, 14, 16
    for k, (hsh, nm) in enumerate((('SHA2_192', 'SHA2'), ('SHAKE256_256', 'SHAKE256'), ('SHAKE256_192', 'SHAKE256'))):
        bits = HASHES[hsh][0] * 8
        for j, h in enumerate((10, 16, 20)):
            out.append(Params(f'XMSS-{nm}_{h}_{bits}', 'XMSS', 0x0D + 3 * k + j, hsh, h, 1))
    hd = ((20, 2), (20, 4), (40, 2), (40, 4), (40, 8), (60, 3), (60, 6), (60, 12))
    # RFC 8391 Section 5.4 / IANA XMSS^MT table
    for k, hsh in enumerate(('SHA2_256', 'SHA2_512', 'SHAKE_256', 'SHAKE_512')):
        bits = HASHES[hsh][0] * 8
        for j, (h, d) in enumerate(hd):
            out.append(Params(f'XMSSMT-{hsh.split("_")[0]}_{h}/{d}_{bits}', 'XMSSMT', 1 + 8 * k + j, hsh, h, d))
    # SP 800-208 Tables 13, 15, 17
    for k, (hsh, nm) in enumerate((('SHA2_192', 'SHA2'), ('SHAKE256_256', 'SHAKE256'), ('SHAKE256_192', 'SHAKE256'))):
        bits = HASHES[hsh][0] * 8
        for j, (h, d) in enumerate(hd):
            out.append(Params(f'XMSSMT-{nm}_{h}/{d}_{bits}', 'XMSSMT', 0x21 + 8 * k + j, hsh, h, d))
    return out


PARAMS = {p.name: p for p in _build_params()}
BY_OID = {(p.family, p.oid): p for p in PARAMS.values()}

# SP 800-208 Table 9 gives len = 67 (n = 32) and 51 (n = 24); RFC 8391 Section 5.2 gives 131 (n = 64).
assert {p.n: p.len for p in PARAMS.values()} == {32: 67, 24: 51, 64: 131}


# ---------------------------------------------------------------- addresses (Section 2.5)

def adrs(layer=0, tree=0, typ=0, w4=0, w5=0, w6=0, kam=0):
    """32-byte address: layer || tree (64 bits) || type || three type-specific words || keyAndMask.

    type 0 (OTS): OTS address, chain address, hash address
    type 1 (L-tree): L-tree address, tree height, tree index
    type 2 (hash tree): padding 0, tree height, tree index
    """
    return (to_byte(layer, 4) + to_byte(tree, 8) + to_byte(typ, 4) + to_byte(w4, 4) + to_byte(w5, 4)
            + to_byte(w6, 4) + to_byte(kam, 4))


# ---------------------------------------------------------------- WOTS+ (Section 3.1)

def base_w(X, out_len):
    """Algorithm 1 for w = 16."""
    out = []
    for b in X:
        out += (b >> 4, b & 15)
    assert out_len <= len(out)
    return out[:out_len]


def chain(P, X, i, s, SEED, layer, tree, ots, ch):
    """Algorithm 2 with ADRS = (layer, tree, type 0, ots, ch, hash address)."""
    tmp = X
    for j in range(i, i + s):
        key = P.PRF(SEED, adrs(layer, tree, 0, ots, ch, j, 0))
        bm = P.PRF(SEED, adrs(layer, tree, 0, ots, ch, j, 1))
        tmp = P.F(key, bytes(a ^ b for a, b in zip(tmp, bm)))
    return tmp


def wots_msg(P, M):
    """Message and checksum digits (Algorithm 5 lines before the chain loop)."""
    msg = base_w(M, P.len1)
    csum = sum(W - 1 - v for v in msg)
    csum <<= 8 - ((P.len2 * LOG_W) % 8)
    len2_bytes = -(-(P.len2 * LOG_W) // 8)
    return msg + base_w(to_byte(csum, len2_bytes), P.len2)


def wots_pk(P, sk, SEED, layer, tree, ots):
    """Algorithm 4."""
    return [chain(P, sk[i], 0, W - 1, SEED, layer, tree, ots, i) for i in range(P.len)]


def wots_sign(P, sk, M, SEED, layer, tree, ots):
    """Algorithm 5."""
    msg = wots_msg(P, M)
    return [chain(P, sk[i], 0, msg[i], SEED, layer, tree, ots, i) for i in range(P.len)]


def wots_pk_from_sig(P, sig, M, SEED, layer, tree, ots):
    """Algorithm 6."""
    msg = wots_msg(P, M)
    return [chain(P, sig[i], msg[i], W - 1 - msg[i], SEED, layer, tree, ots, i) for i in range(P.len)]


# ---------------------------------------------------------------- trees (Sections 4.1.4 - 4.1.6)

def rand_hash(P, left, right, SEED, layer, tree, typ, w4, height, index):
    """Algorithm 7 with ADRS = (layer, tree, typ, w4, tree height, tree index)."""
    key = P.PRF(SEED, adrs(layer, tree, typ, w4, height, index, 0))
    bm0 = P.PRF(SEED, adrs(layer, tree, typ, w4, height, index, 1))
    bm1 = P.PRF(SEED, adrs(layer, tree, typ, w4, height, index, 2))
    return P.H(key, bytes(a ^ b for a, b in zip(left, bm0)) + bytes(a ^ b for a, b in zip(right, bm1)))


def ltree(P, pk, SEED, layer, tree, laddr):
    """Algorithm 8."""
    pk = list(pk)
    ln, height = P.len, 0
    while ln > 1:
        for i in range(ln // 2):
            pk[i] = rand_hash(P, pk[2 * i], pk[2 * i + 1], SEED, layer, tree, 1, laddr, height, i)
        if ln % 2 == 1:
            pk[ln // 2] = pk[ln - 1]
        ln = -(-ln // 2)
        height += 1
    return pk[0]


class Key:
    """An XMSS or XMSS^MT private key given by its seeds; trees are built on demand and cached.

    S is S_XMSS (sp800-208) or the RFC 8391 seed S / S_MT (rfc8391). seed_for(layer, tree) may
    override S per tree, which is how Alg 10' lets every XMSS key of an XMSS^MT have its own S_XMSS.
    """

    def __init__(self, params, S, SK_PRF, SEED, method='sp800-208', seed_for=None):
        self.P = PARAMS[params] if isinstance(params, str) else params
        n = self.P.n
        if len(S) != n or len(SK_PRF) != n or len(SEED) != n:
            raise ValueError('S, SK_PRF and SEED must be n bytes')
        if method not in ('sp800-208', 'rfc8391'):
            raise ValueError('method')
        self.S, self.SK_PRF, self.SEED, self.method = S, SK_PRF, SEED, method
        self.seed_for = seed_for or (lambda layer, tree: S)
        self._trees = {}

    def wots_sk(self, layer, tree, i):
        P, S = self.P, self.seed_for(layer, tree)
        if self.method == 'sp800-208':
            return [P.PRF_keygen(S, self.SEED + adrs(layer, tree, 0, i, j, 0, 0)) for j in range(P.len)]
        if P.d > 1:
            S = P.PRF(P.PRF(S, to_byte(layer, 32)), to_byte(tree, 32))
        s_ots = P.PRF(S, to_byte(i, 32))
        return [P.PRF(s_ots, to_byte(j, 32)) for j in range(P.len)]

    def leaf(self, layer, tree, i):
        """Algorithm 9 loop body: WOTS+ pk of key i, compressed by its L-tree."""
        pk = wots_pk(self.P, self.wots_sk(layer, tree, i), self.SEED, layer, tree, i)
        return ltree(self.P, pk, self.SEED, layer, tree, i)

    def tree(self, layer, tree):
        """All nodes of one XMSS tree: nodes[height][index]. Equal to treeHash(SK, s, height) for every node."""
        k = (layer, tree)
        if k not in self._trees:
            P, th = self.P, self.P.tree_h
            nodes = [[self.leaf(layer, tree, i) for i in range(2 ** th)]]
            for height in range(th):
                below = nodes[-1]
                nodes.append([rand_hash(P, below[2 * j], below[2 * j + 1], self.SEED, layer, tree, 2, 0, height, j)
                              for j in range(len(below) // 2)])
            self._trees[k] = nodes
        return self._trees[k]

    def root(self):
        return self.tree(self.P.d - 1, 0)[-1][0]

    def public_key(self):
        """Algorithm 10 / 15 / 10': OID || root || SEED."""
        return to_byte(self.P.oid, 4) + self.root() + self.SEED

    def tree_sig(self, Mp, layer, tree, idx_leaf):
        """Algorithm 11: sig_ots || auth."""
        nodes = self.tree(layer, tree)
        auth = b''.join(nodes[j][(idx_leaf >> j) ^ 1] for j in range(self.P.tree_h))
        sk = self.wots_sk(layer, tree, idx_leaf)
        return b''.join(wots_sign(self.P, sk, Mp, self.SEED, layer, tree, idx_leaf)) + auth

    def sign(self, idx_sig, M):
        """Algorithm 12 (XMSS) or 16 (XMSS^MT) at index idx_sig; the caller owns the state."""
        P = self.P
        if not 0 <= idx_sig < 2 ** P.h:
            raise ValueError('idx out of range')
        r = P.PRF(self.SK_PRF, to_byte(idx_sig, 32))
        Mp = P.H_msg(r + self.root() + to_byte(idx_sig, P.n), M)
        out = to_byte(idx_sig, P.idx_bytes) + r
        th = P.tree_h
        idx_tree, idx_leaf = idx_sig >> th, idx_sig % 2 ** th
        out += self.tree_sig(Mp, 0, idx_tree, idx_leaf)
        for j in range(1, P.d):
            root = self.tree(j - 1, idx_tree)[-1][0]
            idx_leaf, idx_tree = idx_tree % 2 ** th, idx_tree >> th
            out += self.tree_sig(root, j, idx_tree, idx_leaf)
        return out


# ---------------------------------------------------------------- verification (Algorithms 13, 14, 17)

def root_from_sig(P, idx_leaf, sig_ots, auth, Mp, SEED, layer, tree):
    """Algorithm 13."""
    n = P.n
    sig = [sig_ots[i * n:(i + 1) * n] for i in range(P.len)]
    pk = wots_pk_from_sig(P, sig, Mp, SEED, layer, tree, idx_leaf)
    node = ltree(P, pk, SEED, layer, tree, idx_leaf)
    index = idx_leaf
    for k in range(P.tree_h):
        a = auth[k * n:(k + 1) * n]
        if (idx_leaf >> k) % 2 == 0:
            index //= 2
            node = rand_hash(P, node, a, SEED, layer, tree, 2, 0, k, index)
        else:
            index = (index - 1) // 2
            node = rand_hash(P, a, node, SEED, layer, tree, 2, 0, k, index)
    return node


def verify_reason(family, pk, M, sig):
    """Algorithm 14 (family 'XMSS') or 17 ('XMSSMT'). Returns None for valid, else the failed check.

    Length and OID checks follow the XDR formats (RFC 8391 Appendices A-C, SP 800-208 Appendix B),
    which fix every size per OID. An index >= 2^h is rejected outright; Algorithm 13 run on such an
    index uses tree address idx >> h != 0 at the top and would fail except with negligible chance.
    """
    if len(pk) < 4:
        return 'public key shorter than 4 bytes'
    P = BY_OID.get((family, int.from_bytes(pk[:4], 'big')))
    if P is None:
        return f'unknown {family} OID'
    if len(pk) != P.pk_bytes:
        return 'public key length != 4 + 2n'
    if len(sig) != P.sig_bytes:
        return 'signature length mismatch'
    n, root, SEED = P.n, pk[4:4 + P.n], pk[4 + P.n:]
    idx_sig = int.from_bytes(sig[:P.idx_bytes], 'big')
    if idx_sig >= 2 ** P.h:
        return 'idx_sig >= 2^h'
    r = sig[P.idx_bytes:P.idx_bytes + n]
    Mp = P.H_msg(r + root + to_byte(idx_sig, n), M)
    th = P.tree_h
    off = P.idx_bytes + n
    step = (P.len + th) * n
    idx_tree, idx_leaf = idx_sig >> th, idx_sig % 2 ** th
    node = Mp
    for j in range(P.d):
        part = sig[off + j * step:off + (j + 1) * step]
        node = root_from_sig(P, idx_leaf, part[:P.len * n], part[P.len * n:], node, SEED, j, idx_tree)
        idx_leaf, idx_tree = idx_tree % 2 ** th, idx_tree >> th
    return None if node == root else 'computed root != root of PK'


def verify(family, pk, M, sig):
    return verify_reason(family, pk, M, sig) is None
