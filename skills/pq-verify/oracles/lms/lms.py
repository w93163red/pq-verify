"""LM-OTS, LMS and HSS written from RFC 8554 with the SP 800-208 parameter sets. hashlib only.

Section and algorithm numbers refer to RFC 8554 unless marked SP 800-208.
The SP 800-208 typecodes are "TBD" in SP 800-208 itself (Section 4, Appendix A); the values here
are the IANA leighton-micali-signatures registry values, which the NIST ACVP vectors confirm for
the SHA-256/192 sets.
"""
import hashlib
from dataclasses import dataclass

D_PBLC = 0x8080
D_MESG = 0x8181
D_LEAF = 0x8282
D_INTR = 0x8383


def u32(x):
    return x.to_bytes(4, 'big')


def u16(x):
    return x.to_bytes(2, 'big')


def u8(x):
    return x.to_bytes(1, 'big')


def _sha256(data):
    return hashlib.sha256(data).digest()


def _sha256_192(data):
    return hashlib.sha256(data).digest()[:24]  # T192, SP 800-208 Section 2.3


def _shake256_256(data):
    return hashlib.shake_256(data).digest(32)


def _shake256_192(data):
    return hashlib.shake_256(data).digest(24)


HASHES = {
    'SHA256': _sha256,
    'SHA256_192': _sha256_192,
    'SHAKE256_256': _shake256_256,
    'SHAKE256_192': _shake256_192,
}


@dataclass(frozen=True)
class Ots:
    name: str
    typecode: int
    hash: str
    n: int
    w: int
    p: int
    ls: int

    def H(self, data):
        return HASHES[self.hash](data)


@dataclass(frozen=True)
class Lms:
    name: str
    typecode: int
    hash: str
    m: int
    h: int

    def H(self, data):
        return HASHES[self.hash](data)


def _ots_derived(n, w):
    """u, v, ls, p from Appendix B."""
    u = -(-8 * n // w)
    v = -(-(((2 ** w - 1) * u).bit_length()) // w)  # ceil((floor(lg((2^w-1)u)) + 1) / w)
    return u + v, 16 - v * w


# (prefix, hash, n, first typecode, table p values). p is from RFC 8554 Table 1 and
# SP 800-208 Tables 1, 3, 5, 7; ls is from Appendix B and is computed, then p is checked.
_OTS_FAMILIES = [
    ('LMOTS_SHA256_N32', 'SHA256', 32, 0x01, (265, 133, 67, 34)),
    ('LMOTS_SHA256_N24', 'SHA256_192', 24, 0x05, (200, 101, 51, 26)),
    ('LMOTS_SHAKE_N32', 'SHAKE256_256', 32, 0x09, (265, 133, 67, 34)),
    ('LMOTS_SHAKE_N24', 'SHAKE256_192', 24, 0x0D, (200, 101, 51, 26)),
]
# RFC 8554 Table 2 and SP 800-208 Tables 2, 4, 6, 8.
_LMS_FAMILIES = [
    ('LMS_SHA256_M32', 'SHA256', 32, 0x05),
    ('LMS_SHA256_M24', 'SHA256_192', 24, 0x0A),
    ('LMS_SHAKE_M32', 'SHAKE256_256', 32, 0x0F),
    ('LMS_SHAKE_M24', 'SHAKE256_192', 24, 0x14),
]

OTS = {}
LMS = {}
for _pre, _hash, _n, _tc, _ps in _OTS_FAMILIES:
    for _k, _w in enumerate((1, 2, 4, 8)):
        _p, _ls = _ots_derived(_n, _w)
        assert _p == _ps[_k], (_pre, _w, _p)
        OTS[_tc + _k] = Ots(f'{_pre}_W{_w}', _tc + _k, _hash, _n, _w, _p, _ls)
for _pre, _hash, _m, _tc in _LMS_FAMILIES:
    for _k, _h in enumerate((5, 10, 15, 20, 25)):
        LMS[_tc + _k] = Lms(f'{_pre}_H{_h}', _tc + _k, _hash, _m, _h)
OTS_BY_NAME = {o.name: o for o in OTS.values()}
LMS_BY_NAME = {p.name: p for p in LMS.values()}


def ots_param(x):
    return OTS_BY_NAME[x] if isinstance(x, str) else OTS[x]


def lms_param(x):
    return LMS_BY_NAME[x] if isinstance(x, str) else LMS[x]


class Invalid(Exception):
    """A verification input check failed; the message names the RFC 8554 step."""


# ---------------------------------------------------------------- LM-OTS (Section 4)

def coef(S, i, w):
    """Section 3.1.3."""
    return (2 ** w - 1) & (S[i * w // 8] >> (8 - (w * (i % (8 // w)) + w)))


def cksm(ots, S):
    """Algorithm 2."""
    total = 0
    for i in range(ots.n * 8 // ots.w):
        total += (2 ** ots.w - 1) - coef(S, i, ots.w)
    return u16(total << ots.ls)


def ots_private_key(ots, I, q, SEED):
    """Appendix A: x_q[i] = H(I || u32str(q) || u16str(i) || u8str(0xff) || SEED)."""
    pre = I + u32(q)
    return [ots.H(pre + u16(i) + b'\xff' + SEED) for i in range(ots.p)]


def _chain(ots, pre_i, tmp, start, stop):
    for j in range(start, stop):
        tmp = ots.H(pre_i + u8(j) + tmp)
    return tmp


def ots_public_key(ots, I, q, x):
    """Algorithm 1; returns K."""
    pre = I + u32(q)
    top = 2 ** ots.w - 1
    y = b''.join(_chain(ots, pre + u16(i), x[i], 0, top) for i in range(ots.p))
    return ots.H(pre + u16(D_PBLC) + y)


def ots_sign(ots, I, q, x, C, message):
    """Algorithm 3."""
    if len(C) != ots.n:
        raise ValueError('C must be n bytes')
    pre = I + u32(q)
    Q = ots.H(pre + u16(D_MESG) + C + message)
    V = Q + cksm(ots, Q)
    y = b''.join(_chain(ots, pre + u16(i), x[i], 0, coef(V, i, ots.w)) for i in range(ots.p))
    return u32(ots.typecode) + C + y


def ots_candidate(pubtype, I, q, sig, message):
    """Algorithm 4b."""
    if len(sig) < 4:
        raise Invalid('4b.1 LM-OTS signature shorter than 4 bytes')
    sigtype = int.from_bytes(sig[:4], 'big')
    if sigtype != pubtype:
        raise Invalid('4b.2b LM-OTS sigtype != pubtype')
    if pubtype not in OTS:
        raise Invalid('4b.2c unknown LM-OTS typecode')
    ots = OTS[pubtype]
    n, p = ots.n, ots.p
    if len(sig) != 4 + n * (p + 1):
        raise Invalid('4b.2c LM-OTS signature length != 4 + n(p+1)')
    C = sig[4:4 + n]
    pre = I + u32(q)
    Q = ots.H(pre + u16(D_MESG) + C + message)
    V = Q + cksm(ots, Q)
    top = 2 ** ots.w - 1
    z = b''.join(_chain(ots, pre + u16(i), sig[4 + n * (i + 1):4 + n * (i + 2)], coef(V, i, ots.w), top)
                 for i in range(p))
    return ots.H(pre + u16(D_PBLC) + z)


def ots_verify(pk, message, sig):
    """Algorithm 4a. pk = u32str(type) || I || u32str(q) || K."""
    if len(pk) < 4:
        raise Invalid('4a.1 LM-OTS public key shorter than 4 bytes')
    pubtype = int.from_bytes(pk[:4], 'big')
    if pubtype not in OTS:
        raise Invalid('4a.2b unknown LM-OTS typecode')
    if len(pk) != 24 + OTS[pubtype].n:
        raise Invalid('4a.2b LM-OTS public key length != 24 + n')
    I, q, K = pk[4:20], int.from_bytes(pk[20:24], 'big'), pk[24:]
    return ots_candidate(pubtype, I, q, sig, message) == K


# ---------------------------------------------------------------- LMS (Section 5)

def check_sp800_208_pair(lms, ots):
    """SP 800-208 Section 4: the LMS and LM-OTS parameter sets of a key use the same hash function."""
    if lms.hash != ots.hash:
        raise ValueError(f'SP 800-208 Section 4: {lms.name} and {ots.name} use different hash functions')


class LmsKey:
    """An LMS private key in the Appendix A form (I, SEED) with its tree T[1 .. 2^(h+1)-1]."""

    def __init__(self, lmstype, otstype, I, SEED, sp800_208=True):
        self.lms, self.ots = lms_param(lmstype), ots_param(otstype)
        if sp800_208:
            check_sp800_208_pair(self.lms, self.ots)
        if len(I) != 16:
            raise ValueError('I must be 16 bytes')
        if len(SEED) != self.lms.m:
            # Appendix A: "SEED is an m-byte value"; SP 800-208 Section 6.1 draws SEED per LMS instance.
            raise ValueError('SEED must be m bytes')
        self.I, self.SEED = I, SEED
        self._T = None

    def x(self, q):
        return ots_private_key(self.ots, self.I, q, self.SEED)

    def ots_pub(self, q):
        return ots_public_key(self.ots, self.I, q, self.x(q))

    def tree(self):
        """Section 5.3: T[r] for r in 1 .. 2^(h+1) - 1, index 0 unused."""
        if self._T is None:
            h, H, I = self.lms.h, self.lms.H, self.I
            T = [None] * (2 ** (h + 1))
            for q in range(2 ** h):
                r = 2 ** h + q
                T[r] = H(I + u32(r) + u16(D_LEAF) + self.ots_pub(q))
            for r in range(2 ** h - 1, 0, -1):
                T[r] = H(I + u32(r) + u16(D_INTR) + T[2 * r] + T[2 * r + 1])
            self._T = T
        return self._T

    def public_key(self):
        return u32(self.lms.typecode) + u32(self.ots.typecode) + self.I + self.tree()[1]

    def sign(self, q, C, message):
        """Section 5.4.1: u32str(q) || lmots_signature || u32str(type) || path[0] || ... || path[h-1]."""
        h = self.lms.h
        if not 0 <= q < 2 ** h:
            raise ValueError('q out of range')
        T = self.tree()
        node = 2 ** h + q
        path = b''.join(T[(node >> i) ^ 1] for i in range(h))
        return u32(q) + ots_sign(self.ots, self.I, q, self.x(q), C, message) + u32(self.lms.typecode) + path


def lms_sig_split(sig):
    """Length of the LMS signature at the start of sig (Algorithm 6a steps 1-2 without the pk checks)."""
    if len(sig) < 8:
        raise Invalid('6a.1 LMS signature shorter than 8 bytes')
    otstype = int.from_bytes(sig[4:8], 'big')
    if otstype not in OTS:
        raise Invalid('6a.2d unknown LM-OTS typecode in signature')
    ots = OTS[otstype]
    off = 8 + ots.n * (ots.p + 1)
    if len(sig) < off + 4:
        raise Invalid('6a.2d LMS signature shorter than 12 + n(p+1)')
    lmstype = int.from_bytes(sig[off:off + 4], 'big')
    if lmstype not in LMS:
        raise Invalid('6a.2h unknown LMS typecode in signature')
    total = off + 4 + LMS[lmstype].m * LMS[lmstype].h
    if len(sig) < total:
        raise Invalid('6a.2i LMS signature shorter than 12 + n(p+1) + mh')
    return total


def lms_pk_split(buf):
    """Length of the LMS public key at the start of buf (Algorithm 6 steps 1-2)."""
    if len(buf) < 8:
        raise Invalid('6.1 LMS public key shorter than 8 bytes')
    pubtype = int.from_bytes(buf[:4], 'big')
    if pubtype not in LMS:
        raise Invalid('6.2c unknown LMS typecode in public key')
    total = 24 + LMS[pubtype].m
    if len(buf) < total:
        raise Invalid('6.2d LMS public key shorter than 24 + m')
    return total


def lms_candidate(sig, message, I, pubtype, ots_typecode):
    """Algorithm 6a."""
    if len(sig) < 8:
        raise Invalid('6a.1 LMS signature shorter than 8 bytes')
    q = int.from_bytes(sig[:4], 'big')
    otssigtype = int.from_bytes(sig[4:8], 'big')
    if otssigtype != ots_typecode:
        raise Invalid('6a.2c otssigtype != OTS typecode of the public key')
    if otssigtype not in OTS:
        raise Invalid('6a.2d unknown LM-OTS typecode')
    ots = OTS[otssigtype]
    n, p = ots.n, ots.p
    if len(sig) < 12 + n * (p + 1):
        raise Invalid('6a.2d LMS signature shorter than 12 + n(p+1)')
    lmots_signature = sig[4:8 + n * (p + 1)]
    sigtype = int.from_bytes(sig[8 + n * (p + 1):12 + n * (p + 1)], 'big')
    if sigtype != pubtype:
        raise Invalid('6a.2g LMS sigtype != LMS typecode of the public key')
    lms = LMS[sigtype]
    m, h = lms.m, lms.h
    if q >= 2 ** h:
        raise Invalid('6a.2i q >= 2^h')
    if len(sig) != 12 + n * (p + 1) + m * h:
        raise Invalid('6a.2i LMS signature length != 12 + n(p+1) + mh')
    base = 12 + n * (p + 1)
    path = [sig[base + m * i:base + m * (i + 1)] for i in range(h)]
    Kc = ots_candidate(ots_typecode, I, q, lmots_signature, message)
    H = lms.H
    node_num = 2 ** h + q
    tmp = H(I + u32(node_num) + u16(D_LEAF) + Kc)
    i = 0
    while node_num > 1:
        if node_num % 2 == 1:
            tmp = H(I + u32(node_num // 2) + u16(D_INTR) + path[i] + tmp)
        else:
            tmp = H(I + u32(node_num // 2) + u16(D_INTR) + tmp + path[i])
        node_num //= 2
        i += 1
    return tmp


def lms_verify_reason(pk, message, sig, sp800_208=False):
    """Algorithm 6. Returns None for VALID, else the failing step."""
    try:
        if len(pk) < 8:
            raise Invalid('6.1 LMS public key shorter than 8 bytes')
        pubtype = int.from_bytes(pk[:4], 'big')
        ots_typecode = int.from_bytes(pk[4:8], 'big')
        if pubtype not in LMS:
            raise Invalid('6.2c unknown LMS typecode')
        lms = LMS[pubtype]
        if len(pk) != 24 + lms.m:
            raise Invalid('6.2d LMS public key length != 24 + m')
        if sp800_208:
            if ots_typecode not in OTS or OTS[ots_typecode].hash != lms.hash:
                raise Invalid('SP 800-208 Section 4: LMS and LM-OTS hash functions differ')
        I, T1 = pk[8:24], pk[24:]
        if lms_candidate(sig, message, I, pubtype, ots_typecode) != T1:
            raise Invalid('6.4 Tc != T[1]')
        return None
    except Invalid as e:
        return str(e)


def lms_verify(pk, message, sig, sp800_208=False):
    return lms_verify_reason(pk, message, sig, sp800_208) is None


# ---------------------------------------------------------------- HSS (Section 6)

MAX_LEVELS = 8  # Section 6: "L ... is between one and eight, inclusive"


def hss_public_key(levels, sp800_208=True):
    """Algorithm 7 step 3: u32str(L) || pub[0]. levels: list of LmsKey, level 0 first."""
    if not 1 <= len(levels) <= MAX_LEVELS:
        raise ValueError('L must be in 1..8')
    if sp800_208:
        # SP 800-208 Section 4: every level uses the hash function of level 0.
        if any(k.lms.hash != levels[0].lms.hash for k in levels):
            raise ValueError('SP 800-208 Section 4: HSS levels use different hash functions')
    return u32(len(levels)) + levels[0].public_key()


def hss_sign(levels, qs, Cs, message, sp800_208=True):
    """Algorithm 8 steps 2-4 for the current prv[0..L-1] = levels, each signing at qs[i] with Cs[i].

    sig[i] (i < L-1) signs pub[i+1]; sig[L-1] signs the message. The caller supplies the key of
    every level, so key replacement in step 1 is the caller's choice of levels[1:].
    """
    hss_public_key(levels, sp800_208)
    L = len(levels)
    if len(qs) != L or len(Cs) != L:
        raise ValueError('need one q and one C per level')
    out = u32(L - 1)
    for i in range(L - 1):
        pub_next = levels[i + 1].public_key()
        out += levels[i].sign(qs[i], Cs[i], pub_next) + pub_next
    return out + levels[L - 1].sign(qs[L - 1], Cs[L - 1], message)


def hss_verify_reason(pub, message, S, sp800_208=False):
    """Section 6.3. Returns None for VALID, else the failing step."""
    try:
        if len(pub) < 4:
            raise Invalid('6.3 HSS public key shorter than 4 bytes')
        L = int.from_bytes(pub[:4], 'big')
        if not 1 <= L <= MAX_LEVELS:
            raise Invalid('6 L not in 1..8')
        if len(S) < 4:
            raise Invalid('6.3 HSS signature shorter than 4 bytes')
        Nspk = int.from_bytes(S[:4], 'big')
        if Nspk + 1 != L:
            raise Invalid('6.3 Nspk + 1 != L')
        rest = S[4:]
        siglist, publist = [], []
        for _ in range(Nspk):
            k = lms_sig_split(rest)
            siglist.append(rest[:k])
            rest = rest[k:]
            k = lms_pk_split(rest)
            publist.append(rest[:k])
            rest = rest[k:]
        siglist.append(rest)  # the last LMS signature is the remainder; 6a.2i checks its exact length
        key = pub[4:]
        if sp800_208 and len(key) >= 4 and int.from_bytes(key[:4], 'big') in LMS:
            h0 = LMS[int.from_bytes(key[:4], 'big')].hash
            if any(int.from_bytes(p[:4], 'big') in LMS and LMS[int.from_bytes(p[:4], 'big')].hash != h0
                   for p in publist):
                raise Invalid('SP 800-208 Section 4: HSS levels use different hash functions')
        for i in range(Nspk):
            r = lms_verify_reason(key, publist[i], siglist[i], sp800_208)
            if r is not None:
                raise Invalid(f'level {i}: {r}')
            key = publist[i]
        r = lms_verify_reason(key, message, siglist[Nspk], sp800_208)
        if r is not None:
            raise Invalid(f'level {Nspk}: {r}')
        return None
    except Invalid as e:
        return str(e)


def hss_verify(pub, message, S, sp800_208=False):
    return hss_verify_reason(pub, message, S, sp800_208) is None
