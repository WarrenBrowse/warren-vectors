"""Standard-library SLH-DSA (FIPS 205), SHA-2 parameter sets of categories 3
and 5, used to generate and check the signature vectors independently of every
Warren implementation and of the libraries the engine signs with. It follows
FIPS 205 (August 2024): slh_keygen_internal (Algorithm 18), slh_sign_internal
(19), slh_verify_internal (20), and the pure external slh_sign (22) and
slh_verify (24) with a context string; the SHA-2 instantiation is the one of
section 11.2.2 (SHA-256 for F and PRF, SHA-512 for H, T_l, H_msg, PRF_msg).
Nothing here is constant time: it is a reference for test vectors, never a
production implementation. Slow on purpose of clarity: a 256s signature takes
tens of seconds.
"""

import hashlib
import hmac

PARAMS = {
    "SLH-DSA-SHA2-192s": dict(n=24, h=63, d=7, hp=9, a=14, k=17, lg_w=4, m=39),
    "SLH-DSA-SHA2-256s": dict(n=32, h=64, d=8, hp=8, a=14, k=22, lg_w=4, m=47),
}

WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF, FORS_PRF = range(7)


def sizes(name: str):
    """(public key, signature, seed material) lengths in bytes."""
    p = PARAMS[name]
    n = p["n"]
    length = _len(p)
    return 2 * n, (1 + p["k"] * (1 + p["a"]) + p["h"] + p["d"] * length) * n, 3 * n


def _len(p) -> int:
    w = 1 << p["lg_w"]
    len1 = (8 * p["n"] + p["lg_w"] - 1) // p["lg_w"]
    len2 = ((len1 * (w - 1)).bit_length() - 1) // p["lg_w"] + 1
    return len1 + len2


class _Adrs:
    __slots__ = ("layer", "tree", "type", "w1", "w2", "w3")

    def __init__(self):
        self.layer = self.tree = self.type = self.w1 = self.w2 = self.w3 = 0

    def copy(self):
        other = _Adrs()
        other.layer, other.tree, other.type = self.layer, self.tree, self.type
        other.w1, other.w2, other.w3 = self.w1, self.w2, self.w3
        return other

    def set_type_and_clear(self, t: int):
        self.type, self.w1, self.w2, self.w3 = t, 0, 0, 0

    def compressed(self) -> bytes:
        return (
            bytes([self.layer & 0xFF])
            + self.tree.to_bytes(8, "big")
            + bytes([self.type])
            + self.w1.to_bytes(4, "big")
            + self.w2.to_bytes(4, "big")
            + self.w3.to_bytes(4, "big")
        )


class _Hash:
    def __init__(self, p, pk_seed: bytes):
        self.n = p["n"]
        self.pk_seed = pk_seed
        self._s256 = hashlib.sha256(pk_seed + bytes(64 - self.n))
        self._s512 = hashlib.sha512(pk_seed + bytes(128 - self.n))

    def f(self, adrs: _Adrs, m: bytes) -> bytes:
        h = self._s256.copy()
        h.update(adrs.compressed() + m)
        return h.digest()[: self.n]

    prf_inner = f

    def h(self, adrs: _Adrs, m: bytes) -> bytes:
        h = self._s512.copy()
        h.update(adrs.compressed() + m)
        return h.digest()[: self.n]

    t = h


def _prf(hs: _Hash, sk_seed: bytes, adrs: _Adrs) -> bytes:
    return hs.f(adrs, sk_seed)


def _prf_msg(n: int, sk_prf: bytes, opt_rand: bytes, m: bytes) -> bytes:
    return hmac.new(sk_prf, opt_rand + m, hashlib.sha512).digest()[:n]


def _mgf1_sha512(seed: bytes, length: int) -> bytes:
    out, counter = b"", 0
    while len(out) < length:
        out += hashlib.sha512(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


def _h_msg(p, r: bytes, pk_seed: bytes, pk_root: bytes, m: bytes) -> bytes:
    return _mgf1_sha512(r + pk_seed + hashlib.sha512(r + pk_seed + pk_root + m).digest(), p["m"])


def _base_2b(x: bytes, b: int, out_len: int):
    i, bits, total, out = 0, 0, 0, []
    for _ in range(out_len):
        while bits < b:
            total = (total << 8) + x[i]
            i += 1
            bits += 8
        bits -= b
        out.append((total >> bits) & ((1 << b) - 1))
    return out


def _chain(hs: _Hash, x: bytes, i: int, s: int, adrs: _Adrs) -> bytes:
    tmp = x
    for j in range(i, i + s):
        adrs.w3 = j
        tmp = hs.f(adrs, tmp)
    return tmp


def _wots_digits(p, m: bytes):
    w = 1 << p["lg_w"]
    len1 = (8 * p["n"] + p["lg_w"] - 1) // p["lg_w"]
    len2 = _len(p) - len1
    msg = _base_2b(m, p["lg_w"], len1)
    csum = sum(w - 1 - x for x in msg)
    csum <<= (8 - ((len2 * p["lg_w"]) % 8)) % 8
    msg += _base_2b(csum.to_bytes((len2 * p["lg_w"] + 7) // 8, "big"), p["lg_w"], len2)
    return msg


def _wots_pk_from_tmp(hs: _Hash, adrs: _Adrs, tmp) -> bytes:
    pk_adrs = adrs.copy()
    pk_adrs.set_type_and_clear(WOTS_PK)
    pk_adrs.w1 = adrs.w1
    return hs.t(pk_adrs, b"".join(tmp))


def _wots_pkgen(p, hs: _Hash, sk_seed: bytes, adrs: _Adrs) -> bytes:
    w = 1 << p["lg_w"]
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(WOTS_PRF)
    sk_adrs.w1 = adrs.w1
    tmp = []
    for i in range(_len(p)):
        sk_adrs.w2 = i
        sk = _prf(hs, sk_seed, sk_adrs)
        adrs.w2 = i
        tmp.append(_chain(hs, sk, 0, w - 1, adrs))
    return _wots_pk_from_tmp(hs, adrs, tmp)


def _wots_sign(p, hs: _Hash, m: bytes, sk_seed: bytes, adrs: _Adrs) -> bytes:
    msg = _wots_digits(p, m)
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(WOTS_PRF)
    sk_adrs.w1 = adrs.w1
    sig = []
    for i in range(_len(p)):
        sk_adrs.w2 = i
        sk = _prf(hs, sk_seed, sk_adrs)
        adrs.w2 = i
        sig.append(_chain(hs, sk, 0, msg[i], adrs))
    return b"".join(sig)


def _wots_pk_from_sig(p, hs: _Hash, sig: bytes, m: bytes, adrs: _Adrs) -> bytes:
    w, n = 1 << p["lg_w"], p["n"]
    msg = _wots_digits(p, m)
    tmp = []
    for i in range(_len(p)):
        adrs.w2 = i
        tmp.append(_chain(hs, sig[i * n:(i + 1) * n], msg[i], w - 1 - msg[i], adrs))
    return _wots_pk_from_tmp(hs, adrs, tmp)


def _xmss_tree(p, hs: _Hash, sk_seed: bytes, adrs: _Adrs):
    """Every level of one XMSS tree, leaves first."""
    leaves = []
    for i in range(1 << p["hp"]):
        a = adrs.copy()
        a.set_type_and_clear(WOTS_HASH)
        a.w1 = i
        leaves.append(_wots_pkgen(p, hs, sk_seed, a))
    levels = [leaves]
    for z in range(1, p["hp"] + 1):
        prev, cur = levels[-1], []
        for i in range(len(prev) // 2):
            a = adrs.copy()
            a.set_type_and_clear(TREE)
            a.w2 = z
            a.w3 = i
            cur.append(hs.h(a, prev[2 * i] + prev[2 * i + 1]))
        levels.append(cur)
    return levels


def _xmss_sign(p, hs: _Hash, m: bytes, sk_seed: bytes, idx: int, adrs: _Adrs) -> bytes:
    levels = _xmss_tree(p, hs, sk_seed, adrs)
    auth = b"".join(levels[j][(idx >> j) ^ 1] for j in range(p["hp"]))
    a = adrs.copy()
    a.set_type_and_clear(WOTS_HASH)
    a.w1 = idx
    return _wots_sign(p, hs, m, sk_seed, a) + auth


def _xmss_pk_from_sig(p, hs: _Hash, idx: int, sig: bytes, m: bytes, adrs: _Adrs) -> bytes:
    n = p["n"]
    wots_len = _len(p) * n
    a = adrs.copy()
    a.set_type_and_clear(WOTS_HASH)
    a.w1 = idx
    node = _wots_pk_from_sig(p, hs, sig[:wots_len], m, a)
    auth = sig[wots_len:]
    a.set_type_and_clear(TREE)
    a.w3 = idx
    for k in range(p["hp"]):
        a.w2 = k + 1
        sibling = auth[k * n:(k + 1) * n]
        if (idx >> k) % 2 == 0:
            a.w3 = a.w3 // 2
            node = hs.h(a, node + sibling)
        else:
            a.w3 = (a.w3 - 1) // 2
            node = hs.h(a, sibling + node)
    return node


def _ht_sign(p, hs: _Hash, m: bytes, sk_seed: bytes, idx_tree: int, idx_leaf: int) -> bytes:
    adrs = _Adrs()
    adrs.tree = idx_tree
    sig_tmp = _xmss_sign(p, hs, m, sk_seed, idx_leaf, adrs)
    sig_ht = sig_tmp
    root = _xmss_pk_from_sig(p, hs, idx_leaf, sig_tmp, m, adrs)
    for j in range(1, p["d"]):
        idx_leaf = idx_tree % (1 << p["hp"])
        idx_tree >>= p["hp"]
        adrs.layer = j
        adrs.tree = idx_tree
        sig_tmp = _xmss_sign(p, hs, root, sk_seed, idx_leaf, adrs)
        sig_ht += sig_tmp
        if j < p["d"] - 1:
            root = _xmss_pk_from_sig(p, hs, idx_leaf, sig_tmp, root, adrs)
    return sig_ht


def _ht_verify(p, hs: _Hash, m: bytes, sig_ht: bytes, idx_tree: int, idx_leaf: int, pk_root: bytes) -> bool:
    xmss_len = (_len(p) + p["hp"]) * p["n"]
    adrs = _Adrs()
    adrs.tree = idx_tree
    node = _xmss_pk_from_sig(p, hs, idx_leaf, sig_ht[:xmss_len], m, adrs)
    for j in range(1, p["d"]):
        idx_leaf = idx_tree % (1 << p["hp"])
        idx_tree >>= p["hp"]
        adrs.layer = j
        adrs.tree = idx_tree
        node = _xmss_pk_from_sig(p, hs, idx_leaf, sig_ht[j * xmss_len:(j + 1) * xmss_len], node, adrs)
    return node == pk_root


def _fors_sk(hs: _Hash, sk_seed: bytes, adrs: _Adrs, idx: int) -> bytes:
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(FORS_PRF)
    sk_adrs.w1 = adrs.w1
    sk_adrs.w3 = idx
    return _prf(hs, sk_seed, sk_adrs)


def _fors_sign(p, hs: _Hash, md: bytes, sk_seed: bytes, adrs: _Adrs) -> bytes:
    a_, k = p["a"], p["k"]
    indices = _base_2b(md, a_, k)
    out = b""
    for i in range(k):
        base = i << a_
        leaves = []
        for j in range(1 << a_):
            sk = _fors_sk(hs, sk_seed, adrs, base + j)
            ad = adrs.copy()
            ad.w2 = 0
            ad.w3 = base + j
            leaves.append(hs.f(ad, sk))
        levels = [leaves]
        for z in range(1, a_ + 1):
            prev, cur = levels[-1], []
            for t in range(len(prev) // 2):
                ad = adrs.copy()
                ad.w2 = z
                ad.w3 = (i << (a_ - z)) + t
                cur.append(hs.h(ad, prev[2 * t] + prev[2 * t + 1]))
            levels.append(cur)
        out += _fors_sk(hs, sk_seed, adrs, base + indices[i])
        out += b"".join(levels[j][(indices[i] >> j) ^ 1] for j in range(a_))
    return out


def _fors_pk_from_sig(p, hs: _Hash, sig: bytes, md: bytes, adrs: _Adrs) -> bytes:
    a_, k, n = p["a"], p["k"], p["n"]
    indices = _base_2b(md, a_, k)
    roots = []
    for i in range(k):
        part = sig[i * (a_ + 1) * n:(i + 1) * (a_ + 1) * n]
        sk, auth = part[:n], part[n:]
        ad = adrs.copy()
        ad.w2 = 0
        ad.w3 = (i << a_) + indices[i]
        node = hs.f(ad, sk)
        for j in range(a_):
            ad.w2 = j + 1
            sibling = auth[j * n:(j + 1) * n]
            if (indices[i] >> j) % 2 == 0:
                ad.w3 = ad.w3 // 2
                node = hs.h(ad, node + sibling)
            else:
                ad.w3 = (ad.w3 - 1) // 2
                node = hs.h(ad, sibling + node)
        roots.append(node)
    pk_adrs = adrs.copy()
    pk_adrs.set_type_and_clear(FORS_ROOTS)
    pk_adrs.w1 = adrs.w1
    return hs.t(pk_adrs, b"".join(roots))


def _split_digest(p, digest: bytes):
    ka = (p["k"] * p["a"] + 7) // 8
    tree_bits = p["h"] - p["h"] // p["d"]
    leaf_bits = p["h"] // p["d"]
    tb, lb = (tree_bits + 7) // 8, (leaf_bits + 7) // 8
    md = digest[:ka]
    idx_tree = int.from_bytes(digest[ka:ka + tb], "big") % (1 << tree_bits)
    idx_leaf = int.from_bytes(digest[ka + tb:ka + tb + lb], "big") % (1 << leaf_bits)
    return md, idx_tree, idx_leaf


def keygen(name: str, sk_seed: bytes, sk_prf: bytes, pk_seed: bytes) -> bytes:
    """slh_keygen_internal (Algorithm 18): the public key PK.seed || PK.root."""
    p = PARAMS[name]
    n = p["n"]
    assert len(sk_seed) == len(sk_prf) == len(pk_seed) == n
    hs = _Hash(p, pk_seed)
    adrs = _Adrs()
    adrs.layer = p["d"] - 1
    root = _xmss_tree(p, hs, sk_seed, adrs)[-1][0]
    return pk_seed + root


def sign_internal(name: str, seed3n: bytes, m: bytes, addrnd: bytes) -> bytes:
    """slh_sign_internal (Algorithm 19) from SK.seed || SK.prf || PK.seed."""
    p = PARAMS[name]
    n = p["n"]
    sk_seed, sk_prf, pk_seed = seed3n[:n], seed3n[n:2 * n], seed3n[2 * n:3 * n]
    pk = keygen(name, sk_seed, sk_prf, pk_seed)
    hs = _Hash(p, pk_seed)
    r = _prf_msg(n, sk_prf, addrnd, m)
    md, idx_tree, idx_leaf = _split_digest(p, _h_msg(p, r, pk_seed, pk[n:], m))
    adrs = _Adrs()
    adrs.tree = idx_tree
    adrs.set_type_and_clear(FORS_TREE)
    adrs.w1 = idx_leaf
    sig_fors = _fors_sign(p, hs, md, sk_seed, adrs)
    pk_fors = _fors_pk_from_sig(p, hs, sig_fors, md, adrs)
    return r + sig_fors + _ht_sign(p, hs, pk_fors, sk_seed, idx_tree, idx_leaf)


def verify_internal(name: str, pk: bytes, m: bytes, sig: bytes) -> bool:
    """slh_verify_internal (Algorithm 20)."""
    p = PARAMS[name]
    n = p["n"]
    pk_len, sig_len, _ = sizes(name)
    if len(pk) != pk_len or len(sig) != sig_len:
        return False
    pk_seed, pk_root = pk[:n], pk[n:]
    hs = _Hash(p, pk_seed)
    r = sig[:n]
    fors_len = p["k"] * (1 + p["a"]) * n
    sig_fors, sig_ht = sig[n:n + fors_len], sig[n + fors_len:]
    md, idx_tree, idx_leaf = _split_digest(p, _h_msg(p, r, pk_seed, pk_root, m))
    adrs = _Adrs()
    adrs.tree = idx_tree
    adrs.set_type_and_clear(FORS_TREE)
    adrs.w1 = idx_leaf
    pk_fors = _fors_pk_from_sig(p, hs, sig_fors, md, adrs)
    return _ht_verify(p, hs, pk_fors, sig_ht, idx_tree, idx_leaf, pk_root)


def _external(ctx: bytes, message: bytes) -> bytes:
    if len(ctx) > 255:
        raise ValueError("an SLH-DSA context is at most 255 bytes")
    return bytes([0, len(ctx)]) + ctx + message


def public_key(name: str, seed3n: bytes) -> bytes:
    n = PARAMS[name]["n"]
    assert len(seed3n) == 3 * n
    return keygen(name, seed3n[:n], seed3n[n:2 * n], seed3n[2 * n:])


def sign(name: str, seed3n: bytes, message: bytes, ctx: bytes, addrnd: bytes) -> bytes:
    """slh_sign (Algorithm 22), pure, hedged with the n bytes given."""
    return sign_internal(name, seed3n, _external(ctx, message), addrnd)


def verify(name: str, pk: bytes, message: bytes, sig: bytes, ctx: bytes) -> bool:
    """slh_verify (Algorithm 24), pure."""
    if len(ctx) > 255:
        return False
    return verify_internal(name, pk, _external(ctx, message), sig)
