"""Standard-library ML-DSA (FIPS 204), used to generate and check the signature
vectors independently of every Warren implementation and of the libraries the
engine signs with. It follows the algorithms of FIPS 204 (August 2024) by
number: KeyGen_internal (6), Sign_internal (7), Verify_internal (8), and the
external Sign (2) and Verify (3) with a context string. Nothing here is
constant time: it is a reference for test vectors, never a production
implementation. Checked against the ML-DSA entries of RFC 10073 Appendix E by
gen_sig_suite_v1.py before any vector is written.
"""

import hashlib

Q = 8380417
N = 256
D = 13
ZETA = 1753

PARAMS = {
    "ML-DSA-44": dict(k=4, l=4, eta=2, tau=39, lam=128, gamma1=1 << 17, gamma2=(Q - 1) // 88, omega=80),
    "ML-DSA-65": dict(k=6, l=5, eta=4, tau=49, lam=192, gamma1=1 << 19, gamma2=(Q - 1) // 32, omega=55),
    "ML-DSA-87": dict(k=8, l=7, eta=2, tau=60, lam=256, gamma1=1 << 19, gamma2=(Q - 1) // 32, omega=75),
}
for _p in PARAMS.values():
    _p["beta"] = _p["tau"] * _p["eta"]


def _brv8(x: int) -> int:
    return int(f"{x:08b}"[::-1], 2)


ZETAS = [pow(ZETA, _brv8(i), Q) for i in range(256)]
N_INV = pow(256, Q - 2, Q)


def _h(data: bytes, length: int) -> bytes:
    return hashlib.shake_256(data).digest(length)


class _Xof:
    """An incremental reader over SHAKE output, re-squeezing a longer prefix
    when it runs out (hashlib's SHAKE has no streaming squeeze)."""

    def __init__(self, fn, seed: bytes):
        self.fn, self.seed, self.buf, self.pos = fn, seed, b"", 0

    def read(self, count: int) -> bytes:
        while self.pos + count > len(self.buf):
            self.buf = self.fn(self.seed).digest(max(2 * len(self.buf), 1024))
        out = self.buf[self.pos:self.pos + count]
        self.pos += count
        return out


def _mod_pm(r: int, alpha: int) -> int:
    r0 = r % alpha
    if r0 > alpha // 2:
        r0 -= alpha
    return r0


def _ntt(w):
    w = list(w)
    m, length = 0, 128
    while length >= 1:
        start = 0
        while start < 256:
            m += 1
            z = ZETAS[m]
            for j in range(start, start + length):
                t = z * w[j + length] % Q
                w[j + length] = (w[j] - t) % Q
                w[j] = (w[j] + t) % Q
            start += 2 * length
        length //= 2
    return w


def _intt(w):
    w = list(w)
    m, length = 256, 1
    while length < 256:
        start = 0
        while start < 256:
            m -= 1
            z = -ZETAS[m]
            for j in range(start, start + length):
                t = w[j]
                w[j] = (t + w[j + length]) % Q
                w[j + length] = z * (t - w[j + length]) % Q
            start += 2 * length
        length *= 2
    return [x * N_INV % Q for x in w]


def _pmul(a, b):
    return [x * y % Q for x, y in zip(a, b)]


def _padd(a, b):
    return [(x + y) % Q for x, y in zip(a, b)]


def _psub(a, b):
    return [(x - y) % Q for x, y in zip(a, b)]


def _bits_le(data: bytes):
    for byte in data:
        for i in range(8):
            yield (byte >> i) & 1


def _pack(values, bits: int) -> bytes:
    acc, nbits, out = 0, 0, bytearray()
    for v in values:
        acc |= v << nbits
        nbits += bits
        while nbits >= 8:
            out.append(acc & 0xFF)
            acc >>= 8
            nbits -= 8
    assert nbits == 0
    return bytes(out)


def _unpack(data: bytes, bits: int, count: int):
    value = int.from_bytes(data, "little")
    mask = (1 << bits) - 1
    return [(value >> (bits * i)) & mask for i in range(count)]


def _simple_bit_pack(w, b: int) -> bytes:
    return _pack(w, b.bit_length())


def _bit_unpack(data: bytes, a: int, b: int):
    return [(b - z) % Q for z in _unpack(data, (a + b).bit_length(), 256)]


def _rej_ntt_poly(seed: bytes):
    xof = _Xof(hashlib.shake_128, seed)
    out = []
    while len(out) < 256:
        b0, b1, b2 = xof.read(3)
        z = ((b2 & 0x7F) << 16) | (b1 << 8) | b0
        if z < Q:
            out.append(z)
    return out


def _rej_bounded_poly(seed: bytes, eta: int):
    xof = _Xof(hashlib.shake_256, seed)
    out = []
    while len(out) < 256:
        z = xof.read(1)[0]
        for b in (z & 0x0F, z >> 4):
            if len(out) == 256:
                break
            if eta == 2 and b < 15:
                out.append((2 - (b % 5)) % Q)
            elif eta == 4 and b < 9:
                out.append((4 - b) % Q)
    return out


def _expand_a(rho: bytes, p):
    return [[_rej_ntt_poly(rho + bytes([s, r])) for s in range(p["l"])] for r in range(p["k"])]


def _expand_s(rho_p: bytes, p):
    s1 = [_rej_bounded_poly(rho_p + r.to_bytes(2, "little"), p["eta"]) for r in range(p["l"])]
    s2 = [_rej_bounded_poly(rho_p + (r + p["l"]).to_bytes(2, "little"), p["eta"]) for r in range(p["k"])]
    return s1, s2


def _expand_mask(rho_pp: bytes, kappa: int, p):
    c = 1 + (p["gamma1"] - 1).bit_length()
    return [
        _bit_unpack(_h(rho_pp + (kappa + r).to_bytes(2, "little"), 32 * c), p["gamma1"] - 1, p["gamma1"])
        for r in range(p["l"])
    ]


def _sample_in_ball(c_tilde: bytes, tau: int):
    xof = _Xof(hashlib.shake_256, c_tilde)
    signs = list(_bits_le(xof.read(8)))
    c = [0] * 256
    for i in range(256 - tau, 256):
        j = xof.read(1)[0]
        while j > i:
            j = xof.read(1)[0]
        c[i] = c[j]
        c[j] = 1 if signs[i + tau - 256] == 0 else Q - 1
    return c


def _mat_vec_ntt(a_hat, v_hat):
    out = []
    for row in a_hat:
        acc = [0] * 256
        for a, v in zip(row, v_hat):
            acc = _padd(acc, _pmul(a, v))
        out.append(acc)
    return out


def _power2round(r: int):
    rp = r % Q
    r0 = _mod_pm(rp, 1 << D)
    return (rp - r0) >> D, r0


def _decompose(r: int, gamma2: int):
    rp = r % Q
    r0 = _mod_pm(rp, 2 * gamma2)
    if rp - r0 == Q - 1:
        return 0, r0 - 1
    return (rp - r0) // (2 * gamma2), r0


def _high_bits(r: int, gamma2: int) -> int:
    return _decompose(r, gamma2)[0]


def _low_bits(r: int, gamma2: int) -> int:
    return _decompose(r, gamma2)[1]


def _use_hint(h: int, r: int, gamma2: int) -> int:
    m = (Q - 1) // (2 * gamma2)
    r1, r0 = _decompose(r, gamma2)
    if h == 1 and r0 > 0:
        return (r1 + 1) % m
    if h == 1 and r0 <= 0:
        return (r1 - 1) % m
    return r1


def _inf_norm(vec) -> int:
    return max(abs(_mod_pm(x, Q)) for poly in vec for x in poly)


def _w1_encode(w1, gamma2: int) -> bytes:
    b = (Q - 1) // (2 * gamma2) - 1
    return b"".join(_simple_bit_pack(poly, b) for poly in w1)


def _pk_encode(rho: bytes, t1) -> bytes:
    return rho + b"".join(_simple_bit_pack(poly, (1 << ((Q - 1).bit_length() - D)) - 1) for poly in t1)


def _pk_decode(pk: bytes, p):
    rho = pk[:32]
    size = 32 * ((Q - 1).bit_length() - D)
    t1 = [_unpack(pk[32 + i * size:32 + (i + 1) * size], (Q - 1).bit_length() - D, 256) for i in range(p["k"])]
    return rho, t1


def _hint_bit_pack(h, p) -> bytes:
    y = bytearray(p["omega"] + p["k"])
    index = 0
    for i in range(p["k"]):
        for j in range(256):
            if h[i][j]:
                y[index] = j
                index += 1
        y[p["omega"] + i] = index
    return bytes(y)


def _hint_bit_unpack(y: bytes, p):
    omega, k = p["omega"], p["k"]
    h = [[0] * 256 for _ in range(k)]
    index = 0
    for i in range(k):
        if y[omega + i] < index or y[omega + i] > omega:
            return None
        first = index
        while index < y[omega + i]:
            if index > first and y[index - 1] >= y[index]:
                return None
            h[i][y[index]] = 1
            index += 1
    if any(y[i] != 0 for i in range(index, omega)):
        return None
    return h


def sizes(name: str):
    """(public key, signature) lengths in bytes."""
    p = PARAMS[name]
    pk = 32 + 32 * p["k"] * 10
    c = 1 + (p["gamma1"] - 1).bit_length()
    sig = p["lam"] // 4 + 32 * p["l"] * c + p["omega"] + p["k"]
    return pk, sig


def _keygen_full(name: str, xi: bytes):
    p = PARAMS[name]
    assert len(xi) == 32
    seeds = _h(xi + bytes([p["k"], p["l"]]), 128)
    rho, rho_p, key = seeds[:32], seeds[32:96], seeds[96:]
    a_hat = _expand_a(rho, p)
    s1, s2 = _expand_s(rho_p, p)
    s1_hat = [_ntt(x) for x in s1]
    t = [_padd(_intt(x), y) for x, y in zip(_mat_vec_ntt(a_hat, s1_hat), s2)]
    t1, t0 = [], []
    for poly in t:
        pairs = [_power2round(x) for x in poly]
        t1.append([a for a, _ in pairs])
        t0.append([b % Q for _, b in pairs])
    pk = _pk_encode(rho, t1)
    tr = _h(pk, 64)
    return pk, dict(rho=rho, key=key, tr=tr, s1=s1, s2=s2, t0=t0, a_hat=a_hat)


def public_key(name: str, xi: bytes) -> bytes:
    """ML-DSA.KeyGen_internal(xi), public half (FIPS 204 Algorithm 6)."""
    return _keygen_full(name, xi)[0]


def sign_internal(name: str, xi: bytes, m_prime: bytes, rnd: bytes) -> bytes:
    """ML-DSA.Sign_internal (Algorithm 7) from the 32-byte seed."""
    p = PARAMS[name]
    _, sk = _keygen_full(name, xi)
    s1_hat = [_ntt(x) for x in sk["s1"]]
    s2_hat = [_ntt(x) for x in sk["s2"]]
    t0_hat = [_ntt(x) for x in sk["t0"]]
    mu = _h(sk["tr"] + m_prime, 64)
    rho_pp = _h(sk["key"] + rnd + mu, 64)
    kappa = 0
    gamma1, gamma2, beta = p["gamma1"], p["gamma2"], p["beta"]
    while True:
        y = _expand_mask(rho_pp, kappa, p)
        kappa += p["l"]
        w = [_intt(x) for x in _mat_vec_ntt(sk["a_hat"], [_ntt(x) for x in y])]
        w1 = [[_high_bits(x, gamma2) for x in poly] for poly in w]
        c_tilde = _h(mu + _w1_encode(w1, gamma2), p["lam"] // 4)
        c_hat = _ntt(_sample_in_ball(c_tilde, p["tau"]))
        cs1 = [_intt(_pmul(c_hat, x)) for x in s1_hat]
        cs2 = [_intt(_pmul(c_hat, x)) for x in s2_hat]
        z = [_padd(a, b) for a, b in zip(y, cs1)]
        w_cs2 = [_psub(a, b) for a, b in zip(w, cs2)]
        r0 = [[_low_bits(x, gamma2) for x in poly] for poly in w_cs2]
        if _inf_norm(z) >= gamma1 - beta or max(abs(x) for poly in r0 for x in poly) >= gamma2 - beta:
            continue
        ct0 = [_intt(_pmul(c_hat, x)) for x in t0_hat]
        h = [
            [int(_high_bits((x + c) % Q, gamma2) != _high_bits(x, gamma2)) for x, c in zip(wp, cp)]
            for wp, cp in zip(w_cs2, ct0)
        ]
        if _inf_norm(ct0) >= gamma2 or sum(map(sum, h)) > p["omega"]:
            continue
        c = 1 + (gamma1 - 1).bit_length()
        z_enc = b"".join(_pack([(gamma1 - _mod_pm(x, Q)) for x in poly], c) for poly in z)
        return c_tilde + z_enc + _hint_bit_pack(h, p)


def verify_internal(name: str, pk: bytes, m_prime: bytes, sig: bytes) -> bool:
    """ML-DSA.Verify_internal (Algorithm 8)."""
    p = PARAMS[name]
    pk_len, sig_len = sizes(name)
    if len(pk) != pk_len or len(sig) != sig_len:
        return False
    rho, t1 = _pk_decode(pk, p)
    lam4 = p["lam"] // 4
    c = 1 + (p["gamma1"] - 1).bit_length()
    c_tilde = sig[:lam4]
    z = [_bit_unpack(sig[lam4 + i * 32 * c:lam4 + (i + 1) * 32 * c], p["gamma1"] - 1, p["gamma1"]) for i in range(p["l"])]
    h = _hint_bit_unpack(sig[lam4 + p["l"] * 32 * c:], p)
    if h is None:
        return False
    a_hat = _expand_a(rho, p)
    tr = _h(pk, 64)
    mu = _h(tr + m_prime, 64)
    c_hat = _ntt(_sample_in_ball(c_tilde, p["tau"]))
    az = _mat_vec_ntt(a_hat, [_ntt(x) for x in z])
    t1_hat = [_ntt([(x << D) % Q for x in poly]) for poly in t1]
    w_approx = [_intt(_psub(a, _pmul(c_hat, t))) for a, t in zip(az, t1_hat)]
    w1 = [[_use_hint(hh, x, p["gamma2"]) for hh, x in zip(hp, wp)] for hp, wp in zip(h, w_approx)]
    if _inf_norm(z) >= p["gamma1"] - p["beta"]:
        return False
    return _h(mu + _w1_encode(w1, p["gamma2"]), lam4) == c_tilde


def _external(ctx: bytes, message: bytes) -> bytes:
    if len(ctx) > 255:
        raise ValueError("an ML-DSA context is at most 255 bytes")
    return bytes([0, len(ctx)]) + ctx + message


def sign(name: str, xi: bytes, message: bytes, ctx: bytes, rnd: bytes) -> bytes:
    """ML-DSA.Sign (Algorithm 2) with the 32 hedging bytes given."""
    return sign_internal(name, xi, _external(ctx, message), rnd)


def verify(name: str, pk: bytes, message: bytes, sig: bytes, ctx: bytes) -> bool:
    """ML-DSA.Verify (Algorithm 3)."""
    if len(ctx) > 255:
        return False
    return verify_internal(name, pk, _external(ctx, message), sig)
