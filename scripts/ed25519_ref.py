"""Standard-library Ed25519 (RFC 8032 section 5.1), used to check the signed
vectors independently of every Warren implementation and of the library the
generators sign with. It follows the reference code of RFC 8032 section 6 and
checks itself against the RFC's TEST 1 on import. Nothing here is constant
time: it is a reference for test vectors, never a production implementation.
"""

import hashlib

_P = 2**255 - 19
_Q = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def _add(a, b):
    x1, y1, z1, t1 = a
    x2, y2, z2, t2 = b
    aa = (y1 - x1) * (y2 - x2) % _P
    bb = (y1 + x1) * (y2 + x2) % _P
    cc = 2 * t1 * t2 * _D % _P
    dd = 2 * z1 * z2 % _P
    e, f, g, h = bb - aa, dd - cc, dd + cc, bb + aa
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _mul(s: int, point):
    acc = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            acc = _add(acc, point)
        point = _add(point, point)
        s >>= 1
    return acc


def _equal(a, b) -> bool:
    x1, y1, z1, _ = a
    x2, y2, z2, _ = b
    return (x1 * z2 - x2 * z1) % _P == 0 and (y1 * z2 - y2 * z1) % _P == 0


def _recover_x(y: int, sign: int):
    if y >= _P:
        return None
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P)
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


_G_Y = 4 * pow(5, _P - 2, _P) % _P
_G_X = _recover_x(_G_Y, 0)
_G = (_G_X, _G_Y, 1, _G_X * _G_Y % _P)


def _compress(point) -> bytes:
    x, y, z, _ = point
    zinv = pow(z, _P - 2, _P)
    x, y = x * zinv % _P, y * zinv % _P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _decompress(data: bytes):
    if len(data) != 32:
        return None
    y = int.from_bytes(data, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % _P)


def _expand(seed: bytes):
    if len(seed) != 32:
        raise ValueError("an Ed25519 seed is 32 bytes")
    h = _sha512(seed)
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def public_key(seed: bytes) -> bytes:
    a, _ = _expand(seed)
    return _compress(_mul(a, _G))


def sign(seed: bytes, message: bytes) -> bytes:
    a, prefix = _expand(seed)
    pk = _compress(_mul(a, _G))
    r = int.from_bytes(_sha512(prefix + message), "little") % _Q
    rs = _compress(_mul(r, _G))
    h = int.from_bytes(_sha512(rs + pk + message), "little") % _Q
    s = (r + h * a) % _Q
    return rs + int.to_bytes(s, 32, "little")


def verify(public: bytes, message: bytes, signature: bytes) -> bool:
    if len(public) != 32 or len(signature) != 64:
        return False
    a = _decompress(public)
    if a is None:
        return False
    r = _decompress(signature[:32])
    if r is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _Q:
        return False
    h = int.from_bytes(_sha512(signature[:32] + public + message), "little") % _Q
    return _equal(_mul(s, _G), _add(r, _mul(h, a)))


def _self_test() -> None:
    # RFC 8032 section 7.1, TEST 1 (empty message).
    seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    pk = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    sig = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    if public_key(seed) != pk or sign(seed, b"") != sig or not verify(pk, b"", sig):
        raise AssertionError("ed25519_ref does not reproduce RFC 8032 TEST 1")
    if verify(pk, b"\x00", sig):
        raise AssertionError("ed25519_ref accepts a signature over another message")


_self_test()


_IDENTITY = (0, 1, 1, 0)


def _small_order(point) -> bool:
    return _equal(_mul(8, point), _IDENTITY)


def verify_strict(public: bytes, message: bytes, signature: bytes) -> bool:
    """The strict rule of the Ed25519 half of a composite: canonical `s`; `A`
    and `R` decode and encode back to the same bytes; neither is a
    small-order point; and the cofactored equation [8][s]B = [8]R + [8][k]A
    of RFC 8032 section 5.1.7."""
    if len(public) != 32 or len(signature) != 64:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _Q:
        return False
    a = _decompress(public)
    r = _decompress(signature[:32])
    if a is None or r is None or _compress(a) != public or _compress(r) != signature[:32]:
        return False
    if _small_order(a) or _small_order(r):
        return False
    k = int.from_bytes(_sha512(signature[:32] + public + message), "little") % _Q
    return _equal(_mul(8, _mul(s, _G)), _mul(8, _add(r, _mul(k, a))))


def verify_legacy(public: bytes, message: bytes, signature: bytes) -> bool:
    """The legacy rule of Warren's frozen formats, `verify_strict` of
    ed25519-dalek 2.2: canonical `s`, small-order `A` and `R` refused, and the
    cofactorless equation R = [s]B - [k]A compared on the encoding of R."""
    if len(public) != 32 or len(signature) != 64:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _Q:
        return False
    a = _decompress(public)
    r = _decompress(signature[:32])
    if a is None or r is None or _small_order(a) or _small_order(r):
        return False
    k = int.from_bytes(_sha512(signature[:32] + public + message), "little") % _Q
    x, y, z, t = _mul(k, a)
    return _compress(_add(_mul(s, _G), (_P - x, y, z, _P - t))) == signature[:32]
