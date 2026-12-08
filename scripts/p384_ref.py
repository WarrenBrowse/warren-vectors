"""Standard-library ECDSA over P-384 with SHA-384 (FIPS 186-5, SEC 1), used to
generate and check the signature vectors independently of every Warren
implementation. Signing takes its nonce from RFC 6979 section 3.2
(deterministic, HMAC-SHA-384), so a vector is reproducible. Signatures are the
DER Ecdsa-Sig-Value of RFC 3279 section 2.2.3 and public keys the uncompressed
SEC 1 point, as RFC 10073 section 4 requires of the ECDSA half of a composite.
The private scalar comes from FIPS 186-5 Appendix A.2.1 (key pair generation
using extra random bits): 56 bytes c, d = (c mod (n - 1)) + 1. Nothing here
is constant time: it is a reference for test vectors, never a production
implementation. It checks the curve constants against themselves on import.
"""

import hashlib
import hmac

P = 2**384 - 2**128 - 2**96 + 2**32 - 1
A = P - 3
B = 0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973
GX = 0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7
GY = 0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F
G = (GX, GY)
SCALAR_SEED_LEN = 56


def _add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    (x1, y1), (x2, y2) = p1, p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p1 == p2:
        lam = (3 * x1 * x1 + A) * pow(2 * y1, P - 2, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, P - 2, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return x3, (lam * (x1 - x3) - y1) % P


def _mul(k: int, point):
    acc = None
    while k > 0:
        if k & 1:
            acc = _add(acc, point)
        point = _add(point, point)
        k >>= 1
    return acc


def _on_curve(point) -> bool:
    x, y = point
    return (y * y - (x * x * x + A * x + B)) % P == 0


def scalar_from_seed(c: bytes) -> int:
    """FIPS 186-5 A.2.1: d = (c mod (n - 1)) + 1 over N + 64 bits."""
    if len(c) != SCALAR_SEED_LEN:
        raise ValueError("the P-384 scalar derivation takes 56 bytes")
    return int.from_bytes(c, "big") % (N - 1) + 1


def public_key(d: int) -> bytes:
    x, y = _mul(d, G)
    return b"\x04" + x.to_bytes(48, "big") + y.to_bytes(48, "big")


def _der_int(v: int) -> bytes:
    raw = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return b"\x02" + bytes([len(raw)]) + raw


def der_signature(r: int, s: int) -> bytes:
    body = _der_int(r) + _der_int(s)
    return b"\x30" + bytes([len(body)]) + body


def parse_der_signature(sig: bytes):
    """(r, s) of a strict DER Ecdsa-Sig-Value, or None."""
    def read_int(buf, i):
        if i + 2 > len(buf) or buf[i] != 0x02:
            return None
        length = buf[i + 1]
        if length == 0 or i + 2 + length > len(buf):
            return None
        raw = buf[i + 2:i + 2 + length]
        if raw[0] & 0x80 or (length > 1 and raw[0] == 0 and not raw[1] & 0x80):
            return None
        return int.from_bytes(raw, "big"), i + 2 + length

    if len(sig) < 2 or sig[0] != 0x30 or sig[1] != len(sig) - 2 or sig[1] >= 0x80:
        return None
    first = read_int(sig, 2)
    if first is None:
        return None
    second = read_int(sig, first[1])
    if second is None or second[1] != len(sig):
        return None
    return first[0], second[0]


def _rfc6979_k(d: int, h1: bytes):
    x = d.to_bytes(48, "big")
    h = (int.from_bytes(h1, "big") % N).to_bytes(48, "big")
    v, k = b"\x01" * 48, b"\x00" * 48
    k = hmac.new(k, v + b"\x00" + x + h, hashlib.sha384).digest()
    v = hmac.new(k, v, hashlib.sha384).digest()
    k = hmac.new(k, v + b"\x01" + x + h, hashlib.sha384).digest()
    v = hmac.new(k, v, hashlib.sha384).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha384).digest()
        candidate = int.from_bytes(v, "big")
        if 1 <= candidate < N:
            yield candidate
        k = hmac.new(k, v + b"\x00", hashlib.sha384).digest()
        v = hmac.new(k, v, hashlib.sha384).digest()


def sign(d: int, message: bytes) -> bytes:
    """ECDSA-SHA384 with the RFC 6979 nonce, DER encoded."""
    h1 = hashlib.sha384(message).digest()
    e = int.from_bytes(h1, "big")
    for k in _rfc6979_k(d, h1):
        r = _mul(k, G)[0] % N
        if r == 0:
            continue
        s = pow(k, N - 2, N) * (e + r * d) % N
        if s != 0:
            return der_signature(r, s)


def verify(public: bytes, message: bytes, sig: bytes) -> bool:
    if len(public) != 97 or public[0] != 0x04:
        return False
    point = (int.from_bytes(public[1:49], "big"), int.from_bytes(public[49:], "big"))
    if point[0] >= P or point[1] >= P or not _on_curve(point):
        return False
    parsed = parse_der_signature(sig)
    if parsed is None:
        return False
    r, s = parsed
    if not (1 <= r < N and 1 <= s < N):
        return False
    e = int.from_bytes(hashlib.sha384(message).digest(), "big")
    w = pow(s, N - 2, N)
    rp = _add(_mul(e * w % N, G), _mul(r * w % N, point))
    return rp is not None and rp[0] % N == r


def _self_test() -> None:
    if not _on_curve(G) or _mul(N, G) is not None:
        raise AssertionError("p384_ref curve constants are inconsistent")
    # RFC 6979 A.2.6, P-384 with SHA-384, message "sample".
    d = 0x6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5
    sig = sign(d, b"sample")
    r, s = parse_der_signature(sig)
    if r != 0x94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46:
        raise AssertionError("p384_ref does not reproduce RFC 6979 A.2.6 r")
    if s != 0x99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8:
        raise AssertionError("p384_ref does not reproduce RFC 6979 A.2.6 s")
    if not verify(public_key(d), b"sample", sig) or verify(public_key(d), b"samplf", sig):
        raise AssertionError("p384_ref verify disagrees with its own signature")


_self_test()
