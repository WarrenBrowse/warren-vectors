"""Standard-library reference of the signature half of the suite registry
(warrenguard-suite): the SigAlg and SigPolicy registries, the RFC 10073
composites, the labelled seed derivation, key ids, the signature set and its
policy evaluation, and the succession statement and its chain replay. The
generator writes the vector files from it and validate_vectors.py recomputes
every verdict with it, independently of every Warren implementation.

Composite ML-DSA is RFC 10073 (November 2026), sections 2.2, 3.2, 3.3 and 4:
M' = Prefix || Label || len(ctx) || ctx || SHA-512(M); the ML-DSA half signs M'
with the label as its context, the traditional half signs M'; the signature is
the ML-DSA signature followed by the traditional one, the public key the same
order. Warren calls it with an empty ctx.
"""

import hashlib
import hmac

import ed25519_ref
import mldsa_ref
import p384_ref
import slhdsa_ref

FAMILY_CLASS = {
    "curve25519": "classical",
    "module_lattices": "post_quantum",
    "p384": "classical",
    "hash_functions": "post_quantum",
}

# id: (text id, families, public key length, maximum signature length,
#      derived key material length, kind)
ALGS = {
    1: ("ed25519_legacy", ["curve25519"], 32, 64, 32, "ed25519_legacy"),
    2: ("mldsa65_ed25519_sha512", ["module_lattices", "curve25519"], 1984, 3373, 64, "composite"),
    3: ("mldsa87_ecdsa_p384_sha512", ["module_lattices", "p384"], 2689, 4731, 88, "composite"),
    4: ("slh_dsa_sha2_256s", ["hash_functions"], 64, 29792, 96, "slh"),
    5: ("slh_dsa_sha2_192s", ["hash_functions"], 48, 16224, 72, "slh"),
}
BY_TEXT = {v[0]: k for k, v in ALGS.items()}

COMPOSITE = {
    2: dict(label=b"COMPSIG-MLDSA65-Ed25519-SHA512", mldsa="ML-DSA-65", trad="ed25519"),
    3: dict(label=b"COMPSIG-MLDSA87-ECDSA-P384-SHA512", mldsa="ML-DSA-87", trad="p384"),
}
SLH = {4: "SLH-DSA-SHA2-256s", 5: "SLH-DSA-SHA2-192s"}
COMPOSITE_PREFIX = b"CompositeAlgorithmSignatures2025"

# id: (text id, clauses). A clause is met by one valid signature whose suite,
# counted only for its families still in service, satisfies every
# requirement of the clause.
POLICIES = {
    1: ("curve25519_legacy", [["family:curve25519"]]),
    2: ("hybrid", [["class:post_quantum", "class:classical"]]),
    3: ("hybrid_with_hash_anchor", [["class:post_quantum", "class:classical"], ["family:hash_functions"]]),
}

KEY_ID_DOMAIN = b"warren/key-id/v1"
SIGSET_DOMAIN = b"warren/sigset/v1"
SUCCESSION_DOMAIN = b"warren/succession/v1"
PURPOSES = {0: "objects", 1: "succession_only"}


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm, block, counter = b"", b"", 1
    while len(okm) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        okm += block
        counter += 1
    return okm[:length]


def derivation_labels(key_class: str, alg: int, purpose: str):
    """(salt, info) of the seed derivation of plan rule R7: the salt names the
    key holder's class, the info its class, purpose and suite."""
    text = ALGS[alg][0]
    salt = f"warren/{key_class}/v1".encode()
    if purpose == "succession_only":
        info = f"warren/{key_class}/anchor/{text}/v1".encode()
    else:
        info = f"warren/{key_class}/{text}/v1".encode()
    return salt, info


def derive(seed: bytes, key_class: str, alg: int, purpose: str) -> bytes:
    if alg == 1:
        raise ValueError("the legacy Ed25519 key is not derived by this rule")
    salt, info = derivation_labels(key_class, alg, purpose)
    return hkdf_sha256(seed, salt, info, ALGS[alg][4])


def _trad_public(alg: int, material: bytes) -> bytes:
    if alg == 2:
        return ed25519_ref.public_key(material[32:64])
    return p384_ref.public_key(p384_ref.scalar_from_seed(material[32:88]))


def public_key(alg: int, material: bytes) -> bytes:
    if len(material) != ALGS[alg][4]:
        raise ValueError("wrong key material length")
    if alg == 1:
        return ed25519_ref.public_key(material)
    if alg in COMPOSITE:
        return mldsa_ref.public_key(COMPOSITE[alg]["mldsa"], material[:32]) + _trad_public(alg, material)
    return slhdsa_ref.public_key(SLH[alg], material)


def composite_message(alg: int, message: bytes, ctx: bytes = b"") -> bytes:
    """RFC 10073 section 3.2 step 2, PH = SHA-512 for both combinations."""
    label = COMPOSITE[alg]["label"]
    return COMPOSITE_PREFIX + label + bytes([len(ctx)]) + ctx + hashlib.sha512(message).digest()


def composite_split(alg: int, sig: bytes):
    mlen = mldsa_ref.sizes(COMPOSITE[alg]["mldsa"])[1]
    return sig[:mlen], sig[mlen:]


def sign(alg: int, material: bytes, message: bytes, rnd: bytes, ctx: bytes = b"") -> bytes:
    """Sign with the 32 hedging bytes `rnd` (ML-DSA takes them whole, SLH-DSA
    its first n bytes; Ed25519 and RFC 6979 ECDSA are deterministic)."""
    if alg == 1:
        return ed25519_ref.sign(material, message)
    if alg in COMPOSITE:
        c = COMPOSITE[alg]
        mp = composite_message(alg, message, ctx)
        ml = mldsa_ref.sign(c["mldsa"], material[:32], mp, c["label"], rnd)
        if alg == 2:
            trad = ed25519_ref.sign(material[32:64], mp)
        else:
            trad = p384_ref.sign(p384_ref.scalar_from_seed(material[32:88]), mp)
        return ml + trad
    n = slhdsa_ref.PARAMS[SLH[alg]]["n"]
    return slhdsa_ref.sign(SLH[alg], material, message, ctx, rnd[:n])


def verify(alg: int, pk: bytes, message: bytes, sig: bytes, ctx: bytes = b"") -> bool:
    if alg not in ALGS or len(pk) != ALGS[alg][2] or len(sig) > ALGS[alg][3]:
        return False
    if alg == 1:
        return ed25519_ref.verify_legacy(pk, message, sig)
    if alg in COMPOSITE:
        c = COMPOSITE[alg]
        mpk = mldsa_ref.sizes(c["mldsa"])[0]
        ml_sig, trad_sig = composite_split(alg, sig)
        mp = composite_message(alg, message, ctx)
        if not mldsa_ref.verify(c["mldsa"], pk[:mpk], mp, ml_sig, c["label"]):
            return False
        if alg == 2:
            return ed25519_ref.verify_strict(pk[mpk:], mp, trad_sig)
        return p384_ref.verify(pk[mpk:], mp, trad_sig)
    return slhdsa_ref.verify(SLH[alg], pk, message, sig, ctx)


def public_key_is_valid(alg: int, pk: bytes) -> bool:
    """The decoder of a public key of a registered suite: the registry length,
    and for a composite a traditional half its own rule accepts (an Ed25519
    point that re-encodes to its bytes and is not of small order; an
    uncompressed P-384 point on the curve). Any bytes of the right length are
    an ML-DSA, SLH-DSA or legacy Ed25519 key here; the legacy rule refuses an
    undecodable one when it verifies."""
    if alg not in ALGS or len(pk) != ALGS[alg][2]:
        return False
    if alg == 2:
        trad = pk[1952:]
        point = ed25519_ref._decompress(trad)
        return point is not None and ed25519_ref._compress(point) == trad and not ed25519_ref._small_order(point)
    if alg == 3:
        trad = pk[2592:]
        if trad[0] != 0x04:
            return False
        x, y = int.from_bytes(trad[1:49], "big"), int.from_bytes(trad[49:], "big")
        return x < p384_ref.P and y < p384_ref.P and p384_ref._on_curve((x, y))
    return True


def key_id(alg: int, pk: bytes) -> bytes:
    return hashlib.sha256(KEY_ID_DOMAIN + alg.to_bytes(2, "big") + pk).digest()[:8]


def bound_message(body: bytes) -> bytes:
    return SIGSET_DOMAIN + body


# postcard: unsigned integers as LEB128 varints, u8 as one raw byte, a byte
# vector as its varint length then its bytes, a fixed array as its bytes.


def varint(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


class Reader:
    def __init__(self, data: bytes):
        self.data, self.pos = data, 0

    def varint(self, max_bits: int) -> int:
        """postcard's rule: at most ceil(max_bits / 7) bytes, the value within
        max_bits; a non-minimal encoding (a trailing 0x80 0x00) is accepted."""
        value = 0
        for index in range((max_bits + 6) // 7):
            if self.pos >= len(self.data):
                raise ValueError("truncated varint")
            byte = self.data[self.pos]
            self.pos += 1
            value |= (byte & 0x7F) << (7 * index)
            if value >> max_bits:
                raise ValueError("varint overflow")
            if not byte & 0x80:
                return value
        raise ValueError("varint too long")

    def take(self, count: int) -> bytes:
        if self.pos + count > len(self.data):
            raise ValueError("truncated")
        out = self.data[self.pos:self.pos + count]
        self.pos += count
        return out

    def bytes_(self) -> bytes:
        return self.take(self.varint(64))

    def end(self):
        if self.pos != len(self.data):
            raise ValueError("trailing bytes")


def encode_set(entries) -> bytes:
    """entries: [(alg id, key_id, sig)]"""
    out = varint(len(entries))
    for alg, kid, sig in entries:
        out += varint(alg) + kid + varint(len(sig)) + sig
    return out


def _read_set(r: Reader):
    entries = []
    for _ in range(r.varint(64)):
        alg = r.varint(16)
        kid = r.take(8)
        entries.append((alg, kid, r.bytes_()))
    return entries


def decode_set(data: bytes):
    r = Reader(data)
    entries = _read_set(r)
    r.end()
    return entries


def _satisfies(requirement: str, families) -> bool:
    kind, value = requirement.split(":", 1)
    if kind == "family":
        return value in families
    return any(FAMILY_CLASS[f] == value for f in families)


def evaluate_set(anchor_keys, row, body: bytes, entries, purposes=("objects",)):
    """The verdict of plan rule R3 and R14: None when valid, else
    (requirement, reason) of the first clause left uncovered.

    anchor_keys: [(alg, purpose, pk)]; row: dict(policy, accepted, retired)."""
    message = bound_message(body)
    valid, notes = [], []
    for alg, kid, sig in entries:
        if alg not in ALGS:
            continue
        key = next((k for k in anchor_keys if k[0] == alg and k[1] in purposes and key_id(alg, k[2]) == kid), None)
        if key is None:
            continue
        if alg not in row["accepted"]:
            notes.append(("suite_not_accepted", alg))
            continue
        if not verify(alg, key[2], message, sig):
            notes.append(("bad_signature", alg))
            continue
        valid.append([f for f in ALGS[alg][1] if f not in row["retired"]])
        for f in ALGS[alg][1]:
            if f in row["retired"]:
                notes.append(("family_retired", f))
    for clause in POLICIES[row["policy"]][1]:
        if any(all(_satisfies(req, fams) for req in clause) for fams in valid):
            continue
        best = max(valid, key=lambda fams: sum(_satisfies(req, fams) for req in clause), default=[])
        missing = next(req for req in clause if not _satisfies(req, best))
        for kind in ("family_retired", "suite_not_accepted", "bad_signature"):
            for note_kind, what in notes:
                if note_kind != kind:
                    continue
                fams = [what] if kind == "family_retired" else [f for f in ALGS[what][1] if f not in row["retired"]]
                if _satisfies(missing, fams):
                    return missing, f"{kind}:{what if kind == 'family_retired' else ALGS[what][0]}"
        return missing, "no_signature"
    return None


def encode_statement(subject: bytes, generation: int, keys) -> bytes:
    """keys: [(alg id, purpose id, pk)]. The body a succession signature set
    covers: the domain, then the postcard statement."""
    out = varint(len(subject)) + subject + varint(generation) + varint(len(keys))
    for alg, purpose, pk in keys:
        out += varint(alg) + bytes([purpose]) + varint(len(pk)) + pk
    return SUCCESSION_DOMAIN + out


def decode_statement(body: bytes):
    if not body.startswith(SUCCESSION_DOMAIN):
        raise ValueError("not a succession statement")
    r = Reader(body[len(SUCCESSION_DOMAIN):])
    subject = r.bytes_()
    generation = r.varint(64)
    keys = []
    for _ in range(r.varint(64)):
        alg = r.varint(16)
        purpose = r.take(1)[0]
        if purpose not in PURPOSES:
            raise ValueError("unknown key purpose")
        pk = r.bytes_()
        if alg in ALGS and not public_key_is_valid(alg, pk):
            raise ValueError("a key its suite's decoder refuses")
        keys.append((alg, PURPOSES[purpose], pk))
    r.end()
    return subject, generation, keys


def encode_signed(statement: bytes, entries) -> bytes:
    return varint(len(statement)) + statement + encode_set(entries)


def decode_signed(data: bytes):
    r = Reader(data)
    statement = r.bytes_()
    entries = _read_set(r)
    r.end()
    return statement, entries


def replay(anchor, row, chain):
    """anchor: dict(subject, generation, keys=[(alg, purpose, pk)]). Returns
    (anchor after the chain, None) or (anchor reached, refusal code)."""
    if row["policy"] == 1:
        return anchor, "legacy_policy"
    for signed in chain:
        try:
            statement, entries = decode_signed(signed)
            subject, generation, keys = decode_statement(statement)
        except (ValueError, IndexError):
            return anchor, "malformed"
        if subject != anchor["subject"]:
            return anchor, "subject_mismatch"
        if generation <= anchor["generation"]:
            return anchor, "stale_generation"
        if generation != anchor["generation"] + 1:
            return anchor, "generation_gap"
        if not [k for k in keys if k[0] in ALGS]:
            return anchor, "empty_key_set"
        verdict = evaluate_set(anchor["keys"], row, statement, entries, purposes=("objects", "succession_only"))
        if verdict is not None:
            return anchor, f"uncovered:{verdict[0]}:{verdict[1]}"
        anchor = dict(subject=subject, generation=generation, keys=[k for k in keys if k[0] in ALGS])
    return anchor, None
