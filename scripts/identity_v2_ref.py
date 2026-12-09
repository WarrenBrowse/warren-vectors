"""Standard-library reference of the key sets and authentication /v2 of
warren-contract (`account_keys`, `auth_v2`, the /v2 device revocation): the
two SS58 address forms, the key-set address, registration (generation 1 of a
key holder), succession of an account, the account move of decision D17, the
login message and its verification, the session key and request tag, and
the /v2 device revocation. gen_identity_v2.py writes the vector files from
it and validate_vectors.py recomputes every verdict with it, independently
of every Warren implementation.

Everything signed rests on sigsuite_ref: the statement and signed forms of a
succession, the signature set and its evaluation under a policy row.
"""

import hashlib
import hmac

import sigsuite_ref as ref

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
LEGACY_PREFIX = 13295
KEYSET_PREFIX = 16369
KEYSET_ID_DOMAIN = b"warren/account-id/v2"
MOVE_DOMAIN = b"warren/account-move/v1"
LOGIN_DOMAIN = "warren/auth/login/v2"
REQUEST_DOMAIN = "warren/auth/request/v2"
SESSION_KEY_DOMAIN = b"warren/auth-session/v2"
REVOCATION_V2_DOMAIN = b"warren/device-revocation/v2"
NO_DEVICE = "-"
MAX_LOGIN_FIELD_LEN = 128

# kind: (login suite, succession row policy, succession suites, needs an account anchor)
HOLDERS = {
    "account": (2, 3, [2, 5], True),
    "node": (2, 2, [2], False),
    "admin": (3, 2, [3], False),
}


def login_row(kind: str) -> dict:
    suite = HOLDERS[kind][0]
    return dict(policy=2, accepted=[suite], retired=[])


def succession_row(kind: str) -> dict:
    _, policy, suites, _ = HOLDERS[kind]
    return dict(policy=policy, accepted=list(suites), retired=[])


LEGACY_ROW = dict(policy=1, accepted=[1], retired=[])

# ------------------------------------------------------------------ SS58


def _ss58_prefix(ident: int) -> bytes:
    first = ((ident & 0b1111_1100) >> 2) | 0b0100_0000
    second = (ident >> 8) | ((ident & 0b11) << 6)
    return bytes([first, second])


def _b58(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    return "1" * (len(data) - len(data.lstrip(b"\0"))) + out


def _unb58(text: str) -> bytes:
    n = 0
    for c in text:
        n = n * 58 + B58.index(c)
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return b"\0" * (len(text) - len(text.lstrip("1"))) + body


def ss58_encode(prefix: int, payload: bytes) -> str:
    pb = _ss58_prefix(prefix)
    checksum = hashlib.blake2b(b"SS58PRE" + pb + payload, digest_size=64).digest()[:2]
    return _b58(pb + payload + checksum)


def ss58_decode(text: str):
    """(form, 32-byte id) with form 'legacy' or 'keyset', or ValueError."""
    if len(text) > 64:
        raise ValueError("too long")
    data = _unb58(text)
    if len(data) != 36:
        raise ValueError("bad length")
    for form, prefix in (("legacy", LEGACY_PREFIX), ("keyset", KEYSET_PREFIX)):
        pb = _ss58_prefix(prefix)
        if data[:2] == pb:
            payload = data[2:34]
            if hashlib.blake2b(b"SS58PRE" + pb + payload, digest_size=64).digest()[:2] != data[34:]:
                raise ValueError("bad checksum")
            return form, payload
    raise ValueError("wrong network")


def address_text(form: str, account_id: bytes) -> str:
    return ss58_encode(LEGACY_PREFIX if form == "legacy" else KEYSET_PREFIX, account_id)


# ------------------------------------------------------------------ key sets


def known(keys):
    """The keys of registered suites, as a decoder keeps them."""
    return [k for k in keys if k[0] in ref.ALGS]


def keyset_account_id(keys) -> bytes:
    """keys: [(alg, purpose id, pk)]."""
    body = ref.encode_statement(b"", 1, keys)
    return hashlib.sha256(KEYSET_ID_DOMAIN + body).digest()


def shape_ok(kind: str, keys) -> bool:
    """keys: [(alg, purpose text, pk)] of registered suites."""
    suite, _, _, needs_anchor = HOLDERS[kind]
    objects = [k for k in keys if k[1] == "objects"]
    anchors = [k for k in keys if k[1] == "succession_only"]
    one_login = len(objects) == 1 and objects[0][0] == suite
    if needs_anchor:
        return one_login and len(anchors) == 1 and anchors[0][0] == 5
    return one_login and not anchors


def verify_registration(kind: str, form: str, account_id: bytes, signed: bytes):
    """(key set, None) or (None, refusal code)."""
    try:
        statement, entries = ref.decode_signed(signed)
        subject, generation, keys = ref.decode_statement(statement)
    except (ValueError, IndexError):
        return None, "malformed"
    keys = known(keys)
    if subject != account_id:
        return None, "wrong_subject"
    if generation != 1:
        return None, "wrong_generation"
    if not shape_ok(kind, keys):
        return None, "bad_key_set"
    if form == "legacy":
        if ref.evaluate_set([(1, "objects", account_id)], LEGACY_ROW, statement, entries,
                            purposes=("objects", "succession_only")) is not None:
            return None, "missing_address_signature"
    else:
        wire = [(a, 0 if p == "objects" else 1, pk) for a, p, pk in keys]
        if keyset_account_id(wire) != account_id:
            return None, "wrong_subject"
    if ref.evaluate_set(keys, login_row(kind), statement, entries) is not None:
        return None, "missing_proof_of_possession"
    return dict(kind=kind, form=form, id=account_id, generation=1, keys=keys), None


def apply_succession(keyset: dict, signed: bytes):
    """(new key set, None) or (None, refusal code)."""
    anchor = dict(subject=keyset["id"], generation=keyset["generation"], keys=keyset["keys"])
    reached, refusal = ref.replay(anchor, succession_row(keyset["kind"]), [signed])
    if refusal is not None:
        return None, refusal
    if not shape_ok(keyset["kind"], reached["keys"]):
        return None, "bad_key_set"
    return dict(keyset, generation=reached["generation"], keys=reached["keys"]), None


def verify_object(keyset: dict, body: bytes, entries):
    return ref.evaluate_set(keyset["keys"], login_row(keyset["kind"]), body, entries)


# ------------------------------------------------------------------ move (D17)


def encode_move(src: bytes, src_gen: int, dst: bytes, dst_gen: int) -> bytes:
    return (MOVE_DOMAIN + ref.varint(len(src)) + src + ref.varint(src_gen)
            + ref.varint(len(dst)) + dst + ref.varint(dst_gen))


def decode_move(body: bytes):
    if not body.startswith(MOVE_DOMAIN):
        raise ValueError("not a move")
    r = ref.Reader(body[len(MOVE_DOMAIN):])
    src = r.bytes_()
    src_gen = r.varint(64)
    dst = r.bytes_()
    dst_gen = r.varint(64)
    r.end()
    if len(src) != 32 or len(dst) != 32:
        raise ValueError("an account id is 32 bytes")
    return src, src_gen, dst, dst_gen


def verify_move(old: dict, new: dict, signed: bytes):
    """None when valid, else the refusal code."""
    try:
        body, entries = ref.decode_signed(signed)
        src, src_gen, dst, dst_gen = decode_move(body)
    except (ValueError, IndexError):
        return "malformed"
    if old["kind"] != "account" or new["kind"] != "account" or old["id"] == new["id"]:
        return "not_movable"
    if src != old["id"] or dst != new["id"]:
        return "wrong_subject"
    if src_gen != old["generation"] or dst_gen != new["generation"]:
        return "stale_generation"
    if ref.evaluate_set(old["keys"], succession_row("account"), body, entries,
                        purposes=("objects", "succession_only")) is not None:
        return "old_account_not_signed"
    if verify_object(new, body, entries) is not None:
        return "new_account_not_signed"
    return None


# ------------------------------------------------------------------ login


def _field_ok(field: str) -> bool:
    return 0 < len(field) <= MAX_LOGIN_FIELD_LEN and all(0x21 <= ord(c) <= 0x7E for c in field)


def _hex_ok(field: str, size: int) -> bool:
    return len(field) == 2 * size and all(c in "0123456789abcdef" for c in field)


def login_message(kind, subject, device, audience, timestamp, nonce_hex, client) -> str:
    """device: base64url text or None. ValueError for a malformed field."""
    if not (_field_ok(subject) and _field_ok(audience) and _field_ok(client)) or not _hex_ok(nonce_hex, 16):
        raise ValueError("malformed")
    return "\n".join([LOGIN_DOMAIN, kind, subject, device or NO_DEVICE, audience, str(timestamp), nonce_hex, client])


def json_entries(entries):
    return [{"alg": ref.ALGS[a][0], "key_id_hex": kid.hex(), "sig_hex": sig.hex()} for a, kid, sig in entries]


def entries_from_json(items):
    """ValueError for an entry the reader refuses; an unknown text id is kept
    out, as the reader ignores it."""
    out = []
    for item in items:
        alg = item.get("alg")
        if not isinstance(alg, str) or alg == "":
            raise ValueError("an entry with no suite")
        kid = bytes.fromhex(item["key_id_hex"])
        if len(kid) != 8:
            raise ValueError("a key id is 8 bytes")
        sig = bytes.fromhex(item["sig_hex"])
        if alg in ref.BY_TEXT:
            out.append((ref.BY_TEXT[alg], kid, sig))
    return out


def verify_login(request: dict, audience: str, keyset: dict):
    """None when valid, else the refusal code, in the contract's order."""
    kind = request.get("kind")
    if kind not in HOLDERS:
        return "unknown_kind"
    try:
        message = login_message(kind, request["subject"], request.get("device_id"), request["audience"],
                                request["timestamp"], request["nonce_hex"], request["client"])
    except ValueError:
        return "malformed"
    if request["audience"] != audience:
        return "wrong_audience"
    if kind != keyset["kind"] or request["subject"] != address_text(keyset["form"], keyset["id"]):
        return "wrong_subject"
    try:
        entries = entries_from_json(request["signatures"])
    except (ValueError, KeyError):
        return "malformed"
    if verify_object(keyset, message.encode(), entries) is not None:
        return "bad_signature"
    return None


# ------------------------------------------------------------------ session


def session_key(server_secret: bytes, audience: str, session_id: bytes) -> bytes:
    data = SESSION_KEY_DOMAIN + len(audience).to_bytes(8, "big") + audience.encode() + session_id
    return hmac.new(server_secret, data, hashlib.sha256).digest()


def request_message(audience, method, path, timestamp, nonce_hex, body: bytes) -> str:
    return "\n".join([REQUEST_DOMAIN, audience, method, path, str(timestamp), nonce_hex,
                      hashlib.sha256(body).hexdigest()])


def tag(key: bytes, message: str) -> bytes:
    return hmac.new(key, message.encode(), hashlib.sha256).digest()


def verify_tag(server_secret, audience, session_id, method, path, timestamp, nonce_hex, body, tag_hex):
    if not _hex_ok(nonce_hex, 16) or not _hex_ok(tag_hex, 32):
        return "malformed"
    want = tag(session_key(server_secret, audience, session_id),
               request_message(audience, method, path, timestamp, nonce_hex, body))
    return None if hmac.compare_digest(want, bytes.fromhex(tag_hex)) else "bad_tag"


# ------------------------------------------------------------------ device revocation /v2


def revocation_message_v2(account_id: bytes, device_id: bytes, revoked_at: int) -> bytes:
    return REVOCATION_V2_DOMAIN + account_id + device_id + revoked_at.to_bytes(8, "big")


def verify_revocation_v2(keyset: dict, device_id: bytes, statement):
    """None when valid, else malformed or bad_signature."""
    try:
        entries = entries_from_json(statement["signatures"])
    except (ValueError, KeyError, TypeError):
        return "malformed"
    message = revocation_message_v2(keyset["id"], device_id, statement["revoked_at_unix_secs"])
    return None if verify_object(keyset, message, entries) is None else "bad_signature"


def verify_revocation_v2_history(keyset: dict, device_id: bytes, statement):
    """verify_revocation_v2 against the key set that signed: the verifier's
    set walked through the statement's key_history (signed successions,
    hex, in order), skipping the generations it already holds. None when
    valid, malformed for an entry that does not decode, bad_signature for a
    chain the account did not sign or a statement its set does not cover."""
    current = keyset
    for text in statement.get("key_history", []):
        try:
            signed = bytes.fromhex(text)
            body, _ = ref.decode_signed(signed)
            _, generation, _ = ref.decode_statement(body)
        except (ValueError, IndexError):
            return "malformed"
        if generation <= current["generation"]:
            continue
        current, refusal = apply_succession(current, signed)
        if refusal is not None:
            return "bad_signature"
    return verify_revocation_v2(current, device_id, statement)
