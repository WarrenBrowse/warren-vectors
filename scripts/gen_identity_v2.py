"""Generates the key-set and authentication /v2 vectors of warren-contract:

  account_keys_v1.json        the two address forms, registration of an
                              account, a node and an administrator
                              (generation 1), the succession of an account's
                              key set, and the account move of decision D17,
                              with every refusal
  auth_v2.json                the login message and its signature set, the
                              session grant, the request tag, the refusal
                              bodies and the client counter label
  device_revocation_v2.json   the device revocation signed by the account's
                              key set
  device_revocation_v2_history.json
                              the same revocation signed after a key
                              succession, with the key history a verifier
                              walks
  forum_login_v3.json         the forum login against warren-connect under
                              authentication /v2

Standard library only, on sigsuite_ref and identity_v2_ref. The account
keys come from the two public phrases of key_derivation_v1.json, derived as
that frozen file states; nodes, administrators, hedges, nonces and server
secrets are synthetic, drawn from SHA-256 of a label, so a rerun writes the
same bytes. Signing with the hash-based account anchor in pure Python takes
minutes.

Usage: python3 scripts/gen_identity_v2.py
"""

import hashlib
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import gen_bip39_wordlists_v1 as bip39  # noqa: E402
import identity_v2_ref as idv2  # noqa: E402
import sigsuite_ref as ref  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
PHRASE_A = ("legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful "
            "legal winner thank year wave sausage worth title")
PHRASE_B = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
NOW = 1_800_000_000


def synth(label: str, size: int = 32) -> bytes:
    out, counter = b"", 0
    while len(out) < size:
        out += hashlib.sha256(f"warren/identity_v2/{label}/{counter}".encode()).digest()
        counter += 1
    return out[:size]


def write(path: pathlib.Path, data) -> None:
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {path.name}")


def compact(obj) -> str:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False)


def b64url(data: bytes) -> str:
    import base64
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


# ------------------------------------------------------------------ holders


def key(alg: int, material: bytes, purpose: str = "objects"):
    return dict(alg=alg, material=material, pk=ref.public_key(alg, material), purpose=purpose)


def account(phrase: str, label: str):
    seed64 = bip39.seed(phrase)
    wallet = seed64[:32]
    address_seed = bip39.hkdf_sha256(wallet, b"warren/identity/v1", b"vpn-node-key", 32)
    return dict(
        label=label, kind="account", form="legacy", phrase=phrase, wallet=wallet,
        address_key=key(1, address_seed),
        login=key(2, ref.derive(wallet, "identity", 2, "objects")),
        anchor=key(5, ref.derive(wallet, "identity", 5, "succession_only"), "succession_only"),
    )


def node(label: str):
    seed = synth(f"node-seed-{label}")
    address_seed = bip39.hkdf_sha256(seed, b"warren/identity/v1", b"vpn-node-key", 32)
    return dict(label=label, kind="node", form="legacy", seed=seed, address_key=key(1, address_seed),
                login=key(2, ref.derive(seed, "node", 2, "objects")))


def admin(label: str):
    seed = synth(f"admin-seed-{label}")
    return dict(label=label, kind="admin", form="legacy", seed=seed, address_key=key(1, seed),
                login=key(3, ref.derive(seed, "admin", 3, "objects")))


def wire_keys(*keys):
    return [(k["alg"], 0 if k["purpose"] == "objects" else 1, k["pk"]) for k in keys]


def keys_json(keys):
    return [{"alg": ref.ALGS[a][0], "purpose": ref.PURPOSES[p] if isinstance(p, int) else p, "public_key_hex": pk.hex()}
            for a, p, pk in keys]


def holder_keys(h):
    return wire_keys(h["login"], h["anchor"]) if "anchor" in h else wire_keys(h["login"])


def entry(k, body: bytes, tag: str):
    return (k["alg"], ref.key_id(k["alg"], k["pk"]), ref.sign(k["alg"], k["material"], ref.bound_message(body), synth(tag)))


def signed_statement(statement: bytes, signers, tag: str):
    entries = [entry(k, statement, f"{tag}-{i}") for i, k in enumerate(signers)]
    return ref.encode_signed(statement, entries), entries


def keyset_out(ks):
    return {"kind": ks["kind"], "subject": idv2.address_text(ks["form"], ks["id"]), "generation": ks["generation"],
            "keys": keys_json(ks["keys"])}


# ------------------------------------------------------------------ account_keys_v1


def build_account_keys(a, b, n, adm):
    cases = []

    def reg_case(name, h, form, account_id, signed, expect):
        got, refusal = idv2.verify_registration(h["kind"], form, account_id, signed)
        assert refusal == expect, (name, refusal, expect)
        cases.append({
            "name": name, "kind": h["kind"], "subject": idv2.address_text(form, account_id),
            "signed_hex": signed.hex(), "verdict": "valid" if expect is None else "refused", "refusal": expect,
            "key_set": keyset_out(got) if got else None,
            "request_json": compact({"kind": h["kind"], "subject": idv2.address_text(form, account_id),
                                     "statement_hex": signed.hex()}),
        })
        return got

    a_id = a["address_key"]["pk"]
    st_a = ref.encode_statement(a_id, 1, holder_keys(a))
    reg_a, entries_a = signed_statement(st_a, [a["address_key"], a["login"]], "reg-a")
    ks_a = reg_case("an_account_registers_its_key_set_signed_by_the_address_key_and_the_new_key", a, "legacy", a_id, reg_a, None)
    reg_case("registering_a_pq_key_requires_a_signature_by_both_keys", a, "legacy", a_id,
             ref.encode_signed(st_a, [entries_a[0]]), "missing_proof_of_possession")
    reg_case("a_registration_without_the_address_key_is_refused", a, "legacy", a_id,
             ref.encode_signed(st_a, [entries_a[1]]), "missing_address_signature")
    other_addr = signed_statement(st_a, [b["address_key"], a["login"]], "reg-a-other")[0]
    reg_case("a_registration_signed_by_another_address_key_is_refused", a, "legacy", a_id, other_addr,
             "missing_address_signature")
    reg_case("a_registration_for_another_account_is_refused", b, "legacy", b["address_key"]["pk"], reg_a, "wrong_subject")
    st_gen2 = ref.encode_statement(a_id, 2, holder_keys(a))
    reg_case("a_registration_at_another_generation_is_refused", a, "legacy", a_id,
             signed_statement(st_gen2, [a["address_key"], a["login"]], "reg-gen2")[0], "wrong_generation")
    st_noanchor = ref.encode_statement(a_id, 1, wire_keys(a["login"]))
    reg_case("an_account_key_set_without_its_anchor_is_refused", a, "legacy", a_id,
             signed_statement(st_noanchor, [a["address_key"], a["login"]], "reg-noanchor")[0], "bad_key_set")
    st_legacy_login = ref.encode_statement(a_id, 1, wire_keys(a["address_key"], a["anchor"]))
    reg_case("the_address_key_cannot_register_itself_as_the_login_key", a, "legacy", a_id,
             signed_statement(st_legacy_login, [a["address_key"]], "reg-legacy")[0], "bad_key_set")
    tampered = ref.encode_statement(a_id, 1, wire_keys(b["login"], a["anchor"]))
    reg_case("a_registration_changed_after_signing_is_refused", a, "legacy", a_id,
             ref.encode_signed(tampered, entries_a), "missing_address_signature")
    reg_case("a_truncated_registration_is_refused", a, "legacy", a_id, reg_a[:-1], "malformed")

    b_id = b["address_key"]["pk"]
    st_b = ref.encode_statement(b_id, 1, holder_keys(b))
    reg_b, _ = signed_statement(st_b, [b["address_key"], b["login"]], "reg-b")
    ks_b = reg_case("a_twelve_word_account_registers_the_same_way", b, "legacy", b_id, reg_b, None)

    n_id = n["address_key"]["pk"]
    st_n = ref.encode_statement(n_id, 1, holder_keys(n))
    reg_n, _ = signed_statement(st_n, [n["address_key"], n["login"]], "reg-node")
    ks_n = reg_case("a_node_registers_its_identity_key", n, "legacy", n_id, reg_n, None)
    st_n_anchor = ref.encode_statement(n_id, 1, wire_keys(n["login"], a["anchor"]))
    reg_case("a_node_key_set_holding_an_account_anchor_is_refused", n, "legacy", n_id,
             signed_statement(st_n_anchor, [n["address_key"], n["login"]], "reg-node-anchor")[0], "bad_key_set")

    adm_id = adm["address_key"]["pk"]
    st_adm = ref.encode_statement(adm_id, 1, holder_keys(adm))
    reg_adm, _ = signed_statement(st_adm, [adm["address_key"], adm["login"]], "reg-admin")
    ks_adm = reg_case("an_administrator_registers_its_key_set", adm, "legacy", adm_id, reg_adm, None)
    st_adm_wallet = ref.encode_statement(adm_id, 1, wire_keys(n["login"]))
    reg_case("an_administrator_key_of_the_wallet_suite_is_refused", adm, "legacy", adm_id,
             signed_statement(st_adm_wallet, [adm["address_key"], n["login"]], "reg-admin-wallet")[0], "bad_key_set")

    # A key-set address: the hash of its first key set, self-certified.
    kset = holder_keys(b)
    q_id = idv2.keyset_account_id(kset)
    st_q = ref.encode_statement(q_id, 1, kset)
    reg_q, _ = signed_statement(st_q, [b["login"]], "reg-keyset")
    reg_case("a_keyset_address_registers_with_the_proof_of_possession_alone", b, "keyset", q_id, reg_q, None)
    q_other = idv2.keyset_account_id(holder_keys(a))
    st_q_other = ref.encode_statement(q_other, 1, kset)
    reg_case("a_keyset_address_that_is_not_the_hash_of_its_keys_is_refused", b, "keyset", q_other,
             signed_statement(st_q_other, [b["login"]], "reg-keyset-other")[0], "wrong_subject")
    reg_case("a_keyset_address_without_the_proof_of_possession_is_refused", b, "keyset", q_id,
             ref.encode_signed(st_q, []), "missing_proof_of_possession")

    # Succession: the composite replaced by one derived under a later label.
    successor = key(2, ref.hkdf_sha256(a["wallet"], b"warren/identity/v1", b"warren/identity/mldsa65_ed25519_sha512/v2", 64))
    st2 = ref.encode_statement(a_id, 2, wire_keys(successor, a["anchor"]))
    s2, e2 = signed_statement(st2, [a["login"], a["anchor"]], "succ-2")
    st3_gap = ref.encode_statement(a_id, 3, wire_keys(successor, a["anchor"]))
    s3_gap, _ = signed_statement(st3_gap, [a["login"], a["anchor"]], "succ-gap")
    st2_noanchor = ref.encode_statement(a_id, 2, wire_keys(successor))
    s2_noanchor, _ = signed_statement(st2_noanchor, [a["login"], a["anchor"]], "succ-noanchor")
    successions = []
    for name, signed, expect in [
        ("the_anchor_and_the_composite_replace_the_composite", s2, None),
        ("a_key_succession_without_the_anchor_signature_is_refused", ref.encode_signed(st2, [e2[0]]),
         "uncovered:family:hash_functions:no_signature"),
        ("the_anchor_alone_cannot_replace_the_composite", ref.encode_signed(st2, [e2[1]]),
         "uncovered:class:classical:no_signature"),
        ("a_succession_skipping_a_generation_is_refused", s3_gap, "generation_gap"),
        ("a_successor_set_without_the_anchor_is_refused", s2_noanchor, "bad_key_set"),
        ("a_succession_signed_by_the_address_key_is_refused",
         signed_statement(st2, [a["address_key"], a["anchor"]], "succ-legacy")[0],
         "uncovered:class:classical:no_signature"),
    ]:
        got, refusal = idv2.apply_succession(ks_a, signed)
        assert refusal == expect, (name, refusal, expect)
        successions.append({"name": name, "from": keyset_out(ks_a), "signed_hex": signed.hex(),
                            "verdict": "valid" if expect is None else "refused", "refusal": expect,
                            "reached": keyset_out(got) if got else None})

    # Move (D17): account A moves to account B.
    move = idv2.encode_move(a_id, 1, b_id, 1)
    m_signed, m_entries = signed_statement(move, [a["login"], a["anchor"], b["login"]], "move")
    old_only = ref.encode_signed(move, m_entries[:2])
    new_only = ref.encode_signed(move, [m_entries[2]])
    no_anchor = ref.encode_signed(move, [m_entries[0], m_entries[2]])
    stale = idv2.encode_move(a_id, 2, b_id, 1)
    stale_signed, _ = signed_statement(stale, [a["login"], a["anchor"], b["login"]], "move-stale")
    to_self = idv2.encode_move(a_id, 1, a_id, 1)
    self_signed, _ = signed_statement(to_self, [a["login"], a["anchor"]], "move-self")
    moves = []
    for name, old, new, signed, expect in [
        ("a_move_signed_by_both_key_sets_is_applied", ks_a, ks_b, m_signed, None),
        ("a_move_without_the_new_account_signature_is_refused", ks_a, ks_b, old_only, "new_account_not_signed"),
        ("a_move_without_the_old_account_signature_is_refused", ks_a, ks_b, new_only, "old_account_not_signed"),
        ("a_move_without_the_old_account_anchor_is_refused", ks_a, ks_b, no_anchor, "old_account_not_signed"),
        ("a_move_naming_a_replaced_generation_is_refused", ks_a, ks_b, stale_signed, "stale_generation"),
        ("a_move_presented_for_other_accounts_is_refused", ks_b, ks_a, m_signed, "wrong_subject"),
        ("a_move_to_the_same_account_is_refused", ks_a, ks_a, self_signed, "not_movable"),
        ("a_move_of_a_node_is_refused", ks_n, ks_b, m_signed, "not_movable"),
        ("a_truncated_move_is_refused", ks_a, ks_b, m_signed[:-1], "malformed"),
    ]:
        refusal = idv2.verify_move(old, new, signed)
        assert refusal == expect, (name, refusal, expect)
        moves.append({"name": name, "old": keyset_out(old), "new": keyset_out(new), "signed_hex": signed.hex(),
                      "verdict": "valid" if expect is None else "refused", "refusal": expect,
                      "request_json": compact({"from": idv2.address_text("legacy", old["id"]),
                                               "to": idv2.address_text("legacy", new["id"]),
                                               "statement_hex": signed.hex()})})

    addresses = [
        {"name": "a_legacy_address_is_the_address_key", "form": "legacy", "id_hex": a_id.hex(),
         "address": idv2.address_text("legacy", a_id)},
        {"name": "a_v2_address_is_32_bytes_and_round_trips_ss58", "form": "keyset", "id_hex": q_id.hex(),
         "address": idv2.address_text("keyset", q_id), "key_set": keys_json(kset)},
        {"name": "the_same_bytes_under_the_other_prefix_name_another_account", "form": "keyset", "id_hex": a_id.hex(),
         "address": idv2.address_text("keyset", a_id)},
    ]
    for addr in addresses:
        form, payload = idv2.ss58_decode(addr["address"])
        assert form == addr["form"] and payload.hex() == addr["id_hex"]
    assert addresses[0]["address"].startswith("wb") and addresses[1]["address"].startswith("wq")

    return {
        "_comment": (
            "Key sets of the key holders that authenticate to Warren services (warren-contract account_keys). "
            "Addresses: a wb address (SS58 prefix 13295) is the account's Ed25519 address key; a wq address "
            "(SS58 prefix 16369) is SHA-256(\"warren/account-id/v2\" || the succession statement encoding of the "
            "first key set with an empty subject at generation 1); both carry 32 bytes and decode by their "
            "prefix. Holders and their key sets: account, one mldsa65_ed25519_sha512 key that signs objects "
            "(derived from the wallet seed as key_derivation_v1.json states) and one slh_dsa_sha2_192s key that "
            "signs successions only (the account anchor); node, one mldsa65_ed25519_sha512 key (class node); "
            "admin, one mldsa87_ecdsa_p384_sha512 key (class admin). Registration is the succession statement "
            "of succession_v1.json at generation 1 whose subject is the address's 32 bytes, checked in this "
            "order: it decodes (malformed), names the address (wrong_subject) at generation 1 "
            "(wrong_generation), holds a key set of the holder's shape (bad_key_set); for a wb address the "
            "address key signs it as ed25519_legacy under the frozen legacy row "
            "(missing_address_signature), for a wq address the address is the hash of the key set "
            "(wrong_subject); the new login key signs it under the hybrid row of the holder's login suite "
            "(missing_proof_of_possession). Succession of an account: the chain replay of succession_v1.json "
            "under policy hybrid_with_hash_anchor accepting mldsa65_ed25519_sha512 and slh_dsa_sha2_192s, then "
            "the shape (bad_key_set). Move (decision D17): the body \"warren/account-move/v1\" || postcard "
            "{from: bytes, from_generation: u64, to: bytes, to_generation: u64}, signed form as a succession; "
            "checked in this order: decodes (malformed), both holders are accounts and differ (not_movable), "
            "names the two accounts (wrong_subject) at the generations held (stale_generation), the old key set "
            "covers it under its succession row, anchor included (old_account_not_signed), the new login key "
            "under its login row (new_account_not_signed). request_json is the POST /v2/keys/register or "
            "POST /v2/account/move body. Hedges are synthetic; generated by scripts/gen_identity_v2.py."
        ),
        "schema": "account_keys/v1",
        "ss58_prefixes": {"legacy": idv2.LEGACY_PREFIX, "keyset": idv2.KEYSET_PREFIX},
        "phrases": {a["label"]: a["phrase"], b["label"]: b["phrase"]},
        "addresses": addresses,
        "registrations": cases,
        "successions": successions,
        "moves": moves,
    }, ks_a, ks_b, ks_n, ks_adm


# ------------------------------------------------------------------ auth_v2


def login_request(h, ks, *, device, audience, timestamp, nonce, client, tag, kind=None, signer=None, message=None):
    kind = kind or ks["kind"]
    subject = idv2.address_text(ks["form"], ks["id"])
    nonce_hex = nonce.hex()
    msg = message if message is not None else idv2.login_message(kind, subject, device, audience, timestamp, nonce_hex, client)
    k = signer or h["login"]
    entries = [entry(k, msg.encode(), tag)]
    req = {"kind": kind, "subject": subject}
    if device is not None:
        req["device_id"] = device
    req.update({"audience": audience, "timestamp": timestamp, "nonce_hex": nonce_hex, "client": client,
                "signatures": idv2.json_entries(entries)})
    return req, msg


def build_auth_v2(a, n, adm, ks_a, ks_n, ks_adm):
    device = b64url(synth("device-a", 16))
    logins = []

    def case(name, req, ks, audience, expect, message=None):
        got = idv2.verify_login(req, audience, ks)
        assert got == expect, (name, got, expect)
        out = {"name": name, "verified_at": audience, "key_set": keyset_out(ks), "request_json": compact(req),
               "verdict": "valid" if expect is None else "refused", "refusal": expect}
        if message is not None:
            out["message_utf8"] = message
        logins.append(out)

    base = dict(device=device, audience="warren-api", timestamp=NOW, nonce=synth("login-nonce", 16),
                client="warren-app/1.2.0")
    req, msg = login_request(a, ks_a, tag="login-a", **base)
    case("an_account_logs_in_with_its_composite_key", req, ks_a, "warren-api", None, msg)
    req_n, msg_n = login_request(n, ks_n, tag="login-n", **dict(base, device=None, client="warren-exit/0.9.0"))
    case("a_node_logs_in_without_a_device", req_n, ks_n, "warren-api", None, msg_n)
    req_adm, msg_adm = login_request(adm, ks_adm, tag="login-adm", **dict(base, device=None, client="warren-admin/0.1.0"))
    case("an_administrator_logs_in_with_its_anchor_suite_key", req_adm, ks_adm, "warren-api", None, msg_adm)
    legacy, _ = login_request(a, ks_a, tag="login-legacy", signer=a["address_key"], **base)
    case("a_hybrid_only_account_refuses_a_login_signed_by_the_legacy_key_alone", legacy, ks_a, "warren-api", "bad_signature")
    case("a_login_for_another_audience_is_refused", req, ks_a, "warren-connect", "wrong_audience")
    case("a_login_checked_against_another_holder_is_refused", req, ks_n, "warren-api", "wrong_subject")
    case("a_login_of_another_kind_is_refused", dict(req, kind="node"), ks_a, "warren-api", "wrong_subject")
    case("a_login_whose_timestamp_changed_after_signing_is_refused", dict(req, timestamp=NOW + 1), ks_a, "warren-api",
         "bad_signature")
    case("a_login_whose_device_changed_after_signing_is_refused",
         dict(req, device_id=b64url(synth("device-b", 16))), ks_a, "warren-api", "bad_signature")
    case("a_login_with_a_newline_in_a_field_is_malformed", dict(req, client="warren-app/1.2.0\nx"), ks_a, "warren-api",
         "malformed")
    case("a_login_with_a_short_nonce_is_malformed", dict(req, nonce_hex="00"), ks_a, "warren-api", "malformed")
    case("a_login_of_an_unknown_kind_is_refused", dict(req, kind="robot"), ks_a, "warren-api", "unknown_kind")
    case("a_login_whose_entry_names_no_suite_is_malformed",
         dict(req, signatures=[dict(req["signatures"][0], alg="")]), ks_a, "warren-api", "malformed")
    case("a_login_entry_of_an_unknown_suite_is_ignored",
         dict(req, signatures=[dict(req["signatures"][0], alg="falcon_1024")]), ks_a, "warren-api", "bad_signature")

    secret = synth("api-session-secret")
    session_id = synth("session-id", 16)
    expires = NOW + 3600
    skey = idv2.session_key(secret, "warren-api", session_id)
    grant = {"session_id_hex": session_id.hex(), "session_key_hex": skey.hex(), "audience": "warren-api",
             "expires_at_unix_secs": expires}
    requests = []
    for name, method, path, body, nonce in [
        ("an_empty_get", "GET", "/v1/subscription", b"", synth("req-1", 16)),
        ("a_post_with_a_body", "POST", "/v1/tokens/issue", b'{"epochs":[]}', synth("req-2", 16)),
        ("a_path_with_a_query", "GET", "/v1/devices?device_id=" + device, b"", synth("req-3", 16)),
    ]:
        message = idv2.request_message("warren-api", method, path, NOW + 10, nonce.hex(), body)
        t = idv2.tag(skey, message)
        assert idv2.verify_tag(secret, "warren-api", session_id, method, path, NOW + 10, nonce.hex(), body, t.hex()) is None
        requests.append({"name": name, "method": method, "path": path, "body_utf8": body.decode(), "timestamp": NOW + 10,
                         "nonce_hex": nonce.hex(), "message_utf8": message, "tag_hex": t.hex(),
                         "headers": {"X-Warren-Session": session_id.hex(), "X-Warren-Tag": t.hex(),
                                     "X-Warren-Timestamp": str(NOW + 10), "X-Warren-Nonce": nonce.hex()}})
    r0 = requests[0]
    tag_refusals = []
    for name, audience, path, tag_hex, expect in [
        ("a_session_credential_is_refused_on_another_audience", "warren-connect", r0["path"], r0["tag_hex"], "bad_tag"),
        ("a_tag_on_another_path_is_refused", "warren-api", "/v1/devices", r0["tag_hex"], "bad_tag"),
        ("a_tag_with_a_flipped_bit_is_refused", "warren-api", r0["path"],
         bytes([bytes.fromhex(r0["tag_hex"])[0] ^ 1]).hex() + r0["tag_hex"][2:], "bad_tag"),
        ("a_short_tag_is_malformed", "warren-api", r0["path"], r0["tag_hex"][:62], "malformed"),
    ]:
        got = idv2.verify_tag(secret, audience, session_id, r0["method"], path, r0["timestamp"], r0["nonce_hex"],
                              r0["body_utf8"].encode(), tag_hex)
        assert got == expect, (name, got)
        tag_refusals.append({"name": name, "verified_at": audience, "method": r0["method"], "path": path,
                             "timestamp": r0["timestamp"], "nonce_hex": r0["nonce_hex"], "body_utf8": r0["body_utf8"],
                             "tag_hex": tag_hex, "refusal": expect})

    refusals = {name: {"status": 401, "body_utf8": compact({"error": name})}
                for name in ["update_required", "session_expired", "not_registered", "account_closed", "clock_skew"]}
    labels = [("warren-app/1.2.0", "warren-app/1.2.0"), ("warren-app/1.2.0-beta.3", "warren-app/1.2.0"),
              ("wclaude/1.21.0+build.7", "wclaude/1.21.0"), ("warren-app", "other"), ("Warren-App/1.2.0", "other"),
              ("warren-app/1.2", "other"), ("warren-app/1.2.x", "other")]
    return {
        "_comment": (
            "Authentication /v2 (warren-contract auth_v2). Login: the holder's login key signs, as a signature "
            "set over the UTF-8 text (sigset_v1.json, bound message), \"warren/auth/login/v2\\n<kind>\\n<subject>"
            "\\n<device>\\n<audience>\\n<timestamp>\\n<nonce_hex>\\n<client>\" where device is the base64url device "
            "id or \"-\"; every field is 1 to 128 printable ASCII characters with no space, nonce_hex 32 lowercase "
            "hex. request_json is the exact POST /v2/auth/login body (keys in this order, device_id absent when "
            "none). A verifier checks, in order: the kind is known (unknown_kind), the fields (malformed), the "
            "audience is its own (wrong_audience), kind and subject are the key set's (wrong_subject), the "
            "entries decode (malformed: an entry with no suite), the set covers the hybrid row of the holder's "
            "login suite (bad_signature); an entry of an unknown suite is ignored. The clock window (60 s) and the "
            "single-use nonce are the server's. Session: the server derives the key HMAC-SHA256(secret, "
            "\"warren/auth-session/v2\" || len(audience) u64 BE || audience || session id) and grants it once "
            "(grant_json, the 200 body). Request: X-Warren-Session, X-Warren-Tag, X-Warren-Timestamp, "
            "X-Warren-Nonce; the tag is HMAC-SHA256(session key, \"warren/auth/request/v2\\n<audience>\\n<method>"
            "\\n<path with query>\\n<timestamp>\\n<nonce_hex>\\n<sha256(body) hex>\"). refusals: the 401 bodies a "
            "client acts on (update_required renders as Update required; session_expired logs in again; "
            "not_registered registers then logs in; account_closed after a move). client_labels: the counter "
            "label of a login's client field. Synthetic secret and hedges; generated by scripts/gen_identity_v2.py."
        ),
        "schema": "auth/v2",
        "headers": {"session": "X-Warren-Session", "tag": "X-Warren-Tag", "timestamp": "X-Warren-Timestamp",
                    "nonce": "X-Warren-Nonce"},
        "audiences": {"api": "warren-api", "forum": "warren-connect"},
        "session_ttl_secs": 3600,
        "signature_window_secs": 60,
        "logins": logins,
        "session": {"server_secret_hex": secret.hex(), "audience": "warren-api", "session_id_hex": session_id.hex(),
                    "session_key_hex": skey.hex(), "expires_at_unix_secs": expires, "grant_json": compact(grant),
                    "requests": requests, "refusals": tag_refusals},
        "refusals": refusals,
        "client_labels": [{"client": c, "label": lab} for c, lab in labels],
    }


# ------------------------------------------------------------------ device_revocation_v2


def build_device_revocation_v2(a, b, ks_a, ks_b):
    device = synth("device-a", 16)
    other_device = synth("device-b", 16)
    day = 1_794_960_000
    message = idv2.revocation_message_v2(ks_a["id"], device, day)
    entries = [entry(a["login"], message, "revoke-a")]
    statement = {"revoked_at_unix_secs": day, "signatures": idv2.json_entries(entries)}
    cases = []
    for name, ks, dev, st, expect in [
        ("the_holder_revocation_verifies_for_its_device", ks_a, device, statement, None),
        ("another_device_of_the_account_must_not_erase", ks_a, other_device, statement, "bad_signature"),
        ("another_account_must_not_erase", ks_b, device, statement, "bad_signature"),
        ("another_date_does_not_verify", ks_a, device, dict(statement, revoked_at_unix_secs=day + 86400), "bad_signature"),
        ("a_revocation_signed_by_the_address_key_alone_does_not_verify", ks_a, device,
         {"revoked_at_unix_secs": day, "signatures": idv2.json_entries([entry(a["address_key"], message, "revoke-legacy")])},
         "bad_signature"),
        ("a_flipped_signature_bit_does_not_verify", ks_a, device,
         dict(statement, signatures=[dict(statement["signatures"][0],
                                          sig_hex=bytes([entries[0][2][0] ^ 1]).hex() + entries[0][2][1:].hex())]),
         "bad_signature"),
        ("an_entry_with_no_suite_is_malformed", ks_a, device,
         dict(statement, signatures=[dict(statement["signatures"][0], alg=None)]), "malformed"),
        ("an_unsigned_statement_does_not_verify", ks_a, device, dict(statement, signatures=[]), "bad_signature"),
    ]:
        got = idv2.verify_revocation_v2(ks, dev, st)
        assert got == expect, (name, got)
        cases.append({"name": name, "key_set": keyset_out(ks), "device_id": b64url(dev), "statement_json": compact(st),
                      "verdict": "valid" if expect is None else "refused", "refusal": expect})
    return {
        "_comment": (
            "The signed device revocation /v2 (warren-core doc 115, authentication /v2): the account's login key "
            "signs, as a signature set (sigset_v1.json), the message \"warren/device-revocation/v2\" (27 bytes) || "
            "the account's 32-byte id || the 16-byte device id || revoked_at u64 BE (83 bytes). statement_json is "
            "the DELETE /v1/devices/{device_id} body of a client whose account has a key set, and the "
            "revocation_v2 member of the 403 device_revoked body (refusal_json). A revoked device verifies the "
            "statement against the key set its own seed derives and its own device id before it erases "
            "anything: malformed when an entry does not decode (no suite), bad_signature when the set does not "
            "cover the hybrid row of the account's login suite. A client without /v2 ignores revocation_v2 and "
            "keeps its identity. Generated by scripts/gen_identity_v2.py."
        ),
        "schema": "device_revocation/v2",
        "domain_utf8": "warren/device-revocation/v2",
        "account": keyset_out(ks_a),
        "device_id": b64url(device),
        "revoked_at_unix_secs": day,
        "message_hex": message.hex(),
        "statement_json": compact(statement),
        "refusal_json": compact({"error": "device_revoked", "revocation_v2": statement}),
        "cases": cases,
    }


# ------------------------------------------------------------------ device_revocation_v2_history


def build_device_revocation_v2_history(a, ks_a):
    device = synth("device-a", 16)
    day = 1_794_960_000
    # The succession of account_keys_v1.json: generation 2 replaces the composite.
    successor = key(2, ref.hkdf_sha256(a["wallet"], b"warren/identity/v1", b"warren/identity/mldsa65_ed25519_sha512/v2", 64))
    st2 = ref.encode_statement(ks_a["id"], 2, wire_keys(successor, a["anchor"]))
    s2, e2 = signed_statement(st2, [a["login"], a["anchor"]], "succ-2")
    ks_a2, refusal = idv2.apply_succession(ks_a, s2)
    assert refusal is None, refusal
    no_anchor = ref.encode_signed(st2, [e2[0]])
    message = idv2.revocation_message_v2(ks_a["id"], device, day)
    signed_by_2 = {"revoked_at_unix_secs": day,
                   "signatures": idv2.json_entries([entry(successor, message, "revoke-history-2")]),
                   "key_history": [s2.hex()]}
    signed_by_1 = {"revoked_at_unix_secs": day,
                   "signatures": idv2.json_entries([entry(a["login"], message, "revoke-history-1")])}
    cases = []
    for name, ks, st, expect in [
        ("the_revoked_device_at_generation_1_verifies_through_the_history", ks_a, signed_by_2, None),
        ("a_verifier_at_generation_2_skips_the_history_it_holds", ks_a2, signed_by_2, None),
        ("a_revocation_signed_after_a_succession_without_its_history_is_refused", ks_a,
         {k: v for k, v in signed_by_2.items() if k != "key_history"}, "bad_signature"),
        ("a_history_the_anchor_did_not_sign_is_refused", ks_a, dict(signed_by_2, key_history=[no_anchor.hex()]),
         "bad_signature"),
        ("a_history_entry_that_does_not_decode_is_malformed", ks_a, dict(signed_by_2, key_history=["zz"]),
         "malformed"),
        ("a_revocation_by_a_retired_generation_does_not_verify_at_a_later_one", ks_a2, signed_by_1,
         "bad_signature"),
    ]:
        got = idv2.verify_revocation_v2_history(ks, device, st)
        assert got == expect, (name, got)
        cases.append({"name": name, "key_set": keyset_out(ks), "device_id": b64url(device),
                      "statement_json": compact(st), "verdict": "valid" if expect is None else "refused",
                      "refusal": expect})
    return {
        "_comment": (
            "The device revocation /v2 of device_revocation_v2.json signed after a key succession: its "
            "key_history member carries the account's signed succession statements (account_keys_v1.json) of "
            "generations 2 up to the generation whose login key signed, hex, in order, and is absent at "
            "generation 1. A verifier walks the history from the key set it holds (the revoked device holds the "
            "generation 1 its seed derives), skipping each generation it already holds and applying the others "
            "under the account's succession row, then verifies the statement against the set reached: malformed "
            "when an entry does not decode, bad_signature when the chain or the statement is not the account's. "
            "Generated by scripts/gen_identity_v2.py."
        ),
        "schema": "device_revocation_v2_history/1",
        "account": keyset_out(ks_a),
        "device_id": b64url(device),
        "revoked_at_unix_secs": day,
        "succession_hex": s2.hex(),
        "statement_json": compact(signed_by_2),
        "refusal_json": compact({"error": "device_revoked", "revocation_v2": signed_by_2}),
        "cases": cases,
    }


# ------------------------------------------------------------------ forum_login_v3


def build_forum_login_v3(a, ks_a):
    device = b64url(synth("device-a", 16))
    req, msg = login_request(a, ks_a, device=device, audience="warren-connect", timestamp=NOW,
                             nonce=synth("forum-login-nonce", 16), client="warren-app/1.2.0", tag="forum-login")
    assert idv2.verify_login(req, "warren-connect", ks_a) is None
    assert idv2.verify_login(req, "warren-api", ks_a) == "wrong_audience"
    secret = synth("connect-session-secret")
    session_id = synth("connect-session-id", 16)
    skey = idv2.session_key(secret, "warren-connect", session_id)
    grant = {"session_id_hex": session_id.hex(), "session_key_hex": skey.hex(), "audience": "warren-connect",
             "expires_at_unix_secs": NOW + 3600}
    requests = []
    for name, method, path, body, nonce in [
        ("login_bound", "POST", "/v1/forum/login", b'{"login_version":2,"sid":"0123456789abcdef0123456789abcdef"}',
         synth("forum-req-1", 16)),
        ("notifications", "POST", "/v1/forum/notifications", b"{}", synth("forum-req-2", 16)),
    ]:
        message = idv2.request_message("warren-connect", method, path, NOW + 5, nonce.hex(), body)
        t = idv2.tag(skey, message)
        requests.append({"name": name, "method": method, "path": path, "url": "https://connect.example.test" + path,
                         "body_utf8": body.decode(), "timestamp": NOW + 5, "nonce_hex": nonce.hex(),
                         "message_utf8": message, "tag_hex": t.hex(),
                         "headers": {"X-Warren-Session": session_id.hex(), "X-Warren-Tag": t.hex(),
                                     "X-Warren-Timestamp": str(NOW + 5), "X-Warren-Nonce": nonce.hex()}})
    r0 = requests[0]
    api_tag = idv2.tag(idv2.session_key(secret, "warren-api", session_id),
                       idv2.request_message("warren-api", r0["method"], r0["path"], r0["timestamp"], r0["nonce_hex"],
                                            r0["body_utf8"].encode()))
    assert idv2.verify_tag(secret, "warren-connect", session_id, "POST", "/v1/forum/login", NOW + 5,
                           requests[0]["nonce_hex"], requests[0]["body_utf8"].encode(), api_tag.hex()) == "bad_tag"
    return {
        "_comment": (
            "Forum wallet login under authentication /v2, against warren-connect. The app logs in to "
            "warren-connect itself (POST /v2/auth/login, audience warren-connect, the login of auth_v2.json), "
            "which verifies the signature set against the account's registered key set and grants a session "
            "under its own secret; the forum requests of forum_login_v2.json then carry the session headers and "
            "tag of auth_v2.json in place of the X-Warren-PubKey and X-Warren-Sig of /v1, their bodies and "
            "answers unchanged (login_version 2, the bound approval). A session or a tag granted by warren-api "
            "is refused here (session_from_another_audience). An account with a registered key set is refused "
            "/v1 with the 401 update_required body, which the app renders as Update required. Synthetic host, "
            "secret and hedges; generated by scripts/gen_identity_v2.py."
        ),
        "schema": "forum_login/v3",
        "login": {"method": "POST", "path": "/v2/auth/login", "url": "https://connect.example.test/v2/auth/login",
                  "key_set": keyset_out(ks_a), "message_utf8": msg, "request_json": compact(req)},
        "session": {"server_secret_hex": secret.hex(), "session_id_hex": session_id.hex(), "session_key_hex": skey.hex(),
                    "grant_json": compact(grant)},
        "requests": requests,
        "session_from_another_audience": {"tag_hex": api_tag.hex(), "of_request": "login_bound", "refusal": "bad_tag"},
        "responses": {
            "update_required": {"status": 401, "content_type": "application/json",
                                "body_utf8": compact({"error": "update_required"})},
            "session_expired": {"status": 401, "content_type": "application/json",
                                "body_utf8": compact({"error": "session_expired"})},
        },
    }


def main() -> None:
    a = account(PHRASE_A, "twenty_four_words")
    b = account(PHRASE_B, "twelve_words")
    n = node("exit-1")
    adm = admin("operator-1")
    account_keys, ks_a, ks_b, ks_n, ks_adm = build_account_keys(a, b, n, adm)
    write(ROOT / "account_keys_v1.json", account_keys)
    write(ROOT / "auth_v2.json", build_auth_v2(a, n, adm, ks_a, ks_n, ks_adm))
    write(ROOT / "device_revocation_v2.json", build_device_revocation_v2(a, b, ks_a, ks_b))
    write(ROOT / "device_revocation_v2_history.json", build_device_revocation_v2_history(a, ks_a))
    write(ROOT / "forum_login_v3.json", build_forum_login_v3(a, ks_a))


if __name__ == "__main__":
    main()
