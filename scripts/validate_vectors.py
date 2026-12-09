#!/usr/bin/env python3
"""Structural guard for the golden vectors.

Wire semantics are proven by the SDKs replaying these files; this script only
prevents a corrupted or malformed vector from reaching main: every *.json must
parse, every *_hex field must be lowercase hex of even length, every embedded
signed_json must itself parse, and the README must list every vector file.
"""

import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
HEX_RE = re.compile(r"^(?:[0-9a-f]{2})*$")

errors: list[str] = []

# The files of plan Lot 5b, recomputed by envelope_ref.
SIGNED_DOCUMENTS_V3 = {
    "signed_envelope_v1.json",
    "relays_v3.json",
    "crl_v3.json",
    "route_kem_signature_v2.json",
    "multihop_directory_v3.json",
}


def check_signed_documents_v3(name: str, data) -> None:
    """Recompute the envelope messages, the /v3 chain payloads and every
    verdict of a Lot 5b file with envelope_ref."""
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
    import envelope_ref

    errors.extend(envelope_ref.validate(name, data))


def check_hex_fields(name: str, node, path: str) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            child = f"{path}.{key}"
            if key.endswith("_hex"):
                # Optional fields (e.g. tunnel_ipv6_hex) may be null.
                if value is None:
                    continue
                # A list of ids (e.g. exit_ids_hex) holds one hex string each.
                items = value if isinstance(value, list) else [value]
                if not all(isinstance(v, str) and HEX_RE.match(v) for v in items):
                    errors.append(f"{name}: {child} is not even-length lowercase hex")
                continue
            if key == "signed_json":
                if not isinstance(value, str):
                    errors.append(f"{name}: {child} is not a string")
                    continue
                try:
                    inner = json.loads(value)
                except json.JSONDecodeError as exc:
                    errors.append(f"{name}: {child} is not valid JSON ({exc})")
                    continue
                check_hex_fields(name, inner, child)
                continue
            check_hex_fields(name, value, child)
    elif isinstance(node, list):
        for i, item in enumerate(node):
            check_hex_fields(name, item, f"{path}[{i}]")


def check_fallback_sequence(name: str, data) -> None:
    """The anti-censorship fallback sequence must be canonical: primary host
    with SNI, then each alternative host with SNI, then the primary host
    without SNI. No alternative is ever tried without SNI."""
    primary = data.get("primary_host")
    alts = data.get("alternative_hosts")
    seq = data.get("expected_candidates")
    if not isinstance(primary, str) or not primary:
        errors.append(f"{name}: primary_host must be a non-empty string")
        return
    if not isinstance(alts, list) or not all(isinstance(a, str) for a in alts):
        errors.append(f"{name}: alternative_hosts must be a list of strings")
        return
    if not isinstance(seq, list) or not seq:
        errors.append(f"{name}: expected_candidates must be a non-empty list")
        return
    expected = (
        [{"host": primary, "sni": True}]
        + [{"host": a, "sni": True} for a in alts]
        + [{"host": primary, "sni": False}]
    )
    if seq != expected:
        errors.append(
            f"{name}: expected_candidates is not the canonical sequence "
            "(primary+SNI, each alternative+SNI, primary no-SNI)"
        )


FORUM_SID_RE = re.compile(r"^[0-9a-f]{32}$")
FORUM_HANDLE_RE = re.compile(r"^[a-z]{5}-[a-z]{5}-[a-z]{5}$")
FORUM_REQUEST_NAMES = {
    "login",
    "report_with_log",
    "report_without_log",
    "attach_with_log",
    "attach_pre_topic",
}
FORUM_MAX_TOPIC_ID = (1 << 53) - 1


def check_forum_login(name: str, data) -> None:
    """The forum wire vector must be self-consistent without any crypto:
    every request's body hash, canonical message and headers must be what
    the signing rule composes from its own inputs, a report body must be the
    compact ascending-key serialisation of its fields plus the base64 of the
    pinned gzip (which must inflate to the pinned text), and every JSON answer
    must parse. The signature bytes themselves are proven by the consumers
    (warren-connect verifies each request with its clock set to the vector
    timestamp)."""
    import base64
    import gzip
    import hashlib
    import zlib

    if data.get("version") != 1:
        errors.append(f"{name}: version must be 1")
        return
    signer = data.get("signer")
    if not isinstance(signer, dict):
        errors.append(f"{name}: signer must be an object")
        return
    for key in ("signing_key_hex", "pubkey_hex", "pubkey_ss58", "timestamp", "connect_host"):
        if key not in signer:
            errors.append(f"{name}: signer.{key} is missing")
            return
    if not str(signer["pubkey_ss58"]).startswith("wb"):
        errors.append(f"{name}: signer.pubkey_ss58 is not a Warren address")
    timestamp = signer["timestamp"]
    if not isinstance(timestamp, int):
        errors.append(f"{name}: signer.timestamp must be an integer")
        return

    requests = data.get("requests")
    if not isinstance(requests, list) or not requests:
        errors.append(f"{name}: requests must be a non-empty list")
        return
    names = [r.get("name") for r in requests]
    if len(set(names)) != len(names):
        errors.append(f"{name}: request names must be unique")
    if set(names) != FORUM_REQUEST_NAMES:
        errors.append(
            f"{name}: request names {sorted(map(str, names))} differ from the "
            f"consumer-handled set {sorted(FORUM_REQUEST_NAMES)} (extend both)"
        )
    for r in requests:
        rname = f"{name}: request {r.get('name')}"
        body = r.get("body_utf8")
        if not isinstance(body, str):
            errors.append(f"{rname}: body_utf8 must be a string")
            continue
        digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
        if r.get("body_sha256_hex") != digest:
            errors.append(f"{rname}: body_sha256_hex is not sha256(body_utf8)")
        nonce = r.get("nonce_hex")
        if not isinstance(nonce, str) or len(nonce) != 32:
            errors.append(f"{rname}: nonce_hex must be 16 bytes")
        if r.get("method") != "POST" or not str(r.get("path", "")).startswith("/v1/forum/"):
            errors.append(f"{rname}: must be a POST under /v1/forum/")
        if r.get("url") != f"https://{signer['connect_host']}{r.get('path')}":
            errors.append(f"{rname}: url is not https://<connect_host><path>")
        canonical = "\n".join(
            [str(r.get("method")), str(r.get("path")), str(timestamp), str(nonce), digest]
        )
        if r.get("canonical_message") != canonical:
            errors.append(f"{rname}: canonical_message is not method/path/timestamp/nonce/hash")
        headers = r.get("headers")
        if not isinstance(headers, dict):
            errors.append(f"{rname}: headers must be an object")
            continue
        expected_headers = {
            "Content-Type": "application/json",
            "X-Warren-PubKey": signer["pubkey_ss58"],
            "X-Warren-Timestamp": str(timestamp),
            "X-Warren-Nonce": nonce,
        }
        for key, value in expected_headers.items():
            if headers.get(key) != value:
                errors.append(f"{rname}: header {key} does not echo the signing inputs")
        sig = headers.get("X-Warren-Sig")
        if not isinstance(sig, str) or len(sig) != 128 or not HEX_RE.match(sig):
            errors.append(f"{rname}: X-Warren-Sig must be 64 bytes of lowercase hex")
        if "sid" in r and not FORUM_SID_RE.match(str(r["sid"])):
            errors.append(f"{rname}: sid must be 32 lowercase hex chars")
        if "topic_id" in r:
            # An attach-logs upload: the session id, the topic (0 for a
            # pre-topic session) and the base64 of the pinned gzip, compact
            # with ascending keys, like a report body.
            topic_id = r["topic_id"]
            if not isinstance(topic_id, int) or not 0 <= topic_id <= FORUM_MAX_TOPIC_ID:
                errors.append(f"{rname}: topic_id must be an integer within a JavaScript safe integer")
            if not isinstance(r.get("log_gz_hex"), str):
                errors.append(f"{rname}: an attach request carries log_gz_hex")
            else:
                gz = bytes.fromhex(r["log_gz_hex"])
                try:
                    inflated = gzip.decompress(gz).decode("utf-8")
                except (OSError, UnicodeDecodeError, EOFError, zlib.error) as exc:
                    errors.append(f"{rname}: log_gz_hex does not inflate ({exc})")
                    inflated = None
                if inflated is not None and inflated != r.get("log_utf8"):
                    errors.append(f"{rname}: log_gz_hex does not inflate to log_utf8")
                expected = {
                    "sid": r.get("sid"),
                    "topic_id": topic_id,
                    "log_gz_b64": base64.b64encode(gz).decode("ascii"),
                }
                compact = json.dumps(expected, separators=(",", ":"), sort_keys=True)
                if body != compact:
                    errors.append(f"{rname}: body_utf8 is not the compact ascending-key attach object")
        elif "sid" in r:
            if body != json.dumps({"sid": r["sid"]}, separators=(",", ":")):
                errors.append(f"{rname}: body_utf8 is not the compact sid object")
        if "fields" in r:
            expected = dict(r["fields"])
            if "log_gz_hex" in r:
                gz = bytes.fromhex(r["log_gz_hex"])
                expected["log_gz_b64"] = base64.b64encode(gz).decode("ascii")
                try:
                    inflated = gzip.decompress(gz).decode("utf-8")
                except (OSError, UnicodeDecodeError, EOFError, zlib.error) as exc:
                    errors.append(f"{rname}: log_gz_hex does not inflate ({exc})")
                    inflated = None
                if inflated is not None and inflated != r.get("log_utf8"):
                    errors.append(f"{rname}: log_gz_hex does not inflate to log_utf8")
            compact = json.dumps(expected, separators=(",", ":"), sort_keys=True, ensure_ascii=False)
            if body != compact:
                errors.append(
                    f"{rname}: body_utf8 is not the compact ascending-key serialisation of "
                    "fields (plus log_gz_b64)"
                )

    responses = data.get("responses")
    if not isinstance(responses, dict):
        errors.append(f"{name}: responses must be an object")
        return
    check_forum_answers(name, responses)

    provider = data.get("provider")
    if not isinstance(provider, dict):
        errors.append(f"{name}: provider must be an object")
        return
    if not FORUM_HANDLE_RE.match(str(provider.get("handle"))):
        errors.append(f"{name}: provider.handle is not three proquints")
    external_id = str(provider.get("external_id"))
    if len(external_id) != 64 or not HEX_RE.match(external_id):
        errors.append(f"{name}: provider.external_id must be 32 bytes of lowercase hex")
    if not str(provider.get("forum_public_url", "")).startswith("https://"):
        errors.append(f"{name}: provider.forum_public_url must be an https origin")


def check_forum_answers(name: str, responses) -> None:
    """Every answer carries an HTTP status, a content type and a body, and a
    JSON body parses."""
    for group, entries in responses.items():
        if group.startswith("_"):
            continue
        if not isinstance(entries, dict):
            errors.append(f"{name}: responses.{group} must be an object")
            continue
        for outcome, answer in entries.items():
            if outcome.startswith("_"):
                continue
            where = f"{name}: responses.{group}.{outcome}"
            if not isinstance(answer, dict):
                errors.append(f"{where}: must be an object")
                continue
            status = answer.get("status")
            if not isinstance(status, int) or not 100 <= status <= 599:
                errors.append(f"{where}: status must be an HTTP status code")
            content_type = answer.get("content_type")
            body = answer.get("body_utf8")
            if not isinstance(content_type, str) or not isinstance(body, str):
                errors.append(f"{where}: content_type and body_utf8 must be strings")
                continue
            if content_type.startswith("application/json"):
                try:
                    json.loads(body)
                except json.JSONDecodeError as exc:
                    errors.append(f"{where}: JSON body does not parse ({exc})")


FORUM_V2_REQUEST_NAMES = {"login_bound"}
FORUM_V2_STATUSES = ["pending", "awaiting_code", "approved", "completed", "cancelled"]
FORUM_V2_CANCEL_REASONS = [
    "user_cancelled",
    "subscription_required",
    "clock_skew",
    "app_update_required",
    "code_attempts_exhausted",
]
FORUM_CODE_RE = re.compile(r"^[0-9]{6}$")
FORUM_COOKIE_RE = re.compile(r"^[0-9a-f]{64}$")


def check_forum_login_v2(name: str, data) -> None:
    """The bound-login vector must be self-consistent without any crypto: the
    approval body is the compact ascending-key object of the version and the
    sid, its hash, canonical message and headers are composed from the signing
    inputs, the cookie and the handoff URL follow their frozen shapes, and the
    approved answers carry the pinned code and, on the same-device answer
    only, the pinned handoff URL. The signature bytes and every answer are
    proven by warren-connect replaying the file through its router."""
    import hashlib

    if data.get("version") != 2:
        errors.append(f"{name}: version must be 2")
        return
    signer = data.get("signer")
    provider = data.get("provider")
    if not isinstance(signer, dict) or not isinstance(provider, dict):
        errors.append(f"{name}: signer and provider must be objects")
        return
    timestamp = signer.get("timestamp")
    host = signer.get("connect_host")
    if not isinstance(timestamp, int) or not isinstance(host, str):
        errors.append(f"{name}: signer.timestamp and signer.connect_host are required")
        return
    if not str(signer.get("pubkey_ss58")).startswith("wb"):
        errors.append(f"{name}: signer.pubkey_ss58 is not a Warren address")
    code = str(provider.get("completion_code"))
    if not FORUM_CODE_RE.match(code):
        errors.append(f"{name}: provider.completion_code must be six digits")
    if not FORUM_SID_RE.match(str(provider.get("qr_sid"))):
        errors.append(f"{name}: provider.qr_sid must be 32 lowercase hex chars")
    if not FORUM_HANDLE_RE.match(str(provider.get("handle"))):
        errors.append(f"{name}: provider.handle is not three proquints")
    if not str(provider.get("forum_public_url", "")).startswith("https://"):
        errors.append(f"{name}: provider.forum_public_url must be an https origin")

    requests = data.get("requests")
    if not isinstance(requests, list) or {r.get("name") for r in requests} != FORUM_V2_REQUEST_NAMES:
        errors.append(f"{name}: requests must be exactly {sorted(FORUM_V2_REQUEST_NAMES)}")
        return
    sid = None
    for r in requests:
        rname = f"{name}: request {r.get('name')}"
        sid = str(r.get("sid"))
        if not FORUM_SID_RE.match(sid):
            errors.append(f"{rname}: sid must be 32 lowercase hex chars")
        body = str(r.get("body_utf8"))
        if body != json.dumps({"login_version": 2, "sid": sid}, separators=(",", ":"), sort_keys=True):
            errors.append(f"{rname}: body_utf8 is not the compact ascending-key version and sid")
        digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
        if r.get("body_sha256_hex") != digest:
            errors.append(f"{rname}: body_sha256_hex is not sha256(body_utf8)")
        nonce = str(r.get("nonce_hex"))
        canonical = "\n".join(["POST", "/v1/forum/login", str(timestamp), nonce, digest])
        if r.get("method") != "POST" or r.get("path") != "/v1/forum/login":
            errors.append(f"{rname}: must be POST /v1/forum/login")
        if r.get("canonical_message") != canonical:
            errors.append(f"{rname}: canonical_message is not method/path/timestamp/nonce/hash")
        if r.get("url") != f"https://{host}/v1/forum/login":
            errors.append(f"{rname}: url is not https://<connect_host><path>")
        headers = r.get("headers") or {}
        expected_headers = {
            "Content-Type": "application/json",
            "X-Warren-PubKey": signer.get("pubkey_ss58"),
            "X-Warren-Timestamp": str(timestamp),
            "X-Warren-Nonce": nonce,
        }
        for key, value in expected_headers.items():
            if headers.get(key) != value:
                errors.append(f"{rname}: header {key} does not echo the signing inputs")
        sig = headers.get("X-Warren-Sig")
        if not isinstance(sig, str) or len(sig) != 128 or not HEX_RE.match(sig):
            errors.append(f"{rname}: X-Warren-Sig must be 64 bytes of lowercase hex")

    cookie = data.get("cookie") or {}
    value = str(cookie.get("example_value"))
    if cookie.get("name") != "__Host-warren_login" or not FORUM_COOKIE_RE.match(value):
        errors.append(f"{name}: cookie must be __Host-warren_login with a 64-hex value")
    if cookie.get("example_set_cookie") != (
        f"__Host-warren_login={value}; Max-Age=300; Path=/; Secure; HttpOnly; SameSite=Lax"
    ):
        errors.append(f"{name}: cookie.example_set_cookie is not the frozen attribute set")

    handoff = data.get("handoff") or {}
    expected_handoff = f"https://{host}/handoff#sid={sid}&code={code}"
    if handoff.get("path") != "/handoff" or handoff.get("example") != expected_handoff:
        errors.append(f"{name}: handoff.example is not https://<connect_host>/handoff#sid=<sid>&code=<code>")

    states = data.get("states") or {}
    if states.get("status") != FORUM_V2_STATUSES or states.get("cancel_reasons") != FORUM_V2_CANCEL_REASONS:
        errors.append(f"{name}: states must list the frozen statuses and cancel reasons")

    responses = data.get("responses")
    if not isinstance(responses, dict):
        errors.append(f"{name}: responses must be an object")
        return
    check_forum_answers(name, responses)
    login = responses.get("login") or {}
    for outcome, handoff_expected in (("approved_same_device", True), ("approved_cross_device", False)):
        try:
            body = json.loads(login.get(outcome, {}).get("body_utf8", ""))
        except json.JSONDecodeError:
            continue
        completion = body.get("completion") or {}
        if completion.get("code") != code:
            errors.append(f"{name}: responses.login.{outcome} does not carry the pinned code")
        if handoff_expected and completion.get("handoff_url") != expected_handoff:
            errors.append(f"{name}: responses.login.{outcome} does not carry the pinned handoff URL")
        if not handoff_expected and "handoff_url" in completion:
            errors.append(f"{name}: a cross-device completion carries no handoff URL")


ANNOUNCEMENT_LEVELS = {"info", "warning", "error"}


def check_announcements(name: str, data) -> None:
    """The announcements envelope must be self-consistent without any crypto:
    the pinned preimage must be the compact serialisation of the pinned fields
    in the frozen order, its digest must match, the published document must be
    that preimage plus the signature, and every call-to-action must be an https
    link with no userinfo. The signature bytes themselves are proven by the
    consumers replaying the file (warren-contract signs the pinned
    announcements and compares)."""
    import hashlib

    if data.get("version") != 1:
        errors.append(f"{name}: version must be 1")
        return
    preimage_order = data.get("preimage_field_order")
    ann_order = data.get("announcement_field_order")
    if not isinstance(preimage_order, list) or not isinstance(ann_order, list):
        errors.append(f"{name}: preimage_field_order and announcement_field_order must be lists")
        return

    raw = data.get("canonical_preimage_utf8")
    if not isinstance(raw, str):
        errors.append(f"{name}: canonical_preimage_utf8 must be a string")
        return
    try:
        preimage = json.loads(raw)
    except json.JSONDecodeError as exc:
        errors.append(f"{name}: canonical_preimage_utf8 is not valid JSON ({exc})")
        return
    if list(preimage.keys()) != preimage_order:
        errors.append(
            f"{name}: the preimage key order {list(preimage.keys())} is not the frozen "
            f"{preimage_order} (a reorder invalidates every deployed client)"
        )
    compact = json.dumps(preimage, separators=(",", ":"), ensure_ascii=False)
    if raw != compact:
        errors.append(f"{name}: canonical_preimage_utf8 is not the compact serialisation")
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    if data.get("canonical_sha256_hex") != digest:
        errors.append(f"{name}: canonical_sha256_hex is not sha256(canonical_preimage_utf8)")
    # A pure-ASCII preimage with no & < > is reproduced byte for byte by every
    # encoder on earth, so it proves nothing: Go escapes & < > by default, and
    # Python and Jackson can emit \uXXXX where serde_json emits raw UTF-8. The
    # corpus must carry both shapes or a sibling SDK passes here and diverges
    # the first time an operator writes a Romanian body.
    if raw.isascii():
        errors.append(
            f"{name}: the pinned preimage is pure ASCII, so it cannot catch an "
            f"implementation that escapes non-ASCII"
        )
    if not any(c in raw for c in "&<>"):
        errors.append(
            f"{name}: the pinned preimage carries no & < >, so it cannot catch an "
            f"implementation that HTML-escapes them"
        )

    signer = data.get("signer")
    envelope = data.get("envelope")
    if not isinstance(signer, dict) or not isinstance(envelope, dict):
        errors.append(f"{name}: signer and envelope must be objects")
        return
    for key in ("signing_key_hex", "server_pubkey_hex"):
        if len(str(signer.get(key, ""))) != 64:
            errors.append(f"{name}: signer.{key} must be 32 bytes of lowercase hex")
    expected_preimage = {
        "version": data["version"],
        "announcements": data.get("announcements"),
        "generation": envelope.get("generation"),
        "signed_at": envelope.get("signed_at"),
        "expires_at": envelope.get("expires_at"),
        "server_pubkey_hex": signer.get("server_pubkey_hex"),
    }
    if preimage != expected_preimage:
        errors.append(f"{name}: canonical_preimage_utf8 does not carry the pinned fields")

    announcements = data.get("announcements")
    if not isinstance(announcements, list) or not announcements:
        errors.append(f"{name}: announcements must be a non-empty list")
        return
    for i, a in enumerate(announcements):
        where = f"{name}: announcements[{i}]"
        if not isinstance(a, dict):
            errors.append(f"{where}: must be an object")
            continue
        if list(a.keys()) != ann_order:
            errors.append(f"{where}: key order {list(a.keys())} is not the frozen {ann_order}")
        if a.get("level") not in ANNOUNCEMENT_LEVELS:
            errors.append(f"{where}: level must be one of {sorted(ANNOUNCEMENT_LEVELS)}")
        campaign = a.get("voucher_campaign_id")
        if campaign is not None and not isinstance(campaign, str):
            errors.append(f"{where}: voucher_campaign_id must be a string or null")
        cta = a.get("cta")
        if cta is None:
            continue
        url = str(cta.get("url", ""))
        if not url.startswith("https://"):
            errors.append(f"{where}: cta.url must be an https link")
            continue
        authority = re.split(r"[/?#]", url[len("https://"):])[0]
        if not authority or "@" in authority:
            errors.append(f"{where}: cta.url must carry a host and no userinfo")

    signed_raw = data.get("signed_json")
    if not isinstance(signed_raw, str):
        errors.append(f"{name}: signed_json must be a string")
        return
    try:
        signed = json.loads(signed_raw)
    except json.JSONDecodeError as exc:
        errors.append(f"{name}: signed_json is not valid JSON ({exc})")
        return
    if list(signed.keys()) != preimage_order + ["signature_hex"]:
        errors.append(f"{name}: signed_json is not the preimage followed by signature_hex")
    if signed.get("signature_hex") != data.get("signature_hex"):
        errors.append(f"{name}: signed_json carries a different signature than signature_hex")
    if {k: v for k, v in signed.items() if k != "signature_hex"} != preimage:
        errors.append(f"{name}: signed_json does not carry the signed preimage fields")


PF_ATTRIBUTION_TAG_ERRORS = {"bad_signature", "unsupported_version", "wrong_length"}
PF_ATTRIBUTION_ENVELOPE_ERRORS = {"unsupported_version", "unsupported_tag_version", "wrong_length"}


def check_pf_attribution(name: str, data) -> None:
    """The attribution vector must be self-consistent without any crypto: the
    tag is the concatenation of its pinned fields, the signing preimage and the
    AEAD aad are the domain-separated layouts of doc 105, the envelope is its
    version, the token and the tag, and every negative case names an outcome
    from the closed set the consumers match on. The signature and the
    ciphertext themselves are proven by warren-contract replaying the file."""
    if data.get("version") != 1:
        errors.append(f"{name}: version must be 1")
        return
    domain = str(data.get("domain_utf8", "")).encode("utf-8")
    tag = data.get("tag")
    envelope = data.get("envelope")
    if not isinstance(tag, dict) or not isinstance(envelope, dict):
        errors.append(f"{name}: tag and envelope must be objects")
        return
    try:
        version = tag["version"]
        epoch = tag["epoch"].to_bytes(8, "big")
        nonce = bytes.fromhex(tag["nonce_hex"])
        ciphertext = bytes.fromhex(tag["ciphertext_hex"])
        signature = bytes.fromhex(tag["signature_hex"])
        tag_bytes = bytes.fromhex(tag["tag_hex"])
        token = bytes.fromhex(envelope["token_hex"])
        envelope_bytes = bytes.fromhex(envelope["envelope_hex"])
    except (KeyError, TypeError, ValueError, AttributeError, OverflowError) as exc:
        errors.append(f"{name}: tag or envelope field missing or malformed ({exc!r})")
        return
    for field, value, expected in (
        ("nonce", nonce, 24),
        ("ciphertext", ciphertext, 48),
        ("signature", signature, 64),
        ("account_pubkey", bytes.fromhex(str(tag.get("account_pubkey_hex", ""))), 32),
        ("tag", tag_bytes, data.get("tag_len")),
        ("token", token, data.get("token_len")),
        ("envelope", envelope_bytes, data.get("envelope_len")),
    ):
        if len(value) != expected:
            errors.append(f"{name}: {field} is {len(value)} bytes, expected {expected}")
    header = domain + bytes([version]) + epoch
    if tag.get("aad_hex") != header.hex():
        errors.append(f"{name}: aad_hex is not domain || version || epoch BE")
    if tag.get("signing_preimage_hex") != (header + nonce + ciphertext).hex():
        errors.append(f"{name}: signing_preimage_hex is not domain || version || epoch || nonce || ciphertext")
    if tag_bytes != bytes([version]) + epoch + nonce + ciphertext + signature:
        errors.append(f"{name}: tag_hex is not version || epoch || nonce || ciphertext || signature")
    if envelope_bytes != bytes([envelope.get("version", -1) & 0xFF]) + token + tag_bytes:
        errors.append(f"{name}: envelope_hex is not version || token || tag")

    for key, allowed in (
        ("invalid_tags", PF_ATTRIBUTION_TAG_ERRORS),
        ("invalid_envelopes", PF_ATTRIBUTION_ENVELOPE_ERRORS),
    ):
        cases = data.get(key)
        if not isinstance(cases, list) or not cases:
            errors.append(f"{name}: {key} must be a non-empty list")
            continue
        names = [c.get("name") for c in cases if isinstance(c, dict)]
        if len(names) != len(cases) or len(set(names)) != len(names):
            errors.append(f"{name}: {key} entries must be objects with unique names")
        for case in cases:
            if isinstance(case, dict) and case.get("expect") not in allowed:
                errors.append(f"{name}: {key}.{case.get('name')} expects {case.get('expect')!r}, not one of {sorted(allowed)}")


def check_pf_attribution_v3(name: str, data) -> None:
    """The attribution tag v3: every tag, its aad, preimage, ciphertext and
    signature recomputed with pf_attribution_ref (standard-library XChaCha20
    and Ed25519), every invalid tag judged and every opening redone, so the
    file holds without any Warren implementation."""
    import pf_attribution_ref as pf

    if data.get("version") != 3 or data.get("tag_version") != pf.TAG_VERSION_V3:
        errors.append(f"{name}: version and tag_version must be 3")
        return
    if data.get("domain_utf8") != pf.DOMAIN_V3.decode():
        errors.append(f"{name}: domain_utf8 must be {pf.DOMAIN_V3.decode()!r}")
    if data.get("accepted_tag_versions") != [pf.TAG_VERSION_V1, pf.TAG_VERSION_V3]:
        errors.append(f"{name}: accepted_tag_versions must be [1, 3]")
    if data.get("kinds") != {"legacy": pf.KIND_LEGACY, "keyset": pf.KIND_KEYSET}:
        errors.append(f"{name}: kinds must be legacy 1 and keyset 2")
    if data.get("tag_len") != pf.TAG_LEN:
        errors.append(f"{name}: tag_len must be {pf.TAG_LEN}")
    try:
        keys = data["keys"]
        k_enc = bytes.fromhex(keys["k_enc_hex"])
        k_sign_seed = bytes.fromhex(keys["k_sign_seed_hex"])
        verifying_key = bytes.fromhex(keys["verifying_key_hex"])
        tags = data["tags"]
        envelope = data["envelope"]
        invalid = data["invalid_tags"]
        openings = data["openings"]
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        errors.append(f"{name}: field missing or malformed ({exc!r})")
        return
    import ed25519_ref

    if ed25519_ref.public_key(k_sign_seed) != verifying_key:
        errors.append(f"{name}: verifying_key_hex is not the key k_sign_seed_hex derives")
    if sorted(t.get("kind") for t in tags) != sorted(pf.KINDS):
        errors.append(f"{name}: tags must hold one tag of each kind")
    for tag in tags:
        try:
            sealed = pf.seal(
                k_enc, k_sign_seed, tag["version"], tag["epoch"], bytes.fromhex(tag["nonce_hex"]),
                tag["kind"], bytes.fromhex(tag["account_id_hex"]),
            )
        except (KeyError, TypeError, ValueError, AssertionError) as exc:
            errors.append(f"{name}: tags.{tag.get('name')} malformed ({exc!r})")
            continue
        for field in ("aad", "ciphertext", "signing_preimage", "signature", "tag"):
            if tag.get(f"{field}_hex") != sealed[field].hex():
                errors.append(f"{name}: tags.{tag.get('name')}.{field}_hex is not the recomputed one")
        if pf.verify(sealed["tag"], verifying_key) is not None:
            errors.append(f"{name}: tags.{tag.get('name')} does not verify")
    tag_bytes = bytes.fromhex(str(envelope.get("tag_hex", "")))
    token = bytes.fromhex(str(envelope.get("token_hex", "")))
    if bytes.fromhex(str(envelope.get("envelope_hex", ""))) != bytes([1]) + token + tag_bytes:
        errors.append(f"{name}: envelope_hex is not version 1 || token || tag")
    if len(bytes.fromhex(str(envelope.get("envelope_hex", "")))) != data.get("envelope_len"):
        errors.append(f"{name}: envelope_len does not match envelope_hex")
    for case in invalid:
        verdict = pf.verify(bytes.fromhex(case["tag_hex"]), bytes.fromhex(case["verifying_key_hex"]))
        if verdict != case.get("expect") or verdict not in PF_ATTRIBUTION_TAG_ERRORS:
            errors.append(f"{name}: invalid_tags.{case.get('name')} is {verdict}, the file says {case.get('expect')}")
    for case in openings:
        got = pf.open_tag(bytes.fromhex(case["tag_hex"]), bytes.fromhex(case["k_enc_hex"]))
        expect = case.get("expect")
        want = None if expect is None else (expect["kind"], bytes.fromhex(expect["account_id_hex"]))
        if got != want:
            errors.append(f"{name}: openings.{case.get('name')} opens {got}, the file says {want}")


TOKEN_BLINDING_SALT = b"warren/token-blinding/v1"
TOKEN_BLINDING_PURPOSES = {"browser-proxy/v1", "session/v1"}
TOKEN_BLINDING_PORT_ENTITLEMENT_PURPOSE = "port-entitlement/v1"


def check_token_blinding_port_entitlement(name: str, data: dict) -> None:
    """The port-entitlement class key: HKDF of token_blinding_v1's wallet seed
    under the shared salt, with a purpose of its own."""
    if data.get("version") != 1:
        errors.append(f"{name}: version must be 1")
        return
    if data.get("salt_utf8") != TOKEN_BLINDING_SALT.decode():
        errors.append(f"{name}: salt_utf8 must be {TOKEN_BLINDING_SALT.decode()!r}")
    if data.get("purpose") != TOKEN_BLINDING_PORT_ENTITLEMENT_PURPOSE:
        errors.append(f"{name}: purpose must be {TOKEN_BLINDING_PORT_ENTITLEMENT_PURPOSE!r}")
        return
    try:
        seed = bytes.fromhex(data["wallet"]["seed_hex"])
        key = bytes.fromhex(data["key_hex"])
        base = json.loads((ROOT / "token_blinding_v1.json").read_text(encoding="utf-8"))
    except (KeyError, TypeError, ValueError, AttributeError, OSError) as exc:
        errors.append(f"{name}: wallet or key field missing or malformed ({exc!r})")
        return
    if data["wallet"] != base.get("wallet"):
        errors.append(f"{name}: wallet must be token_blinding_v1.json's")
    if key != _hkdf_sha256(seed, TOKEN_BLINDING_SALT, data["purpose"].encode(), 32):
        errors.append(f"{name}: key_hex is not HKDF(seed, salt, purpose)")


def _hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    import hashlib
    import hmac

    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, block = b"", b""
    counter = 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def _emsa_pss_encode_sha384(message: bytes, salt: bytes, em_bits: int) -> bytes:
    import hashlib

    em_len = (em_bits + 7) // 8
    m_hash = hashlib.sha384(message).digest()
    h = hashlib.sha384(b"\x00" * 8 + m_hash + salt).digest()
    db = b"\x00" * (em_len - len(salt) - len(h) - 2) + b"\x01" + salt
    mask, counter = b"", 0
    while len(mask) < len(db):
        mask += hashlib.sha384(h + counter.to_bytes(4, "big")).digest()
        counter += 1
    masked = bytearray(a ^ b for a, b in zip(db, mask))
    masked[0] &= 0xFF >> (8 * em_len - em_bits)
    return bytes(masked) + h + b"\xbc"


def check_token_blinding(name: str, data) -> None:
    """The wallet-derived blinding vector is recomputed here from its own
    inputs, independently of both the TypeScript reference that produced it
    and the Rust port that replays it: the blinding keys and every slot's
    draws (HKDF-SHA256), the blinding factor (first modulus-wide draw reduced
    mod n, retried while not a unit above 1), the RSABSSA blinded message, the
    issuer's blind signature under the public key, and the finalized token."""
    import hashlib
    import math

    if data.get("version") != 1:
        errors.append(f"{name}: version must be 1")
        return
    if data.get("salt_utf8") != TOKEN_BLINDING_SALT.decode():
        errors.append(f"{name}: salt_utf8 must be {TOKEN_BLINDING_SALT.decode()!r}")
        return
    try:
        seed = bytes.fromhex(data["wallet"]["seed_hex"])
        issuer = data["issuer"]
        spki = bytes.fromhex(issuer["spki_hex"])
        n = int(issuer["modulus_hex"], 16)
        e = int(issuer["public_exponent_hex"], 16)
        key_id = bytes.fromhex(issuer["token_key_id_hex"])
        keys = {k["purpose"]: bytes.fromhex(k["key_hex"]) for k in data["blinding_keys"]}
        batches = data["batches"]
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        errors.append(f"{name}: wallet, issuer or keys field missing or malformed ({exc!r})")
        return
    if len(seed) != 32:
        errors.append(f"{name}: wallet.seed_hex must be 32 bytes")
    if set(keys) != TOKEN_BLINDING_PURPOSES:
        errors.append(f"{name}: blinding_keys must cover exactly {sorted(TOKEN_BLINDING_PURPOSES)}")
    for purpose, key in keys.items():
        if key != _hkdf_sha256(seed, TOKEN_BLINDING_SALT, purpose.encode(), 32):
            errors.append(f"{name}: blinding key for {purpose} is not HKDF(seed, salt, purpose)")
    if hashlib.sha256(spki).digest() != key_id:
        errors.append(f"{name}: issuer.token_key_id_hex is not sha256(spki)")
    if bytes.fromhex(issuer["modulus_hex"]) not in spki or n.bit_length() != 2048:
        errors.append(f"{name}: issuer.modulus_hex is not the 2048-bit modulus inside the spki")
    label = str(issuer.get("context_label", "")).encode()
    issuer_name = str(issuer.get("name", "")).encode()
    quota = issuer.get("quota_per_epoch")
    if not isinstance(batches, list) or not batches:
        errors.append(f"{name}: batches must be a non-empty list")
        return
    if {b.get("purpose") for b in batches} != TOKEN_BLINDING_PURPOSES:
        errors.append(f"{name}: batches must cover every purpose")
    for batch in batches:
        where = f"{name}: batch {batch.get('purpose')}@{batch.get('epoch')}"
        key = keys.get(batch.get("purpose"))
        epoch = batch.get("epoch")
        slots = batch.get("slots")
        if key is None or not isinstance(epoch, int) or not isinstance(slots, list):
            errors.append(f"{where}: unknown purpose, or epoch or slots malformed")
            continue
        context = hashlib.sha256(label + epoch.to_bytes(8, "big")).digest()
        challenge = (
            (2).to_bytes(2, "big")
            + len(issuer_name).to_bytes(2, "big")
            + issuer_name
            + bytes([len(context)])
            + context
            + (0).to_bytes(2, "big")
        )
        digest = hashlib.sha256(challenge).digest()
        if batch.get("challenge_digest_hex") != digest.hex():
            errors.append(f"{where}: challenge_digest_hex is not the epoch challenge digest")
        if [s.get("index") for s in slots] != list(range(quota)):
            errors.append(f"{where}: slots must be indices 0..quota in order")
        for slot in slots:
            swhere = f"{where} slot {slot.get('index')}"
            try:
                index = slot["index"]
                got = {k: bytes.fromhex(v) for k, v in slot.items() if k.endswith("_hex")}
            except (KeyError, TypeError, ValueError, AttributeError) as exc:
                errors.append(f"{swhere}: malformed ({exc!r})")
                continue
            block = 0

            def draw(length: int) -> bytes:
                nonlocal block
                out = b""
                while len(out) < length:
                    info = epoch.to_bytes(8, "big") + index.to_bytes(4, "big") + block.to_bytes(4, "big")
                    out += _hkdf_sha256(key, TOKEN_BLINDING_SALT, info, 32)
                    block += 1
                return out[:length]

            nonce, salt = draw(32), draw(48)
            if got.get("nonce_hex") != nonce or got.get("salt_hex") != salt:
                errors.append(f"{swhere}: nonce or salt is not the slot's first two draws")
                continue
            first = draw(256)
            r = int.from_bytes(first, "big") % n
            while r <= 1 or math.gcd(r, n) != 1:
                r = int.from_bytes(draw(256), "big") % n
            if got.get("blinding_draw_hex") != first or got.get("blinding_factor_hex") != r.to_bytes(256, "big"):
                errors.append(f"{swhere}: blinding factor is not the third draw reduced mod n")
                continue
            token_input = (2).to_bytes(2, "big") + nonce + digest + key_id
            if got.get("token_input_hex") != token_input:
                errors.append(f"{swhere}: token_input_hex is not 0x0002 || nonce || digest || key id")
            m = int.from_bytes(_emsa_pss_encode_sha384(token_input, salt, 2047), "big")
            blinded = (m * pow(r, e, n)) % n
            if got.get("blinded_hex") != blinded.to_bytes(256, "big"):
                errors.append(f"{swhere}: blinded_hex is not EMSA-PSS(token_input) * r^e mod n")
            sig = int.from_bytes(got.get("blind_signature_hex", b""), "big")
            if pow(sig, e, n) != blinded:
                errors.append(f"{swhere}: blind_signature_hex does not verify under the issuer key")
            authenticator = (sig * pow(r, -1, n)) % n
            if got.get("token_hex") != token_input + authenticator.to_bytes(256, "big"):
                errors.append(f"{swhere}: token_hex is not token_input || blind_signature * r^-1 mod n")


ROUTE_ANCHOR_INFO = b"warren/route-anchor/v1"
ROUTE_LOCATOR_INFO = b"warren/route-locator/v1"


def check_route_admission(name: str, data) -> None:
    """Recomputes the route admission vector from its inputs with the
    standard-library HPKE of hpke_x25519.py, independently of the generator's
    output and of every Warren implementation: the KEM key pair from the
    signing seed, both seals from their ephemeral ikm, the associated data,
    the derived identifiers, that both blobs open, and that every invalid
    open is refused."""
    import hashlib

    import hpke_x25519 as hpke

    if data.get("version") != 1 or data.get("sealed_len") != 81:
        errors.append(f"{name}: version must be 1 and sealed_len 81")
        return
    suite = data.get("suite", {})
    if (suite.get("mode"), suite.get("kem_id"), suite.get("kdf_id"), suite.get("aead_id")) != (0, 0x20, 1, 3):
        errors.append(f"{name}: suite must be base mode, 0x0020, 0x0001, 0x0003")
        return
    try:
        kem = data["kem_key"]
        key_id = kem["key_id"]
        seed = bytes.fromhex(kem["signing_seed_hex"])
        secret = bytes.fromhex(data["anchor_secret_hex"])
        anchor = data["anchor_seal"]
        locator = data["locator_seal"]
        derived = data["derived"]
        serial = bytes.fromhex(anchor["serial_hex"])
        exit_id = bytes.fromhex(locator["exit_id_hex"])
        cases = data["invalid_opens"]
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        errors.append(f"{name}: field missing or malformed ({exc!r})")
        return
    if len(seed) != 32 or len(secret) != 32 or len(serial) != 32 or len(exit_id) != 16:
        errors.append(f"{name}: seed, secret and serial must be 32 bytes, the exit id 16")
        return
    info = b"warren/route-kem/v1" + bytes([key_id])
    ikm = hpke.hkdf_expand(hpke.hkdf_extract(b"", seed), info, 32)
    sk, pk = hpke.derive_key_pair(ikm)
    if kem.get("hkdf_salt_hex") != "" or kem.get("hkdf_info_hex") != info.hex():
        errors.append(f"{name}: kem_key salt must be empty and info 'warren/route-kem/v1' || key_id")
    if (kem.get("ikm_hex"), kem.get("sk_hex"), kem.get("pk_hex")) != (ikm.hex(), sk.hex(), pk.hex()):
        errors.append(f"{name}: kem_key ikm, sk or pk is not HKDF then DeriveKeyPair of the signing seed")

    def check_seal(label: str, seal: dict, info_bytes: bytes, aad: bytes) -> None:
        if seal.get("info_utf8") != info_bytes.decode() or seal.get("aad_hex") != aad.hex():
            errors.append(f"{name}: {label} info or aad is not the doc 107 layout")
        enc, ct = hpke.seal_base(pk, info_bytes, aad, secret, bytes.fromhex(seal.get("eph_ikm_hex", "")))
        sealed = bytes([key_id]) + enc + ct
        if (seal.get("enc_hex"), seal.get("ct_hex"), seal.get("sealed_hex")) != (enc.hex(), ct.hex(), sealed.hex()):
            errors.append(f"{name}: {label} enc, ct or sealed is not the HPKE seal of the anchor secret")
        if hpke.open_base(sk, enc, info_bytes, aad, ct) != secret:
            errors.append(f"{name}: {label} does not open back to the anchor secret")

    check_seal("anchor_seal", anchor, ROUTE_ANCHOR_INFO, ROUTE_ANCHOR_INFO + serial)
    check_seal("locator_seal", locator, ROUTE_LOCATOR_INFO, ROUTE_LOCATOR_INFO + exit_id)

    anchor_ref = hashlib.sha256(b"warren/route-anchor-ref/v1" + secret).digest()
    route_exit = bytes.fromhex(derived.get("exit_id_hex", ""))
    route_serial = hashlib.sha256(b"warren/route-serial/v1" + anchor_ref + route_exit).digest()
    if derived.get("anchor_ref_hex") != anchor_ref.hex() or derived.get("route_serial_hex") != route_serial.hex():
        errors.append(f"{name}: derived anchor_ref or route_serial is not the doc 107 section 6.4 hash")

    if not isinstance(cases, list) or not cases:
        errors.append(f"{name}: invalid_opens must be a non-empty list")
        return
    for case in cases:
        blob = bytes.fromhex(case.get("sealed_hex", ""))
        if case.get("open_as") == "anchor":
            info_bytes = ROUTE_ANCHOR_INFO
            aad = ROUTE_ANCHOR_INFO + bytes.fromhex(case.get("serial_hex", ""))
        elif case.get("open_as") == "locator":
            info_bytes = ROUTE_LOCATOR_INFO
            aad = ROUTE_LOCATOR_INFO + bytes.fromhex(case.get("exit_id_hex", ""))
        else:
            errors.append(f"{name}: invalid_opens.{case.get('name')} open_as must be anchor or locator")
            continue
        opened = None
        if len(blob) == 81 and blob[0] == key_id:
            opened = hpke.open_base(sk, blob[1:33], info_bytes, aad, blob[33:])
        if opened is not None:
            errors.append(f"{name}: invalid_opens.{case.get('name')} opens, it must be refused")


ROUTE_KEM_SIG_DOMAIN = b"warren/route-kem-sig/v1"
ROUTE_KEM_SIG_OUTCOMES = {"bad_signature", "expired", "unsigned", "malformed"}


def _route_kem_verdict(server_pk: bytes, block, now: int) -> str:
    """What a client concludes from one route_admission block: `ok` or the
    outcome that refuses its key, recomputed with ed25519_ref."""
    import ed25519_ref

    signed = block.get("kem_signature")
    if signed is None:
        return "unsigned"
    signature = bytes.fromhex(signed["signature_hex"])
    if len(signature) != 64:
        return "malformed"
    if now >= signed["valid_until"]:
        return "expired"
    msg = (
        ROUTE_KEM_SIG_DOMAIN
        + block["version"].to_bytes(4, "big")
        + bytes([block["kem_key_id"]])
        + bytes.fromhex(block["kem_pubkey_hex"])
        + signed["valid_until"].to_bytes(8, "big")
    )
    return "ok" if ed25519_ref.verify(server_pk, msg, signature) else "bad_signature"


def check_route_kem_signature(name: str, data) -> None:
    """Recomputes the route KEM signature vector with the standard-library
    Ed25519 of ed25519_ref.py and the HPKE of hpke_x25519.py, independently
    of the generator's signer and of every Warren implementation: the server
    key from the seed, the KEM key the same seed derives, the 68-byte message,
    the deterministic signature, the served block, and the outcome of every
    invalid case."""
    import ed25519_ref
    import hpke_x25519 as hpke

    if data.get("version") != 1 or data.get("domain_utf8") != ROUTE_KEM_SIG_DOMAIN.decode():
        errors.append(f"{name}: version must be 1 and the domain 'warren/route-kem-sig/v1'")
        return
    try:
        seed = bytes.fromhex(data["signer"]["signing_seed_hex"])
        server_pk = bytes.fromhex(data["signer"]["server_pubkey_hex"])
        kem = data["kem_key"]
        key_id = kem["key_id"]
        kem_pk = bytes.fromhex(kem["pk_hex"])
        valid_until = data["valid_until"]
        verify_at = data["verify_at"]
        served = json.loads(data["route_admission_json"])
        cases = data["invalid"]
    except (KeyError, TypeError, ValueError, AttributeError, json.JSONDecodeError) as exc:
        errors.append(f"{name}: field missing or malformed ({exc!r})")
        return
    if ed25519_ref.public_key(seed) != server_pk:
        errors.append(f"{name}: signer.server_pubkey_hex is not the Ed25519 key of the seed")
    ikm = hpke.hkdf_expand(hpke.hkdf_extract(b"", seed), b"warren/route-kem/v1" + bytes([key_id]), 32)
    if kem.get("signing_seed_hex") != seed.hex() or hpke.derive_key_pair(ikm)[1] != kem_pk:
        errors.append(f"{name}: kem_key.pk_hex is not the route KEM key the signing seed derives")
    msg = ROUTE_KEM_SIG_DOMAIN + (1).to_bytes(4, "big") + bytes([key_id]) + kem_pk + valid_until.to_bytes(8, "big")
    if data.get("message_hex") != msg.hex() or data.get("message_len") != len(msg) or len(msg) != 68:
        errors.append(f"{name}: message_hex is not domain || version BE || key_id || kem_pk || valid_until BE")
    signature = ed25519_ref.sign(seed, msg)
    if data.get("signature_hex") != signature.hex():
        errors.append(f"{name}: signature_hex is not the Ed25519 signature of message_hex under the seed")
    expected_block = {
        "version": 1,
        "kem_key_id": key_id,
        "kem_pubkey_hex": kem_pk.hex(),
        "max_routes_per_anchor": served.get("max_routes_per_anchor"),
        "exit_ids_hex": served.get("exit_ids_hex"),
        "kem_signature": {"valid_until": valid_until, "signature_hex": signature.hex()},
    }
    if served != expected_block or list(served.keys()) != list(expected_block.keys()):
        errors.append(f"{name}: route_admission_json is not the served block in its field order")
    if json.dumps(served, separators=(",", ":")) != data["route_admission_json"]:
        errors.append(f"{name}: route_admission_json is not the compact serialisation")
    if not verify_at < valid_until or _route_kem_verdict(server_pk, served, verify_at) != "ok":
        errors.append(f"{name}: the served block does not verify at verify_at")

    if not isinstance(cases, list) or not cases:
        errors.append(f"{name}: invalid must be a non-empty list")
        return
    names = [c.get("name") for c in cases if isinstance(c, dict)]
    if len(names) != len(cases) or len(set(names)) != len(names):
        errors.append(f"{name}: invalid entries must be objects with unique names")
    seen = set()
    for case in cases:
        expect = case.get("expect")
        if expect not in ROUTE_KEM_SIG_OUTCOMES:
            errors.append(f"{name}: invalid.{case.get('name')} expects {expect!r}, not one of {sorted(ROUTE_KEM_SIG_OUTCOMES)}")
            continue
        seen.add(expect)
        try:
            verdict = _route_kem_verdict(server_pk, case["block"], case["now"])
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            errors.append(f"{name}: invalid.{case.get('name')} is malformed ({exc!r})")
            continue
        if verdict != expect:
            errors.append(f"{name}: invalid.{case.get('name')} gives {verdict}, expected {expect}")
    if seen != ROUTE_KEM_SIG_OUTCOMES:
        errors.append(f"{name}: invalid must exercise every outcome {sorted(ROUTE_KEM_SIG_OUTCOMES)}")


DEVICE_REVOCATION_DOMAIN = b"warren/device-revocation/v1"
DEVICE_REVOCATION_OUTCOMES = {"unsigned", "malformed", "bad_signature"}


def _device_revocation_verdict(wallet_pk: bytes, device_id: bytes, refusal) -> str:
    """What the revoked device concludes from a 403 device_revoked body: `ok`
    (it may erase its identity) or the outcome that makes it keep it,
    recomputed with ed25519_ref."""
    import ed25519_ref

    revocation = refusal.get("revocation")
    if revocation is None:
        return "unsigned"
    try:
        signature = bytes.fromhex(revocation["signature_hex"])
    except ValueError:
        return "malformed"
    if len(signature) != 64:
        return "malformed"
    msg = DEVICE_REVOCATION_DOMAIN + wallet_pk + device_id + revocation["revoked_at_unix_secs"].to_bytes(8, "big")
    return "ok" if ed25519_ref.verify(wallet_pk, msg, signature) else "bad_signature"


def check_bip39_wordlists(name: str, data) -> None:
    """Recomputes every accepted phrase's seed and Warren key from its text
    (NFKD, whitespace-split, PBKDF2-HMAC-SHA512 under salt "mnemonic"), and
    checks the list order starts with English. Which list accepts a phrase
    needs the ten wordlists, which this repo does not carry: the generator
    checks that against bitcoin/bips at a pinned commit."""
    import gen_bip39_wordlists_v1 as gen

    if data.get("list_order", [None])[0] != "english" or len(data.get("list_order", [])) != 10:
        errors.append(f"{name}: list_order must name the ten lists, English first")
    for vector in data.get("accept", []):
        bip39_seed = gen.seed(vector["mnemonic"])
        if vector["bip39_seed_hex"] != bip39_seed.hex() or vector["seed_hex"] != bip39_seed[:32].hex():
            errors.append(f"{name}: {vector['name']} seed does not match its text")
        if vector["pubkey_hex"] != gen.warren_pubkey(bip39_seed).hex():
            errors.append(f"{name}: {vector['name']} pubkey does not match its seed")
        if vector["words"] != len(vector["mnemonic"].split()):
            errors.append(f"{name}: {vector['name']} word count is wrong")
    if not data.get("refuse"):
        errors.append(f"{name}: no refused phrase")


def check_device_revocation(name: str, data) -> None:
    """Recomputes the signed device revocation vector with the standard-library
    Ed25519 of ed25519_ref.py, independently of the generator's signer and of
    every Warren implementation: the wallet key from the seed, the 83-byte
    message, the deterministic signature, the request and refusal bodies, and
    the outcome of every invalid case."""
    import ed25519_ref

    if data.get("version") != 1 or data.get("domain_utf8") != DEVICE_REVOCATION_DOMAIN.decode():
        errors.append(f"{name}: version must be 1 and the domain 'warren/device-revocation/v1'")
        return
    try:
        seed = bytes.fromhex(data["wallet"]["signing_seed_hex"])
        wallet_pk = bytes.fromhex(data["wallet"]["pubkey_hex"])
        device_id = bytes.fromhex(data["device_id"]["bytes_hex"])
        b64 = data["device_id"]["b64url"]
        revoked_at = data["revoked_at_unix_secs"]
        request = json.loads(data["revocation_request_json"])
        refusal = json.loads(data["refusal_json"])
        cases = data["invalid"]
    except (KeyError, TypeError, ValueError, AttributeError, json.JSONDecodeError) as exc:
        errors.append(f"{name}: field missing or malformed ({exc!r})")
        return
    import base64

    if len(device_id) != 16 or base64.urlsafe_b64encode(device_id).decode().rstrip("=") != b64:
        errors.append(f"{name}: device_id.b64url is not the unpadded base64url of its 16 bytes")
    if ed25519_ref.public_key(seed) != wallet_pk:
        errors.append(f"{name}: wallet.pubkey_hex is not the Ed25519 key of the seed")
    msg = DEVICE_REVOCATION_DOMAIN + wallet_pk + device_id + revoked_at.to_bytes(8, "big")
    if data.get("message_hex") != msg.hex() or data.get("message_len") != len(msg) or len(msg) != 83:
        errors.append(f"{name}: message_hex is not domain || wallet key || device id || revoked_at BE")
    signature = ed25519_ref.sign(seed, msg)
    if data.get("signature_hex") != signature.hex():
        errors.append(f"{name}: signature_hex is not the Ed25519 signature of message_hex under the wallet seed")
    expected_request = {"revoked_at_unix_secs": revoked_at, "signature_hex": signature.hex()}
    if request != expected_request or list(request.keys()) != list(expected_request.keys()):
        errors.append(f"{name}: revocation_request_json is not the statement in its field order")
    expected_refusal = {"error": "device_revoked", "revocation": expected_request}
    if refusal != expected_refusal or list(refusal.keys()) != list(expected_refusal.keys()):
        errors.append(f"{name}: refusal_json is not the device_revoked body carrying the statement")
    for field, value in (("revocation_request_json", request), ("refusal_json", refusal)):
        if json.dumps(value, separators=(",", ":")) != data[field]:
            errors.append(f"{name}: {field} is not the compact serialisation")
    if _device_revocation_verdict(wallet_pk, device_id, refusal) != "ok":
        errors.append(f"{name}: the refusal's statement does not verify for its device")

    if not isinstance(cases, list) or not cases:
        errors.append(f"{name}: invalid must be a non-empty list")
        return
    names = [c.get("name") for c in cases if isinstance(c, dict)]
    if len(names) != len(cases) or len(set(names)) != len(names):
        errors.append(f"{name}: invalid entries must be objects with unique names")
    seen = set()
    for case in cases:
        expect = case.get("expect")
        if expect not in DEVICE_REVOCATION_OUTCOMES:
            errors.append(f"{name}: invalid.{case.get('name')} expects {expect!r}, not one of {sorted(DEVICE_REVOCATION_OUTCOMES)}")
            continue
        seen.add(expect)
        try:
            verdict = _device_revocation_verdict(wallet_pk, device_id, json.loads(case["refusal_json"]))
        except (KeyError, TypeError, ValueError, AttributeError, json.JSONDecodeError) as exc:
            errors.append(f"{name}: invalid.{case.get('name')} is malformed ({exc!r})")
            continue
        if verdict != expect:
            errors.append(f"{name}: invalid.{case.get('name')} gives {verdict}, expected {expect}")
        if json.loads(case["refusal_json"]).get("error") != "device_revoked":
            errors.append(f"{name}: invalid.{case.get('name')} must keep the device_revoked error string")
    if seen != DEVICE_REVOCATION_OUTCOMES:
        errors.append(f"{name}: invalid must exercise every outcome {sorted(DEVICE_REVOCATION_OUTCOMES)}")


def check_control_discriminants(name: str, data) -> None:
    """A control vector that names its discriminant must carry it as the byte
    after the marker and version, so an appended variant can never renumber
    the earlier ones unnoticed."""
    for vector in data.get("vectors", []):
        if "discriminant" not in vector:
            continue
        raw = bytes.fromhex(vector.get("bytes_hex", ""))
        if raw[:3] != bytes([0xC0, 0x03, vector["discriminant"]]):
            errors.append(f"{name}: {vector.get('name')} does not start with c0 03 and its discriminant")


def check_session_binding(name: str, data) -> None:
    """Recompute the dated proof of possession with ed25519_ref and pin the
    control discriminants of session_binding_v1.json."""
    import ed25519_ref

    pop = data.get("pop_v3", {})
    try:
        context = bytes.fromhex(pop["context_hex"])
        preimage = (
            context
            + bytes.fromhex(pop["exit_id_hex"])
            + bytes.fromhex(pop["encapsulated_key_hex"])
            + int(pop["client_unix_secs"]).to_bytes(8, "big")
        )
        seed = bytes.fromhex(pop["signing_key_seed_hex"])
        signature = bytes.fromhex(pop["signature_hex"])
    except (KeyError, TypeError, ValueError) as exc:
        errors.append(f"{name}: pop_v3 is malformed ({exc!r})")
        return
    if context != pop.get("context_utf8", "").encode() or context != b"warren/multihop/pop/v3":
        errors.append(f"{name}: pop_v3 context is not warren/multihop/pop/v3")
    if preimage.hex() != pop.get("preimage_hex"):
        errors.append(f"{name}: pop_v3 preimage is not context || exit_id || key || time (u64 BE)")
    if ed25519_ref.sign(seed, preimage) != signature:
        errors.append(f"{name}: pop_v3 signature does not recompute from its seed")
    check_control_discriminants(name, data.get("control", {}))
    tags = sorted(v.get("discriminant") for v in data.get("control", {}).get("vectors", []))
    if sorted(set(tags)) != [17, 18, 19, 20, 21]:
        errors.append(f"{name}: control must cover the discriminants 17 to 21, got {tags}")
    freshness = data.get("freshness", {})
    if freshness.get("retention_secs") != 2 * freshness.get("skew_secs", 0):
        errors.append(f"{name}: retention_secs must be twice skew_secs")


def check_custom_exit_string(name: str, data) -> None:
    """Rewrite every valid exit string from its fields and replay every
    string through exit_string_ref, an independent reader: a valid one must
    read, a refused one must give its reason code. The registry lengths come
    from kem_suite_v1.json and sig_suite_v1.json."""
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
    import exit_string_ref

    if data.get("schema") != "custom_exit_string/v1":
        errors.append(f"{name}: schema is not custom_exit_string/v1")
        return
    kem = json.loads((ROOT / "kem_suite_v1.json").read_text(encoding="utf-8"))
    sig = json.loads((ROOT / "sig_suite_v1.json").read_text(encoding="utf-8"))
    kem_lengths = {
        e["id"]: e["public_key_len"] for e in kem["registry"] if e.get("status") == "implemented"
    }
    sig_lengths = {e["id"]: e["public_key_len"] for e in sig["registry"]}
    prefix, checksum_len = data["prefix"], data["checksum_len"]
    for case in data.get("valid", []):
        written = exit_string_ref.write(
            prefix,
            bytes.fromhex(case["exit_id_hex"]),
            [(k["sig_alg"], bytes.fromhex(k["public_key_hex"])) for k in case["identity_keys"]],
            [(k["kem_suite"], bytes.fromhex(k["public_key_hex"])) for k in case["seal_keys"]],
            checksum_len,
        )
        if written != case["exit_string"]:
            errors.append(f"{name}: {case['name']}: exit_string is not the layout of its fields")
        verdict = exit_string_ref.read(
            case["exit_string"], prefix, checksum_len, kem_lengths, sig_lengths
        )
        if verdict is not None:
            errors.append(f"{name}: {case['name']}: the reference refuses it ({verdict})")
    for case in data.get("invalid", []):
        verdict = exit_string_ref.read(
            case["exit_string"], prefix, checksum_len, kem_lengths, sig_lengths
        )
        if verdict != case["reason"]:
            errors.append(
                f"{name}: {case['name']}: the reference gives {verdict}, the file {case['reason']}"
            )


def check_kem_suite(name: str, data) -> None:
    """Pin the KemSuite registry: ids 1 upward with no gap, every implemented
    suite below every reserved one (ids order by strength), one frame version
    per implemented suite, and the seal-floor refusal as SetupRefused code 4."""
    if data.get("schema") != "kem_suite/v1":
        errors.append(f"{name}: schema is not kem_suite/v1")
    registry = data.get("registry", [])
    ids = [entry.get("id") for entry in registry]
    if ids != list(range(1, len(ids) + 1)):
        errors.append(f"{name}: registry ids must run from 1 with no gap, got {ids}")
    statuses = [entry.get("status") for entry in registry]
    if any(s not in ("implemented", "reserved") for s in statuses):
        errors.append(f"{name}: a registry status is neither implemented nor reserved")
    if "reserved" in statuses and "implemented" in statuses[statuses.index("reserved"):]:
        errors.append(f"{name}: an implemented suite follows a reserved id")
    implemented = [e for e in registry if e.get("status") == "implemented"]
    text_id_grammar = re.compile(r"^[a-z0-9]+(_[a-z0-9]+)*$")
    for entry in registry:
        implemented_entry = entry.get("status") == "implemented"
        for field in ("frame_version", "public_key_len", "ciphertext_len"):
            value = entry.get(field)
            if implemented_entry != (isinstance(value, int) and value > 0):
                errors.append(f"{name}: id {entry.get('id')} {field} must be set exactly when implemented")
        text_id = entry.get("text_id")
        if implemented_entry != isinstance(text_id, str):
            errors.append(f"{name}: id {entry.get('id')} text_id must be set exactly when implemented")
        elif isinstance(text_id, str) and not text_id_grammar.match(text_id):
            errors.append(f"{name}: id {entry.get('id')} text_id is not lowercase with underscores")
        families = entry.get("families")
        valid_families = isinstance(families, list) and families and all(
            isinstance(f, str) and text_id_grammar.match(f) for f in families
        )
        if implemented_entry != bool(valid_families):
            errors.append(f"{name}: id {entry.get('id')} families must be set exactly when implemented")
    text_ids = [e.get("text_id") for e in implemented]
    if len(set(text_ids)) != len(text_ids):
        errors.append(f"{name}: two implemented suites share a text id")
    versions = [e["frame_version"] for e in implemented if isinstance(e.get("frame_version"), int)]
    if len(set(versions)) != len(versions):
        errors.append(f"{name}: two implemented suites share a frame version")
    if implemented and data.get("strongest_implemented") != implemented[-1].get("id"):
        errors.append(f"{name}: strongest_implemented is not the highest implemented id")
    if set(data.get("unknown_ids", [])) & set(ids):
        errors.append(f"{name}: an unknown id is in the registry")
    control = data.get("control", {})
    check_control_discriminants(name, control)
    for vector in control.get("vectors", []):
        raw = bytes.fromhex(vector.get("bytes_hex", ""))
        if raw != bytes([0xC0, 0x03, 20, vector.get("reason_code", -1) & 0xFF]):
            errors.append(f"{name}: {vector.get('name')} is not SetupRefused with its reason_code")


def check_client_floor(name: str, data) -> None:
    """Recompute every client case of the signed client floor from the KemSuite
    registry of kem_suite_v1.json and the ordered key-exchange names: a member
    raises its floor only upward, keeps it at or below, is refused alone when
    unreadable, and an absent member changes nothing. Recompute the text the
    server serves from its two variables, and the values that refuse its start."""
    if data.get("schema") != "client_floor/v1":
        errors.append(f"{name}: schema is not client_floor/v1")
    registry = json.loads((ROOT / "kem_suite_v1.json").read_text(encoding="utf-8"))["registry"]
    implemented = [e["id"] for e in registry if e.get("status") == "implemented"]
    names = data.get("kx_floor_names", [])
    if not names or len(set(names)) != len(names):
        errors.append(f"{name}: kx_floor_names must be a non-empty list of distinct names")

    def apply(held: int, value, readable, rank):
        if value is None:
            return held, "absent"
        if not readable(value):
            return held, "refused"
        if rank(value) > rank(held):
            return value, "raised"
        return held, "kept"

    seal_readable = lambda v: isinstance(v, int) and v in implemented  # noqa: E731
    kx_readable = lambda v: isinstance(v, str) and v in names  # noqa: E731
    for case in data.get("cases", []):
        held = dict(case.get("start", {}))
        if not seal_readable(held.get("min_seal_suite")) or not kx_readable(held.get("min_tls_kx")):
            errors.append(f"{name}: {case.get('name')} starts at a floor a client cannot hold")
            continue
        for index, document in enumerate(case.get("documents", [])):
            at = f"{name}: {case.get('name')} document {index}"
            text = document.get("client_floor_json")
            member = {} if text is None else json.loads(text)
            if text is not None and text != json.dumps(member, separators=(",", ":")):
                errors.append(f"{at}: client_floor_json is not compact JSON")
            seal, seal_word = apply(held["min_seal_suite"], member.get("min_seal_suite"),
                                    seal_readable, lambda v: v)
            kx, kx_word = apply(held["min_tls_kx"], member.get("min_tls_kx"),
                                kx_readable, names.index)
            held = {"min_seal_suite": seal, "min_tls_kx": kx}
            if document.get("outcome") != {"min_seal_suite": seal_word, "min_tls_kx": kx_word}:
                errors.append(f"{at}: outcome is not the recomputed one")
            if document.get("floors") != held:
                errors.append(f"{at}: floors are not the recomputed ones")

    for case in data.get("server", []):
        at = f"{name}: server {case.get('name')}"
        env = case.get("env", {})
        seal_raw = env.get("WARREN_CLIENT_MIN_SEAL_SUITE", "")
        kx_raw = env.get("WARREN_CLIENT_MIN_TLS_KX", "")
        member, refused = {}, False
        if seal_raw:
            if (seal_raw.isdigit() and str(int(seal_raw)) == seal_raw
                    and int(seal_raw) in implemented):
                member["min_seal_suite"] = int(seal_raw)
            else:
                refused = True
        if kx_raw:
            if kx_raw in names:
                member["min_tls_kx"] = kx_raw
            else:
                refused = True
        if refused:
            if case.get("start_refused") is not True or "client_floor_json" in case:
                errors.append(f"{at}: the start must be refused, with no served member")
            continue
        served = json.dumps(member, separators=(",", ":")) if member else None
        if case.get("start_refused") or case.get("client_floor_json", "missing") != served:
            errors.append(f"{at}: client_floor_json is not the recomputed member")


TOKEN_INPUT_LEN = 2 + 32 + 32 + 32


def check_token_suite(name: str, data) -> None:
    """Pin the TokenSuite registry: ids 1 upward with no gap, lengths set
    exactly when implemented and consistent with each other, each id written
    big-endian as the token type, and every token of the blinding vectors
    starting with an implemented id and as long as that suite's token."""
    if data.get("schema") != "token_suite/v1":
        errors.append(f"{name}: schema is not token_suite/v1")
    registry = data.get("registry", [])
    ids = [entry.get("id") for entry in registry]
    if ids != list(range(1, len(ids) + 1)):
        errors.append(f"{name}: registry ids must run from 1 with no gap, got {ids}")
    families = {f.get("text_id"): f.get("class") for f in data.get("families", [])}
    if any(c not in ("classical", "post_quantum") for c in families.values()):
        errors.append(f"{name}: a family class is neither classical nor post_quantum")
    text_id_grammar = re.compile(r"^[a-z0-9]+(_[a-z0-9]+)*$")
    implemented = {}
    for entry in registry:
        where = f"{name}: id {entry.get('id')}"
        status = entry.get("status")
        if status not in ("implemented", "reserved"):
            errors.append(f"{where} status is neither implemented nor reserved")
            continue
        is_implemented = status == "implemented"
        for field in ("modulus_bits", "authenticator_len", "token_len"):
            value = entry.get(field)
            if is_implemented != (isinstance(value, int) and value > 0):
                errors.append(f"{where} {field} must be set exactly when implemented")
        text_id = entry.get("text_id")
        if is_implemented != isinstance(text_id, str):
            errors.append(f"{where} text_id must be set exactly when implemented")
        elif isinstance(text_id, str) and not text_id_grammar.match(text_id):
            errors.append(f"{where} text_id is not lowercase with underscores")
        if isinstance(entry.get("id"), int) and entry.get("token_type_be_hex") != entry["id"].to_bytes(2, "big").hex():
            errors.append(f"{where} token_type_be_hex is not the id as a big-endian u16")
        if not is_implemented:
            continue
        suite_families = entry.get("families")
        if not isinstance(suite_families, list) or not suite_families or any(f not in families for f in suite_families):
            errors.append(f"{where} families must name families of the file")
        if entry.get("modulus_bits") != 8 * entry.get("authenticator_len", 0):
            errors.append(f"{where} modulus_bits is not eight times authenticator_len")
        if entry.get("token_len") != TOKEN_INPUT_LEN + entry.get("authenticator_len", 0):
            errors.append(f"{where} token_len is not token_input ({TOKEN_INPUT_LEN}) plus the authenticator")
        implemented[entry["id"]] = entry
    if set(data.get("unknown_ids", [])) & set(ids):
        errors.append(f"{name}: an unknown id is in the registry")
    for other in ("token_blinding_v1.json", "token_blinding_port_entitlement_v1.json"):
        path = ROOT / other
        if not path.exists():
            continue
        for batch in json.loads(path.read_text()).get("batches", []):
            for slot in batch.get("slots", []):
                token = bytes.fromhex(slot.get("token_hex", ""))
                suite = implemented.get(int.from_bytes(token[:2], "big"))
                if suite is None or len(token) != suite["token_len"]:
                    errors.append(f"{name}: a token of {other} is not a token of an implemented suite")


def _sig_row(row) -> dict:
    import sigsuite_ref as ref

    policy = next(k for k, v in ref.POLICIES.items() if v[0] == row["policy"])
    if any(a not in row["accepted"] for a in row["offered"]):
        raise ValueError("a row offers a suite it does not accept")
    return dict(policy=policy, accepted=[ref.BY_TEXT[a] for a in row["accepted"] if a in ref.BY_TEXT], retired=row["retired"])


def _sig_anchor_keys(keys) -> list:
    import sigsuite_ref as ref

    return [(ref.BY_TEXT[k["alg"]], k["purpose"], bytes.fromhex(k["public_key_hex"])) for k in keys]


def check_sig_suite(name: str, data) -> None:
    """Pin the SigAlg and SigPolicy registries to sigsuite_ref, recompute every
    key id, the bound message and each key holder's derivation."""
    import sigsuite_ref as ref

    if data.get("schema") != "sig_suite/v1":
        errors.append(f"{name}: schema is not sig_suite/v1")
    families = {f["text_id"]: f["class"] for f in data.get("families", [])}
    if families != ref.FAMILY_CLASS:
        errors.append(f"{name}: families differ from the reference")
    for entry in data.get("registry", []):
        want = ref.ALGS.get(entry.get("id"))
        got = (entry.get("text_id"), entry.get("families"), entry.get("public_key_len"),
               entry.get("max_signature_len"), entry.get("key_material_len"))
        if want is None or got != want[:5] or entry.get("status") != "implemented":
            errors.append(f"{name}: registry id {entry.get('id')} differs from the reference")
    if sorted(e.get("id") for e in data.get("registry", [])) != sorted(ref.ALGS):
        errors.append(f"{name}: registry ids differ from the reference")
    if set(data.get("unknown_ids", [])) & set(ref.ALGS) or set(data.get("unknown_text_ids", [])) & set(ref.BY_TEXT):
        errors.append(f"{name}: an unknown id is in the registry")
    for policy in data.get("policies", []):
        if ref.POLICIES.get(policy.get("id")) != (policy.get("text_id"), policy.get("clauses")):
            errors.append(f"{name}: policy {policy.get('id')} differs from the reference")
    if set(data.get("unknown_policy_ids", [])) & set(ref.POLICIES):
        errors.append(f"{name}: an unknown policy id is in the registry")
    for kid in data.get("key_ids", []):
        alg = ref.BY_TEXT[kid["alg"]]
        if ref.key_id(alg, bytes.fromhex(kid["public_key_hex"])).hex() != kid["key_id_hex"]:
            errors.append(f"{name}: key id of a {kid['alg']} key does not match")
    bound = data.get("bound_message", {})
    if ref.bound_message(bytes.fromhex(bound.get("body_hex", ""))).hex() != bound.get("bound_message_hex"):
        errors.append(f"{name}: bound_message does not match")
    for holder in data.get("holder_key_derivation", []):
        alg = ref.BY_TEXT[holder["alg"]]
        salt, info = ref.derivation_labels(holder["key_class"], alg, holder["purpose"])
        material = ref.derive(bytes.fromhex(holder["seed_hex"]), holder["key_class"], alg, holder["purpose"])
        if (salt.decode(), info.decode(), material.hex()) != (holder["hkdf_salt"], holder["hkdf_info"], holder["key_material_hex"]):
            errors.append(f"{name}: {holder['key_class']} {holder['alg']} derivation does not match")
        elif ref.public_key(alg, material).hex() != holder["public_key_hex"]:
            errors.append(f"{name}: {holder['key_class']} {holder['alg']} public key does not match")


def check_composite_sig(name: str, data) -> None:
    """Recompute every composite verdict with sigsuite_ref (RFC 10073, empty
    ctx) and the public key from its key material."""
    import mldsa_ref
    import sigsuite_ref as ref

    if data.get("schema") != "composite_sig/v1":
        errors.append(f"{name}: schema is not composite_sig/v1")
    for combo in data.get("combinations", []):
        alg = ref.BY_TEXT[combo["alg"]]
        pk = bytes.fromhex(combo["public_key_hex"])
        if ref.public_key(alg, bytes.fromhex(combo["key_material_hex"])) != pk:
            errors.append(f"{name}: {combo['alg']} public key does not match its key material")
        for case in combo.get("cases", []):
            got = ref.verify(alg, pk, bytes.fromhex(case["message_hex"]), bytes.fromhex(case["signature_hex"]))
            if got != case["valid"]:
                errors.append(f"{name}: {combo['alg']} {case['name']} verdict does not match")
        for case in combo.get("component_cases", []):
            msg, sig = bytes.fromhex(case["message_hex"]), bytes.fromhex(case["signature_hex"])
            cpk, ctx = bytes.fromhex(case["public_key_hex"]), bytes.fromhex(case["ctx_hex"])
            if case["component"].startswith("ML-DSA"):
                got = mldsa_ref.verify(case["component"], cpk, msg, sig, ctx)
            else:
                got = ref.verify(1, cpk, msg, sig) if case["component"] == "ed25519" else ref.p384_ref.verify(cpk, msg, sig)
            if got != case["valid"]:
                errors.append(f"{name}: {combo['alg']} {case['name']} verdict does not match")


def check_rfc10073_copy(name: str, data) -> None:
    """The copy of RFC 10073 Appendix E still verifies under the references."""
    import base64

    import mldsa_ref
    import sigsuite_ref as ref

    m, ctx = base64.b64decode(data["m"]), base64.b64decode(data["ctx"])
    combos = {"id-MLDSA65-Ed25519-SHA512": 2, "id-MLDSA87-ECDSA-P384-SHA512": 3}
    for test in data.get("tests", []):
        pk = base64.b64decode(test["pk"])
        s, s_ctx = base64.b64decode(test["s"]), base64.b64decode(test["sWithContext"])
        if test["tcId"] in combos:
            ok = ref.verify(combos[test["tcId"]], pk, m, s) and ref.verify(combos[test["tcId"]], pk, m, s_ctx, ctx)
        else:
            ok = mldsa_ref.verify(test["tcId"][3:], pk, m, s, b"") and mldsa_ref.verify(test["tcId"][3:], pk, m, s_ctx, ctx)
        if not ok:
            errors.append(f"{name}: {test['tcId']} does not verify")


def check_sigset(name: str, data) -> None:
    """Recompute every set verdict and every decoding verdict with sigsuite_ref."""
    import sigsuite_ref as ref

    if data.get("schema") != "sigset/v1":
        errors.append(f"{name}: schema is not sigset/v1")
    body = bytes.fromhex(data["body_hex"])
    anchor = _sig_anchor_keys(data["anchor"])
    for case in data.get("cases", []):
        purposes = ("objects",) if case["verify_as"] == "objects" else ("objects", "succession_only")
        got = ref.evaluate_set(anchor, _sig_row(case["row"]), body, ref.decode_set(bytes.fromhex(case["set_hex"])), purposes)
        want = None if case["verdict"] == "valid" else (case["verdict"]["requirement"], case["verdict"]["reason"])
        if got != want:
            errors.append(f"{name}: {case['name']} verdict does not match ({got})")
    for case in data.get("binary_cases", []):
        try:
            ref.decode_set(bytes.fromhex(case["set_hex"]))
            got = "decodes"
        except ValueError:
            got = "malformed"
        if got != case["verdict"]:
            errors.append(f"{name}: {case['name']} decoding verdict does not match")
    for case in data.get("json_entry_cases", []):
        alg = case["entry"].get("alg")
        kid = case["entry"].get("key_id_hex", "")
        if not isinstance(alg, str) or not alg or len(kid) != 16:
            got = "malformed"
        else:
            got = "ignored" if alg not in ref.BY_TEXT else "kept"
        if got != case["verdict"]:
            errors.append(f"{name}: {case['name']} entry verdict does not match")


def check_succession(name: str, data) -> None:
    """Replay every chain with sigsuite_ref and compare refusal and reached
    anchor; recompute the verdicts on objects signed after a replay."""
    import sigsuite_ref as ref

    if data.get("schema") != "succession/v1":
        errors.append(f"{name}: schema is not succession/v1")
    statements = {k: bytes.fromhex(v) for k, v in data.get("signed_statements", {}).items()}

    def state(a):
        return dict(subject=bytes.fromhex(a["subject_hex"]), generation=a["generation"], keys=_sig_anchor_keys(a["keys"]))

    for case in data.get("cases", []):
        reached, refusal = ref.replay(state(case["start"]), _sig_row(case["row"]), [statements[c] for c in case["chain"]])
        if refusal != case["refusal"] or (case["verdict"] == "valid") != (refusal is None):
            errors.append(f"{name}: {case['name']} refusal does not match ({refusal})")
        if reached != state(case["reached"]) or reached["generation"] != case["reached_generation"]:
            errors.append(f"{name}: {case['name']} reached anchor does not match")
    for obj in data.get("objects", []):
        got = ref.evaluate_set(_sig_anchor_keys(obj["anchor"]["keys"]), _sig_row(obj["row"]), bytes.fromhex(obj["body_hex"]),
                               ref.decode_set(bytes.fromhex(obj["set_hex"])))
        want = None if obj["verdict"] == "valid" else (obj["requirement"], obj["reason"])
        if got != want:
            errors.append(f"{name}: {obj['name']} verdict does not match")


def _check_release_signer(name: str, label: str, signer, body: bytes, signature_hex: str) -> None:
    """The signer's key derives from its seed and class, and its signature over
    the body reproduces from its hedging bytes."""
    import release_sig_ref as rel
    import sigsuite_ref as ref

    material = ref.derive(bytes.fromhex(signer["seed_hex"]), signer["class"], rel.ANCHOR_ALG, "objects")
    pk = ref.public_key(rel.ANCHOR_ALG, material)
    if pk.hex() != signer["public_key_hex"] or ref.key_id(rel.ANCHOR_ALG, pk).hex() != signer["key_id_hex"]:
        errors.append(f"{name}: {label} signer key does not derive from its seed")
    sig = ref.sign(rel.ANCHOR_ALG, material, ref.bound_message(body), bytes.fromhex(signer["rnd_hex"]))
    if sig.hex() != signature_hex:
        errors.append(f"{name}: {label} signature does not reproduce")


def _release_refusal(got) -> dict:
    return {"refused": got[1]} if got[2] is None else {"refused": got[1], "reason": got[2]}


def check_release_manifest_v2(name: str, data) -> None:
    """Recompute every exit release and wclaude manifest verdict with
    release_sig_ref, and the signer's key and signature of each."""
    import release_sig_ref as rel

    if data.get("schema") != "release_manifest/v2":
        errors.append(f"{name}: schema is not release_manifest/v2")
    exit_release = data["exit_release"]
    if rel.exit_v2_body(exit_release["fields"]).hex() != exit_release["body_hex"]:
        errors.append(f"{name}: exit_release body does not recompute")
    if exit_release["domain_hex"] != rel.EXIT_RELEASE_DOMAIN.hex():
        errors.append(f"{name}: exit_release domain is not the reference's")
    _check_release_signer(name, "exit_release", exit_release["signer"], bytes.fromhex(exit_release["body_hex"]),
                          exit_release["signature_hex"])
    anchor = _sig_anchor_keys(exit_release["anchor"])
    for case in exit_release["cases"]:
        for mode in ("either", "set_required"):
            got = rel.exit_verdict(case["manifest_json"], exit_release["legacy_pin_hex"], anchor, mode)
            want = {"accepted": got[1]} if got[0] == "accept" else _release_refusal(got)
            if want != case[mode]:
                errors.append(f"{name}: exit_release {case['name']} {mode} verdict does not match")
    wclaude = data["wclaude_update"]
    if wclaude["domain_hex"] != rel.WCLAUDE_MANIFEST_DOMAIN.hex():
        errors.append(f"{name}: wclaude_update domain is not the reference's")
    _check_release_signer(name, "wclaude_update", wclaude["signer"], bytes.fromhex(wclaude["body_hex"]),
                          wclaude["signature_hex"])
    anchor = _sig_anchor_keys(wclaude["anchor"])
    for case in wclaude["cases"]:
        got = rel.wclaude_verdict(bytes.fromhex(case["manifest_hex"]), case["sigset_json"], anchor)
        want = "accepted" if got[0] == "accept" else _release_refusal(got)
        if want != case["verdict"]:
            errors.append(f"{name}: wclaude_update {case['name']} verdict does not match")


def check_update_metadata_hybrid(name: str, data) -> None:
    """Recompute the canonical bytes, the body, the signer, and every verdict
    of the hybrid update metadata with release_sig_ref."""
    import release_sig_ref as rel

    if data.get("schema") != "update_metadata_hybrid/v1":
        errors.append(f"{name}: schema is not update_metadata_hybrid/v1")
    if data["domain_hex"] != rel.UPDATE_METADATA_DOMAIN.hex():
        errors.append(f"{name}: domain is not the reference's")
    if rel.canonical(data["signed"]).hex() != data["canonical_hex"] or rel.metadata_body(data["signed"]).hex() != data["body_hex"]:
        errors.append(f"{name}: canonical bytes or body do not recompute")
    _check_release_signer(name, "update_metadata", data["signer"], bytes.fromhex(data["body_hex"]), data["signature_hex"])
    anchor = _sig_anchor_keys(data["anchor"])
    for case in data["cases"]:
        got = rel.metadata_verdict(case["metadata_json"], data["legacy_pins_hex"], anchor)
        if got != {"either": case["either"], "composite_required": case["composite_required"]}:
            errors.append(f"{name}: {case['name']} verdict does not match ({got})")
        for entry in json.loads(case["metadata_json"])["signatures"]:
            if not all(isinstance(entry.get(k), str) for k in ("keytype", "keyid", "sig")):
                errors.append(f"{name}: {case['name']} has an entry a previous client cannot read")


def check_key_derivation(name: str, data) -> None:
    """The frozen account derivation recomputes from each phrase and input."""
    import gen_bip39_wordlists_v1 as bip39
    import sigsuite_ref as ref

    if data.get("schema") != "key_derivation/v1" or "status" in data:
        errors.append(f"{name}: schema must be key_derivation/v1, with no draft status")
    for vector in data.get("vectors", []):
        seed64 = bip39.seed(vector["mnemonic"])
        wallet = seed64[:32]
        ok = seed64.hex() == vector["bip39_seed_hex"] and wallet.hex() == vector["wallet_seed_hex"]
        ok = ok and bip39.warren_pubkey(seed64).hex() == vector["address_key_public_hex"]
        for field, alg, purpose in (("composite", 2, "objects"), ("account_anchor", 5, "succession_only")):
            material = ref.derive(wallet, "identity", alg, purpose)
            ok = ok and material.hex() == vector[field]["key_material_hex"]
            ok = ok and ref.public_key(alg, material).hex() == vector[field]["public_key_hex"]
        if not ok:
            errors.append(f"{name}: {vector['name']} does not recompute")
    for boundary in data.get("boundary", []):
        alg = ref.BY_TEXT[boundary["alg"]]
        if ref.public_key(alg, bytes.fromhex(boundary["input_hex"])).hex() != boundary["public_key_hex"]:
            errors.append(f"{name}: {boundary['function']} does not recompute")


def _idv2_keyset(ks) -> dict:
    import identity_v2_ref as idv2

    form, account_id = idv2.ss58_decode(ks["subject"])
    return dict(kind=ks["kind"], form=form, id=account_id, generation=ks["generation"], keys=_sig_anchor_keys(ks["keys"]))


def _idv2_same(got, want) -> bool:
    return got is not None and want is not None and got == _idv2_keyset(want)


def check_account_keys(name: str, data) -> None:
    """Recompute every address, registration, succession and move verdict
    with identity_v2_ref."""
    import identity_v2_ref as idv2

    if data.get("schema") != "account_keys/v1":
        errors.append(f"{name}: schema is not account_keys/v1")
    if data.get("ss58_prefixes") != {"legacy": idv2.LEGACY_PREFIX, "keyset": idv2.KEYSET_PREFIX}:
        errors.append(f"{name}: ss58_prefixes do not match the reference")
    for addr in data.get("addresses", []):
        form, payload = idv2.ss58_decode(addr["address"])
        ok = form == addr["form"] and payload.hex() == addr["id_hex"]
        ok = ok and idv2.address_text(form, payload) == addr["address"]
        if "key_set" in addr:
            keys = [(a, 0 if p == "objects" else 1, pk) for a, p, pk in _sig_anchor_keys(addr["key_set"])]
            ok = ok and idv2.keyset_account_id(keys).hex() == addr["id_hex"]
        if not ok:
            errors.append(f"{name}: address {addr['name']} does not recompute")
    for case in data.get("registrations", []):
        form, account_id = idv2.ss58_decode(case["subject"])
        got, refusal = idv2.verify_registration(case["kind"], form, account_id, bytes.fromhex(case["signed_hex"]))
        if refusal != case["refusal"] or (case["verdict"] == "valid") != (refusal is None):
            errors.append(f"{name}: registration {case['name']} refusal does not match ({refusal})")
        elif refusal is None and not _idv2_same(got, case["key_set"]):
            errors.append(f"{name}: registration {case['name']} key set does not match")
        if json.loads(case["request_json"]) != {"kind": case["kind"], "subject": case["subject"], "statement_hex": case["signed_hex"]}:
            errors.append(f"{name}: registration {case['name']} request_json does not match")
    for case in data.get("successions", []):
        got, refusal = idv2.apply_succession(_idv2_keyset(case["from"]), bytes.fromhex(case["signed_hex"]))
        if refusal != case["refusal"] or (case["verdict"] == "valid") != (refusal is None):
            errors.append(f"{name}: succession {case['name']} refusal does not match ({refusal})")
        elif refusal is None and not _idv2_same(got, case["reached"]):
            errors.append(f"{name}: succession {case['name']} reached set does not match")
    for case in data.get("moves", []):
        refusal = idv2.verify_move(_idv2_keyset(case["old"]), _idv2_keyset(case["new"]), bytes.fromhex(case["signed_hex"]))
        if refusal != case["refusal"] or (case["verdict"] == "valid") != (refusal is None):
            errors.append(f"{name}: move {case['name']} refusal does not match ({refusal})")


def check_auth_v2(name: str, data) -> None:
    """Recompute every login verdict, the session key and every tag."""
    import identity_v2_ref as idv2

    if data.get("schema") != "auth/v2":
        errors.append(f"{name}: schema is not auth/v2")
    for case in data.get("logins", []):
        got = idv2.verify_login(json.loads(case["request_json"]), case["verified_at"], _idv2_keyset(case["key_set"]))
        if got != case["refusal"] or (case["verdict"] == "valid") != (got is None):
            errors.append(f"{name}: login {case['name']} verdict does not match ({got})")
    s = data.get("session", {})
    secret, sid = bytes.fromhex(s["server_secret_hex"]), bytes.fromhex(s["session_id_hex"])
    key = idv2.session_key(secret, s["audience"], sid)
    if key.hex() != s["session_key_hex"]:
        errors.append(f"{name}: session key does not recompute")
    if json.loads(s["grant_json"]) != {"session_id_hex": s["session_id_hex"], "session_key_hex": s["session_key_hex"],
                                      "audience": s["audience"], "expires_at_unix_secs": s["expires_at_unix_secs"]}:
        errors.append(f"{name}: grant_json does not match the session")
    for r in s.get("requests", []):
        message = idv2.request_message(s["audience"], r["method"], r["path"], r["timestamp"], r["nonce_hex"],
                                       r["body_utf8"].encode())
        if message != r["message_utf8"] or idv2.tag(key, message).hex() != r["tag_hex"]:
            errors.append(f"{name}: request {r['name']} does not recompute")
    for r in s.get("refusals", []):
        got = idv2.verify_tag(secret, r["verified_at"], sid, r["method"], r["path"], r["timestamp"], r["nonce_hex"],
                              r["body_utf8"].encode(), r["tag_hex"])
        if got != r["refusal"]:
            errors.append(f"{name}: tag refusal {r['name']} does not match ({got})")


def check_device_revocation_v2(name: str, data) -> None:
    """Recompute the message and every verdict of the /v2 revocation."""
    import identity_v2_ref as idv2

    if data.get("schema") != "device_revocation/v2":
        errors.append(f"{name}: schema is not device_revocation/v2")
    import base64

    def dev(text):
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))

    account = _idv2_keyset(data["account"])
    if idv2.revocation_message_v2(account["id"], dev(data["device_id"]), data["revoked_at_unix_secs"]).hex() != data["message_hex"]:
        errors.append(f"{name}: message does not recompute")
    for case in data.get("cases", []):
        got = idv2.verify_revocation_v2(_idv2_keyset(case["key_set"]), dev(case["device_id"]), json.loads(case["statement_json"]))
        if got != case["refusal"] or (case["verdict"] == "valid") != (got is None):
            errors.append(f"{name}: {case['name']} verdict does not match ({got})")


def check_device_revocation_v2_history(name: str, data) -> None:
    """The succession applies to the account, the statement carries it as
    its key history, and every verdict recomputes from the set each case
    holds."""
    import base64

    import identity_v2_ref as idv2

    if data.get("schema") != "device_revocation_v2_history/1":
        errors.append(f"{name}: schema is not device_revocation_v2_history/1")

    def dev(text):
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))

    account = _idv2_keyset(data["account"])
    _, refusal = idv2.apply_succession(account, bytes.fromhex(data["succession_hex"]))
    if refusal is not None:
        errors.append(f"{name}: the succession does not apply ({refusal})")
    statement = json.loads(data["statement_json"])
    if statement.get("key_history") != [data["succession_hex"]]:
        errors.append(f"{name}: the statement does not carry the succession as its key history")
    if json.loads(data["refusal_json"]).get("revocation_v2") != statement:
        errors.append(f"{name}: the refusal does not carry the statement")
    for case in data.get("cases", []):
        got = idv2.verify_revocation_v2_history(_idv2_keyset(case["key_set"]), dev(case["device_id"]),
                                                json.loads(case["statement_json"]))
        if got != case["refusal"] or (case["verdict"] == "valid") != (got is None):
            errors.append(f"{name}: {case['name']} verdict does not match ({got})")


def check_forum_login_v3(name: str, data) -> None:
    """The login verifies at the forum audience only, and every tag
    recomputes under the forum's session."""
    import identity_v2_ref as idv2

    if data.get("schema") != "forum_login/v3":
        errors.append(f"{name}: schema is not forum_login/v3")
    login = data["login"]
    request = json.loads(login["request_json"])
    keyset = _idv2_keyset(login["key_set"])
    if idv2.verify_login(request, "warren-connect", keyset) is not None or \
            idv2.verify_login(request, "warren-api", keyset) != "wrong_audience":
        errors.append(f"{name}: the login does not verify at the forum audience alone")
    s = data["session"]
    secret, sid = bytes.fromhex(s["server_secret_hex"]), bytes.fromhex(s["session_id_hex"])
    if idv2.session_key(secret, "warren-connect", sid).hex() != s["session_key_hex"]:
        errors.append(f"{name}: session key does not recompute")
    for r in data.get("requests", []):
        if idv2.verify_tag(secret, "warren-connect", sid, r["method"], r["path"], r["timestamp"], r["nonce_hex"],
                           r["body_utf8"].encode(), r["tag_hex"]) is not None:
            errors.append(f"{name}: request {r['name']} tag does not verify")
    cross = data["session_from_another_audience"]
    of = next(r for r in data["requests"] if r["name"] == cross["of_request"])
    if idv2.verify_tag(secret, "warren-connect", sid, of["method"], of["path"], of["timestamp"], of["nonce_hex"],
                       of["body_utf8"].encode(), cross["tag_hex"]) != cross["refusal"]:
        errors.append(f"{name}: a tag of another audience is not refused")


def check_list_judge(name: str, data) -> None:
    """Recompute every verdict of list_judge_v1.json with the reference of
    list_judge_ref.py (warren-contract ListJudge and ListVersion)."""
    import list_judge_ref

    if data.get("schema") != "list_judge/v1":
        errors.append(f"{name}: schema is not list_judge/v1")
    if data.get("stale_mark_max_age_secs") != list_judge_ref.STALE_MARK_MAX_AGE_SECS:
        errors.append(f"{name}: stale_mark_max_age_secs is not the contract's 600")
    if data.get("candidacy_semantics") != list_judge_ref.CANDIDACY_SEMANTICS:
        errors.append(f"{name}: candidacy_semantics is not the contract's")
    cases = data.get("cases", [])
    if not cases:
        errors.append(f"{name}: no cases")
    for case in cases:
        label = case.get("name", "?")
        if case.get("spell_list_keys", "lower") not in ("lower", "upper"):
            errors.append(f"{name}: {label} spells its list keys neither lower nor upper")
        try:
            got = list_judge_ref.candidacies(case)
            for asked in case["expect"]:
                if asked["candidacy"] not in list_judge_ref.CANDIDACY_SEMANTICS:
                    errors.append(f"{name}: {label} names an unknown candidacy")
                elif got[asked["key_hex"]] != asked["candidacy"]:
                    errors.append(f"{name}: {label} expects a verdict the rule does not give")
        except (KeyError, TypeError) as exc:
            errors.append(f"{name}: {label} is malformed ({exc!r})")
    for case in data.get("list_version_cases", []):
        label = case.get("name", "?")
        try:
            if list_judge_ref.is_newer(case["candidate"], case["held"]) != case["is_newer"]:
                errors.append(f"{name}: {label} expects an ordering the rule does not give")
        except (KeyError, TypeError) as exc:
            errors.append(f"{name}: {label} is malformed ({exc!r})")


def _read_varint(data: bytes, at: int) -> tuple[int, int]:
    """A postcard (LEB128) unsigned varint at `at`: its value and the index
    after it."""
    value, shift = 0, 0
    while True:
        byte = data[at]
        at += 1
        value |= (byte & 0x7F) << shift
        if byte < 0x80:
            return value, at
        shift += 7


def check_route_admission_v2(name: str, data) -> None:
    """Checks the route admission v2 vector against what the standard library
    can recompute without an ML-KEM implementation: the key seed derivation,
    the blob layout (suite id, key id, KEM ciphertext, sealed secret) and its
    length from the suite, the associated data, the identifiers shared with
    route_admission_v1.json, the shape of every refused case, and the control
    messages, whose parts must join back into the registration body. The
    X-Wing opening itself is replayed by the engine test
    (warrenguard `route_admission_v2_vectors.rs`)."""
    try:
        suite = data["suite"]
        suite_id, ct_len = suite["kem_suite_id"], suite["kem_ct_len"]
        sealed_len = data["sealed_len"]
        if data.get("version") != 2 or suite_id != 2 or ct_len != 1120:
            errors.append(f"{name}: version 2 under suite 0x0002 with a 1120-byte KEM ciphertext")
            return
        if sealed_len != 3 + ct_len + 48:
            errors.append(f"{name}: sealed_len is not suite || key_id || ciphertext || sealed secret")
        kem = data["kem_key"]
        key_id = kem["key_id"]
        info = b"warren/route-kem/v2" + bytes([key_id])
        if kem["hkdf_info_hex"] != info.hex() or kem["hkdf_salt_hex"] != "":
            errors.append(f"{name}: kem_key info is not 'warren/route-kem/v2' || key_id under an empty salt")
        seed = _hkdf_sha256(bytes.fromhex(kem["signing_seed_hex"]), b"", info, 32)
        if kem["xwing_seed_hex"] != seed.hex():
            errors.append(f"{name}: xwing_seed_hex is not HKDF-SHA256 of the signing seed")
        if len(bytes.fromhex(kem["pk_hex"])) != suite["public_key_len"]:
            errors.append(f"{name}: pk_hex is not the suite's public key length")
        header = suite_id.to_bytes(2, "big") + bytes([key_id])
        for seal, label, bound_key in (
            ("anchor_seal", "warren/route-anchor/v2", "serial_hex"),
            ("locator_seal", "warren/route-locator/v2", "exit_id_hex"),
        ):
            s = data[seal]
            sealed = bytes.fromhex(s["sealed_hex"])
            ct, secret = bytes.fromhex(s["kem_ct_hex"]), bytes.fromhex(s["sealed_secret_hex"])
            if s["info_utf8"] != label:
                errors.append(f"{name}: {seal} label is not {label}")
            if sealed != header + ct + secret or len(ct) != ct_len or len(sealed) != sealed_len:
                errors.append(f"{name}: {seal} is not suite || key_id || ciphertext || sealed secret")
            if s["aad_hex"] != (label.encode() + bytes.fromhex(s[bound_key])).hex():
                errors.append(f"{name}: {seal} associated data is not label || bound")
        v1 = json.loads((ROOT / "route_admission_v1.json").read_text(encoding="utf-8"))
        for key in ("anchor_ref_hex", "exit_id_hex", "route_serial_hex"):
            if data["derived"][key] != v1["derived"][key]:
                errors.append(f"{name}: derived {key} differs from route_admission_v1.json")
        if data["anchor_secret_hex"] != v1["anchor_secret_hex"]:
            errors.append(f"{name}: the anchor secret differs from route_admission_v1.json")
        refusals = {"open", "unknown_key_id", "unsupported_suite", "malformed"}
        for case in data["invalid_opens"]:
            sealed = bytes.fromhex(case["sealed_hex"])
            if case["refusal"] not in refusals or case["open_as"] not in ("anchor", "locator"):
                errors.append(f"{name}: {case['name']} has an unknown refusal or opener")
            parse_refused = case["refusal"] in ("unsupported_suite", "malformed")
            if parse_refused == (len(sealed) == sealed_len and sealed[:2] == header[:2]):
                errors.append(f"{name}: {case['name']} is refused at parse only if its shape is wrong")
        control = data["control"]
        request = bytes.fromhex(control["route_request"]["bytes_hex"])
        if request[:3] != bytes([0xC0, 0x03, 22]) or control["route_request"]["discriminant"] != 22:
            errors.append(f"{name}: the v2 route request is not control /v3 discriminant 22")
        if bytes.fromhex(data["locator_seal"]["sealed_hex"]) not in request:
            errors.append(f"{name}: the v2 route request does not carry the locator")
        reg = control["anchor_registration"]
        body = bytes.fromhex(reg["body_hex"])
        if bytes.fromhex(data["anchor_seal"]["sealed_hex"]) not in body:
            errors.append(f"{name}: the registration body does not carry the anchor blob")
        parts = reg["parts"]
        if not 0 < len(parts) <= reg["max_parts"]:
            errors.append(f"{name}: the registration takes 1 to max_parts parts")
        joined = b""
        for index, part in enumerate(parts):
            raw = bytes.fromhex(part["bytes_hex"])
            if raw[:3] != bytes([0xC0, 0x03, 23]) or part["discriminant"] != 23:
                errors.append(f"{name}: part {index} is not control /v3 discriminant 23")
                return
            request_id, at = _read_varint(raw, 3)
            got_index, count = raw[at], raw[at + 1]
            length, at = _read_varint(raw, at + 2)
            chunk = raw[at:]
            if (request_id, got_index, count) != (reg["request_id"], index, len(parts)):
                errors.append(f"{name}: part {index} names another request, index or count")
            if len(chunk) != length or not 0 < length <= reg["part_len"]:
                errors.append(f"{name}: part {index} carries 1 to part_len bytes, length-prefixed")
            joined += chunk
        if joined != body:
            errors.append(f"{name}: the parts do not join back into the registration body")
    except (KeyError, TypeError, ValueError, IndexError) as exc:
        errors.append(f"{name}: malformed ({exc!r})")


def main() -> int:
    vector_files = sorted(ROOT.glob("*.json"))
    if not vector_files:
        print("FAIL: no vector files found at the repo root")
        return 1

    readme = (ROOT / "README.md").read_text(encoding="utf-8")

    for file in vector_files:
        try:
            data = json.loads(file.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            errors.append(f"{file.name}: does not parse as JSON ({exc})")
            continue
        check_hex_fields(file.name, data, "$")
        if file.name == "http_fallback_sequence.json":
            check_fallback_sequence(file.name, data)
        if file.name == "forum_login_v1.json":
            check_forum_login(file.name, data)
        if file.name == "forum_login_v2.json":
            check_forum_login_v2(file.name, data)
        if file.name == "announcements_v1.json":
            check_announcements(file.name, data)
        if file.name == "pf_attribution.json":
            check_pf_attribution(file.name, data)
        if file.name == "pf_attribution_v3.json":
            check_pf_attribution_v3(file.name, data)
        if file.name == "token_blinding_v1.json":
            check_token_blinding(file.name, data)
        if file.name == "token_blinding_port_entitlement_v1.json":
            check_token_blinding_port_entitlement(file.name, data)
        if file.name == "route_admission_v1.json":
            check_route_admission(file.name, data)
        if file.name == "route_kem_signature_v1.json":
            check_route_kem_signature(file.name, data)
        if file.name == "route_admission_v2.json":
            check_route_admission_v2(file.name, data)
        if file.name == "device_revocation_v1.json":
            check_device_revocation(file.name, data)
        if file.name == "bip39_wordlists_v1.json":
            check_bip39_wordlists(file.name, data)
        if file.name == "control.json":
            check_control_discriminants(file.name, data)
        if file.name == "session_binding_v1.json":
            check_session_binding(file.name, data)
        if file.name == "list_judge_v1.json":
            check_list_judge(file.name, data)
        if file.name == "kem_suite_v1.json":
            check_kem_suite(file.name, data)
        if file.name == "custom_exit_string_v1.json":
            check_custom_exit_string(file.name, data)
        if file.name == "sig_suite_v1.json":
            check_sig_suite(file.name, data)
        if file.name == "token_suite_v1.json":
            check_token_suite(file.name, data)
        if file.name == "client_floor_v1.json":
            check_client_floor(file.name, data)
        if file.name == "composite_sig_v1.json":
            check_composite_sig(file.name, data)
        if file.name == "rfc10073_composite_v1.json":
            check_rfc10073_copy(file.name, data)
        if file.name == "sigset_v1.json":
            check_sigset(file.name, data)
        if file.name == "succession_v1.json":
            check_succession(file.name, data)
        if file.name == "key_derivation_v1.json":
            check_key_derivation(file.name, data)
        if file.name == "release_manifest_v2.json":
            check_release_manifest_v2(file.name, data)
        if file.name == "update_metadata_hybrid.json":
            check_update_metadata_hybrid(file.name, data)
        if file.name == "account_keys_v1.json":
            check_account_keys(file.name, data)
        if file.name == "auth_v2.json":
            check_auth_v2(file.name, data)
        if file.name == "device_revocation_v2.json":
            check_device_revocation_v2(file.name, data)
        if file.name == "device_revocation_v2_history.json":
            check_device_revocation_v2_history(file.name, data)
        if file.name == "forum_login_v3.json":
            check_forum_login_v3(file.name, data)
        if file.name in SIGNED_DOCUMENTS_V3:
            check_signed_documents_v3(file.name, data)
        if f"`{file.name}`" not in readme:
            errors.append(f"README.md: contents table does not list {file.name}")

    if not (ROOT / "key_derivation_v1.json").exists():
        errors.append("key_derivation_v1.json is missing: every wallet's account keys rest on it")

    if errors:
        for error in errors:
            print(f"FAIL: {error}")
        return 1

    print(f"OK: {len(vector_files)} vector files validated")
    return 0


if __name__ == "__main__":
    sys.exit(main())
