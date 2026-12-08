"""Generates bip39_wordlists_v1.json: which recovery phrases a reader accepts
across the ten BIP-39 wordlists, and the seed each one gives.

The rule the vectors pin:
  1. The input is NFKD-normalized, then split on whitespace (so U+3000 and runs
     of spaces separate words like a single U+0020).
  2. English is tried first, then the other lists in the order of LIST_ORDER.
     The first list that holds every word and whose checksum holds accepts the
     phrase. A phrase whose words come from two lists is refused.
  3. Words match exactly after NFKD: a word typed without its accents is not
     the list's word.
  4. The seed is PBKDF2-HMAC-SHA512 over the list words joined by one U+0020
     (NFKD), salt "mnemonic", 2048 rounds, 64 bytes: BIP-39 with an empty
     passphrase. It is computed over the text, so it does not depend on which
     list matched, and an English phrase keeps the seed it always had.

Independent of every Warren reader and of the BIP-39 libraries they use: the
wordlists come from bitcoin/bips at a pinned commit, checked by SHA-256, and
the seed, HKDF and Ed25519 steps use the standard library and ed25519_ref.

Usage: python3 scripts/gen_bip39_wordlists_v1.py <dir with the ten .txt lists>
Fetch them first from
https://raw.githubusercontent.com/bitcoin/bips/<BIPS_COMMIT>/bip-0039/<list>.txt
"""

import hashlib
import hmac
import json
import pathlib
import sys
import unicodedata

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import ed25519_ref  # noqa: E402

BIPS_COMMIT = "befa252b515d4104157bc57d3797050da51627fc"
LIST_SHA256 = {
    "english": "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda",
    "chinese_simplified": "5c5942792bd8340cb8b27cd592f1015edf56a8c5b26276ee18a482428e7c5726",
    "chinese_traditional": "417b26b3d8500a4ae3d59717d7011952db6fc2fb84b807f3f94ac734e89c1b5f",
    "czech": "7e80e161c3e93d9554c2efb78d4e3cebf8fc727e9c52e03b83b94406bdcc95fc",
    "french": "ebc3959ab7801a1df6bac4fa7d970652f1df76b683cd2f4003c941c63d517e59",
    "italian": "d392c49fdb700a24cd1fceb237c1f65dcc128f6b34a8aacb58b59384b5c648c2",
    "japanese": "2eed0aef492291e061633d7ad8117f1a2b03eb80a29d0e4e3117ac2528d05ffd",
    "korean": "9e95f86c167de88f450f0aaf89e87f6624a57f973c67b516e338e8e8b8897f60",
    "portuguese": "2685e9c194c82ae67e10ba59d9ea5345a23dc093e92276fc5361f6667d79cd3f",
    "spanish": "46846a5a0139d1e3cb77293e521c2865f7bcdb82c44e8d0a06a2cd0ecba48c0b",
}
LIST_ORDER = list(LIST_SHA256)

HKDF_SALT = b"warren/identity/v1"
HKDF_INFO = b"vpn-node-key"
OUT = pathlib.Path(__file__).resolve().parent.parent / "bip39_wordlists_v1.json"
IDENTITY = pathlib.Path(__file__).resolve().parent.parent / "identity.json"


def nfkd(text: str) -> str:
    return unicodedata.normalize("NFKD", text)


def load_lists(directory: pathlib.Path) -> dict:
    lists = {}
    for name, digest in LIST_SHA256.items():
        raw = (directory / f"{name}.txt").read_bytes()
        if hashlib.sha256(raw).hexdigest() != digest:
            sys.exit(f"{name}.txt does not match bitcoin/bips {BIPS_COMMIT}")
        words = [nfkd(w) for w in raw.decode("utf-8").split("\n") if w]
        assert len(words) == 2048 and len(set(words)) == 2048, name
        lists[name] = words
    return lists


def encode(words: list, entropy: bytes) -> list:
    bits = len(entropy) * 8
    checksum = hashlib.sha256(entropy).digest()[0] >> (8 - bits // 32)
    value = (int.from_bytes(entropy, "big") << (bits // 32)) | checksum
    count = (bits + bits // 32) // 11
    return [words[(value >> (11 * (count - 1 - i))) & 0x7FF] for i in range(count)]


def checksum_holds(words: list, phrase: list) -> bool:
    if len(phrase) not in (12, 15, 18, 21, 24):
        return False
    index = {w: i for i, w in enumerate(words)}
    if any(w not in index for w in phrase):
        return False
    value = 0
    for w in phrase:
        value = (value << 11) | index[w]
    cs_bits = len(phrase) * 11 // 33
    entropy = (value >> cs_bits).to_bytes(len(phrase) * 11 * 32 // 33 // 8, "big")
    return encode(words, entropy) == phrase


def read(lists: dict, text: str):
    """The reference reader: the accepting list, or None."""
    phrase = nfkd(text).split()
    for name in LIST_ORDER:
        if checksum_holds(lists[name], phrase):
            return name
    return None


def seed(text: str) -> bytes:
    canonical = " ".join(nfkd(text).split())
    return hashlib.pbkdf2_hmac("sha512", canonical.encode("utf-8"), b"mnemonic", 2048, 64)


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm, block, counter = b"", b"", 1
    while len(okm) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        okm += block
        counter += 1
    return okm[:length]


def warren_pubkey(bip39_seed: bytes) -> bytes:
    return ed25519_ref.public_key(hkdf_sha256(bip39_seed[:32], HKDF_SALT, HKDF_INFO, 32))


def entropy_for(label: str, size: int) -> bytes:
    return hashlib.sha256(f"warren/bip39_wordlists_v1/{label}".encode()).digest()[:size]


def has_combining_mark(words: list) -> bool:
    return any(unicodedata.combining(c) for w in words for c in w)


def check_against_identity() -> None:
    """The seed and key steps reproduce identity.json's English vectors."""
    for vector in json.loads(IDENTITY.read_text())["bip39"]["vectors"]:
        bip39_seed = seed(vector["mnemonic"])
        assert bip39_seed[:32].hex() == vector["seed_hex"], vector["mnemonic"][:20]
        assert warren_pubkey(bip39_seed).hex() == vector["pubkey_hex"], vector["mnemonic"][:20]


def accepted(lists: dict, name: str, text: str, list_name: str, note: str) -> dict:
    assert read(lists, text) == list_name, (name, read(lists, text))
    bip39_seed = seed(text)
    return {
        "name": name,
        "note": note,
        "mnemonic": text,
        "list": list_name,
        "words": len(text.split()),
        "bip39_seed_hex": bip39_seed.hex(),
        "seed_hex": bip39_seed[:32].hex(),
        "pubkey_hex": warren_pubkey(bip39_seed).hex(),
    }


def refused(lists: dict, name: str, text: str, note: str) -> dict:
    assert read(lists, text) is None, name
    return {"name": name, "note": note, "mnemonic": text}


def first_label(prefix: str, size: int, words: list, accept) -> str:
    for n in range(10_000):
        label = f"{prefix}-{n}"
        if accept(encode(words, entropy_for(label, size))):
            return label
    raise SystemExit(f"no entropy found for {prefix}")


def english_phrase_of_shared_words(en: list, fr: list) -> list:
    """A valid 12-word English phrase made only of words the French list holds
    too. Eleven words are taken from the shared set by a fixed walk, and the
    7 entropy bits of the last word are searched until its checksum bits land
    on a shared word as well."""
    shared = [w for w in en if w in set(fr)]
    index = {w: i for i, w in enumerate(en)}
    for start in range(len(shared)):
        head = [shared[(start + 7 * k) % len(shared)] for k in range(11)]
        prefix = 0
        for w in head:
            prefix = (prefix << 11) | index[w]
        for low in range(128):
            entropy = ((prefix << 7) | low).to_bytes(16, "big")
            phrase = encode(en, entropy)
            if phrase[:11] == head and phrase[11] in set(fr):
                return phrase
    raise SystemExit("no English phrase of shared words")


def build(lists: dict) -> dict:
    accepts, refusals = [], []
    en, fr = lists["english"], lists["french"]

    # One phrase per non-English list, 12 and 24 words in turn, each written
    # the way that list's users type it.
    for i, name in enumerate(LIST_ORDER[1:]):
        size = 16 if i % 2 == 0 else 32
        words = lists[name]
        label = first_label(name, size, words, has_combining_mark) if name in (
            "french", "spanish") else f"{name}-0"
        phrase = encode(words, entropy_for(label, size))
        if name == "japanese":
            text = "　".join(phrase)
            note = "words separated by U+3000, as Japanese wallets write them"
        elif name in ("french", "spanish"):
            text = unicodedata.normalize("NFC", " ".join(phrase))
            note = "written in NFC, as a keyboard types accented letters; the reader normalizes to NFKD"
        else:
            text = " ".join(phrase)
            note = "written with U+0020 between words"
        accepts.append(accepted(lists, f"{name}_{len(phrase)}", text, name, note))

    # The same French phrase with stray whitespace gives the same seed.
    french = next(a for a in accepts if a["list"] == "french")
    spaced = "  " + french["mnemonic"].replace(" ", " \t ", 3) + " \n"
    accepts.append(accepted(lists, f"french_{french['words']}_extra_whitespace", spaced, "french",
                            "leading, trailing and repeated whitespace separate words like one space"))
    assert accepts[-1]["bip39_seed_hex"] == french["bip39_seed_hex"]

    # English first: a phrase made only of words both lists hold, whose
    # checksum holds in English, reads as English and keeps its seed.
    both = english_phrase_of_shared_words(en, fr)
    accepts.append(accepted(lists, "english_12_words_also_french", " ".join(both), "english",
                            "every word is in the English and the French list; English is tried first"
                            f"; the checksum {'also' if checksum_holds(fr, both) else 'does not'} hold in French"))

    # Refusals.
    accented = next(w for w in nfkd(french["mnemonic"]).split() if has_combining_mark([w]))
    bare = "".join(c for c in accented if not unicodedata.combining(c))
    assert bare not in fr
    refusals.append(refused(lists, f"french_{french['words']}_accents_dropped",
                            unicodedata.normalize("NFC", nfkd(french["mnemonic"]).replace(accented, bare, 1)),
                            "one word typed without its accents is not the list's word"))

    english = encode(en, entropy_for("mixed-0", 16))
    french_only = [w for w in fr if w not in set(en)]
    mixed = english[:6] + french_only[:6]
    refusals.append(refused(lists, "english_and_french_words_mixed", " ".join(mixed),
                            "words from two lists: no single list holds the phrase"))

    broken = nfkd(french["mnemonic"]).split()
    last = fr.index(broken[-1])
    broken[-1] = fr[(last + 1) % 2048]
    while checksum_holds(fr, broken):
        last += 1
        broken[-1] = fr[(last + 1) % 2048]
    refusals.append(refused(lists, f"french_{french['words']}_bad_checksum",
                            unicodedata.normalize("NFC", " ".join(broken)),
                            "every word is French but the checksum does not hold"))

    return {
        "_comment": (
            "Which recovery phrases a reader accepts across the ten BIP-39 wordlists, and the "
            "seed each gives. Input is NFKD-normalized and split on whitespace; English is tried "
            "first, then the other lists in `list_order`; the first list that holds every word "
            "and whose checksum holds accepts the phrase; words match exactly after NFKD. "
            "bip39_seed_hex is PBKDF2-HMAC-SHA512 over the list words joined by one U+0020 (NFKD), "
            "salt \"mnemonic\", 2048 rounds; seed_hex is its first 32 bytes and pubkey_hex the "
            "Ed25519 key derived from it as in identity.json. Every phrase in `refuse` is refused. "
            "Generated by scripts/gen_bip39_wordlists_v1.py from bitcoin/bips "
            f"{BIPS_COMMIT}."
        ),
        "list_order": LIST_ORDER,
        "accept": accepts,
        "refuse": refusals,
    }


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    check_against_identity()
    vectors = build(load_lists(pathlib.Path(sys.argv[1])))
    OUT.write_text(json.dumps(vectors, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {OUT.name}: {len(vectors['accept'])} accepted, {len(vectors['refuse'])} refused")


if __name__ == "__main__":
    main()
