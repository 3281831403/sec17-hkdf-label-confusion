"""Hierarchical labelled key derivation for a key broker.

A caller names a chain such as ``org/t1/payments`` and receives one derived
key.  Every label is length prefixed, every derivation carries the suite tag,
and the broker records a request digest that binds the chain, the info string
and the requested length.
"""

from __future__ import annotations

import hashlib
import hmac
import re

ERROR = "invalid kdf request"
STAGES = ("parse", "resolve", "extract", "expand", "verdict")
TAG = b"KDFv2"
HASH = "sha256"
BLOCK = 32
MIN_LEN = 1
MAX_LEN = 64
MAX_BLOCKS = 255
MAX_DEPTH = 4
LABEL_MIN = 2
LABEL_MAX = 32
SEGMENT = re.compile(r"^[a-z][a-z0-9-]{1,31}$")


def _fail():
    raise ValueError(ERROR)


def _u16(value):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not 0 <= value <= 0xFFFF:
        _fail()
    return value.to_bytes(2, "big")


def _bytes(value, low, high):
    if not isinstance(value, (bytes, bytearray)):
        _fail()
    data = bytes(value)
    if not low <= len(data) <= high:
        _fail()
    return data


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def parameters():
    """Stage order, tag, envelope bounds and depth limit."""
    return {
        "stages": list(STAGES),
        "tag": TAG,
        "hash": HASH,
        "block": BLOCK,
        "length": [MIN_LEN, MAX_LEN],
        "max_blocks": MAX_BLOCKS,
        "max_depth": MAX_DEPTH,
        "label": [LABEL_MIN, LABEL_MAX],
    }


def check_label(text):
    """One chain segment: lowercase, letter first, two to thirty two bytes."""
    if not isinstance(text, str) or not text.isascii():
        _fail()
    if not LABEL_MIN <= len(text) <= LABEL_MAX:
        _fail()
    if SEGMENT.match(text) is None:
        _fail()
    return text


def resolve(chain):
    """Join a validated chain, rejecting depth overflow and repeated siblings."""
    if isinstance(chain, (str, bytes)) or not isinstance(chain, (list, tuple)):
        _fail()
    if not 1 <= len(chain) <= MAX_DEPTH:
        _fail()
    seen = []
    for segment in chain:
        text = check_label(segment)
        if text in seen:
            _fail()
        seen.append(text)
    return "/".join(seen)


def labeled_extract(salt, label, ikm, tag=TAG):
    """HMAC over the tag, the label and the input key material, each prefixed."""
    if not isinstance(label, (bytes, bytearray)) or not isinstance(ikm, (bytes, bytearray)):
        _fail()
    if not isinstance(tag, (bytes, bytearray)) or not 1 <= len(tag) <= 16:
        _fail()
    body = (
        _u16(len(tag)) + bytes(tag)
        + _u16(len(label)) + bytes(label)
        + _u16(len(ikm)) + bytes(ikm)
    )
    return hmac.new(bytes(salt), body, hashlib.sha256).digest()


def labeled_expand(prk, label, info, length, tag=TAG):
    """HKDF expansion whose first block binds the output length and the tag."""
    if not isinstance(label, (bytes, bytearray)) or not isinstance(info, (bytes, bytearray)):
        _fail()
    if not isinstance(tag, (bytes, bytearray)) or not 1 <= len(tag) <= 16:
        _fail()
    if not isinstance(prk, (bytes, bytearray)) or len(prk) < 16:
        _fail()
    if isinstance(length, bool) or not isinstance(length, int):
        _fail()
    if not MIN_LEN <= length <= MAX_LEN:
        _fail()
    body = (
        _u16(length)
        + _u16(len(tag)) + bytes(tag)
        + _u16(len(label)) + bytes(label)
        + _u16(len(info)) + bytes(info)
    )
    out = b""
    block = b""
    counter = 1
    while len(out) < length:
        block = hmac.new(bytes(prk), block + body + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def derive(chain, seed, info=b"", length=32, tag=TAG):
    """Walk the chain from the root and expand the leaf into one key."""
    path = resolve(chain)
    root = labeled_extract(b"", b"root", _bytes(seed, 1, 32), tag)
    prk = root
    for segment in path.split("/"):
        prk = labeled_extract(prk, b"node/" + segment.encode("ascii"), b"", tag)
    return labeled_expand(prk, b"key/" + path.encode("ascii"), _bytes(info, 0, 64), length, tag)


def new_ledger():
    """Derived keys already handed out."""
    return {"used": [], "count": 0}


def open_broker(ledger, request):
    """Five ordered stages; the ledger moves only at the verdict."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "stages": ["parse"],
        "reason": "bad_request",
        "key": None,
        "digest": None,
        "path": None,
    }
    if not isinstance(ledger, dict) or not isinstance(ledger.get("used"), list):
        _fail()
    try:
        if not isinstance(request, dict):
            _fail()
        if not {"chain", "seed"} <= set(request) <= {"chain", "seed", "info", "length"}:
            _fail()
        seed = _bytes(request["seed"], 1, 32)
        info = _bytes(request.get("info", b""), 0, 64)
        raw_length = request.get("length", 32)
        if isinstance(raw_length, bool) or not isinstance(raw_length, int):
            _fail()
        chain = request["chain"]
        if isinstance(chain, (str, bytes)) or not isinstance(chain, (list, tuple)):
            _fail()
    except (TypeError, ValueError):
        return result

    result["stage"] = "resolve"
    result["stages"] = list(STAGES[:2])
    try:
        path = resolve(chain)
    except (TypeError, ValueError):
        result["reason"] = "bad_chain"
        return result

    result["stage"] = "extract"
    result["stages"] = list(STAGES[:3])
    root = labeled_extract(b"", b"root", seed)
    prk = root
    for segment in path.split("/"):
        prk = labeled_extract(prk, b"node/" + segment.encode("ascii"), b"")

    result["stage"] = "expand"
    result["stages"] = list(STAGES[:4])
    try:
        key = labeled_expand(prk, b"key/" + path.encode("ascii"), info, raw_length)
    except (TypeError, ValueError):
        result["reason"] = "bad_length"
        return result

    result["stage"] = "verdict"
    result["stages"] = list(STAGES)
    path_bytes = path.encode("ascii")
    digest = hashlib.sha256(
        b"req|"
        + _u16(len(path_bytes)) + path_bytes
        + _u16(len(info)) + info
        + _u16(raw_length)
    ).hexdigest()[:32]
    if digest in ledger["used"]:
        result["reason"] = "reused"
        return result
    ledger["used"].append(digest)
    ledger["count"] = ledger.get("count", 0) + 1
    result["state"] = "accepted"
    result["reason"] = ""
    result["key"] = key
    result["digest"] = digest
    result["path"] = path
    return result