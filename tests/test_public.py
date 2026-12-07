"""Public smoke tests for the labelled key derivation broker."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from hkdfconf import (
    BLOCK,
    LABEL_MAX,
    LABEL_MIN,
    MAX_BLOCKS,
    MAX_DEPTH,
    MAX_LEN,
    MIN_LEN,
    STAGES,
    TAG,
    check_label,
    derive,
    labeled_expand,
    labeled_extract,
    new_ledger,
    open_broker,
    parameters,
    resolve,
)


def u16(value):
    return value.to_bytes(2, "big")


def spec_extract(salt, label, ikm, tag=TAG):
    body = u16(len(tag)) + tag + u16(len(label)) + label + u16(len(ikm)) + ikm
    return hmac.new(bytes(salt), body, hashlib.sha256).digest()


def spec_expand(prk, label, info, length, tag=TAG):
    body = u16(length) + u16(len(tag)) + tag + u16(len(label)) + label + u16(len(info)) + info
    out = b""
    block = b""
    counter = 1
    while len(out) < length:
        block = hmac.new(bytes(prk), block + body + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def spec_derive(chain, seed, info=b"", length=32, tag=TAG):
    prk = spec_extract(b"", b"root", seed, tag)
    for segment in chain:
        prk = spec_extract(prk, b"node/" + segment.encode("ascii"), b"", tag)
    return spec_expand(prk, b"key/" + "/".join(chain).encode("ascii"), info, length, tag)


def test_parameters_and_extract_encoding() -> None:
    assert parameters()["stages"] == list(STAGES)
    assert parameters()["tag"] == TAG == b"KDFv2"
    assert parameters()["max_depth"] == MAX_DEPTH == 4
    assert parameters()["length"] == [MIN_LEN, MAX_LEN] == [1, 64]
    assert parameters()["max_blocks"] == MAX_BLOCKS == 255
    assert parameters()["label"] == [LABEL_MIN, LABEL_MAX] == [2, 32]
    assert parameters()["block"] == BLOCK == 32
    prk = labeled_extract(b"salt", b"alpha", b"material")
    assert prk == spec_extract(b"salt", b"alpha", b"material")
    assert len(prk) == 32
    assert labeled_extract(b"salt", b"alpha", b"material") != labeled_extract(
        b"salt", b"alph", b"amaterial"
    )
    assert labeled_extract(b"salt", b"alpha", b"material", b"other") != prk
    assert labeled_extract(b"pepper", b"alpha", b"material") != prk


def test_expand_vector_and_length_prefix() -> None:
    prk = spec_extract(b"", b"root", b"seed")
    assert labeled_expand(prk, b"lab", b"info", 16) == spec_expand(prk, b"lab", b"info", 16)
    assert labeled_expand(prk, b"lab", b"info", 32) == spec_expand(prk, b"lab", b"info", 32)
    assert labeled_expand(prk, b"lab", b"info", 64) == spec_expand(prk, b"lab", b"info", 64)
    assert labeled_expand(prk, b"lab", b"info", 16) != labeled_expand(prk, b"lab", b"info", 32)[:16]
    assert labeled_expand(prk, b"lab", b"info", 5) == spec_expand(prk, b"lab", b"info", 5)
    with pytest.raises(ValueError):
        labeled_expand(prk, b"lab", b"info", 0)


def test_chain_validation() -> None:
    assert resolve(["org"]) == "org"
    assert resolve(["org", "t1", "payments"]) == "org/t1/payments"
    assert resolve(["a1c", "b2d", "c3e", "d4f"]) == "a1c/b2d/c3e/d4f"
    assert check_label("org") == "org"
    with pytest.raises(ValueError):
        resolve(["a1c", "b2d", "c3e", "d4f", "e5g"])
    with pytest.raises(ValueError):
        resolve(["ORG", "t1"])
    with pytest.raises(ValueError):
        resolve(["org", "org"])
    with pytest.raises(ValueError):
        resolve([])
    with pytest.raises(ValueError):
        resolve(["1abc"])
    with pytest.raises(ValueError):
        resolve(["a"])
    with pytest.raises(ValueError):
        check_label("a" * (LABEL_MAX + 1))


def test_derive_hierarchy() -> None:
    for chain in (["org"], ["org", "t1"], ["org", "t1", "payments"]):
        assert derive(chain, b"seed", b"info", 32) == spec_derive(chain, b"seed", b"info", 32)
    assert derive(["org", "t1"], b"seed") != derive(["org", "t2"], b"seed")
    assert derive(["org", "t1"], b"seed", b"a") != derive(["org", "t1"], b"seed", b"b")
    assert len(derive(["org"], b"seed", b"", 1)) == 1
    assert len(derive(["org"], b"seed", b"", MAX_LEN)) == MAX_LEN


def test_broker_accept() -> None:
    ledger = new_ledger()
    request = {"chain": ["org", "t1", "payments"], "seed": b"seed", "info": b"svc", "length": 24}
    verdict = open_broker(ledger, request)
    assert verdict["state"] == "accepted"
    assert verdict["stage"] == "verdict"
    assert verdict["stages"] == list(STAGES)
    assert verdict["path"] == "org/t1/payments"
    assert verdict["key"] == spec_derive(["org", "t1", "payments"], b"seed", b"svc", 24)
    assert len(verdict["digest"]) == 32
    assert ledger["count"] == 1 and ledger["used"] == [verdict["digest"]]