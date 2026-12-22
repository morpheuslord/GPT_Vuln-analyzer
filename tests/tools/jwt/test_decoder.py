"""Strict decoding of good tokens, malformed tokens and hostile JSON."""

from __future__ import annotations

import contextlib
import json

import pytest
from hypothesis import given
from hypothesis import strategies as st

from gva.tools.jwt.decoder import JwtDecodeError, JwtDecoder
from tests.tools.jwt.tokens import b64, make_jwe, make_token

decoder = JwtDecoder()


def code(token: str) -> str:
    with pytest.raises(JwtDecodeError) as exc:
        decoder.decode(token)
    return exc.value.code


def test_decodes_hs256_token() -> None:
    out = decoder.decode(make_token({"alg": "HS256", "typ": "JWT"}, {"sub": "a", "exp": 4102444800}))
    assert out.kind == "jws" and out.header["alg"] == "HS256" and out.payload == {"sub": "a", "exp": 4102444800}
    assert out.signature_present and out.signature_length == 32 and len(out.fingerprint) == 12


def test_decodes_none_alg_with_empty_signature() -> None:
    out = decoder.decode(make_token({"alg": "none"}, {"a": 1}, sig=""))
    assert out.header["alg"] == "none" and not out.signature_present


def test_expired_token_still_decodes() -> None:
    assert decoder.decode(make_token({"alg": "HS256"}, {"exp": 1})).payload == {"exp": 1}


def test_alg_not_forced_to_hs256() -> None:
    assert decoder.decode(make_token({"alg": "RS256"}, {})).header["alg"] == "RS256"


def test_jwe_five_segments_header_only() -> None:
    out = decoder.decode(make_jwe({"alg": "PBES2-HS256+A128KW", "enc": "A128GCM", "p2c": 1000}))
    assert out.kind == "jwe" and out.payload is None and out.header["p2c"] == 1000


def test_padding_is_rejected() -> None:
    header = next(h for n in range(1, 8) if len(h := b64({"alg": "HS256", "x": "y" * n})) % 4)
    assert code(f"{header}{'=' * (-len(header) % 4)}.e30.e30") == "bad_base64url"


def test_standard_base64_chars_rejected() -> None:
    assert code("a+b/.e30.e30") == "bad_base64url"


@pytest.mark.parametrize("bad", ["a b.e30.e30", "e30\n.e30.e30", "e30.e30.e30 ", ".e30.e30"])
def test_whitespace_and_odd_chars_rejected(bad: str) -> None:
    assert code(bad) == "bad_base64url"


def test_length_one_mod_four_rejected() -> None:
    assert code("e.e30.e30") == "bad_base64url"


@pytest.mark.parametrize("token", ["", "abc", "a.b", "a.b.c.d", "a.b.c.d.e.f"])
def test_wrong_segment_count(token: str) -> None:
    assert code(token) == "not_three_or_five_segments"


def test_non_json_header_rejected() -> None:
    assert code(f"{b64('not json')}.e30.e30") == "header_not_json"


def test_header_array_rejected() -> None:
    assert code(f"{b64([1, 2])}.e30.e30") == "header_not_json"


def tok(header: str | bytes | dict | list, payload: str | bytes | dict | list = "{}", sig: str = "e30") -> str:
    return f"{b64(header)}.{b64(payload)}.{sig}"


def test_invalid_utf8_header_rejected() -> None:
    assert code(tok(b"\xff\xfe")) == "header_not_json"


def test_duplicate_keys_rejected() -> None:
    assert code(tok('{"alg":"HS256","alg":"none"}')) == "duplicate_keys"


def test_duplicate_keys_in_payload_rejected() -> None:
    assert code(tok({"alg": "x"}, '{"a":1,"a":2}')) == "duplicate_keys"


def test_deeply_nested_payload_rejected() -> None:
    assert code(tok({"alg": "x"}, "[" * 2000 + "]" * 2000)) == "too_deep"
    assert code(tok({"alg": "x"}, '{"a":' * 40 + "1" + "}" * 40)) == "too_deep"


def test_huge_integer_literal_rejected() -> None:
    assert code(tok({"alg": "x"}, '{"exp":' + "9" * 500 + "}")) == "bad_number"


def test_nan_and_infinity_rejected() -> None:
    assert code(tok({"alg": "x"}, '{"exp":NaN}')) == "bad_number"


def test_float_overflow_kept_as_text() -> None:
    assert decoder.decode(tok({"alg": "x"}, '{"exp":1e400}')).payload == {"exp": "1e400"}


def test_oversize_token_rejected() -> None:
    assert code("a" * 20_000) == "too_large"


def test_payload_non_json_flagged_not_fatal() -> None:
    out = decoder.decode(f"{b64({'alg': 'HS256'})}.{b64('hello world')}.e30")
    assert out.payload is None and not out.payload_is_json


def test_payload_array_flagged_not_fatal() -> None:
    assert not decoder.decode(f"{b64({'alg': 'HS256'})}.{b64([1])}.e30").payload_is_json


def test_signature_not_retained() -> None:
    token = make_token({"alg": "HS256"}, {"a": 1})
    dumped = decoder.decode(token).model_dump_json()
    assert token.split(".")[2] not in dumped and token not in dumped
    assert json.loads(dumped)["signature_length"] == 32


@given(st.text(max_size=200))
def test_decoder_only_raises_decode_error(text: str) -> None:
    with contextlib.suppress(JwtDecodeError):
        decoder.decode(text)
