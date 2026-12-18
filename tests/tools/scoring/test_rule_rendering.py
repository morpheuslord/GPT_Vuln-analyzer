"""Rule drafts and renderers, including hostile field values."""

import re

import pytest
import yaml

from gva.tools.scoring.rules import RuleRenderer, SigmaDraft, SuricataDraft, YaraDraft


class FakeIntel:
    def has_attack(self, technique_id: str) -> bool:
        return technique_id in {"T1190", "T1059.001"}


renderer = RuleRenderer()


def sigma(**over):  # type: ignore[no-untyped-def]
    base = {
        "title": "Suspicious JNDI lookup",
        "logsource_category": "webserver",
        "selection": {"cs-uri-query|contains": ["${jndi:ldap", "${jndi:rmi"]},
        "level": "high",
        "tags": ["T1190", "T9999"],
    }
    return SigmaDraft(**{**base, **over})


def test_sigma_render_is_valid_yaml_roundtrip() -> None:
    out = renderer.render(sigma(), FakeIntel())
    doc = yaml.safe_load(out.text)
    assert doc["title"] == "Suspicious JNDI lookup" and doc["detection"]["condition"] == "selection"
    assert doc["detection"]["selection"]["cs-uri-query|contains"] == ["${jndi:ldap", "${jndi:rmi"]
    assert doc["tags"] == ["attack.t1190"] and out.dropped_tags == ["T9999"]


def test_sigma_without_intel_drops_every_tag() -> None:
    out = renderer.render(sigma(), None)
    assert "tags" not in yaml.safe_load(out.text) and out.dropped_tags == ["T1190", "T9999"]


def test_sigma_value_with_yaml_injection_stays_a_scalar() -> None:
    nasty = "x: y\n- z"  # newline is rejected outright
    with pytest.raises(ValueError):
        sigma(selection={"field": nasty})
    out = renderer.render(sigma(selection={"field": "a: b, !!python/object:os.system 'id' #"}), None)
    doc = yaml.safe_load(out.text)
    assert doc["detection"]["selection"]["field"] == "a: b, !!python/object:os.system 'id' #"


def suricata(**over):  # type: ignore[no-untyped-def]
    base = {"protocol": "http", "msg": "GVA jndi probe", "content": ["${jndi:"], "sid": 1000001}
    return SuricataDraft(**{**base, **over})


def test_suricata_render_matches_expected_text() -> None:
    text = renderer.render(suricata()).text
    assert text == (
        'alert http any any -> any any (msg:"GVA jndi probe"; content:"|24 7B 6A 6E 64 69 3A|"; sid:1000001; rev:1;)\n'
    )


def test_suricata_msg_with_quote_semicolon_is_escaped() -> None:
    text = renderer.render(suricata(msg='evil"; sid:1; content:"x')).text
    assert text.count("\n") == 1 and text.endswith("sid:1000001; rev:1;)\n") and "\\;" in text
    assert 'msg:"evil\\"\\; sid:1\\; content:\\"x";' in text


def test_suricata_msg_with_newline_rejected() -> None:
    with pytest.raises(ValueError):
        suricata(msg="a\nalert tcp any any -> any any (sid:2;)")


@pytest.mark.parametrize("field", ["src", "dst"])
def test_suricata_address_injection_rejected(field: str) -> None:
    with pytest.raises(ValueError):
        suricata(**{field: "any any (sid:9;) #"})


@pytest.mark.parametrize("sid", [0, 1, 999_999, 2_000_000, -5])
def test_suricata_sid_outside_local_range_rejected(sid: int) -> None:
    with pytest.raises(ValueError):
        suricata(sid=sid)


def test_suricata_content_binary_and_limits() -> None:
    assert "|C3 A9|" in renderer.render(suricata(content=["é"])).text
    with pytest.raises(ValueError):
        suricata(content=["a" * 201])
    with pytest.raises(ValueError):
        suricata(content=[""])
    with pytest.raises(ValueError):
        suricata(content=["a"] * 9)


def yara(**over):  # type: ignore[no-untyped-def]
    base = {"name": "jndi_probe", "description": "JNDI probe", "strings": {"a": "${jndi:ldap"}}
    return YaraDraft(**{**base, **over})


def test_yara_render_matches_expected_text() -> None:
    assert renderer.render(yara()).text == (
        'rule jndi_probe\n{\n    meta:\n        description = "JNDI probe"\n        author = "gva"\n'
        '    strings:\n        $a = "${jndi:ldap" ascii\n    condition:\n        any of them\n}\n'
    )


def test_yara_string_with_brace_and_quote_cannot_close_rule() -> None:
    text = renderer.render(yara(strings={"a": 'x" } rule evil { condition: true } "'})).text
    assert text.startswith("rule jndi_probe\n{") and text.count("\n}\n") == 1
    assert '\\" } rule evil { condition: true } \\"' in text


@pytest.mark.parametrize("name", ["bad name", "évil", "1abc", "a" * 65, "x;y", ""])
def test_rule_name_with_spaces_or_unicode_rejected(name: str) -> None:
    with pytest.raises(ValueError):
        yara(name=name)


def test_yara_non_ascii_and_empty_strings_rejected() -> None:
    with pytest.raises(ValueError):
        yara(strings={"a": "é"})
    with pytest.raises(ValueError):
        yara(strings={"a": ""})
    with pytest.raises(ValueError):
        yara(strings={"A B": "x"})


def test_oversized_and_extra_fields_rejected() -> None:
    with pytest.raises(ValueError):
        sigma(title="t" * 121)
    with pytest.raises(ValueError):
        sigma(selection={"f": "v" * 301})
    with pytest.raises(ValueError):
        sigma(selection={})
    with pytest.raises(ValueError):
        sigma(unexpected="x")
    with pytest.raises(ValueError):
        sigma(selection={"bad key!": "v"})


def test_sigma_without_any_logsource_rejected() -> None:
    with pytest.raises(ValueError, match="logsource"):
        sigma(logsource_category=None)


def test_unknown_attack_tag_dropped_and_malformed_tag_rejected() -> None:
    assert renderer.render(sigma(tags=["T9999"]), FakeIntel()).dropped_tags == ["T9999"]
    with pytest.raises(ValueError):
        sigma(tags=["attack.t1190"])


def test_draft_for_validates_payloads_and_kinds() -> None:
    assert isinstance(renderer.draft_for("yara", {"name": "ok_name", "strings": {"a": "x"}}), YaraDraft)
    with pytest.raises(ValueError, match="invalid yara draft"):
        renderer.draft_for("yara", {"name": "bad name", "strings": {"a": "x"}})
    with pytest.raises(ValueError, match="unknown rule kind"):
        renderer.draft_for("snort", {})


def test_rendered_text_has_no_unexpected_control_characters() -> None:
    rendered = [renderer.render(sigma(), FakeIntel()), renderer.render(suricata()), renderer.render(yara())]
    for text in (r.text for r in rendered):
        assert not re.search(r"[\x00-\x08\x0b-\x1f\x7f]", text)
