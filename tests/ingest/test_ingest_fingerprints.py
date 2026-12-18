"""Format detection: fingerprints, the registry and structural keys."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from gva.errors import ConfigError
from gva.ingest.fingerprints import FormatFingerprint, FormatRegistry, Sample
from gva.ingest.formats import builtin_spec
from gva.ingest.mapping import MappingSpec, SpecSafetyError

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "ingest"


def text_sample(relative: str, key: str | None = None) -> Sample:
    head = (FIXTURES / relative).read_bytes().decode("utf-8", errors="replace")
    return Sample(key=key or relative, head=head[: 64 * 1024])


def custom_spec(name: str = "pipe_app", origin: str = "user") -> MappingSpec:
    return MappingSpec.model_validate(
        {
            "name": name,
            "origin": origin,
            "parser": {"kind": "json_lines"},
            "default_class_uid": 6003,
            "fields": [
                {"source": "when", "target": "time", "transform": "iso8601"},
                {"source": "actor", "target": "actor.user.name"},
                {"source": "verb", "target": "api.operation"},
                {"source": "client_ip", "target": "src_endpoint.ip", "transform": "ip"},
            ],
        }
    )


@pytest.mark.parametrize("relative", ["noise/image.png", "noise/random.bin", "noise/empty.log"])
def test_noise_files_undetected(relative: str) -> None:
    detection = FormatRegistry.default().detect(text_sample(relative))
    assert detection.spec is None
    assert detection.reasons


def test_cloudtrail_key_path_alone_is_not_enough() -> None:
    sample = text_sample("vpc_flow/good.log", key="AWSLogs/111122223333/CloudTrail/us-east-1/2026/12/16/x.json")
    detection = FormatRegistry.default().detect(sample)
    assert detection.spec is not None and detection.spec.name == "vpc_flow"


def test_key_path_raises_confidence() -> None:
    registry = FormatRegistry.default()
    plain = registry.detect(text_sample("cloudtrail/good.json", key="logs/a.json"))
    laid_out = registry.detect(text_sample("cloudtrail/good.json", key="AWSLogs/1/CloudTrail/us-east-1/a.json"))
    assert plain.spec is not None and laid_out.spec is not None
    assert laid_out.confidence > plain.confidence >= 0.8


def test_all_nodata_vpc_file_still_detected() -> None:
    lines = [
        "version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes "
        "start end action log-status"
    ]
    lines += [f"2 1 eni-1 - - - - - - - {1797408000 + i} {1797408060 + i} - NODATA" for i in range(10)]
    detection = FormatRegistry.default().detect(Sample(key="x.log", head="\n".join(lines)))
    assert detection.spec is not None and detection.spec.name == "vpc_flow"


def test_unmet_condition_rules_a_format_out() -> None:
    fingerprint = FormatFingerprint(name="alb", type_values={"type": ["http"]}, required_keys=[["type"]])
    registry = FormatRegistry.default()
    records = list(registry.compiled("alb").parser().parse((FIXTURES / "elb_classic/good.log").read_text()))
    score = fingerprint.score(Sample(key="k", head="x"), records, 0)
    assert score.confidence == 0.0 and "differ" in score.reasons[-1]
    assert fingerprint.score(Sample(key="k", head="x"), [], 0).confidence == 0.0


def test_binary_magic_fingerprint() -> None:
    fingerprint = FormatFingerprint(name="windows_evtx", binary_magic=b"ElfFile\x00")
    assert fingerprint.score(Sample(key="a", binary_magic=b"ElfFile\x00rest")).confidence == 1.0
    assert fingerprint.score(Sample(key="a", binary_magic=b"MZ")).confidence == 0.0


def test_structural_key_stable_across_values_and_order() -> None:
    first = "\n".join(json.dumps({"a": i, "b": {"c": str(i)}}) for i in range(5))
    second = "\n".join(json.dumps({"b": {"c": "zzz"}, "a": -1}) for _ in range(3))
    assert FormatRegistry.structural_key(Sample(key="1", head=first)) == FormatRegistry.structural_key(
        Sample(key="2", head=second)
    )
    text_a = "2026-12-16 INFO user=alice\n2026-12-17 INFO user=bob\n"
    text_b = "2025-01-01 WARN user=carol\n"
    key_a = FormatRegistry.structural_key(Sample(key="x", head=text_a))
    assert key_a == FormatRegistry.structural_key(Sample(key="y", head=text_b))
    assert key_a.startswith("text:")


def test_structural_key_differs_across_shapes() -> None:
    keys = {
        FormatRegistry.structural_key(Sample(key="k", head=head))
        for head in (
            '{"a": 1}\n',
            '{"a": 1, "b": 2}\n',
            '{"Records": [{"x": 1}]}',
            "alpha beta\n",
            "alpha|beta|9\n",
        )
    }
    assert len(keys) == 5
    binary = FormatRegistry.structural_key(Sample(key="k", binary_magic=b"ElfFile\x00"))
    assert binary.startswith("binary:")


def test_registry_name_clash_rejected() -> None:
    registry = FormatRegistry.default()
    clash = builtin_spec("cloudtrail").model_copy(update={"origin": "user"})
    with pytest.raises(ConfigError, match="built-in"):
        registry.add(clash)


def test_fingerprint_without_spec_rejected() -> None:
    with pytest.raises(ConfigError, match="no spec"):
        FormatRegistry([FormatFingerprint(name="ghost")], [])


def test_unsafe_fingerprint_pattern_rejected() -> None:
    with pytest.raises(SpecSafetyError):
        FormatRegistry([FormatFingerprint(name="pipe_app", key_patterns=["(a+)+$"])], [custom_spec()])


def test_unknown_names_are_config_errors() -> None:
    registry = FormatRegistry.default()
    with pytest.raises(ConfigError, match="unknown log format"):
        registry.spec("nope")
    with pytest.raises(ConfigError):
        registry.compiled("nope")
    assert "cloudtrail" in registry.names()


def test_user_spec_added_and_detected() -> None:
    registry = FormatRegistry.default()
    sample = text_sample("unknown/audit.json")
    assert registry.detect(sample).spec is None
    registry.add(custom_spec())
    detection = registry.detect(sample)
    assert detection.spec is not None and detection.spec.name == "pipe_app"


def test_structural_key_fallback_for_cached_spec() -> None:
    registry = FormatRegistry.default()
    sample = text_sample("unknown/app.log")
    assert registry.detect(sample).spec is None
    pipe = MappingSpec.model_validate(
        {
            "name": "pipe_log",
            "origin": "llm",
            "parser": {"kind": "regex", "pattern": r"^(?P<when>[^|]+)\|(?P<level>[A-Z]+)\|(?P<rest>.*)$"},
            "default_class_uid": 0,
            "fields": [{"source": "when", "target": "time", "transform": "iso8601"}],
        }
    )
    registry.add(pipe, structural_key=FormatRegistry.structural_key(sample))
    detection = registry.detect(sample)
    assert detection.spec is not None and detection.spec.name == "pipe_log"


def test_forced_formats_limit_detection() -> None:
    registry = FormatRegistry.default()
    sample = text_sample("cloudtrail/good.json")
    assert registry.detect(sample, only=["vpc_flow"]).spec is None
    forced = registry.detect(sample, threshold=0.0, only=["cloudtrail", "vpc_flow"])
    assert forced.spec is not None and forced.spec.name == "cloudtrail"


def test_tie_prefers_builtin() -> None:
    registry = FormatRegistry.default()
    twin = builtin_spec("windows_json").model_copy(update={"name": "my_windows", "origin": "user"})
    registry.add(twin, FormatFingerprint(name="my_windows", required_keys=[["EventID", "Channel"]]))
    detection = registry.detect(text_sample("windows_json/security.json"))
    assert detection.spec is not None and detection.spec.name == "windows_json"


def test_absurd_samples() -> None:
    registry = FormatRegistry.default()
    for head in ("\n" * 10_000, "{" * 5000, "[" * 100_000, "\x00" * 1000, "#Fields:\n" * 100, "\u202e" * 1000):
        detection = registry.detect(Sample(key="k", head=head))
        assert detection.spec is None
