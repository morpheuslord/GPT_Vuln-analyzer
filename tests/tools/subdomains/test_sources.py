import httpx
import pytest
import respx

from gva.errors import ConfigError
from gva.tools.subdomains.models import SubdomainsInput
from gva.tools.subdomains.sources import CrtShSource, LlmLabelSource, PermutationSource, WordlistSource

D = "example.com"


def names(result):
    return [c.name for c in result.candidates]


# Bare @respx.mock starts the global router, the one respx.get() adds routes to. With arguments it would
# start a separate router and every request would come back as not mocked.
@respx.mock
async def test_crtsh_good_wildcards_dedup_and_filtering():
    rows = [
        {"name_value": "www.example.com\n*.example.com\nAPI.Example.com", "common_name": "www.example.com"},
        {"name_value": "*.dev.example.com", "common_name": "dev.example.com"},
        {"name_value": "admin@example.com\nevil.example.com.attacker.org\nexample.com\nother.org"},
        {"name_value": "bad name.example.com\n-x.example.com\n" + "a" * 64 + ".example.com"},
        "not a dict",
        {"name_value": 5},
    ]
    respx.get("https://crt.sh/").mock(return_value=httpx.Response(200, json=rows))
    result = await CrtShSource().names(D)
    assert names(result) == ["api.example.com", "dev.example.com", "www.example.com"]
    assert result.wildcards == ["dev.example.com", "example.com"]
    assert not result.warnings


@respx.mock
@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(500),
        httpx.Response(429),
        httpx.Response(200, text="<html>Error</html>"),
        httpx.Response(200, json={"not": "a list"}),
        httpx.Response(200, json=[]),
        httpx.Response(302, headers={"location": "https://evil.test/"}),
    ],
)
async def test_crtsh_failures_become_warnings_not_exceptions(response):
    respx.get("https://crt.sh/").mock(return_value=response)
    result = await CrtShSource().names(D)
    assert result.candidates == []
    if response.status_code != 200 or response.content != b"[]":
        assert result.warnings


@respx.mock
@pytest.mark.parametrize("error", [httpx.ReadTimeout("slow"), httpx.ConnectError("down")])
async def test_crtsh_network_errors(error):
    respx.get("https://crt.sh/").mock(side_effect=error)
    result = await CrtShSource().names(D)
    assert result.candidates == [] and "unreachable" in result.warnings[0]


@respx.mock
async def test_crtsh_size_cap(monkeypatch):
    monkeypatch.setattr(CrtShSource, "MAX_BYTES", 100)
    respx.get("https://crt.sh/").mock(return_value=httpx.Response(200, content=b"[" + b" " * 500 + b"]"))
    result = await CrtShSource().names(D)
    assert result.candidates == [] and "size cap" in result.warnings[0]


async def test_default_wordlist_gives_valid_names():
    result = await WordlistSource().names(D)
    assert {"www.example.com"} <= set(names(result)) and len(result.candidates) > 100
    assert all(c.origin == "wordlist" and c.name.endswith(".example.com") for c in result.candidates)


async def test_user_wordlist_cleaned(tmp_path):
    path = tmp_path / "w.txt"
    path.write_bytes(b"# comment\r\nAdmin\r\n\r\nadmin\nbad label\n-x\n" + b"\xff\xfe\n" + b"ok.sub\n")
    assert names(await WordlistSource(path).names(D)) == ["admin.example.com", "ok.sub.example.com"]


async def test_wordlist_missing_directory_and_empty(tmp_path):
    with pytest.raises(ConfigError):
        await WordlistSource(tmp_path / "nope.txt").names(D)
    with pytest.raises(ConfigError):
        await WordlistSource(tmp_path).names(D)
    empty = tmp_path / "e.txt"
    empty.write_text("")
    assert (await WordlistSource(empty).names(D)).candidates == []


async def test_wordlist_limit(tmp_path):
    path = tmp_path / "big.txt"
    path.write_text("\n".join(f"w{n}" for n in range(50_000)))
    assert len((await WordlistSource(path, limit=100).names(D)).candidates) == 100


async def test_permutations_deterministic_valid_and_capped():
    seeds = ["api.example.com", "web2.example.com", "x.eu.example.com", "bad..example.com"]
    first = names(await PermutationSource(seeds).names(D))
    assert first == names(await PermutationSource(seeds).names(D))
    assert {
        "api-dev.example.com",
        "dev-api.example.com",
        "web1.example.com",
        "web3.example.com",
        "x-qa.eu.example.com",
    } <= set(first)
    assert "api.example.com" not in first
    assert len(names(await PermutationSource(seeds, limit=5).names(D))) <= 5
    assert (await PermutationSource([]).names(D)).candidates == []


async def test_llm_labels_cleaned_deduped_and_capped():
    labels = ["Staging", "staging", "a..b", "x y", ";rm -rf", "é", "a" * 200, "", "-no", "known", "ok-1", 5, None]
    result = await LlmLabelSource(labels, known={"known.example.com"}).names(D)
    assert names(result) == ["staging.example.com", "ok-1.example.com"]
    assert all(c.origin == "llm" for c in result.candidates)
    many = await LlmLabelSource([f"l{n}" for n in range(500)], known=set()).names(D)
    assert len(many.candidates) == 50 and many.warnings


def test_input_model_defaults_and_limits():
    assert SubdomainsInput(domain="Example.COM").domain == "example.com"
    with pytest.raises(ValueError):
        SubdomainsInput(domain="example.com", max_candidates=0)
    with pytest.raises(ValueError):
        SubdomainsInput(domain="example.com", llm_candidates=["a"] * 501)
