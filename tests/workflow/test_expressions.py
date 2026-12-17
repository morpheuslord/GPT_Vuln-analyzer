import pytest

from gva.errors import ConfigError
from gva.workflow.expressions import ExpressionEvaluator

CTX = {
    "inputs": {"domain": "example.com", "flag": "false"},
    "steps": {
        "subs": {"output": {"hosts": ["a.example.com", "b.example.com"]}},
        "live": {
            "output": [
                {"host": "a.example.com", "resolved": True, "port_443_open": True},
                {"host": "b.example.com", "resolved": True, "port_443_open": False},
            ]
        },
    },
    "item": "a.example.com",
}


@pytest.fixture
def ev() -> ExpressionEvaluator:
    return ExpressionEvaluator(env_allowlist=["GVA_ENV"], environ={"GVA_ENV": "prod", "SECRET": "s3"})


def test_whole_expression_keeps_type(ev: ExpressionEvaluator) -> None:
    assert ev.evaluate("${{ steps.subs.output.hosts }}", CTX) == ["a.example.com", "b.example.com"]
    assert ev.evaluate("${{ inputs.domain }}", CTX) == "example.com"


def test_spec_filter_projection(ev: ExpressionEvaluator) -> None:
    assert ev.evaluate("${{ steps.live.output[?resolved && port_443_open].host }}", CTX) == ["a.example.com"]


def test_interpolation_and_nested_structures(ev: ExpressionEvaluator) -> None:
    out = ev.evaluate({"url": "https://${{ item }}/x", "n": 3, "l": ["${{ inputs.domain }}", None]}, CTX)
    assert out == {"url": "https://a.example.com/x", "n": 3, "l": ["example.com", None]}
    assert ev.evaluate("h=${{ steps.subs.output.hosts }}", CTX).startswith('h=["a.')


def test_missing_path_is_none_and_blank_in_text(ev: ExpressionEvaluator) -> None:
    assert ev.evaluate("${{ steps.nope.output }}", CTX) is None
    assert ev.evaluate("x${{ inputs.nope }}y", CTX) == "xy"


def test_env_is_whitelisted(ev: ExpressionEvaluator) -> None:
    assert ev.evaluate("${{ env.GVA_ENV }}", CTX) == "prod"
    assert ev.evaluate("${{ env.SECRET }}", CTX) is None


def test_references(ev: ExpressionEvaluator) -> None:
    assert ev.references({"a": "${{ steps.subs.output.hosts }}", "b": ["${{ steps.live.output[?x].y }}"]}) == {
        "subs",
        "live",
    }
    assert ev.references("${{ inputs.domain }}") == set()
    assert ev.references("${{ keys(steps) }}") == {"*"}


@pytest.mark.parametrize("bad", ["${{ ", "${{ a.[ }}", "${{ ${{ x }} }}", "${{ }}", "${{ " + "a." * 2000 + "b }}"])
def test_malformed_raises_config_error(ev: ExpressionEvaluator, bad: str) -> None:
    with pytest.raises(ConfigError):
        ev.evaluate(bad, CTX)


@pytest.mark.parametrize("hostile", ["${{ __import__('os').system('id') }}", "${{ `rm -rf /` }}", "${{ 1+1 }}"])
def test_python_and_code_never_run(ev: ExpressionEvaluator, hostile: str) -> None:
    try:
        result = ev.evaluate(hostile, CTX)
    except ConfigError:
        return
    assert not isinstance(result, int) or result != 2


def test_tool_output_is_not_reevaluated(ev: ExpressionEvaluator) -> None:
    ctx = {**CTX, "item": "${{ inputs.domain }}"}
    assert ev.evaluate("${{ item }}", ctx) == "${{ inputs.domain }}"
    assert ev.evaluate("x ${{ item }}", ctx) == "x ${{ inputs.domain }}"


def test_deep_nesting_is_config_error(ev: ExpressionEvaluator) -> None:
    deep: object = "${{ item }}"
    for _ in range(5000):
        deep = [deep]
    with pytest.raises(ConfigError):
        ev.evaluate(deep, CTX)


def test_flag_semantics(ev: ExpressionEvaluator) -> None:
    assert ev.evaluate_flag("${{ inputs.domain }}", CTX) is True
    assert ev.evaluate_flag("${{ inputs.flag }}", CTX) is False  # the text "false" means no
    assert ev.evaluate_flag("${{ steps.nope.output }}", CTX) is False
    assert ev.evaluate_flag("${{ steps.live.output }}", CTX) is True
    assert ev.evaluate_flag("steps.subs.output.hosts", CTX) is True  # bare JMESPath is fine too
    assert ev.evaluate_flag(True, CTX) is True


def test_validate_catches_syntax_before_run(ev: ExpressionEvaluator) -> None:
    ev.validate({"a": "${{ item }}"})
    with pytest.raises(ConfigError):
        ev.validate({"a": ["${{ [[ }}"]})
    with pytest.raises(ConfigError):
        ev.validate("steps.[", bare=True)


def test_non_strings_pass_through(ev: ExpressionEvaluator) -> None:
    assert ev.evaluate(5, CTX) == 5
    assert ev.evaluate(None, CTX) is None
    assert ev.evaluate(True, CTX) is True


def test_many_unclosed_markers_fail_fast(ev: ExpressionEvaluator) -> None:
    import time

    hostile = "${{" * 200_000  # a lazy regex would scan this quadratically
    started = time.perf_counter()
    with pytest.raises(ConfigError):
        ev.evaluate(hostile, CTX)
    assert time.perf_counter() - started < 2


def test_markers_split_linearly_with_literals_kept(ev: ExpressionEvaluator) -> None:
    assert ev.evaluate("}} ${{ inputs.domain }} {{", CTX) == "}} example.com {{"
    assert ev.evaluate("  ${{ steps.subs.output.hosts }}  ", CTX) == ["a.example.com", "b.example.com"]
    assert ev.evaluate("${{ inputs.domain }}${{ inputs.domain }}", CTX) == "example.comexample.com"


def test_deeply_parenthesised_expression_is_config_error(ev: ExpressionEvaluator) -> None:
    source = "(" * 900 + "a" + ")" * 900
    with pytest.raises(ConfigError):
        ev.validate("${{ " + source + " }}")
    with pytest.raises(ConfigError):
        ev.evaluate_source(source, CTX)


@pytest.mark.parametrize("expr", ["${{ length(`5`) }}", "${{ sort(steps.live.output) }}", "${{ abs(inputs.domain) }}"])
def test_type_errors_at_run_time_are_config_errors(ev: ExpressionEvaluator, expr: str) -> None:
    with pytest.raises(ConfigError):
        ev.evaluate(expr, CTX)
    with pytest.raises(ConfigError):
        ev.evaluate_flag(expr, CTX)
