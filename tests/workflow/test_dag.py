import pytest

from gva.errors import ConfigError
from gva.workflow.dag import DagPlanner
from gva.workflow.expressions import ExpressionEvaluator
from gva.workflow.schema import Workflow


def plan(steps: list[dict]) -> DagPlanner:
    wf = Workflow.model_validate({"version": 1, "name": "t", "steps": steps})
    return DagPlanner(wf, ExpressionEvaluator())


def step(id_: str, **kw: object) -> dict:
    return {"id": id_, "tool": "echo", **kw}


def test_chain_and_layers() -> None:
    p = plan([step("a"), step("b", needs=["a"]), step("c", needs=["b"])])
    assert p.layers() == [["a"], ["b"], ["c"]]


def test_diamond_and_independent_steps_share_a_layer() -> None:
    p = plan([step("a"), step("x"), step("b", needs=["a"]), step("c", needs=["a"]), step("d", needs=["b", "c"])])
    assert p.layers() == [["a", "x"], ["b", "c"], ["d"]]


def test_implicit_dependency_from_with_for_each_and_when() -> None:
    p = plan(
        [
            step("a"),
            step("b"),
            step("c"),
            step(
                "d",
                with_={"x": "${{ steps.a.output.v }}"},
                **{"for_each": "${{ steps.b.output }}", "when": "steps.c.output"},
            ),
        ]
    )
    assert p.dependencies()["d"] == {"a", "b", "c"}


def test_explicit_and_implicit_are_unioned() -> None:
    p = plan([step("a"), step("b"), step("c", needs=["a"], **{"with": {"x": "${{ steps.b.output }}"}})])
    assert p.dependencies()["c"] == {"a", "b"}


def test_unknown_implicit_reference() -> None:
    with pytest.raises(ConfigError, match="unknown"):
        plan([step("a", **{"with": {"x": "${{ steps.ghost.output }}"}})])


def test_self_reference() -> None:
    with pytest.raises(ConfigError, match="itself"):
        plan([step("a", **{"with": {"x": "${{ steps.a.output }}"}})])


def test_cycles_are_reported_with_a_path() -> None:
    p = plan([step("a", needs=["c"]), step("b", needs=["a"]), step("c", needs=["b"])])
    with pytest.raises(ConfigError, match="cycle: a -> c -> b -> a"):
        p.layers()


def test_two_step_cycle_via_expressions() -> None:
    p = plan(
        [
            step("a", **{"with": {"x": "${{ steps.b.output }}"}}),
            step("b", **{"with": {"x": "${{ steps.a.output }}"}}),
        ]
    )
    with pytest.raises(ConfigError, match="cycle"):
        p.layers()


def test_bare_steps_reference_depends_on_everything_else() -> None:
    p = plan([step("a"), step("b"), step("c", **{"with": {"x": "${{ keys(steps) }}"}})])
    assert p.dependencies()["c"] == {"a", "b"}


def test_long_chain_has_no_recursion_limit() -> None:
    steps = [step("s0")] + [step(f"s{i}", needs=[f"s{i - 1}"]) for i in range(1, 1500)]
    p = plan(steps)
    assert len(p.layers()) == 1500
    assert len(p.ancestors("s1499")) == 1499


def test_bad_expression_rejected_at_plan_time() -> None:
    with pytest.raises(ConfigError):
        plan([step("a", **{"with": {"x": "${{ [[ }}"}})])
