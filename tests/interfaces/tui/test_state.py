import pytest

pytest.importorskip("textual")

from gva.core.run import RunEvent
from gva.interfaces.tui.state import CellStatus, RunState


def ev(kind, run_id="r1", **kw):
    return RunEvent(run_id=run_id, kind=kind, **kw)


def test_happy_path_in_order():
    state = RunState()
    state.apply(ev("run_started"))
    state.apply(ev("stage", data={"stage": "D"}))
    assert state.status("rules", "D") == CellStatus.RUNNING
    state.apply(ev("stage", data={"stage": "Q"}))
    assert state.status("rules", "D") == CellStatus.DONE
    assert state.status("rules", "Q") == CellStatus.RUNNING
    state.apply(ev("run_finished", data={"exit_code": 0}))
    assert state.finished and state.exit_code == 0
    assert state.status("rules", "Q") == CellStatus.DONE


def test_untouched_cell_is_queued():
    assert RunState().status("rules", "B") == CellStatus.QUEUED


def test_provider_rows_are_separate_and_ordered():
    state = RunState()
    state.apply(ev("stage", provider="model-b", data={"stage": "B"}))
    state.apply(ev("stage", provider="model-a", data={"stage": "B"}))
    assert state.rows == ["model-b", "model-a"]
    state.apply(ev("provider_done", provider="model-a"))
    assert state.status("model-a", "B") == CellStatus.DONE
    assert state.status("model-b", "B") == CellStatus.RUNNING


def test_provider_failure_marks_failed_and_keeps_reason():
    state = RunState()
    state.apply(ev("stage", provider="p", data={"stage": "B"}))
    state.apply(ev("provider_done", provider="p", message="rate limited", data={"ok": False}))
    assert state.status("p", "B") == CellStatus.FAILED
    assert ("error", "rate limited") in state.notes


def test_explicit_status_and_unknown_status():
    state = RunState()
    state.apply(ev("stage", data={"stage": "V", "status": "skipped"}))
    assert state.status("rules", "V") == CellStatus.SKIPPED
    state.apply(ev("stage", data={"stage": "A", "status": "banana"}))
    assert state.status("rules", "A") == CellStatus.RUNNING


@pytest.mark.parametrize("stage", ["", "Z", "bb", None, 7])
def test_unknown_stage_ignored(stage):
    state = RunState()
    state.apply(ev("stage", data={"stage": stage}))
    assert state.cells == {}


def test_lowercase_stage_accepted():
    state = RunState()
    state.apply(ev("stage", data={"stage": "b"}))
    assert state.status("rules", "B") == CellStatus.RUNNING


def test_other_run_ignored():
    state = RunState("r1")
    state.apply(ev("finding", run_id="other"))
    state.apply(ev("run_finished", run_id="other"))
    assert state.findings == 0 and not state.finished


def test_run_id_adopted_from_first_event():
    state = RunState()
    state.apply(ev("run_started", run_id="abc"))
    assert state.run_id == "abc"


def test_findings_counted_and_warnings_noted():
    state = RunState()
    for _ in range(3):
        state.apply(ev("finding"))
    state.apply(ev("warning", message="slow"))
    assert state.findings == 3
    assert state.notes == [("warning", "slow")]


def test_error_event_fails_running_cell_and_run_continues():
    state = RunState()
    state.apply(ev("stage", data={"stage": "D"}))
    state.apply(ev("error", message="boom"))
    assert state.status("rules", "D") == CellStatus.FAILED
    assert not state.finished
    state.apply(ev("stage", data={"stage": "Q"}))
    assert state.status("rules", "Q") == CellStatus.RUNNING


def test_run_finished_idempotent_and_bad_exit_code():
    state = RunState()
    state.apply(ev("run_finished", data={"exit_code": "weird"}))
    state.apply(ev("run_finished", data={"exit_code": 1}))
    assert state.finished and state.exit_code == 1


def test_out_of_order_provider_done_before_stage():
    state = RunState()
    state.apply(ev("provider_done", provider="p"))
    assert state.rows == ["p"]
    assert state.cells == {}


def test_step_started_tracked_once():
    state = RunState()
    state.apply(ev("step_started", step_id="s1"))
    state.apply(ev("step_started", step_id="s1"))
    state.apply(ev("step_started"))
    assert state.steps == ["s1"]


def test_flood_keeps_notes_bounded():
    state = RunState()
    for i in range(10_000):
        state.apply(ev("warning", message=str(i)))
    assert len(state.notes) == RunState.MAX_NOTES
    assert state.dropped_notes == 10_000 - RunState.MAX_NOTES
    assert state.notes[-1] == ("warning", "9999")


def test_hostile_provider_names_are_just_keys():
    state = RunState()
    name = "[bold]\x1b[31m\u202e"
    state.apply(ev("stage", provider=name, data={"stage": "B"}))
    assert state.rows == [name]


def test_rows_are_capped_and_the_rest_share_one_row():
    state = RunState()
    for i in range(RunState.MAX_ROWS * 3):
        state.apply(ev("stage", provider=f"p{i}", data={"stage": "B"}))
    assert len(state.rows) == RunState.MAX_ROWS
    assert state.rows[-1] == RunState.OVERFLOW_ROW
    assert state.status(RunState.OVERFLOW_ROW, "B").value == "running"


def test_step_tagged_run_finished_does_not_end_the_run():
    state = RunState()
    state.apply(ev("run_started"))
    state.apply(ev("stage", step_id="s1", data={"stage": "D"}))
    state.apply(ev("run_finished", step_id="s1", data={"exit_code": 0}))
    assert not state.finished and state.exit_code is None
    assert state.status("rules", "D") == CellStatus.RUNNING
    state.apply(ev("run_finished", data={"exit_code": 0}))
    assert state.finished and state.exit_code == 0


def prog(task="hosts", current=0, total=None, unit="hosts", done=False, item=None, **kw):
    data = {"task": task, "current": current, "total": total, "unit": unit, "item": item, "done": done}
    return ev("progress", data=data, **kw)


def test_progress_events_track_running_tasks():
    state = RunState()
    state.apply(prog(current=0, total=10))
    state.apply(prog(current=3, total=10, item="a.example.com"))
    task = state.tasks["//hosts"]
    assert (task.current, task.total, task.item) == (3, 10, "a.example.com")
    assert task.percent == 30.0
    assert state.finished_tasks == []


def test_finished_task_moves_to_finished_list():
    state = RunState()
    state.apply(prog(current=10, total=10, done=True))
    assert state.tasks == {}
    assert [t.task for t in state.finished_tasks] == ["hosts"]
    assert state.finished_tasks[0].done


def test_unknown_total_has_no_percent():
    state = RunState()
    state.apply(prog(task="nvd", current=2048, unit="bytes"))
    assert state.tasks["//nvd"].percent is None


def test_tasks_are_keyed_by_step_and_provider():
    state = RunState()
    state.apply(prog(task="batches", provider="model-a"))
    state.apply(prog(task="batches", provider="model-b"))
    state.apply(prog(task="batches", step_id="s1"))
    assert len(state.tasks) == 3
    assert state.tasks["/model-a/batches"].label == "model-a batches"


def test_odd_progress_values_do_not_break_the_state():
    state = RunState()
    state.apply(ev("progress", data={"task": None, "current": "x", "total": True}))
    task = state.tasks["//progress"]
    assert (task.current, task.total) == (0, None)


def test_task_count_is_bounded():
    state = RunState()
    for n in range(RunState.MAX_TASKS + 5):
        state.apply(prog(task=f"t{n}"))
    assert len(state.tasks) == RunState.MAX_TASKS
    assert state.dropped_tasks == 5


def test_run_finished_closes_open_tasks_and_step_end_only_its_own():
    state = RunState()
    state.apply(prog(task="a", step_id="s1"))
    state.apply(prog(task="b", step_id="s2"))
    state.apply(ev("run_finished", step_id="s1"))
    assert list(state.tasks) == ["s2//b"]
    state.apply(ev("run_finished"))
    assert state.tasks == {}
    assert {t.task for t in state.finished_tasks} == {"a", "b"}


def test_stage_without_letter_sets_activity_but_not_grid():
    state = RunState()
    state.apply(ev("stage", message="resolving example.com"))
    assert state.activity == "resolving example.com"
    assert state.cells == {}
