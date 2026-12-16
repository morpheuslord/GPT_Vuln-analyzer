"""SSE progress stream."""

from __future__ import annotations

import json

from tests.interfaces.api.conftest import TOKEN, Rig


def frames(text: str) -> list[dict[str, str]]:
    out = []
    for block in text.replace("\r\n", "\n").strip().split("\n\n"):
        fields = {}
        for line in block.split("\n"):
            if ":" in line and not line.startswith(":"):
                key, _, value = line.partition(":")
                fields[key] = value.strip()
        if fields:
            out.append(fields)
    return out


def run_to_end(rig: Rig) -> str:
    rid = rig.scan().json()["run_id"]
    rig.finish(rid)
    return rid


def test_stream_frames_and_content_type(rig: Rig) -> None:
    rid = run_to_end(rig)
    res = rig.client.get(f"/runs/{rid}/events")
    assert res.headers["content-type"].startswith("text/event-stream")
    got = frames(res.text)
    assert [f["event"] for f in got] == ["run_started", "stage", "run_finished"]
    assert [f["id"] for f in got] == ["1", "2", "3"]
    payload = json.loads(got[1]["data"])
    assert payload["run_id"] == rid and payload["data"] == {"stage": "B"}


def test_newlines_in_message_stay_on_one_data_line(rig: Rig) -> None:
    rid = run_to_end(rig)
    assert "line1\\nline2" in rig.client.get(f"/runs/{rid}/events").text


def test_last_event_id_resumes(rig: Rig) -> None:
    rid = run_to_end(rig)
    got = frames(rig.client.get(f"/runs/{rid}/events", headers={"Last-Event-ID": "2"}).text)
    assert [f["id"] for f in got] == ["3"]


def test_garbage_last_event_id_replays_everything(rig: Rig) -> None:
    rid = run_to_end(rig)
    for bad in ("abc", "-1", "9" * 50, ""):
        got = frames(rig.client.get(f"/runs/{rid}/events", headers={"Last-Event-ID": bad}).text)
        assert len(got) == 3


def test_stream_closes_even_if_runner_forgets_run_finished(rig: Rig) -> None:
    rig.runner.emit_finished = False
    rid = run_to_end(rig)
    assert frames(rig.client.get(f"/runs/{rid}/events").text)[-1]["event"] == "run_finished"


def test_crashed_run_streams_error_then_finished(rig: Rig) -> None:
    rig.runner.fail = RuntimeError("boom")
    rid = run_to_end(rig)
    kinds = [f["event"] for f in frames(rig.client.get(f"/runs/{rid}/events").text)]
    assert kinds[-2:] == ["error", "run_finished"]


def test_unknown_run_404_json(rig: Rig) -> None:
    res = rig.client.get("/runs/r-none/events")
    assert res.status_code == 404 and res.json()["code"] == "not_found"


def test_events_need_token(rig_factory) -> None:  # type: ignore[no-untyped-def]
    rig = rig_factory(TOKEN)
    assert rig.client.get("/runs/r-x/events").status_code == 401
