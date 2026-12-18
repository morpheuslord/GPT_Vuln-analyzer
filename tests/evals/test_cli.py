import json
import subprocess
import sys
from pathlib import Path

import pytest

from evals.cli import FAILED, OK, RUNTIME, USAGE, EvalCli
from tests.evals.factories import needs_pipeline

ROOT = Path(__file__).resolve().parents[2]


def main(*argv: str) -> int:
    return EvalCli().main(list(argv))


def test_corpora_check_and_stats_succeed_on_committed_files(capsys):
    assert main("corpora", "check") == OK
    assert main("corpora", "stats") == OK
    assert "clean: dns=30" in capsys.readouterr().out


def test_entry_point_runs_as_a_module():
    done = subprocess.run(
        [sys.executable, "-m", "evals", "corpora", "check"], cwd=ROOT, capture_output=True, text=True, timeout=120
    )
    assert done.returncode == 0, done.stderr


def test_unknown_subcommand_and_no_args_are_usage_errors():
    assert main("frobnicate") == USAGE
    assert main() == USAGE


def test_corpora_check_fails_on_thin_store(tmp_path, capsys):
    assert main("--corpora-root", str(tmp_path), "corpora", "build") == OK
    assert main("--corpora-root", str(tmp_path), "corpora", "check") == OK
    for path in (tmp_path / "clean").glob("*.json"):
        data = json.loads(path.read_text())
        data["fixtures"] = data["fixtures"][:3]
        path.write_text(json.dumps(data))
    assert main("--corpora-root", str(tmp_path), "corpora", "check") == FAILED
    assert "need 30" in capsys.readouterr().err


def test_run_needs_a_model_source(capsys):
    assert main("run", "--corpus", "clean", "--condition", "blind") == USAGE
    assert "--replay" in capsys.readouterr().err


def test_missing_replay_file_is_a_runtime_error_without_traceback(tmp_path, capsys):
    code = main("run", "--corpus", "clean", "--condition", "blind", "--replay", str(tmp_path / "nope.jsonl"))
    assert code == RUNTIME and "not found" in capsys.readouterr().err


def test_corrupt_recording_is_a_runtime_error(tmp_path, capsys):
    bad = tmp_path / "bad.jsonl"
    bad.write_text("garbage\n")
    assert main("ablation", "--replay", str(bad)) == RUNTIME
    assert "line 1" in capsys.readouterr().err


def test_paid_run_refused_without_key(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    code = main("ablation", "--record", str(tmp_path / "r.jsonl"), "--model", "openai:gpt-x")
    assert code == USAGE and "OPENAI_API_KEY" in capsys.readouterr().err


@needs_pipeline
def test_personas_then_run_ablation_and_gates_round_trip(tmp_path, capsys):
    rec = tmp_path / "rec"
    assert main("personas", "--out", str(rec), "--tool", "dns", "--limit", "12", "--trials", "2") == OK
    replay = rec / "independent.jsonl"
    out = tmp_path / "out"
    code = main(
        "ablation", "--replay", str(replay), "--tool", "dns", "--limit", "12", "--trials", "2", "--out", str(out)
    )
    assert code == OK and (out / "ablation.md").read_text().count("synthetic") >= 1
    results = tmp_path / "clean.json"
    code = main("personas", "--out", str(rec), "--corpus", "clean", "--tool", "dns", "--limit", "6", "--trials", "1")
    assert code == OK
    code = main(
        "run",
        "--corpus",
        "clean",
        "--condition",
        "blind",
        "--replay",
        str(rec / "independent.jsonl"),
        "--tool",
        "dns",
        "--limit",
        "6",
        "--trials",
        "1",
        "--out",
        str(results),
    )
    assert code == OK and "provider failures" in capsys.readouterr().out
    assert main("gates", "--results", str(results)) in {OK, FAILED}
    assert "Gates are engineering proposals" in capsys.readouterr().out


@pytest.mark.parametrize("flag", ["--trials", "--limit"])
def test_non_numeric_option_is_usage_error(flag):
    assert main("ablation", "--replay", "x.jsonl", flag, "many") == USAGE
