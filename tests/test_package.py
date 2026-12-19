import subprocess
import sys

import pytest

import gva


def test_version_is_a_string():
    assert isinstance(gva.__version__, str) and gva.__version__


def test_banner_disabled_before_pydantic_ai_import():
    import os

    assert os.environ.get("PYDANTIC_AI_NO_BANNER") == "1"


# The modules each optional extra brings (pyproject's optional-dependencies). A bare
# `pip install gva-analyzer` has none of them, and the CLI must still start.
OPTIONAL_MODULES = (
    "duckdb",
    "numpy",
    "sigma",
    "scapy",
    "boto3",
    "botocore",
    "google.cloud",
    "google.auth",
    "azure",
    "textual",
    "fastapi",
    "uvicorn",
    "sse_starlette",
)

# Runs in a fresh interpreter: a None entry in sys.modules makes that import fail the same way a
# missing package does, without touching the test environment.
WITHOUT_EXTRAS = """
import sys
for name in {modules!r}:
    sys.modules[name] = None
{body}
"""


def run_without_extras(body: str) -> subprocess.CompletedProcess[str]:
    script = WITHOUT_EXTRAS.format(modules=OPTIONAL_MODULES, body=body)
    # The script goes in on stdin, so the command line is fixed and carries no test data.
    return subprocess.run([sys.executable, "-"], input=script, capture_output=True, text=True, timeout=120, check=False)


def test_blocking_really_hides_an_extra():
    done = run_without_extras("import duckdb")
    assert done.returncode != 0 and "ModuleNotFoundError" in done.stderr


@pytest.mark.parametrize("args", [["--help"], ["tools", "--help"], ["tui", "--help"], ["ingest", "--help"]])
def test_cli_starts_without_any_extra(args):
    done = run_without_extras(f"sys.argv = ['gva', *{args!r}]\nfrom gva.interfaces.cli.app import main\nmain()")
    assert done.returncode == 0, done.stderr[-2000:]
    assert "Traceback" not in done.stderr


def test_run_failures_leave_out_duckdb_when_it_is_missing():
    done = run_without_extras("from gva.core.run import DATABASE_FAILURES\nprint(len(DATABASE_FAILURES))")
    assert done.returncode == 0, done.stderr[-2000:]
    assert done.stdout.strip() == "0"


def test_run_failures_catch_duckdb_errors_when_it_is_installed():
    duckdb = pytest.importorskip("duckdb")
    from gva.core.run import RUN_FAILURES

    assert issubclass(duckdb.Error, RUN_FAILURES)
