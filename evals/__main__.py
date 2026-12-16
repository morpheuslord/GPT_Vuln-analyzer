"""``python -m evals`` (run from the repository root)."""

import sys

from evals.cli import EvalCli

if __name__ == "__main__":
    raise SystemExit(EvalCli().main(sys.argv[1:]))
