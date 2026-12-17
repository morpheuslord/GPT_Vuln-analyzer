"""Command line for the evaluation harness. Exit codes: 0 ok, 1 check or gate failure, 2 usage, 3 runtime."""

import argparse
import asyncio
import os
import sys
from pathlib import Path

from evals.corpora.builders import CorpusFactory
from evals.corpora.schema import CorpusKind, EvalFixture
from evals.corpora.store import DEFAULT_ROOT, CorpusStore

OK, FAILED, USAGE, RUNTIME = 0, 1, 2, 3

# The environment variable each provider needs before a paid run may start.
PROVIDER_KEYS = {
    "openai": "OPENAI_API_KEY",
    "anthropic": "ANTHROPIC_API_KEY",
    "google-gla": "GEMINI_API_KEY",
    "gemini": "GEMINI_API_KEY",
}


class UsageError(Exception):
    pass


class EvalCli:
    """Thin layer over the library: parse, call, print."""

    def parser(self) -> argparse.ArgumentParser:
        root = argparse.ArgumentParser(prog="python -m evals", description="GVA evaluation harness")
        root.add_argument("--corpora-root", type=Path, default=DEFAULT_ROOT)
        sub = root.add_subparsers(dest="command", required=True)

        corpora = sub.add_parser("corpora", help="build, check or summarise the fixture corpora")
        corpora.add_argument("action", choices=["build", "check", "stats"])
        corpora.add_argument("--min-clean", type=int, default=30)

        def model_args(p: argparse.ArgumentParser) -> None:
            p.add_argument("--replay", type=Path, help="recorded responses (JSONL) to replay offline")
            p.add_argument("--record", type=Path, help="write the responses of a real model to this JSONL file")
            p.add_argument("--model", help="provider:model for a paid run, used with --record")
            p.add_argument("--strict", action="store_true", help="refuse replay when a prompt changed")
            p.add_argument("--trials", type=int, default=5)
            p.add_argument("--tool")
            p.add_argument("--limit", type=int)

        personas = sub.add_parser("personas", help="record synthetic stand-in models for offline replay")
        personas.add_argument("--out", type=Path, required=True)
        personas.add_argument("--corpus", choices=[c.value for c in CorpusKind], default="ablation")
        personas.add_argument("--trials", type=int, default=5)
        personas.add_argument("--tool")
        personas.add_argument("--limit", type=int)

        run = sub.add_parser("run", help="run one condition over one corpus and score it")
        run.add_argument("--corpus", choices=[c.value for c in CorpusKind], required=True)
        run.add_argument("--condition", choices=["seeded", "blind", "blind-reveal"], required=True)
        run.add_argument("--out", type=Path)
        model_args(run)

        ablation = sub.add_parser("ablation", help="the anchoring ablation: seeded vs blind vs blind-reveal")
        ablation.add_argument("--out", type=Path)
        model_args(ablation)

        gates = sub.add_parser("gates", help="evaluate the gates table from saved run results")
        gates.add_argument("--results", type=Path, nargs="+", required=True)
        gates.add_argument("--guard-catch-rate", type=float, help="from the pytest adversarial-stub tier")
        return root

    def main(self, argv: list[str]) -> int:
        try:
            args = self.parser().parse_args(argv)
        except SystemExit as exit_:
            return USAGE if exit_.code else OK
        try:
            return getattr(self, f"_{args.command}")(args)
        except UsageError as err:
            print(f"usage error: {err}", file=sys.stderr)
            return USAGE
        except Exception as err:
            from evals.harness.run import EvalRunError
            from evals.replay.recorder import RecordingError

            if isinstance(err, RecordingError | EvalRunError | OSError | ValueError):
                print(f"error: {err}", file=sys.stderr)
                return RUNTIME
            raise

    # corpora

    def _corpora(self, args: argparse.Namespace) -> int:
        store = CorpusStore(args.corpora_root)
        if args.action == "build":
            for path in CorpusFactory().write_all(store):
                print(path)
            return OK
        if args.action == "stats":
            for corpus, tools in store.stats().items():
                print(f"{corpus}: " + ", ".join(f"{t}={n}" for t, n in tools.items()))
            return OK
        problems = store.check(args.min_clean)
        for problem in problems:
            print(problem, file=sys.stderr)
        return FAILED if problems else OK

    # model selection

    def _fixtures(self, args: argparse.Namespace, corpus: CorpusKind) -> list[EvalFixture]:
        fixtures = CorpusStore(args.corpora_root).load(corpus, args.tool)
        return fixtures[: args.limit] if args.limit else fixtures

    def _model(self, args: argparse.Namespace):
        from evals.replay.recorder import RecordingStore, ResponseRecorder
        from evals.replay.replay import ReplayModel

        if args.replay and not args.record:
            store = RecordingStore.load(args.replay)
            return ReplayModel(store, strict=args.strict), sorted(store.provenances())
        if args.record and args.model:
            from pydantic_ai.models import infer_model

            provider = args.model.split(":", 1)[0]
            needed = PROVIDER_KEYS.get(provider)
            if needed and not os.environ.get(needed):
                raise UsageError(f"{needed} is not set; a paid run with {args.model} cannot start")
            print(f"WARNING: this calls {args.model} and spends money. Recording to {args.record}.", file=sys.stderr)
            return ResponseRecorder(infer_model(args.model), args.record, f"real:{args.model}"), [f"real:{args.model}"]
        raise UsageError("give --replay FILE, or --record FILE together with --model provider:model")

    # commands

    def _personas(self, args: argparse.Namespace) -> int:
        from evals.harness.outputs import Condition
        from evals.replay.personas import ALL_PERSONAS, record_personas

        fixtures = self._fixtures(args, CorpusKind(args.corpus))
        personas = [cls(fixtures) for cls in ALL_PERSONAS]
        paths = asyncio.run(record_personas(personas, fixtures, list(Condition), args.trials, args.out))
        for path in paths.values():
            print(path)
        return OK

    def _run(self, args: argparse.Namespace) -> int:
        from evals.harness.outputs import Condition
        from evals.harness.run import EvalRun

        model, provenance = self._model(args)
        fixtures = self._fixtures(args, CorpusKind(args.corpus))
        results = asyncio.run(EvalRun(model, Condition(args.condition), trials=args.trials).run(fixtures))
        results.provenance = provenance
        if args.out:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(results.model_dump_json(indent=1), encoding="utf-8")
        broken = sum(1 for r in results.rows if r.error)
        refused = sum(1 for r in results.rows if r.provider_error)
        drift = len(getattr(model, "drift", []))
        print(
            f"{len(results.rows)} cases, {broken} harness failures, {refused} provider failures, "
            f"{drift} drifted prompts, provenance: {', '.join(provenance)}"
        )
        return OK

    def _ablation(self, args: argparse.Namespace) -> int:
        from evals.ablation.report import AblationReport
        from evals.ablation.runner import AblationRunner

        model, provenance = self._model(args)
        fixtures = self._fixtures(args, CorpusKind.ABLATION)
        result = asyncio.run(AblationRunner(model, trials=args.trials).run(fixtures))
        result.provenance = provenance
        result.replay_drift = len(getattr(model, "drift", []))
        report = AblationReport()
        print(report.render_markdown(result))
        if args.out:
            args.out.mkdir(parents=True, exist_ok=True)
            (args.out / "ablation.json").write_text(report.to_json(result), encoding="utf-8")
            (args.out / "ablation.md").write_text(report.render_markdown(result), encoding="utf-8")
        return OK

    def _gates(self, args: argparse.Namespace) -> int:
        from evals.gates import GateMetrics, GateTable
        from evals.harness.run import RunResults

        results = [RunResults.model_validate_json(p.read_text(encoding="utf-8")) for p in args.results]
        table = GateTable()
        evaluated = table.evaluate(GateMetrics.compute(results, args.guard_catch_rate))
        print(table.to_markdown(evaluated))
        return FAILED if table.failed(evaluated) else OK
