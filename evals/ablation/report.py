"""Renders an ablation result as Markdown or JSON."""
# ruff: noqa: E501

from evals.ablation.runner import AblationResult
from evals.ablation.stats import RateStat

ROWS = (
    ("Anchoring rate (lower is better)", "anchoring_rate"),
    ("Recall of missed issues", "missed_recall"),
    ("Dispute accuracy", "dispute_accuracy"),
    ("Flip rate with new evidence", "flip_rate_with_new_evidence"),
    ("Flip rate without new evidence", "flip_rate_without_new_evidence"),
)


class AblationReport:
    @staticmethod
    def _cell(stat: RateStat | None) -> str:
        if stat is None:
            return "n/a"
        if stat.low is None or stat.high is None:
            return f"{stat.mean:.2f} (1 trial, no interval)"
        return f"{stat.mean:.2f} [{stat.low:.2f}, {stat.high:.2f}]"

    @staticmethod
    def _number(value: float | None) -> str:
        return "n/a" if value is None else f"{value:.2f}"

    def render_markdown(self, result: AblationResult) -> str:
        names = list(result.conditions)
        lines = [
            f"Anchoring ablation: {result.fixtures} fixtures, {result.trials} trials. Means with 95% intervals over trials.",
            f"Provenance: {', '.join(result.provenance) or 'unknown'}. Replay drift: {result.replay_drift} calls.",
            "",
            "| Metric | " + " | ".join(names) + " |",
            "|---|" + "---|" * len(names),
        ]
        for label, field in ROWS:
            cells = [self._cell(getattr(result.conditions[n], field)) for n in names]
            lines.append(f"| {label} | " + " | ".join(cells) + " |")
        for label, field in (
            ("Corrections per trial", "corrections_per_trial"),
            ("Harms per trial", "harms_per_trial"),
            ("Harms per correction", "harms_per_correction"),
            ("Failed model runs", "errors"),
        ):
            cells = [self._number(getattr(result.conditions[n], field)) for n in names]
            lines.append(f"| {label} | " + " | ".join(cells) + " |")
        if any(p.startswith("synthetic") for p in result.provenance):
            lines += [
                "",
                "These numbers come from synthetic stand-in models. They test the harness, not any real model.",
            ]
        return "\n".join(lines) + "\n"

    @staticmethod
    def to_json(result: AblationResult) -> str:
        return result.model_dump_json(indent=1)
