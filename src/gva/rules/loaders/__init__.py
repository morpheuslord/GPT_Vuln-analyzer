"""Rule loaders, one per format. ``LoaderRegistry`` imports each one only when it is needed."""

from gva.rules.loaders.base import LoaderRegistry, RuleLoader

__all__ = ["LoaderRegistry", "RuleLoader"]
