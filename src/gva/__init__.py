"""GVA: nmap and LLM powered vulnerability analysis toolkit."""

import os

# Must be set before anything imports pydantic_ai, which prints a banner otherwise.
os.environ.setdefault("PYDANTIC_AI_NO_BANNER", "1")

from importlib.metadata import PackageNotFoundError, version

try:
    __version__: str = version("gva-analyzer")
except PackageNotFoundError:
    __version__ = "2.0.1.dev0"

__all__ = ["__version__"]
