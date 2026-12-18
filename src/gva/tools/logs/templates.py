"""Template mining for free-text log messages.

``TemplateMiner`` is a small Drain-style parser: messages with the same shape fall into
one template and the changing parts become ``<*>``. ``TemplateClassifier`` gives a
template a category from a keyword table. Templates neither classified nor cached are
"unseen"; those are the only ones a model may be asked to label, and a label never
changes severity.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import operator
import os
import re
import tempfile
import tomllib
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

WILDCARD = "<*>"
OVERFLOW_PATTERN = "<overflow>"
# Tokens that are plainly values: numbers, IPs, ports, times and the like (digits with punctuation, no letters).
NUMERIC_TOKEN = re.compile(r"^[^A-Za-z]*\d[^A-Za-z]*$")
# Hex runs with a digit in them: hashes, UUIDs, MACs, IPv6 addresses.
HEX_TOKEN = re.compile(r"^(?=.*\d)[0-9A-Fa-f:.-]{6,}$")


class Template(BaseModel):
    template_id: str
    pattern: str
    count: int
    first_line: int
    examples: list[str] = Field(default_factory=list)


class _Cluster:
    __slots__ = ("count", "examples", "first_line", "index", "tokens")

    def __init__(self, tokens: list[str], line_no: int, index: int = -1) -> None:
        self.index = index
        self.tokens = tokens
        self.count = 0
        self.first_line = line_no
        self.examples: list[str] = []


class TemplateMiner:
    """Fixed-depth parse tree: token count, then the first tokens, then similarity."""

    MAX_EXAMPLE_CHARS = 500
    MAX_EXAMPLES = 3
    MAX_LEAF_CLUSTERS = 100
    MAX_TOKENS = 200

    def __init__(
        self, depth: int = 4, sim_threshold: float = 0.5, max_children: int = 100, max_templates: int = 5_000
    ) -> None:
        # As in Drain, the root, the length layer and the leaf take three levels of the depth.
        self.prefix_len = max(1, depth - 3)
        self.sim_threshold = sim_threshold
        self.max_children = max_children
        self.max_templates = max_templates
        self._tree: dict[tuple[object, ...], list[_Cluster]] = {}
        self._first_tokens: dict[int, set[tuple[str, ...]]] = {}
        self._clusters: list[_Cluster] = []
        self._overflow: _Cluster | None = None

    @staticmethod
    def _mask(token: str) -> str:
        """Values become wildcards up front; words that merely hold a digit (``ssh2``, ``http2``) stay."""
        is_value = NUMERIC_TOKEN.match(token) or HEX_TOKEN.match(token) or token.startswith(("0x", "/"))
        return WILDCARD if is_value else token

    def add(self, message: str, line_no: int = 0) -> int:
        """Place one message in a template and return the template's cluster index."""
        tokens = [self._mask(t) for t in message.split()[: self.MAX_TOKENS]] or [""]
        cluster = self._place(tokens, line_no)
        cluster.count += 1
        if len(cluster.examples) < self.MAX_EXAMPLES:
            cluster.examples.append(message[: self.MAX_EXAMPLE_CHARS])
        return cluster.index

    def _place(self, tokens: list[str], line_no: int) -> _Cluster:
        seen = self._first_tokens.setdefault(len(tokens), set())
        prefix = tuple(tokens[: self.prefix_len])
        if prefix not in seen and len(seen) >= self.max_children:
            prefix = (WILDCARD,)
        seen.add(prefix)
        leaf = self._tree.setdefault((len(tokens), prefix), [])
        best, best_sim = None, -1.0
        for cluster in leaf:
            # Token lists in one leaf always have the same length; map(eq) keeps this loop in C.
            sim = sum(map(operator.eq, cluster.tokens, tokens)) / len(tokens)
            if sim > best_sim:
                best, best_sim = cluster, sim
        if best is not None and (best_sim >= self.sim_threshold or len(leaf) >= self.MAX_LEAF_CLUSTERS):
            best.tokens = [a if a == b else WILDCARD for a, b in zip(best.tokens, tokens, strict=True)]
            return best
        if len(self._clusters) >= self.max_templates:
            if self._overflow is None:
                self._overflow = _Cluster([OVERFLOW_PATTERN], line_no)
            return self._overflow
        fresh = _Cluster(list(tokens), line_no, len(self._clusters))
        leaf.append(fresh)
        self._clusters.append(fresh)
        return fresh

    def pattern(self, index: int) -> str:
        """Current pattern of a cluster index (``-1`` is the overflow bucket)."""
        return OVERFLOW_PATTERN if index < 0 else " ".join(self._clusters[index].tokens)

    @staticmethod
    def template_id(pattern: str) -> str:
        return hashlib.sha1(pattern.encode(), usedforsecurity=False).hexdigest()[:10]

    def templates(self) -> list[Template]:
        """Finished templates in cluster-index order. Ids come from the final pattern, so they are stable."""
        out = [self._finish(c) for c in self._clusters]
        if self._overflow is not None:
            out.append(self._finish(self._overflow))
        return out

    @staticmethod
    def _finish(cluster: _Cluster) -> Template:
        pattern = " ".join(cluster.tokens)
        return Template(
            template_id=TemplateMiner.template_id(pattern),
            pattern=pattern, count=cluster.count, first_line=cluster.first_line, examples=list(cluster.examples),
        )  # fmt: skip


class TemplateClassifier:
    """Deterministic category from a bundled keyword table."""

    DATA = Path(__file__).parent / "data" / "categories.toml"

    def __init__(self, table: Path | None = None) -> None:
        raw = tomllib.loads((table or self.DATA).read_text(encoding="utf-8"))
        self.order: list[str] = raw["order"]
        self.keywords: dict[str, list[str]] = raw["categories"]

    @property
    def allowed(self) -> set[str]:
        return {*self.order, "other"}

    def classify(self, pattern: str) -> str | None:
        text = pattern.lower()
        for category in self.order:
            if any(word in text for word in self.keywords[category]):
                return category
        return None


class CachedTemplate(BaseModel):
    pattern: str
    category: str
    source: Literal["rule", "llm"]


class TemplateCache:
    """Remembers labelled templates between runs. A bad or unwritable cache never stops a run.

    The cache path comes from the caller, so it is treated with suspicion: a file that is
    not a GVA cache (or is a symlink, or is huge) is left exactly as it is and nothing is
    written over it, and saving goes through a fresh temporary file in the same folder.
    """

    VERSION = 1
    MAX_BYTES = 16 * 1024 * 1024
    MAX_ENTRIES = 50_000

    def __init__(self, path: Path | None, classifier: TemplateClassifier | None = None) -> None:
        self.path = path
        self.classifier = classifier or TemplateClassifier()
        self.entries: dict[str, CachedTemplate] = {}
        self.warnings: list[str] = []
        # False once the path turned out to hold something that is not our cache.
        self._writable = True

    def load(self) -> None:
        """Read the cache if it is ours; otherwise leave the file alone and stop saving to it."""
        if self.path is None:
            return
        path = self.path
        if path.is_symlink() or (path.exists() and not path.is_file()):
            self._refuse("is not a regular file")
            return
        if not path.exists():
            return
        try:
            if path.stat().st_size == 0:
                return  # an empty file someone created for us
            if path.stat().st_size > self.MAX_BYTES:
                raise ValueError("too large")
            data = json.loads(path.read_text(encoding="utf-8"))
            if data.get("version") != self.VERSION or len(data["templates"]) > self.MAX_ENTRIES:
                raise ValueError("not a GVA template cache")
            self.entries = {str(k): CachedTemplate.model_validate(v) for k, v in data["templates"].items()}
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            self.entries = {}
            self._refuse("is not a readable GVA template cache")

    def _refuse(self, why: str) -> None:
        self._writable = False
        name = self.path.name if self.path else "template cache"
        self.warnings.append(f"template cache {name} {why}; it was left untouched and new labels are not saved")

    def save(self) -> None:
        """Write the cache atomically, never through a symlink and never over a file that was not ours."""
        if self.path is None or not self._writable:
            return
        if self.path.is_symlink():
            self._refuse("is a symlink")
            return
        body = json.dumps({"version": self.VERSION, "templates": {k: v.model_dump() for k, v in self.entries.items()}})
        tmp: str | None = None
        try:
            fd, tmp = tempfile.mkstemp(prefix=f".{self.path.name}.", suffix=".tmp", dir=self.path.parent)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(body)
            os.replace(tmp, self.path)
            tmp = None
        except OSError as exc:
            self.warnings.append(f"template cache could not be saved: {exc.strerror or type(exc).__name__}")
        finally:
            if tmp is not None:
                with contextlib.suppress(OSError):
                    os.unlink(tmp)

    def known(self, template_id: str) -> CachedTemplate | None:
        return self.entries.get(template_id)

    @staticmethod
    def matches(pattern: str, example: str) -> bool:
        """True when ``example`` fits ``pattern`` once digits are masked the way the miner does it."""
        masked = " ".join(TemplateMiner._mask(t) for t in example.split())
        regex = r"\s+".join(r"\S+" if tok == WILDCARD else re.escape(tok) for tok in pattern.split())
        return bool(regex) and re.fullmatch(regex, masked) is not None

    def remember(
        self, template_id: str, pattern: str, category: str, source: Literal["rule", "llm"], example: str | None = None
    ) -> bool:
        """Store a label. Model-proposed labels must use an allowed category and fit an example."""
        if source == "llm":
            if category not in self.classifier.allowed or example is None or not self.matches(pattern, example):
                return False
            if template_id not in self.entries and len(self.entries) >= self.MAX_ENTRIES:
                return False
        self.entries[template_id] = CachedTemplate(pattern=pattern, category=category, source=source)
        return True
