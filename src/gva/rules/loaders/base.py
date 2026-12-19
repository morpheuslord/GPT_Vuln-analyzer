"""The loader contract and the registry that picks a loader for each rule file.

A loader turns the text of one rule file into ``RuleSpec`` objects. It never raises for bad
input: anything it cannot use goes into ``LoadResult.skipped`` with a reason. Files are read
here, once, with the same limits for every format (no symlinks, size cap, file-count cap).
"""

from __future__ import annotations

import fnmatch
import importlib
import os
from abc import ABC, abstractmethod
from pathlib import Path
from typing import ClassVar

from gva.rules.model import LoadResult, Provenance, RuleFormat

__all__ = ["LoaderRegistry", "RuleLoader"]


class RuleLoader(ABC):
    """Reads one rule format."""

    format: ClassVar[RuleFormat]
    suffixes: ClassVar[tuple[str, ...]]
    MAX_BYTES: ClassVar[int] = 1_000_000

    @abstractmethod
    def parse(self, text: str, where: str, provenance: Provenance) -> LoadResult:
        """Rules found in ``text``; ``where`` names the file in messages. Never raises for bad input."""

    def sniff(self, text: str) -> bool:
        """Whether ``text`` looks like this format when the suffix alone cannot tell."""
        return False

    def parse_files(self, files: list[tuple[str, str]], provenance: Provenance) -> LoadResult:
        """Several files of one folder at once, as ``(where, text)`` pairs.

        Each file is parsed on its own here; a format whose rules refer to rules in other files
        (Wazuh's ``if_sid``) overrides this to resolve those links across the whole folder.
        """
        result = LoadResult()
        for where, text in files:
            result.extend(self.parse(text, where, provenance.model_copy(update={"path": where})))
        return result

    def load_file(self, path: Path, root: Path, provenance: Provenance) -> LoadResult:
        """Read ``path`` (inside ``root``) with the shared limits, then parse it."""
        where = self.relative(path, root)
        result = LoadResult()
        text = self.read_rule_text(path, where, result)
        if text is None:
            return result
        return self.parse(text, where, provenance.model_copy(update={"path": where}))

    def read_rule_text(self, path: Path, where: str, result: LoadResult) -> str | None:
        """The text of one rule file, or None (with the reason added to ``result``) when it may not be read."""
        if path.is_symlink():
            result.skip(where, "parse", "symbolic links are not followed")
            return None
        try:
            size = path.stat().st_size
            if size > self.MAX_BYTES:
                result.skip(where, "parse", f"rule file larger than {self.MAX_BYTES} bytes")
                return None
            return path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            result.skip(where, "parse", f"cannot read the file ({type(exc).__name__})")
            return None

    @staticmethod
    def relative(path: Path, root: Path) -> str:
        try:
            return path.relative_to(root).as_posix()
        except ValueError:
            return path.name


class LoaderRegistry:
    """Finds the loader for a format or a file, importing each loader module only when needed."""

    LOADERS: ClassVar[dict[RuleFormat, str]] = {
        RuleFormat.SIGMA: "gva.rules.loaders.sigma:SigmaLoader",
        RuleFormat.NATIVE: "gva.rules.loaders.native:NativeLoader",
        RuleFormat.WAZUH_XML: "gva.rules.loaders.wazuh:WazuhXmlLoader",
        RuleFormat.ELASTIC_TOML: "gva.rules.loaders.elastic:ElasticTomlLoader",
        RuleFormat.MODSECURITY: "gva.rules.loaders.modsecurity:ModSecurityLoader",
    }
    # Which suffixes each format reads; kept here so picking a loader never imports the others.
    SUFFIXES: ClassVar[dict[RuleFormat, tuple[str, ...]]] = {
        RuleFormat.SIGMA: (".yml", ".yaml"),
        RuleFormat.NATIVE: (".json", ".yml", ".yaml"),
        RuleFormat.WAZUH_XML: (".xml",),
        RuleFormat.ELASTIC_TOML: (".toml",),
        RuleFormat.MODSECURITY: (".conf",),
    }
    # When a suffix fits several formats, the first loader whose sniff() says yes wins, then this order.
    SUFFIX_ORDER: ClassVar[tuple[RuleFormat, ...]] = (
        RuleFormat.NATIVE,
        RuleFormat.SIGMA,
        RuleFormat.WAZUH_XML,
        RuleFormat.ELASTIC_TOML,
        RuleFormat.MODSECURITY,
    )

    def __init__(self) -> None:
        self._made: dict[RuleFormat, RuleLoader] = {}

    def for_format(self, fmt: RuleFormat) -> RuleLoader:
        if fmt not in self._made:
            module_name, _, class_name = self.LOADERS[fmt].partition(":")
            loader_class = getattr(importlib.import_module(module_name), class_name)
            self._made[fmt] = loader_class()
        return self._made[fmt]

    def for_path(self, path: Path, text: str) -> RuleLoader | None:
        suffix = path.suffix.lower()
        candidates = [self.for_format(fmt) for fmt in self.SUFFIX_ORDER if suffix in self.SUFFIXES[fmt]]
        for loader in candidates:
            if loader.sniff(text):
                return loader
        # Native rules must say so (gva: 1); everything else with a matching suffix is tried as-is.
        plain = [loader for loader in candidates if loader.format is not RuleFormat.NATIVE]
        return plain[0] if plain else None

    def load_dir(
        self,
        root: Path,
        provenance: Provenance,
        fmt: RuleFormat | None = None,
        include: list[str] | None = None,
        exclude: list[str] | None = None,
        max_files: int = 20_000,
    ) -> LoadResult:
        """Every rule under ``root`` that matches ``include`` and not ``exclude`` (globs on the relative path)."""
        include = include or ["**/*"]
        exclude = exclude or []
        result = LoadResult()
        if not root.is_dir():
            result.skip(root.name or str(root), "parse", "rule folder does not exist")
            return result
        count = 0
        # Only a format that links its files together (Wazuh's if_sid) needs them all in memory at once;
        # every other format is parsed file by file, so a big folder never sits in memory as text.
        batches: dict[RuleFormat, list[tuple[str, str]]] = {}
        for path in self._files(root):
            rel = LoaderRegistry._rel(path, root)
            if not self._wanted(rel, include, exclude):
                continue
            if fmt is not None:
                chosen = self.for_format(fmt)
                if path.suffix.lower() not in chosen.suffixes:
                    continue
                loader: RuleLoader | None = chosen
            else:
                head = "" if path.is_symlink() else self._head(path)
                loader = self.for_path(path, head)
            if loader is None:
                continue
            # Only files a loader would read count towards the cap.
            count += 1
            if count > max_files:
                result.skip(root.name, "parse", f"read only the first {max_files} rule files")
                break
            text = loader.read_rule_text(path, rel, result)
            if text is None:
                continue
            if type(loader).parse_files is RuleLoader.parse_files:
                result.extend(
                    loader.parse_files([(rel, text)], provenance.model_copy(update={"format": loader.format}))
                )
            else:
                batches.setdefault(loader.format, []).append((rel, text))
        for loader_format, files in batches.items():
            # Each rule is stamped with the format of the loader that read it,
            # even when the caller let the files decide.
            stamped = provenance.model_copy(update={"format": loader_format})
            result.extend(self.for_format(loader_format).parse_files(files, stamped))
        return result

    @staticmethod
    def _files(root: Path) -> list[Path]:
        """Every file under ``root`` in a stable order; symlinked folders are never entered."""
        found: list[Path] = []
        for folder, _dirs, files in os.walk(root, followlinks=False):
            found.extend(Path(folder) / name for name in files)
        return sorted(found, key=lambda path: path.relative_to(root).as_posix())

    @staticmethod
    def _rel(path: Path, root: Path) -> str:
        return RuleLoader.relative(path, root)

    @staticmethod
    def _wanted(rel: str, include: list[str], exclude: list[str]) -> bool:
        def hit(patterns: list[str]) -> bool:
            # "**/*.yml" should also match a file at the top of the folder.
            return any(
                fnmatch.fnmatch(rel, p) or (p.startswith("**/") and fnmatch.fnmatch(rel, p[3:])) for p in patterns
            )

        return hit(include) and not hit(exclude)

    @staticmethod
    def _head(path: Path) -> str:
        try:
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                return handle.read(4096)
        except OSError:
            return ""
