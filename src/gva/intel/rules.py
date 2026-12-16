"""Check detection-rule text and say honestly how far the check went.

Levels: ``NONE`` nothing passed, ``STRUCTURAL`` our own parse accepted it, ``SYNTAX`` the real
tool (``sigma check``, ``suricata -T``, ``yara``) accepted it. Syntax-valid does not mean the rule
detects anything; no level here says a rule is effective.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from abc import ABC, abstractmethod
from enum import IntEnum
from pathlib import Path
from typing import ClassVar, Literal

import yaml
from pydantic import BaseModel

MAX_RULE_CHARS = 50_000
MAX_OUTPUT_CHARS = 2000


class ValidationLevel(IntEnum):
    NONE = 0
    STRUCTURAL = 1
    SYNTAX = 2


class RuleValidation(BaseModel):
    """What happened when a rule was checked."""

    kind: Literal["sigma", "suricata", "yara"]
    level: ValidationLevel
    ok: bool
    validator: str | None = None
    messages: list[str] = []
    unavailable: str | None = None


class RuleValidator(ABC):
    """Own structural check first, then the real binary when it is installed."""

    kind: ClassVar[Literal["sigma", "suricata", "yara"]]
    binary: ClassVar[str]
    suffix: ClassVar[str]
    timeout: ClassVar[float] = 10.0

    @abstractmethod
    def structural(self, text: str) -> list[str]:
        """Problems found by our own parse; empty means it looks well formed."""

    @abstractmethod
    def command(self, exe: str, rule: Path, workdir: Path) -> list[str]:
        """The argument list that checks ``rule`` (never run through a shell)."""

    def validate(self, text: str) -> RuleValidation:
        if not isinstance(text, str) or not text.strip() or len(text) > MAX_RULE_CHARS:
            return self._rejected(["empty or oversized rule"])
        problems = self.structural(text)
        if problems:
            return self._rejected(problems)
        exe = shutil.which(self.binary)
        if exe is None:
            return RuleValidation(
                kind=self.kind,
                level=ValidationLevel.STRUCTURAL,
                ok=True,
                unavailable=f"{self.binary} not installed; only the structural check ran",
            )
        return self._run(exe, text)

    def _run(self, exe: str, text: str) -> RuleValidation:
        with tempfile.TemporaryDirectory(prefix="gva-rule-") as tmp:
            workdir = Path(tmp)
            rule = workdir / f"rule{self.suffix}"
            rule.write_text(text, encoding="utf-8")
            try:
                done = subprocess.run(  # noqa: S603 - fixed argv, no shell, private temp dir
                    self.command(exe, rule, workdir),
                    capture_output=True,
                    text=True,
                    timeout=self.timeout,
                    cwd=workdir,
                    env={"PATH": os.environ.get("PATH", ""), "LANG": "C"},
                    check=False,
                )
            except subprocess.TimeoutExpired:
                return self._failed(["validator timed out"])
            except OSError as exc:
                return self._failed([f"validator could not start ({type(exc).__name__})"])
        output = (done.stdout + done.stderr).strip()[:MAX_OUTPUT_CHARS]
        if done.returncode == 0:
            return RuleValidation(
                kind=self.kind,
                level=ValidationLevel.SYNTAX,
                ok=True,
                validator=self.binary,
                messages=[output] if output else [],
            )
        return self._failed([output or f"validator exited with status {done.returncode}"])

    def _rejected(self, messages: list[str]) -> RuleValidation:
        return RuleValidation(kind=self.kind, level=ValidationLevel.NONE, ok=False, messages=messages)

    def _failed(self, messages: list[str]) -> RuleValidation:
        return RuleValidation(
            kind=self.kind, level=ValidationLevel.STRUCTURAL, ok=False, validator=self.binary, messages=messages
        )


class SigmaValidator(RuleValidator):
    kind = "sigma"
    binary = "sigma"
    suffix = ".yml"

    def structural(self, text: str) -> list[str]:
        try:
            doc = yaml.safe_load(text)
        except yaml.YAMLError:
            return ["not valid YAML"]
        if not isinstance(doc, dict):
            return ["a Sigma rule must be a YAML mapping"]
        problems = [f"missing key: {key}" for key in ("title", "logsource", "detection") if key not in doc]
        detection = doc.get("detection")
        if isinstance(detection, dict) and "condition" not in detection:
            problems.append("detection has no condition")
        if "logsource" in doc and not isinstance(doc["logsource"], dict):
            problems.append("logsource must be a mapping")
        return problems

    def command(self, exe: str, rule: Path, workdir: Path) -> list[str]:
        return [exe, "check", str(rule)]


class SuricataValidator(RuleValidator):
    kind = "suricata"
    binary = "suricata"
    suffix = ".rules"
    RULE = re.compile(
        r"^(alert|drop|pass|reject) [a-z0-9-]+ \S+ \S+ (->|<>) \S+ \S+ \(.*\)$"
    )
    CONFIG = (
        "%YAML 1.1\n---\nvars:\n  address-groups:\n    HOME_NET: \"any\"\n    EXTERNAL_NET: \"any\"\n"
        "    HTTP_SERVERS: \"any\"\n    DNS_SERVERS: \"any\"\n  port-groups:\n    HTTP_PORTS: \"any\"\n"
    )

    def structural(self, text: str) -> list[str]:
        lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        if not lines:
            return ["no rule found"]
        problems: list[str] = []
        for number, line in enumerate(lines, start=1):
            if not self.RULE.match(line):
                problems.append(f"rule {number}: does not look like 'action proto src port -> dst port (options)'")
            elif not re.search(r"\bsid:\s*[0-9]+;", line):
                problems.append(f"rule {number}: missing sid")
        return problems

    def command(self, exe: str, rule: Path, workdir: Path) -> list[str]:
        config = workdir / "suricata.yaml"
        config.write_text(self.CONFIG, encoding="utf-8")
        return [exe, "-T", "-S", str(rule), "-c", str(config), "-l", str(workdir)]


class YaraValidator(RuleValidator):
    kind = "yara"
    binary = "yara"
    suffix = ".yar"
    HEADER = re.compile(r"^\s*(?:(?:private|global)\s+)*rule\s+[A-Za-z_][A-Za-z0-9_]*\s*(?::[^{]*)?\{", re.MULTILINE)

    def structural(self, text: str) -> list[str]:
        problems: list[str] = []
        if not self.HEADER.search(text):
            problems.append("no 'rule name {' header")
        if not re.search(r"\bcondition\s*:", text):
            problems.append("no condition section")
        depth, in_string, escaped = 0, False, False
        for char in text:
            if in_string:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == '"':
                    in_string = False
                continue
            if char == '"':
                in_string = True
            elif char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth < 0:
                    break
        if in_string or depth != 0:
            problems.append("unbalanced quotes or braces")
        return problems

    def command(self, exe: str, rule: Path, workdir: Path) -> list[str]:
        target = workdir / "empty.bin"
        target.write_bytes(b"")
        return [exe, str(rule), str(target)]


class RuleValidators:
    """Picks the validator for a rule kind."""

    ALL: ClassVar[dict[str, type[RuleValidator]]] = {
        "sigma": SigmaValidator,
        "suricata": SuricataValidator,
        "yara": YaraValidator,
    }

    @classmethod
    def for_kind(cls, kind: str) -> RuleValidator:
        try:
            return cls.ALL[kind]()
        except KeyError:
            raise ValueError(f"unknown rule kind: {kind!r}") from None
