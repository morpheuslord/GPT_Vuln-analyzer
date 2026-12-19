"""Fuzz the source archive extractor with hostile tar.gz members.

Member names (path climbing, absolute paths, control characters, long names), links, devices,
duplicates and a lying size header go into a tar.gz like the ones GitHub serves. The extractor may
refuse the archive (ArchiveRefused) but nothing it writes may leave the destination.
"""

import shutil
import sys
import tempfile
from pathlib import Path

import atheris
import httpx
from hostile import HOSTILE_NAMES, KINDS, PREFIX, tar_gz

with atheris.instrument_imports():
    from gva.rules.audit import RulesLog
    from gva.rules.model import RuleFormat
    from gva.rules.sources import ArchiveRefused, RuleSourceEntry, SourceFetcher, SourceFolder

WORK = Path(tempfile.mkdtemp(prefix="gva-fuzz-extract-"))
DEST = WORK / "dest"
ENTRY = RuleSourceEntry(
    id="fuzz",
    name="Fuzz",
    repo="https://github.com/owner/repo",
    ref="0" * 40,
    license="MIT",
    license_url="https://opensource.org/license/mit",
    credit="Fuzz",
    homepage="https://example.com",
    enabled_by_default=False,
    folders=[SourceFolder(path="rules", format=RuleFormat.SIGMA)],
)
FETCHER = SourceFetcher(httpx.AsyncClient(), RulesLog(WORK / "rules.log"), WORK / "rules")
# Names that would show up in WORK, the directory above the destination, if an entry escaped it.
ESCAPES = [WORK / "escape.yml", WORK / "skipped.yml"]


def build_archive(fuzzed: atheris.FuzzedDataProvider) -> bytes:
    members: list[tuple[str, str, bytes]] = []
    for _ in range(fuzzed.ConsumeIntInRange(0, 8)):
        if fuzzed.ConsumeBool():
            name = fuzzed.PickValueInList(HOSTILE_NAMES)
        else:
            name = fuzzed.ConsumeUnicodeNoSurrogates(120) or "x"
        if fuzzed.ConsumeBool():
            name = f"{PREFIX}/{name}"  # most names sit under the repository prefix, as on GitHub
        kind = fuzzed.PickValueInList(KINDS)
        members.append((name, kind, fuzzed.ConsumeBytes(fuzzed.ConsumeIntInRange(0, 4096))))
        if fuzzed.ConsumeBool():
            members.append(members[-1])  # the same member twice
    declared = fuzzed.ConsumeIntInRange(0, 1 << 40) if fuzzed.ConsumeIntInRange(0, 9) == 0 else None
    return tar_gz(members, declared)


def test_one_input(data: bytes) -> None:
    fuzzed = atheris.FuzzedDataProvider(data)
    archive = build_archive(fuzzed) if fuzzed.ConsumeBool() else fuzzed.ConsumeBytes(8192)
    shutil.rmtree(DEST, ignore_errors=True)
    try:
        FETCHER.extract(archive, ENTRY, DEST)
    except ArchiveRefused:
        pass
    finally:
        for escaped in ESCAPES:
            if escaped.exists() or escaped.is_symlink():
                raise RuntimeError(f"extraction wrote outside its destination: {escaped}")
        if DEST.exists():
            root = DEST.resolve()
            for written in DEST.rglob("*"):
                if not written.resolve().is_relative_to(root):
                    raise RuntimeError(f"extracted path leaves the destination: {written}")
        shutil.rmtree(DEST, ignore_errors=True)


if __name__ == "__main__":
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()
