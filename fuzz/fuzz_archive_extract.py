"""Fuzz the source archive extractor with hostile zip members.

Member names (zip-slip, absolute paths, long names), symlinks and random bodies go into a zip;
the extractor may refuse the archive (ConfigError) but nothing it writes may leave the destination.
"""

import io
import shutil
import sys
import tempfile
import zipfile
from pathlib import Path

import atheris

with atheris.instrument_imports():
    from gva.errors import ConfigError
    from gva.rules.audit import RulesLog
    from gva.rules.model import RuleFormat
    from gva.rules.sources import RuleSourceEntry, SourceFetcher, SourceFolder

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
FETCHER = SourceFetcher(RulesLog(WORK / "rules.log"))
NAMES = [
    "rules/ok.yml",
    "../escape.yml",
    "rules/../../escape.yml",
    "/escape.yml",
    "rules\\escape.yml",
    "rules/" + "a" * 300 + ".yml",
    "other/skipped.yml",
    "rules/",
    "",
]
# Names that would show up in WORK, the directory above the destination, if an entry escaped it.
ESCAPES = [WORK / "escape.yml", WORK / "skipped.yml"]
SYMLINK_MODE = 0o120777 << 16


def build_zip(fuzzed: atheris.FuzzedDataProvider) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for _ in range(fuzzed.ConsumeIntInRange(0, 8)):
            name = fuzzed.PickValueInList(NAMES) if fuzzed.ConsumeBool() else fuzzed.ConsumeUnicodeNoSurrogates(120)
            info = zipfile.ZipInfo(name or "x")
            if fuzzed.ConsumeBool():
                info.external_attr = SYMLINK_MODE  # a symlink, pointing wherever the body says
            archive.writestr(info, fuzzed.ConsumeBytes(fuzzed.ConsumeIntInRange(0, 4096)))
    return buffer.getvalue()


def TestOneInput(data: bytes) -> None:
    fuzzed = atheris.FuzzedDataProvider(data)
    archive = build_zip(fuzzed) if fuzzed.ConsumeBool() else fuzzed.ConsumeBytes(8192)
    shutil.rmtree(DEST, ignore_errors=True)
    try:
        FETCHER.extract(archive, ENTRY, DEST)
    except ConfigError:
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
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
