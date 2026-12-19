"""Move the pinned commits in ``rules/sources.toml`` to each source's newest commit.

Run weekly by ``.github/workflows/rules-bump.yml``. For every source that is allowed to be bumped
it asks GitHub (https only, through the same fetcher ``gva rules update`` uses) for the branch head
and for the licence file at that commit. If the licence file no longer matches the hash written in
the list, the source is left alone and named in the notes so a person can read the new licence.
Everything else is re-pinned in ``rules/sources.toml`` and in the bundled copy. Nothing is downloaded
beyond the licence file; the rules themselves are only fetched later by users, at the new pin.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import re
import sys
import tempfile
from pathlib import Path

import httpx

from gva.errors import IntelUnavailable
from gva.rules.audit import RulesLog
from gva.rules.sources import RuleSourceEntry, SourceFetcher, SourceIndex

SOURCE_LISTS = (Path("rules/sources.toml"), Path("src/gva/data/rules/sources.toml"))
MAX_LICENSE_BYTES = 1_000_000


class PinBumper:
    """Works out the new pins and rewrites the source list files."""

    def __init__(self, fetcher: SourceFetcher) -> None:
        self.fetcher = fetcher
        self.bumped: list[tuple[RuleSourceEntry, str]] = []
        self.notes: list[str] = []

    async def check(self, entry: RuleSourceEntry) -> None:
        if not entry.auto_bump:
            self.notes.append(f"- {entry.id}: skipped, it is moved by hand ({entry.note or 'auto_bump is off'})")
            return
        head = await self.fetcher.resolve_head(entry)
        if head == entry.ref:
            self.notes.append(f"- {entry.id}: already at {head[:12]}")
            return
        owner, name = entry.owner_repo
        url = f"https://raw.githubusercontent.com/{owner}/{name}/{head}/{entry.license_file}"
        licence = await self.fetcher.download(url, max_bytes=MAX_LICENSE_BYTES, source=entry.id)
        digest = hashlib.sha256(licence).hexdigest()
        if entry.license_sha256 and digest != entry.license_sha256:
            self.notes.append(
                f"- {entry.id}: NOT bumped. The licence file changed at {head[:12]} "
                f"(sha256 {digest}, expected {entry.license_sha256}). A person must read it first: {entry.license_url}"
            )
            return
        self.bumped.append((entry, head))
        self.notes.append(f"- {entry.id}: {entry.ref[:12]} -> {head[:12]}")

    def rewrite(self, text: str) -> str:
        """Replace the ``ref`` line inside each bumped source's table, and nothing else."""
        for entry, head in self.bumped:
            table = rf'\[\[sources\]\]\nid = "{re.escape(entry.id)}"\n(?:(?!\[\[sources\]\]).*\n)*?'
            pattern = re.compile(rf'({table}ref = ")[0-9a-f]{{40}}(")')
            text, count = pattern.subn(rf"\g<1>{head}\g<2>", text, count=1)
            if count != 1:
                raise SystemExit(f"could not find the pin of {entry.id} in the source list")
        return text


async def run(notes_path: Path | None) -> int:
    index = SourceIndex.parse(SOURCE_LISTS[0].read_text(encoding="utf-8"), str(SOURCE_LISTS[0]))
    with tempfile.TemporaryDirectory() as scratch:
        log = RulesLog(Path(scratch) / "rules.log")
        log.attach(print)
        async with httpx.AsyncClient(timeout=30, headers={"User-Agent": "gva-rules-bump"}) as client:
            bumper = PinBumper(SourceFetcher(client, log, Path(scratch)))
            for entry in index.sources:
                try:
                    await bumper.check(entry)
                except IntelUnavailable as exc:
                    bumper.notes.append(f"- {entry.id}: skipped, GitHub could not be asked ({exc})")
    for path in SOURCE_LISTS:
        path.write_text(bumper.rewrite(path.read_text(encoding="utf-8")), encoding="utf-8")
    body = "Weekly rule source pin bump.\n\n" + "\n".join(bumper.notes) + "\n"
    print(body)
    if notes_path is not None:
        notes_path.write_text(body, encoding="utf-8")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--notes", type=Path, help="write the pull request description here")
    return asyncio.run(run(parser.parse_args().notes))


if __name__ == "__main__":
    sys.exit(main())
