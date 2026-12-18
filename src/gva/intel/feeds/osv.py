"""OSV vulnerability database: which package versions are affected and where the fix landed."""

from __future__ import annotations

import io
import json
import zipfile
import zlib
from typing import Any, ClassVar

import httpx

from gva.errors import IntelUnavailable
from gva.intel.feeds.base import FeedLoader, FeedSource, Rows, move_to, size_text

ECOSYSTEMS = ("PyPI", "npm", "Go", "Maven", "crates.io", "RubyGems", "NuGet", "Packagist")
MAX_MEMBERS = 400_000
MAX_MEMBER_BYTES = 1_000_000
RANGE_TYPES = ("ECOSYSTEM", "SEMVER")


class OsvLoader(FeedLoader):
    source: ClassVar[FeedSource] = FeedSource(
        name="osv",
        url="https://osv-vulnerabilities.storage.googleapis.com/{ecosystem}/all.zip",
        max_bytes=400_000_000,
        max_expanded_bytes=1_000_000_000,
        kind="json-zip",
    )
    columns: ClassVar[dict[str, tuple[str, ...]]] = {
        "osv": ("id", "aliases_json", "summary", "modified"),
        "osv_affected": ("osv_id", "ecosystem", "package", "introduced", "fixed", "last_affected"),
    }
    primary: ClassVar[str] = "osv"

    def __init__(
        self, client: httpx.AsyncClient, url_override: str | None = None, ecosystems: tuple[str, ...] = ECOSYSTEMS
    ) -> None:
        super().__init__(client, url_override)
        self.ecosystems = ecosystems

    async def fetch(self) -> bytes:
        """Download each ecosystem archive and keep only the fields scoring needs, one record per line."""
        lines: list[bytes] = []
        budget = self.source.max_expanded_bytes
        archives = self.progress.task("osv archives", total=len(self.ecosystems), unit="archives")
        await archives.start()
        finished = False
        try:
            for position, ecosystem in enumerate(self.ecosystems, start=1):
                await self.progress.stage(
                    f"osv: downloading {ecosystem} archive ({position}/{len(self.ecosystems)})",
                    source="osv",
                    ecosystem=ecosystem,
                )
                data = await self.get(self.url.replace("{ecosystem}", ecosystem))
                kept = len(lines)
                budget = await self._read_archive(ecosystem, data, lines, budget)
                await move_to(archives, position, item=ecosystem, message=f"{len(lines) - kept} advisories kept")
            finished = True
        finally:
            await archives.done(f"{len(lines)} advisories kept" if finished else "stopped")
        return b"\n".join(lines)

    async def _read_archive(self, ecosystem: str, data: bytes, lines: list[bytes], budget: int) -> int:
        """Append one compact JSON line per usable advisory in ``data``; return the size budget left."""
        reading = None
        finished = False
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                members = [m for m in zf.infolist() if m.filename.endswith(".json")]
                if len(members) > MAX_MEMBERS:
                    raise IntelUnavailable(f"osv: {ecosystem} archive has too many entries")
                await self.progress.stage(
                    f"osv: reading {len(members)} {ecosystem} advisories from {size_text(len(data))}",
                    source="osv",
                    ecosystem=ecosystem,
                    members=len(members),
                )
                reading = self.progress.task(f"osv {ecosystem} advisories", total=len(members), unit="records")
                await reading.start()
                for position, member in enumerate(members, start=1):
                    await move_to(reading, position)
                    if member.file_size > MAX_MEMBER_BYTES:
                        self.skipped += 1
                        continue
                    with zf.open(member) as handle:
                        record = self._compact(handle.read(MAX_MEMBER_BYTES + 1))
                    if record is None:
                        self.skipped += 1
                        continue
                    line = json.dumps(record).encode()
                    budget -= len(line)
                    if budget < 0:
                        raise IntelUnavailable("osv: data expands beyond the allowed size")
                    lines.append(line)
                finished = True
        # RuntimeError: encrypted member; NotImplementedError: unsupported compression.
        except (zipfile.BadZipFile, OSError, EOFError, zlib.error, RuntimeError, NotImplementedError) as exc:
            raise IntelUnavailable(f"osv: could not read {ecosystem} archive ({type(exc).__name__})") from exc
        finally:
            if reading is not None:
                await reading.done("" if finished else "stopped")
        return budget

    def _compact(self, raw: bytes) -> dict[str, Any] | None:
        try:
            rec = json.loads(raw)
        except (ValueError, RecursionError):  # garbage or absurdly nested JSON: skip this record only
            return None
        if not isinstance(rec, dict) or not isinstance(rec.get("id"), str) or rec.get("withdrawn"):
            return None
        entries = [e for e in rec.get("affected") or [] if isinstance(e, dict)]
        affected = [row for entry in entries for row in self._ranges(entry)]
        if not affected:
            return None
        aliases = [a for a in rec.get("aliases") or [] if isinstance(a, str)][:50]
        return {
            "id": rec["id"][:100],
            "aliases": aliases,
            "summary": self.clip(rec.get("summary", "")),
            "modified": self.clip(rec.get("modified", "")),
            "affected": affected,
        }

    @staticmethod
    def _ranges(entry: dict[str, Any]) -> list[list[str | None]]:
        pkg = entry.get("package") or {}
        ecosystem, name = pkg.get("ecosystem"), pkg.get("name")
        if not isinstance(ecosystem, str) or not isinstance(name, str):
            return []
        out: list[list[str | None]] = []
        for rng in entry.get("ranges") or []:
            if not isinstance(rng, dict) or rng.get("type") not in RANGE_TYPES:
                continue
            introduced: str | None = None
            for event in rng.get("events") or []:
                if not isinstance(event, dict):
                    continue
                if "introduced" in event:
                    introduced = str(event["introduced"])
                elif "fixed" in event or "last_affected" in event:
                    out.append(
                        [ecosystem, name, introduced, _text(event.get("fixed")), _text(event.get("last_affected"))]
                    )
                    introduced = None
            if introduced is not None:
                out.append([ecosystem, name, introduced, None, None])
        return out

    def parse(self, payload: bytes) -> Rows:
        osv: list[tuple[str, str, str, str]] = []
        affected: list[tuple[str, str, str, str | None, str | None, str | None]] = []
        for line in payload.splitlines():
            if not line.strip():
                continue
            rec = json.loads(line)
            osv.append((rec["id"], json.dumps(rec["aliases"]), rec["summary"], rec["modified"]))
            for eco, name, introduced, fixed, last in rec["affected"]:
                affected.append((rec["id"], eco, name.lower(), introduced, fixed, last))
        return {"osv": osv, "osv_affected": affected}


def _text(value: object) -> str | None:
    return None if value is None else str(value)
