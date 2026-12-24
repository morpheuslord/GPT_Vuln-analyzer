"""Writes THIRD_PARTY_NOTICES for a release.

The notices have two parts: a fixed section for the programs the container image bundles
(nmap, testssl.sh), the optional Scapy extra and the web UI's animation library and fonts, and a table of every installed Python
dependency with the licence its own metadata declares. The release pipeline runs this
inside the environment it is about to publish, so the table matches what ships.

    python scripts/generate_notices.py THIRD_PARTY_NOTICES
"""

from __future__ import annotations

import sys
from dataclasses import dataclass
from importlib import metadata
from pathlib import Path

BUNDLED = (
    (
        "nmap",
        "Nmap Public Source License (NPSL), a modified GPLv2",
        "https://nmap.org/npsl/",
        "Installed from the Debian package in the container image and run as a separate process.",
    ),
    (
        "testssl.sh",
        "GNU General Public License v2.0",
        "https://github.com/testssl/testssl.sh/blob/3.2/LICENSE",
        "Downloaded at image build time and run as a separate process. GVA does not link to it.",
    ),
    (
        "Scapy",
        "GNU General Public License v2.0",
        "https://github.com/secdev/scapy/blob/master/LICENSE",
        "A Python library the pcap tool imports, so unlike the two programs above it runs inside the GVA "
        "process. Installed only through the optional `pcap` extra (included in the container image).",
    ),
    (
        "GSAP and @gsap/react",
        "GSAP Standard 'no charge' licence (free to use, not an open source licence)",
        "https://gsap.com/standard-license",
        "Copyright GreenSock. Animates the web UI and is part of its built JavaScript. GVA's MIT licence does "
        "not cover it.",
    ),
    (
        "Barlow and Atkinson Hyperlegible Mono",
        "SIL Open Font License 1.1",
        "https://openfontlicense.org",
        "The web UI's typefaces, served from the package itself.",
    ),
)


@dataclass(frozen=True)
class Package:
    """One installed distribution and its declared licence."""

    name: str
    version: str
    licence: str


class NoticeBuilder:
    """Collects the installed packages and renders the notices file."""

    SKIP = frozenset({"gva-analyzer"})

    def packages(self) -> list[Package]:
        found: dict[str, Package] = {}
        for dist in metadata.distributions():
            name = dist.metadata["Name"]
            if not name or name.lower() in self.SKIP:
                continue
            found[name.lower()] = Package(name, dist.version, self._licence(dist))
        return sorted(found.values(), key=lambda p: p.name.lower())

    @staticmethod
    def _licence(dist: metadata.Distribution) -> str:
        meta = dist.metadata
        expression = meta.get("License-Expression")
        if expression:
            return expression
        classifiers = [c.split(" :: ")[-1] for c in meta.get_all("Classifier", []) if c.startswith("License ::")]
        if classifiers:
            return "; ".join(classifiers)
        text = (meta.get("License") or "").strip()
        # Some packages paste the whole licence text here; keep only the first line.
        return text.splitlines()[0][:80] if text else "UNKNOWN (check the project page)"

    def render(self) -> str:
        lines = [
            "THIRD PARTY NOTICES",
            "===================",
            "",
            "GVA itself is released under the MIT licence. It uses and ships the following software.",
            "",
            "Bundled programs and copyleft components",
            "----------------------------------------",
        ]
        for name, licence, url, note in BUNDLED:
            lines += [f"* {name}: {licence}", f"  {url}", f"  {note}", ""]
        lines += ["Python dependencies", "-------------------", ""]
        lines += [f"* {p.name} {p.version}: {p.licence}" for p in self.packages()]
        return "\n".join(lines) + "\n"

    def write(self, target: Path) -> None:
        target.write_text(self.render(), encoding="utf-8")


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: generate_notices.py OUTPUT_FILE", file=sys.stderr)
        return 2
    NoticeBuilder().write(Path(argv[1]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
