"""A fully loaded intel store built offline from the small feed fixtures."""

import json
from pathlib import Path

import pytest

from gva.intel.feeds.attack import AttackLoader
from gva.intel.feeds.capec import CapecLoader
from gva.intel.feeds.ctid import CtidLoader
from gva.intel.feeds.cwe import CweLoader
from gva.intel.feeds.epss import EpssLoader
from gva.intel.feeds.exploitdb import ExploitDbLoader
from gva.intel.feeds.kev import KevLoader
from gva.intel.feeds.nvd import NvdLoader
from gva.intel.feeds.osv import OsvLoader
from gva.intel.store import IntelStore

FIX = Path(__file__).parent.parent / "fixtures" / "intel"

LOG4J_OSV = {
    "id": "GHSA-jfh8-c2jp-5v3q",
    "aliases": ["CVE-2021-44228"],
    "summary": "Remote code injection in Log4j",
    "modified": "2023-01-01T00:00:00Z",
    "affected": [["Maven", "org.apache.logging.log4j:log4j-core", "2.0-beta9", "2.15.0", None]],
}


def load_all(store: IntelStore) -> IntelStore:
    """Load every source from fixtures without any network."""
    nvd = json.loads((FIX / "nvd_page1.json").read_text())
    nvd["vulnerabilities"] += json.loads((FIX / "nvd_page2.json").read_text())["vulnerabilities"]
    plain = {
        KevLoader: (FIX / "kev.json").read_bytes(),
        EpssLoader: (FIX / "epss.csv").read_bytes(),
        CweLoader: (FIX / "cwec.xml").read_bytes(),
        CapecLoader: (FIX / "capec.xml").read_bytes(),
        AttackLoader: (FIX / "attack_stix.json").read_bytes(),
        CtidLoader: (FIX / "ctid_nvd_mappings.json").read_bytes(),
        ExploitDbLoader: (FIX / "files_exploits.csv").read_bytes(),
        NvdLoader: json.dumps(nvd).encode(),
        OsvLoader: json.dumps(LOG4J_OSV).encode(),
    }
    for loader_cls, payload in plain.items():
        loader_cls(None).store_payload(store, payload)  # type: ignore[arg-type]
    return store


@pytest.fixture
def loaded_store(tmp_path: Path) -> IntelStore:
    return load_all(IntelStore.open(tmp_path / "intel.db"))
