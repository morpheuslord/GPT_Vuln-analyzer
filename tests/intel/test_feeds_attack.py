"""ATT&CK STIX and CTID mapping loaders."""

from pathlib import Path

import httpx
import pytest
import respx

from gva.errors import IntelUnavailable
from gva.intel.feeds.attack import AttackLoader
from gva.intel.feeds.ctid import CtidLoader
from gva.intel.store import IntelStore

FIX = Path(__file__).parent.parent / "fixtures" / "intel"


@pytest.fixture
def store(tmp_path: Path) -> IntelStore:
    return IntelStore.open(tmp_path / "i.db")


@pytest.fixture
async def client():
    async with httpx.AsyncClient() as c:
        yield c


async def load(loader_cls, client, store, body: bytes, url: str | None = None):  # type: ignore[no-untyped-def]
    with respx.mock:
        respx.get(url or loader_cls.source.url).respond(200, content=body)
        return await loader_cls(client, url_override=url).update(store)


def q(store: IntelStore, sql: str) -> list[tuple]:  # type: ignore[type-arg]
    return list(store.conn.execute(sql))


async def test_attack_loads_techniques_and_subtechniques(client, store) -> None:  # type: ignore[no-untyped-def]
    await load(AttackLoader, client, store, (FIX / "attack_stix.json").read_bytes())
    assert [r[0] for r in q(store, "SELECT id FROM attack ORDER BY id")] == ["T1059.001", "T1190"]


async def test_attack_skips_revoked_deprecated_and_other_objects(client, store) -> None:  # type: ignore[no-untyped-def]
    snap = await load(AttackLoader, client, store, (FIX / "attack_stix.json").read_bytes())
    assert q(store, "SELECT * FROM attack WHERE id IN ('T1000', 'T1001', 'S0001')") == []
    assert snap.skipped == 1


async def test_attack_not_a_bundle_raises(client, store) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(IntelUnavailable):
        await load(AttackLoader, client, store, b'{"type": "something"}')
    with pytest.raises(IntelUnavailable):
        await load(AttackLoader, client, store, b"[]")


async def test_ctid_maps_cve_to_techniques_with_mapping_type(client, store) -> None:  # type: ignore[no-untyped-def]
    await load(CtidLoader, client, store, (FIX / "ctid_nvd_mappings.json").read_bytes())
    rows = q(store, "SELECT cve_id, technique_id, mapping_type FROM attack_cve ORDER BY cve_id, technique_id")
    assert rows == [
        ("CVE-2021-44228", "T1190", "exploitation_technique"),
        ("CVE-2021-44228", "T9999", "primary_impact"),
        ("CVE-2022-22965", "T1059.001", "secondary_impact"),
    ]


async def test_ctid_invalid_ids_skipped_and_counted(client, store) -> None:  # type: ignore[no-untyped-def]
    snap = await load(CtidLoader, client, store, (FIX / "ctid_nvd_mappings.json").read_bytes())
    assert snap.skipped == 3


async def test_ctid_url_override_used(client, store) -> None:  # type: ignore[no-untyped-def]
    body = (FIX / "ctid_nvd_mappings.json").read_bytes()
    snap = await load(CtidLoader, client, store, body, "https://mirror.example/m.json")
    assert snap.url == "https://mirror.example/m.json"


async def test_ctid_wrong_shape_raises(client, store) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(IntelUnavailable):
        await load(CtidLoader, client, store, b'{"mapping_objects": "nope"}')
