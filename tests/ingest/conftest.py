"""Fixtures shared by the ingest tests."""

from __future__ import annotations

import pytest

from gva.settings import Settings


@pytest.fixture
def settings() -> Settings:
    """Settings pointing at the per-test data dir the root conftest sets up."""
    return Settings()


async def collect_refs(source, since=None, cursor=None):  # type: ignore[no-untyped-def]
    """Drain ``source.list`` into a list (shared by several test files through the fixture below)."""
    return [ref async for ref in source.list(since, cursor)]


async def read_all(source, ref) -> bytes:  # type: ignore[no-untyped-def]
    return b"".join([chunk async for chunk in source.open(ref)])


@pytest.fixture
def drain():  # type: ignore[no-untyped-def]
    return collect_refs


@pytest.fixture
def read_bytes():  # type: ignore[no-untyped-def]
    return read_all
