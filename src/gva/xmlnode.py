"""A typing-only view of a parsed XML element.

Documents are always parsed with defusedxml. Importing ``xml.etree`` just for annotations would
trip XML-safety scanners, so callers annotate with this protocol instead; it lists only what GVA reads.
"""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from typing import Protocol, TypeVar, overload

__all__ = ["XmlNode"]

_Default = TypeVar("_Default")


class XmlNode(Protocol):
    """What the nmap and Wazuh readers use from an ElementTree element."""

    @property
    def tag(self) -> str: ...

    @property
    def attrib(self) -> dict[str, str]: ...

    @property
    def text(self) -> str | None: ...

    @overload
    def get(self, key: str, default: None = None) -> str | None: ...

    @overload
    def get(self, key: str, default: _Default) -> str | _Default: ...

    def find(self, path: str, namespaces: dict[str, str] | None = None) -> XmlNode | None: ...

    def findall(self, path: str, namespaces: dict[str, str] | None = None) -> Sequence[XmlNode]: ...

    def iter(self, tag: str | None = None) -> Iterator[XmlNode]: ...

    def itertext(self) -> Iterator[str]: ...

    def __iter__(self) -> Iterator[XmlNode]: ...
