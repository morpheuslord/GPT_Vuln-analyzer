"""Serves the built web UI (``gva/interfaces/web/static``) when it exists."""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter
from fastapi.responses import FileResponse, Response

from gva.interfaces.api.auth import ApiError

DEFAULT_DIR = Path(__file__).resolve().parent.parent / "web" / "static"
API_PREFIXES = ("runs", "tools", "scans", "workflows", "findings", "health", "openapi.json")


class StaticUI:
    """A catch-all GET route that serves files from one directory, with an SPA fallback."""

    def __init__(self, root: Path = DEFAULT_DIR) -> None:
        self.root = root.resolve()

    @property
    def available(self) -> bool:
        return (self.root / "index.html").is_file()

    def build(self) -> APIRouter:
        router = APIRouter()
        router.add_api_route("/", self.serve, methods=["GET"], include_in_schema=False)
        router.add_api_route("/{path:path}", self.serve, methods=["GET"], include_in_schema=False)
        return router

    async def serve(self, path: str = "") -> Response:
        first = path.split("/", 1)[0]
        if first in API_PREFIXES:
            raise ApiError(404, "not_found", "no such resource")
        target = self._inside_root(path)
        if target is not None:
            return FileResponse(target)
        # A path that looks like a file is a genuine miss; anything else is a client-side route.
        if "." in path.rsplit("/", 1)[-1]:
            raise ApiError(404, "not_found", "no such file")
        return FileResponse(self.root / "index.html")

    def _inside_root(self, path: str) -> Path | None:
        try:
            candidate = (self.root / path).resolve()
        except (OSError, ValueError):
            return None
        if candidate.is_file() and candidate.is_relative_to(self.root):
            return candidate
        return None
