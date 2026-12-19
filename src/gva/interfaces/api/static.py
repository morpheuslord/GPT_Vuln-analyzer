"""Serves the built web UI (``gva/interfaces/web/static``) when it exists."""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter
from fastapi.responses import FileResponse, Response

from gva.interfaces.api.auth import ApiError

DEFAULT_DIR = Path(__file__).resolve().parent.parent / "web" / "static"
API_PREFIXES = ("runs", "tools", "scans", "workflows", "findings", "health", "openapi.json")

# Vite names every file in assets/ after a hash of its content, so a changed file gets a new
# name and the old one can be kept for good. index.html names those files, so the browser has
# to check it on every load: a stale cached copy asks for assets a rebuild has removed, and the
# page stays blank. Other files at the root (theme-init.js) keep their names, so they are
# checked too.
HASHED_DIR = "assets"
HASHED_CACHE = "public, max-age=31536000, immutable"
CHECKED_CACHE = "no-cache"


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
        if target is None:
            # A path that looks like a file is a genuine miss; anything else is a client-side route.
            if "." in path.rsplit("/", 1)[-1]:
                raise ApiError(404, "not_found", "no such file")
            target = self.root / "index.html"
        return FileResponse(target, headers={"Cache-Control": self.cache_control(target)})

    def cache_control(self, target: Path) -> str:
        """How long a browser may reuse ``target`` without asking again."""
        return HASHED_CACHE if target.is_relative_to(self.root / HASHED_DIR) else CHECKED_CACHE

    def _inside_root(self, path: str) -> Path | None:
        try:
            candidate = (self.root / path).resolve()
        except (OSError, ValueError):
            return None
        if candidate.is_file() and candidate.is_relative_to(self.root):
            return candidate
        return None
