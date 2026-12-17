"""Where the built web UI lives, and whether it has been built.

The SPA in ``web/`` builds into ``static/`` next to this file (``cd web && npm ci && npm run
build``). Release wheels ship that folder; a source checkout has it only after a local
build. ``gva serve`` (``StaticUI``) serves the files; this class only answers "where" and
"is it there", so ``gva gui`` can stop with the exact build command instead of opening a
browser on an empty page.
"""

from __future__ import annotations

from pathlib import Path

from gva.errors import ConfigError

BUILD_COMMAND = "cd web && npm ci && npm run build"


class WebAssets:
    """The folder holding the built single-page app."""

    INDEX = "index.html"

    def __init__(self, root: Path | None = None) -> None:
        self.root = root if root is not None else Path(__file__).resolve().parent / "static"

    @property
    def index(self) -> Path:
        return self.root / self.INDEX

    def is_built(self) -> bool:
        """True when ``index.html`` is a regular file directly inside the folder.

        A symlink does not count: a release build never makes one, and following it could
        serve a page from anywhere on the machine.
        """
        index = self.index
        try:
            return not index.is_symlink() and index.is_file()
        except OSError:
            return False

    def require_built(self) -> Path:
        """The path of ``index.html``, or a ``ConfigError`` that says how to build it."""
        if not self.is_built():
            raise ConfigError(f"The web UI is not built. Run: {BUILD_COMMAND}")
        return self.index
