"""The web UI's Python side: the API contract export the SPA's types are checked against,
and the check that the built SPA is present for ``gva gui``.

The SPA's source lives in ``web/`` at the repository root and builds into ``static/`` here.
"""

from gva.interfaces.web.assets import BUILD_COMMAND, WebAssets

__all__ = ["BUILD_COMMAND", "WebAssets"]
