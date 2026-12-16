"""Feed loaders for the offline intel database."""

from gva.intel.feeds.attack import AttackLoader
from gva.intel.feeds.base import FeedLoader
from gva.intel.feeds.capec import CapecLoader
from gva.intel.feeds.ctid import CtidLoader
from gva.intel.feeds.cwe import CweLoader
from gva.intel.feeds.epss import EpssLoader
from gva.intel.feeds.exploitdb import ExploitDbLoader
from gva.intel.feeds.kev import KevLoader
from gva.intel.feeds.nvd import NvdLoader
from gva.intel.feeds.osv import OsvLoader

# Small feeds first so a slow NVD download does not delay the quick ones.
FEED_CLASSES: dict[str, type[FeedLoader]] = {
    "kev": KevLoader,
    "epss": EpssLoader,
    "cwe": CweLoader,
    "capec": CapecLoader,
    "attack": AttackLoader,
    "ctid": CtidLoader,
    "exploitdb": ExploitDbLoader,
    "osv": OsvLoader,
    "nvd": NvdLoader,
}

__all__ = ["FEED_CLASSES", "FeedLoader"]
