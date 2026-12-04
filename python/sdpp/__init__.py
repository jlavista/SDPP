"""Simple Domain Provenance Protocol (draft-lavista-sdpp-00): sign files for a domain with ML-DSA (FIPS 204) and
verify them against the domain's DNS key record. The public API is `libraries/API.md` 0.2.0 in Python naming."""

from .api import *  # noqa: F401,F403
from .api import __all__ as _api_all

__version__ = "0.2.0"
__all__ = ["__version__", *_api_all]