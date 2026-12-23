"""Simple Domain Provenance Protocol (draft-lavista-sdpp-01): sign files for a domain with ML-DSA (FIPS 204) and
verify them against DNS with optional key record witnesses. See `libraries/API.md` for the preview API."""

from .api import *  # noqa: F401,F403
from .api import __all__ as _api_all

__version__ = "0.4.0-preview.2"
__all__ = ["__version__", *_api_all]