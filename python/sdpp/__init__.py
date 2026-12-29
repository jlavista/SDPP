"""Simple Domain Provenance Protocol (draft-lavista-sdpp-06): sign files for a domain with ML-DSA (FIPS 204) and
verify them using DNSSEC or three resolvers with witness checks on by default. See `libraries/API.md` for the API."""

from .api import *  # noqa: F401,F403
from .api import __all__ as _api_all

__version__ = "0.4.0-preview.10"
__all__ = ["__version__", *_api_all]