"""QR Seal - verifiable QR codes that still work in every scanner. Reference implementation v0.2, by Korbin (korbin.eu)."""
from .core import seal_url, verify, split_seal, Resolver, Result  # noqa: F401
__version__ = "0.2.0"
