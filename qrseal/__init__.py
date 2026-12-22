"""QR Seal - verifiable QR codes that still work in every scanner. Reference implementation v1.0, by Korbin (korbin.eu)."""
from .core import Batch, Resolver, Result, parse, seal_url, split_seal, verify  # noqa: F401
__version__ = "1.3.2"
