"""Tracelume SDK for Python.

    import tracelume

    tracelume.init("checkout-api")                 # traces, metrics, logs -> Tracelume
    app.add_middleware(tracelume.ASGIMiddleware)   # access logs + spans (FastAPI)

    tracelume.security.login("alice", success=False, reason="invalid password")
"""

from . import security
from ._context import redact_query, set_user
from ._setup import Tracelume, init
from .middleware import ASGIMiddleware, WSGIMiddleware

__all__ = ["init", "Tracelume", "security", "set_user", "redact_query", "ASGIMiddleware", "WSGIMiddleware"]
__version__ = "0.1.0"
