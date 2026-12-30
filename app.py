"""Root ASGI entrypoint for SaringAman (uvicorn app:app)."""

from saringaman.app import app, create_app

__all__ = ["app", "create_app"]
