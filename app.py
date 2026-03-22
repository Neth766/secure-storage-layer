"""ASGI entrypoint for local runs and container execution."""

from secure_storage.api import app

__all__ = ["app"]
