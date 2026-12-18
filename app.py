"""WSGI / Vercel entrypoint exposing the Flask ``app`` from ``web.py``."""

from web import app

__all__ = ["app"]
