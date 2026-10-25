"""Independent deterministic contract client for the Drost Sentry public API.

This package uses only the Python standard library and talks to the platform
exclusively over authenticated HTTP. It is a conformance harness: it has no
model, provider, prompt or reasoning component, and passing it says nothing
about the quality of any AI agent's judgment.
"""

from .client import APIError, SentryClient, read_token

__all__ = ["APIError", "SentryClient", "read_token"]
