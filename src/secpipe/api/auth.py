"""API key authentication.

Keys are configured as API_KEYS="name1:key1,name2:key2". Only SHA-256 digests
are kept in memory, comparisons are constant-time, and the key's name is
recorded as the actor in the audit trail.
"""

from __future__ import annotations

import hashlib
import hmac
import os

from fastapi import HTTPException, Security, status
from fastapi.security import APIKeyHeader

header_scheme = APIKeyHeader(name="X-API-Key", auto_error=False)


def _digest(key: str) -> bytes:
    return hashlib.sha256(key.encode("utf-8")).digest()


class ApiKeyStore:
    def __init__(self, spec: str | None):
        self._keys: list[tuple[str, bytes]] = []
        for item in (spec or "").split(","):
            item = item.strip()
            if not item:
                continue
            name, sep, key = item.partition(":")
            if not sep or not name or len(key) < 16:
                raise RuntimeError("API_KEYS entries must look like name:key, with keys of at least 16 characters")
            self._keys.append((name, _digest(key)))

    @classmethod
    def from_env(cls) -> "ApiKeyStore":
        return cls(os.getenv("API_KEYS"))

    def __bool__(self) -> bool:
        return bool(self._keys)

    def identify(self, presented: str | None) -> str | None:
        if not presented:
            return None
        digest = _digest(presented)
        actor = None
        for name, expected in self._keys:  # check every key so timing does not reveal which matched
            if hmac.compare_digest(digest, expected):
                actor = name
        return actor


def require_actor(store: ApiKeyStore):
    def dependency(api_key: str | None = Security(header_scheme)) -> str:
        actor = store.identify(api_key)
        if actor is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="missing or invalid API key",
                headers={"WWW-Authenticate": "ApiKey"},
            )
        return actor

    return dependency
