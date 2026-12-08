"""Immutable request descriptions shared by policy, signatures, and customer hooks."""

import base64
import json
import re
from dataclasses import dataclass, field
from typing import Any

MAX_BODY_BYTES = 131072
MAX_ENVELOPE_BYTES = 262144
SIGNED_HEADERS = ("accept", "content-type", "content-length", "prefer")


class Rejection(Exception):
    def __init__(self, reason: str, status: int = 403):
        super().__init__(reason)
        self.reason = reason
        self.status = status


def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def strict_json(data: bytes | str) -> Any:
    return json.loads(data, object_pairs_hook=unique_object)


@dataclass(frozen=True)
class ProxyRequest:
    method: str
    authority: str
    target: str
    headers: tuple[tuple[str, str], ...]
    body: bytes = field(default=b"", repr=False)

    def header(self, name: str) -> str:
        return dict(self.headers).get(name, "")

    def signed_headers(self) -> dict[str, str]:
        headers = {name: self.header(name) for name in SIGNED_HEADERS}
        if self.header("range"):
            headers["range"] = self.header("range")
        return headers

    def customer_context(self, profile: str, rule: str) -> dict[str, Any]:
        return {
            "method": self.method,
            "authority": self.authority,
            "target": self.target,
            "headers": self.signed_headers(),
            "profile": profile,
            "rule": rule,
        }


def parse_envelope(data: bytes) -> ProxyRequest:
    try:
        if len(data) > MAX_ENVELOPE_BYTES:
            raise ValueError("envelope too large")
        payload = strict_json(data)
        if type(payload) is not dict or set(payload) != {
            "method",
            "authority",
            "target",
            "headers",
            "body",
        }:
            raise ValueError("envelope shape")
        method, authority, target = (payload[k] for k in ("method", "authority", "target"))
        if not all(type(v) is str for v in (method, authority, target, payload["body"])):
            raise ValueError("envelope types")
        if not re.fullmatch(r"[A-Z]{1,16}", method):
            raise ValueError("method")
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?", authority):
            raise ValueError("authority")
        if not target.startswith("/") or target.startswith("//") or len(target) > 4096:
            raise ValueError("target")
        if any(ord(c) < 33 or ord(c) > 126 for c in target) or "#" in target:
            raise ValueError("target encoding")
        source_headers = payload["headers"]
        if type(source_headers) is not dict or len(source_headers) > 64:
            raise ValueError("headers")
        headers: dict[str, str] = {}
        for name, value in source_headers.items():
            lower = name.lower()
            if lower in headers or not re.fullmatch(r"[a-z0-9!#$%&'*+.^_`|~-]+", lower):
                raise ValueError("duplicate or invalid header")
            # Repeated headers are lists in gateway 1.7. Never silently take the first value.
            if type(value) is not str or len(value) > 8192:
                raise ValueError("repeated or invalid header")
            if any(ord(c) < 32 or ord(c) > 126 for c in value):
                raise ValueError("header encoding")
            headers[lower] = value
        body = base64.b64decode(payload["body"], validate=True)
        if len(body) > MAX_BODY_BYTES:
            raise ValueError("body too large")
        return ProxyRequest(method, authority, target, tuple(sorted(headers.items())), body)
    except (ValueError, TypeError, KeyError, UnicodeError):
        raise Rejection("malformed_request") from None
