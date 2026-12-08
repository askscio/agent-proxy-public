"""Request authentication independent of datasource authorization policy."""

import argparse
import hashlib
import json
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import jwt

from agent_proxy.models import ProxyRequest, Rejection, strict_json

AUDIENCE = "glean-agent-proxy"
SIGNATURE_HEADER = "x-agent-signature"
MAX_LIFETIME = 60
CLOCK_SKEW = 5
UNSIGNED_HEADERS = frozenset(
    {
        "host",
        SIGNATURE_HEADER,
        "connection",
        "proxy-connection",
        "keep-alive",
        "transfer-encoding",
        "te",
        "trailer",
        "upgrade",
        "user-agent",
        "accept-encoding",
        "traceparent",
        "tracestate",
    }
)


@dataclass(frozen=True)
class TrustedSigner:
    public_key: str
    profiles: frozenset[str]


def request_claims(request: ProxyRequest) -> dict:
    url = urlsplit("https://" + request.authority)
    if (
        not url.hostname
        or url.username is not None
        or url.password is not None
        or url.path
        or url.query
        or url.fragment
        or url.port == 0
    ):
        raise ValueError("invalid signing authority")
    host = url.hostname
    authority = f"[{host}]" if ":" in host else host
    headers = {}
    names = set()
    for name, value in request.headers:
        lower = name.lower()
        if lower in names:
            raise ValueError("duplicate request header")
        names.add(lower)
        if lower not in UNSIGNED_HEADERS:
            headers[lower] = hashlib.sha256(value.encode("utf-8")).hexdigest()
    return {
        "method": request.method,
        "authority": f"{authority}:{url.port if url.port is not None else 443}",
        "target": request.target,
        "headers": headers,
        "body_sha256": hashlib.sha256(request.body).hexdigest(),
    }


def sign(
    request: ProxyRequest, profile: str, private_key: str, kid: str, now: int | None = None
) -> str:
    issued = int(time.time()) if now is None else now
    claims = {
        "v": 1,
        "aud": AUDIENCE,
        "iat": issued,
        "exp": issued + MAX_LIFETIME,
        "profile": profile,
        **request_claims(request),
    }
    return jwt.encode(
        claims, private_key, algorithm="RS256", headers={"kid": kid, "typ": "agent-proxy+jwt"}
    )


def verify(request: ProxyRequest, signers: dict[str, TrustedSigner], now: float) -> str:
    encoded = request.header(SIGNATURE_HEADER)
    try:
        # PyJWT accepts duplicate JSON keys; reject ambiguous headers and claims first.
        segments = encoded.split(".")
        if len(segments) != 3:
            raise ValueError("JWT shape")
        header = strict_json(jwt.utils.base64url_decode(segments[0]))
        strict_json(jwt.utils.base64url_decode(segments[1]))
        if set(header) != {"alg", "kid", "typ"} or header["typ"] != "agent-proxy+jwt":
            raise ValueError("JWT header")
        signer = signers[header["kid"]]
        claims = jwt.decode(
            encoded,
            signer.public_key,
            algorithms=["RS256"],
            audience=AUDIENCE,
            options={"verify_exp": False, "verify_iat": False, "verify_nbf": False},
        )
        bound = request_claims(request)
        expected = {"v", "aud", "iat", "exp", "profile", *bound}
        if set(claims) != expected or type(claims["v"]) is not int or claims["v"] != 1:
            raise ValueError("JWT claims")
        if claims["aud"] != AUDIENCE or not isinstance(claims["profile"], str):
            raise ValueError("JWT audience or profile type")
        issued, expiry = claims["iat"], claims["exp"]
        if type(issued) is not int or type(expiry) is not int:
            raise ValueError("JWT time types")
        if not 0 < expiry - issued <= MAX_LIFETIME:
            raise ValueError("JWT lifetime")
        if issued > now + CLOCK_SKEW or expiry <= now:
            raise ValueError("JWT expired or future")
        if claims["profile"] not in signer.profiles:
            raise ValueError("profile not authorized for signer")
        if any(claims[k] != v for k, v in bound.items()):
            raise ValueError("request mismatch")
        return claims["profile"]
    except (jwt.PyJWTError, ValueError, TypeError, KeyError, UnicodeError):
        raise Rejection("invalid_signature") from None


def main() -> None:
    parser = argparse.ArgumentParser(description="Print signed headers for an HTTPS request")
    parser.add_argument("url")
    parser.add_argument("--key", type=Path, required=True)
    parser.add_argument("--kid", default="local")
    parser.add_argument("--profile", default="primary")
    parser.add_argument("--method", default="GET")
    parser.add_argument("--body", type=Path)
    parser.add_argument("--content-type")
    args = parser.parse_args()
    url = urlsplit(args.url)
    if (
        url.scheme != "https"
        or not url.hostname
        or url.username is not None
        or url.password is not None
        or url.fragment
    ):
        parser.error("use an HTTPS URL without credentials or a fragment")
    target = (url.path or "/") + ("?" + url.query if "?" in args.url else "")
    body = args.body.read_bytes() if args.body else b""
    request = ProxyRequest(
        args.method,
        url.netloc,
        target,
        (
            ("accept", "application/json"),
            ("content-length", str(len(body))),
        )
        + ((("content-type", args.content_type),) if args.content_type else ()),
        body,
    )
    print(
        json.dumps(
            {
                **dict(request.headers),
                SIGNATURE_HEADER: sign(request, args.profile, args.key.read_text(), args.kid),
            }
        )
    )
