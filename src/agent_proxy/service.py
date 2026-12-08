"""Private HTTP external-authorization service."""

import argparse
import asyncio
import base64
import json
import logging
import os
import re
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

import uvicorn
import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response

from agent_proxy import __version__
from agent_proxy.customer_policy import CustomerPolicy
from agent_proxy.downloads import Downloads
from agent_proxy.models import MAX_ENVELOPE_BYTES, Rejection, parse_envelope, strict_json
from agent_proxy.policy import Policy
from agent_proxy.secrets import AwsSecretProvider, FileSecretProvider, GcpSecretProvider
from agent_proxy.signing import TrustedSigner, verify
from agent_proxy.subscriptions import SubscriptionVerifier
from agent_proxy.tokens import MicrosoftTokenFetcher, Profile, TokenManager

logger = logging.getLogger("agent_proxy")


@dataclass
class Runtime:
    policy: Policy
    signers: dict[str, TrustedSigner]
    tokens: TokenManager
    customer: CustomerPolicy
    subscriptions: SubscriptionVerifier = field(default_factory=SubscriptionVerifier)
    downloads: Downloads = field(default_factory=Downloads)


def load_runtime(path: str) -> Runtime:
    with open(path) as source:
        return _runtime_from_config(yaml.safe_load(source))


def _trusted_signer(data: dict[str, Any]) -> TrustedSigner:
    has_file = "public_key_file" in data
    if has_file == ("public_key_pem" in data):
        raise ValueError("configure exactly one signer public key source")
    public_key = Path(data["public_key_file"]).read_text() if has_file else data["public_key_pem"]
    return TrustedSigner(public_key, frozenset(data["profiles"]))


def _runtime_from_config(config: dict[str, Any]) -> Runtime:
    profiles = {name: Profile(**data) for name, data in config["profiles"].items()}
    if not profiles:
        raise ValueError("at least one credential profile is required")
    for name, profile in profiles.items():
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", name):
            raise ValueError("invalid profile name")
        UUID(profile.tenant_id)
        UUID(profile.client_id)
        if not profile.hosts or not profile.scopes or not profile.secret_reference:
            raise ValueError("empty profile configuration")
        if set(profile.hosts.values()) != set(profile.scopes):
            raise ValueError("host/resource inventory mismatch")
        if not isinstance(profile.notification_urls, (list, tuple)):
            raise ValueError("notification_urls must be a list")
        for callback in profile.notification_urls:
            url = urlsplit(callback)
            if (
                url.scheme != "https"
                or not url.hostname
                or url.username
                or url.password
                or url.fragment
                or url.query
                or url.port not in (None, 443)
            ):
                raise ValueError("notification URL must be an exact HTTPS destination")
        if not isinstance(profile.download_hosts, (list, tuple)) or any(
            not isinstance(host, str) or not re.fullmatch(r"[a-z0-9]+(?:[.-][a-z0-9]+)*", host)
            for host in profile.download_hosts
        ):
            raise ValueError("download_hosts must contain exact destination hostnames")
        for host, resource in profile.hosts.items():
            if not re.fullmatch(r"[a-z0-9]+(?:[.-][a-z0-9]+)*", host):
                raise ValueError("invalid destination hostname")
            if profile.scopes[resource] != f"https://{host}/.default":
                raise ValueError("token audience must match the configured destination")
    signers = {name: _trusted_signer(data) for name, data in config["signers"].items()}
    if not signers or any(s.profiles - profiles.keys() for s in signers.values()):
        raise ValueError("invalid signer profiles")
    for signer in signers.values():
        key = serialization.load_pem_public_key(signer.public_key.encode())
        if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 2048 or not signer.profiles:
            raise ValueError("signer must have an RSA key and authorized profiles")
    provider_name = config["secret_provider"]
    if provider_name == "development_file":
        provider = FileSecretProvider()
    elif provider_name == "gcp":
        provider = GcpSecretProvider()
    elif provider_name == "aws":
        provider = AwsSecretProvider()
    else:
        raise ValueError("unknown secret provider")
    token_options = config.get("microsoft", {})
    authority = token_options.get("authority_host", "login.microsoftonline.com")
    if not re.fullmatch(r"[a-z0-9]+(?:[.-][a-z0-9]+)*", authority):
        raise ValueError("invalid Microsoft authority hostname")
    ca_bundle = token_options.get("ca_bundle", True)
    if ca_bundle is not True and (not isinstance(ca_bundle, str) or not ca_bundle):
        raise ValueError("token TLS verification cannot be disabled")
    hook = config.get("customer_hook", {})
    if "url" in hook:
        url = urlsplit(hook["url"])
        if url.scheme != "https" or not url.hostname or url.username or url.fragment:
            raise ValueError("customer hook requires an HTTPS URL")
    if not 0 < hook.get("timeout", 0.5) <= 5:
        raise ValueError("customer hook timeout must be between 0 and 5 seconds")
    fetcher = MicrosoftTokenFetcher(**token_options)
    return Runtime(
        Policy.load(config["policy_file"]),
        signers,
        TokenManager(profiles, provider, fetcher),
        CustomerPolicy(**config.get("customer_hook", {})),
        SubscriptionVerifier(ca_bundle),
        Downloads(ca_bundle),
    )


async def bounded_body(request: Request) -> bytes:
    body = bytearray()
    try:
        async with asyncio.timeout(3):
            async for chunk in request.stream():
                body.extend(chunk)
                if len(body) > MAX_ENVELOPE_BYTES:
                    raise Rejection("request_too_large", 413)
    except TimeoutError:
        raise Rejection("request_timeout", 408) from None
    return bytes(body)


def create_app(runtime: Runtime | None = None) -> FastAPI:
    runtime = runtime or load_runtime(os.environ["AGENT_PROXY_CONFIG"])

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        if isinstance(runtime.tokens.secrets, AwsSecretProvider):
            async with runtime.tokens.secrets.refresh_ecs_role():
                yield
        else:
            yield

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)

    @app.exception_handler(Rejection)
    async def rejected(_request: Request, error: Rejection) -> JSONResponse:
        logger.info(json.dumps({"event": "request_denied", "reason": error.reason}))
        return JSONResponse({"reason": error.reason}, status_code=error.status)

    @app.middleware("http")
    async def safe_failures(request: Request, call_next):
        # Catch here so the ASGI server never logs exception text containing secret material.
        try:
            response = await call_next(request)
        except Exception:
            logger.error('{"event":"internal_error"}')
            response = JSONResponse({"reason": "internal_error"}, status_code=503)
        if response.status_code >= 400 and not getattr(request.state, "upstream_response", False):
            response.headers["x-glean-agent-proxy-error"] = "proxy_error"
            response.headers["cache-control"] = "no-store"
        return response

    async def validate(original):
        profile = verify(original, runtime.signers, time.time())
        if profile not in runtime.tokens.profiles:
            raise Rejection("profile_denied")
        credential_profile = runtime.tokens.profiles[profile]
        rule = runtime.policy.evaluate(
            original, credential_profile.hosts, tuple(credential_profile.notification_urls)
        )
        await runtime.customer.check(original, profile, rule.name)
        return profile, credential_profile, rule

    @app.get("/v1.0/drives/{path:path}")
    async def download(request: Request) -> Response:
        raw_headers = request.scope["headers"]
        if len({name.lower() for name, _ in raw_headers}) != len(raw_headers):
            raise Rejection("malformed_request")
        target = request.scope["raw_path"].decode("ascii")
        if request.scope["query_string"]:
            target += "?" + request.scope["query_string"].decode("ascii")
        original = parse_envelope(
            json.dumps(
                {
                    "method": request.method,
                    "authority": request.headers.get("host", "").removesuffix(":443"),
                    "target": target,
                    "headers": dict(request.headers),
                    "body": base64.b64encode(await bounded_body(request)).decode(),
                }
            ).encode()
        )
        profile, credential_profile, rule = await validate(original)
        if rule.name != "graph_file_content" or not credential_profile.download_hosts:
            raise Rejection("download_denied")
        token = await asyncio.to_thread(runtime.tokens.get, profile, rule.resource)
        response = await runtime.downloads.fetch(
            original, token.value, tuple(credential_profile.download_hosts)
        )
        request.state.upstream_response = True
        return response

    @app.post("/authorize")
    async def authorize(request: Request) -> Response:
        original = parse_envelope(await bounded_body(request))
        profile, credential_profile, rule = await validate(original)
        token = await asyncio.to_thread(runtime.tokens.get, profile, rule.resource)
        if rule.body == "subscription_renew":
            await runtime.subscriptions.check(
                original, token.value, tuple(credential_profile.notification_urls)
            )
        logger.info(json.dumps({"event": "request_allowed", "rule": rule.name}))
        # This header is an ext_authz response consumed by the gateway, never a client response.
        return Response(status_code=200, headers={"Authorization": "Bearer " + token.value})

    @app.get("/healthz")
    async def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @app.get("/readyz")
    async def ready() -> JSONResponse:
        reports = await asyncio.gather(
            *(asyncio.to_thread(runtime.tokens.ready, name) for name in runtime.tokens.profiles)
        )
        available = all(reports)
        return JSONResponse({"ready": available}, status_code=200 if available else 503)

    return app


def main() -> None:
    parser = argparse.ArgumentParser()
    config_source = parser.add_mutually_exclusive_group(required=True)
    config_source.add_argument("--config", help="Path to a YAML configuration file")
    config_source.add_argument(
        "--config-env", action="store_true", help="Read JSON from AGENT_PROXY_SERVICE_CONFIG"
    )
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=9000)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    # Dependency debug logging can expose request assertions or credential responses.
    for name in ("msal", "httpx", "httpcore", "urllib3", "google", "boto3", "botocore"):
        logging.getLogger(name).setLevel(logging.CRITICAL)
    try:
        runtime = (
            _runtime_from_config(strict_json(os.environ["AGENT_PROXY_SERVICE_CONFIG"].encode()))
            if args.config_env
            else load_runtime(args.config)
        )
    except Exception:
        raise SystemExit("Invalid proxy configuration or unavailable startup dependency") from None
    uvicorn.run(create_app(runtime), host=args.host, port=args.port, access_log=False)
