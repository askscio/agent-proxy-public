import asyncio
import base64
import dataclasses
import json
import os
import time
from datetime import UTC, datetime
from itertools import count
from threading import Event
from unittest.mock import Mock

import httpx
import pytest
from botocore.awsrequest import AWSResponse
from botocore.httpsession import URLLib3Session
from botocore.utils import ContainerMetadataFetcher

from agent_proxy.aws_credentials import EcsRoleCredentials
from agent_proxy.customer_policy import CustomerPolicy
from agent_proxy.models import ProxyRequest, Rejection
from agent_proxy.policy import Policy
from agent_proxy.secrets import AwsSecretProvider, FakeSecretProvider
from agent_proxy.service import Runtime, create_app
from agent_proxy.signing import SIGNATURE_HEADER, TrustedSigner, sign
from agent_proxy.tokens import AccessToken, Profile, TokenManager


@pytest.fixture
def runtime(keys, material):
    class Fetcher:
        def fetch(self, *args):
            return AccessToken("PRIVATE-ACCESS-TOKEN", time.time() + 3600)

    return Runtime(
        Policy.load("policies/microsoft.yaml"),
        {"local": TrustedSigner(keys[1], frozenset({"primary"}))},
        TokenManager(
            {
                "primary": Profile(
                    "tenant",
                    "app",
                    "secret",
                    {"graph.test": "graph"},
                    {"graph": "https://graph.test/.default"},
                )
            },
            FakeSecretProvider({"secret": material}),
            Fetcher(),
        ),
        CustomerPolicy(),
    )


def envelope(keys, target="/v1.0/sites/site-id?$select=id,webUrl", body=b"", method="GET"):
    request = ProxyRequest(
        method,
        "graph.test",
        target,
        (("accept", "application/json"), ("content-length", str(len(body)))),
        body,
    )
    signature = sign(request, "primary", keys[0], "local")
    return {
        "method": request.method,
        "authority": request.authority,
        "target": target,
        "headers": {**dict(request.headers), SIGNATURE_HEADER: signature},
        "body": base64.b64encode(body).decode(),
    }


async def test_authorize_order_and_safe_unexpected_errors(runtime, keys, caplog):
    app = create_app(runtime)
    calls = []

    class Hook:
        async def check(self, request, profile, rule):
            calls.append(rule)
            raise RuntimeError("PRIVATE-ACCESS-TOKEN")

    runtime.customer = Hook()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app), base_url="http://service"
    ) as client:
        denied = await client.post("/authorize", json=envelope(keys, target="/v1.0/subscriptions"))
        assert denied.status_code == 403
        assert denied.headers["x-glean-agent-proxy-error"] == "proxy_error"
        assert not calls
        failed = await client.post("/authorize", json=envelope(keys))
        assert failed.status_code == 503
        assert failed.headers["x-glean-agent-proxy-error"] == "proxy_error"
        assert "PRIVATE" not in failed.text
        assert "PRIVATE" not in caplog.text
        assert len(calls) == 1
        oversized = await client.post("/authorize", content=b"x" * 262145)
        assert oversized.status_code == 413


async def test_signed_body_fidelity_and_tampering(runtime, keys):
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(create_app(runtime)), base_url="http://service"
    ) as client:
        original = envelope(keys, body=b"\x00\xff\r\n")
        # Correct digest passes authentication, then the empty-body policy denies it.
        response = await client.post("/authorize", json=original)
        assert response.json()["reason"] == "operation_denied"
        original["body"] = base64.b64encode(b"different").decode()
        response = await client.post("/authorize", json=original)
        assert response.json()["reason"] == "invalid_signature"


async def test_private_readiness_and_removed_capabilities(runtime):
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(create_app(runtime)), base_url="http://service"
    ) as client:
        assert (await client.get("/capabilities")).status_code == 404
        response = await client.get("/readyz")
        assert response.status_code == 200
        assert response.json() == {"ready": True}
        assert "PRIVATE" not in response.text
        assert "version" in (await client.get("/healthz")).json()
        runtime.tokens.secrets.credentials.clear()
        response = await client.get("/readyz")
        assert response.status_code == 503
        assert response.json() == {"ready": False}


@pytest.fixture
def ecs_environment(monkeypatch):
    for name in os.environ.copy():
        if name.startswith("AWS_"):
            monkeypatch.delenv(name)
    monkeypatch.setenv("AWS_CONFIG_FILE", os.devnull)
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", os.devnull)
    monkeypatch.setenv("BOTO_CONFIG", os.devnull)
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "eu-central-1")
    monkeypatch.setenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "/task-role")


async def test_ecs_refresh_keeps_live_secret_reads_off_metadata_io(
    runtime, keys, material, ecs_environment, monkeypatch
):
    monkeypatch.setattr("agent_proxy.aws_credentials._CHECK_INTERVAL", 0.01)
    monkeypatch.setattr(ContainerMetadataFetcher, "SLEEP_TIME", 0)

    now = time.time()
    clock = Mock(return_value=now)
    monkeypatch.setattr(
        "agent_proxy.secrets.EcsRoleCredentials", lambda uri: EcsRoleCredentials(uri, clock)
    )
    initial, refreshing, recovering = Event(), Event(), Event()
    finish_initial, finish_refresh, finish_recovery = Event(), Event(), Event()
    metadata_reads = count()
    authorized_with = []
    deny_secret = Event()
    credential = json.dumps(
        {"certificate": material.certificate, "private_key": material.private_key}
    )

    def response(request, status, payload):
        raw = Mock()
        raw.stream.return_value = iter([json.dumps(payload).encode()])
        return AWSResponse(request.url, status, {"content-type": "application/x-amz-json-1.1"}, raw)

    def send(_session, request):
        if request.url == "http://169.254.170.2/task-role":
            attempt = next(metadata_reads)
            if attempt == 0:
                initial.set()
                assert finish_initial.wait(5)
                token, expiration = "initial-role", now + 300
            elif attempt <= 3:
                refreshing.set()
                assert finish_refresh.wait(5)
                return response(request, 503, {})
            else:
                recovering.set()
                assert finish_recovery.wait(5)
                token, expiration = "rotated-role", now + 3600
            return response(
                request,
                200,
                {
                    "AccessKeyId": "test-access-key",
                    "SecretAccessKey": "test-secret-key",
                    "Token": token,
                    "Expiration": datetime.fromtimestamp(expiration, UTC).isoformat(),
                },
            )
        assert request.url == "https://secretsmanager.eu-central-1.amazonaws.com/"
        assert json.loads(request.body) == {"SecretId": "secret", "VersionStage": "AWSCURRENT"}
        authorized_with.append(request.headers["X-Amz-Security-Token"].decode())
        if deny_secret.is_set():
            return response(request, 400, {"__type": "AccessDeniedException"})
        return response(request, 200, {"SecretString": credential, "VersionId": "v1"})

    monkeypatch.setattr(URLLib3Session, "send", send)
    runtime.tokens.secrets = AwsSecretProvider()

    app = create_app(runtime)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://service") as client,
    ):

        async def authorize():
            return await asyncio.wait_for(client.post("/authorize", json=envelope(keys)), timeout=2)

        try:
            assert await asyncio.to_thread(initial.wait, 2)
            assert (await asyncio.wait_for(client.get("/readyz"), timeout=2)).status_code == 503
            finish_initial.set()
            assert await asyncio.to_thread(refreshing.wait, 2)

            allowed = await authorize()
            assert allowed.status_code == 200
            assert allowed.headers["authorization"] == "Bearer PRIVATE-ACCESS-TOKEN"
            deny_secret.set()
            assert (await authorize()).json() == {"reason": "secret_unavailable"}
            deny_secret.clear()
            assert authorized_with == ["initial-role", "initial-role"]

            finish_refresh.set()
            assert await asyncio.to_thread(recovering.wait, 2)
            clock.return_value = now + 301
            assert (await authorize()).json() == {"reason": "secret_unavailable"}
            assert authorized_with == ["initial-role", "initial-role"]

            finish_recovery.set()
            deadline = time.monotonic() + 2
            while (await authorize()).status_code != 200:
                assert time.monotonic() < deadline
                await asyncio.sleep(0.01)
            assert authorized_with[-1] == "rotated-role"
        finally:
            finish_initial.set()
            finish_refresh.set()
            finish_recovery.set()


async def test_ecs_shutdown_finishes_while_metadata_refresh_is_stalled(
    runtime, ecs_environment, monkeypatch
):
    started, release, completed = Event(), Event(), Event()

    def stall(_fetcher, _uri):
        started.set()
        release.wait(5)
        completed.set()
        raise OSError("metadata unavailable")

    monkeypatch.setattr(ContainerMetadataFetcher, "retrieve_uri", stall)
    runtime.tokens.secrets = AwsSecretProvider()
    app = create_app(runtime)

    async def run_service():
        async with app.router.lifespan_context(app):
            assert await asyncio.to_thread(started.wait, 2)

    service = asyncio.create_task(run_service())
    try:
        await asyncio.wait_for(asyncio.shield(service), timeout=2)
        assert not completed.is_set()
    finally:
        release.set()
        await service
        assert await asyncio.to_thread(completed.wait, 2)


@pytest.mark.parametrize(
    "decision",
    [{"allow": False}, {"allow": True, "mutate": "x"}, {"allow": "true"}, {"allow": True}],
)
async def test_hook_contract_is_deny_only_and_secret_free(keys, monkeypatch, decision):
    real_client = httpx.AsyncClient

    def handle(request):
        context = json.loads(request.content)
        assert "secret" not in json.dumps(context)
        assert SIGNATURE_HEADER not in json.dumps(context)
        return httpx.Response(200, json=decision)

    monkeypatch.setattr(
        httpx, "AsyncClient", lambda **kwargs: real_client(transport=httpx.MockTransport(handle))
    )
    request = ProxyRequest("GET", "graph.test", "/metadata", ((SIGNATURE_HEADER, "secret"),))
    before = dataclasses.asdict(request)
    hook = CustomerPolicy("https://customer.test/hook")
    if decision == {"allow": True}:
        await hook.check(request, "primary", "metadata")
    else:
        with pytest.raises(Rejection):
            await hook.check(request, "primary", "metadata")
    assert dataclasses.asdict(request) == before


@pytest.mark.parametrize("failure", [None, "callback", "resource", "id", "changeType"])
async def test_renewal_checks_live_metadata_with_selected_profile(
    runtime, keys, monkeypatch, failure
):
    guid = "2c712604-1370-44e7-a1f5-426573fda80a"
    callback = "https://tenant.glean.com/webhook"
    runtime.tokens.profiles["primary"] = dataclasses.replace(
        runtime.tokens.profiles["primary"], notification_urls=(callback,)
    )
    metadata = {
        "id": guid,
        "resource": f"sites/site-id/lists/{guid}",
        "notificationUrl": callback,
        "changeType": "updated",
    }
    if failure:
        metadata[
            {
                "callback": "notificationUrl",
                "resource": "resource",
                "id": "id",
                "changeType": "changeType",
            }[failure]
        ] = "not-authorized"
    calls = []
    real_client = httpx.AsyncClient

    def handle(request):
        calls.append(request)
        assert str(request.url) == f"https://graph.test/v1.0/subscriptions/{guid}"
        assert request.headers["authorization"] == "Bearer PRIVATE-ACCESS-TOKEN"
        return httpx.Response(200, json=metadata)

    monkeypatch.setattr(
        httpx, "AsyncClient", lambda **kw: real_client(transport=httpx.MockTransport(handle), **kw)
    )
    async with real_client(
        transport=httpx.ASGITransport(create_app(runtime)), base_url="http://service"
    ) as client:
        original = envelope(
            keys,
            f"/v1.0/subscriptions/{guid}",
            b'{"expirationDateTime":"2026-11-30T12:00:00Z"}',
            "PATCH",
        )
        response = await client.post("/authorize", json=original)
        assert response.status_code == (403 if failure else 200)
        assert ("authorization" in response.headers) == (failure is None)
        assert len(calls) == 1
        # No cache: a removed callback is detected even when the application token is cached.
        metadata["notificationUrl"] = "https://other-profile.glean.com/webhook"
        assert (await client.post("/authorize", json=original)).status_code == 403
        assert len(calls) == 2


@pytest.mark.parametrize("gate", ["callbacks", "signature", "body", "customer"])
async def test_renewal_denied_before_metadata_or_token_lookup(runtime, keys, monkeypatch, gate):
    guid = "2c712604-1370-44e7-a1f5-426573fda80a"
    runtime.tokens.profiles["primary"] = dataclasses.replace(
        runtime.tokens.profiles["primary"],
        notification_urls=() if gate == "callbacks" else ("https://tenant.glean.com/webhook",),
    )
    body = b'{"expirationDateTime":"2026-11-30T12:00:00Z"}'
    if gate == "body":
        body = b'{"notificationUrl":"https://evil.test/webhook"}'
    original = envelope(keys, f"/v1.0/subscriptions/{guid}", body, "PATCH")
    if gate == "signature":
        original["body"] = base64.b64encode(body + b" ").decode()
    if gate == "customer":

        class Hook:
            async def check(self, *args):
                raise Rejection("customer_denied")

        runtime.customer = Hook()

    def unexpected_get(*args):
        pytest.fail("denied request must not acquire a token")

    monkeypatch.setattr(runtime.tokens, "get", unexpected_get)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(create_app(runtime)), base_url="http://service"
    ) as client:
        assert (await client.post("/authorize", json=original)).status_code == 403
