import ssl

import httpx
import pytest

from agent_proxy.models import ProxyRequest, Rejection
from agent_proxy.subscriptions import SubscriptionVerifier

GUID = "2c712604-1370-44e7-a1f5-426573fda80a"
REQUEST = ProxyRequest("PATCH", "graph.test", f"/v1.0/subscriptions/{GUID}", ())
CALLBACK = "https://tenant.glean.com/webhook"


@pytest.mark.parametrize(
    "failure",
    [
        302,
        401,
        404,
        429,
        500,
        "timeout",
        "tls",
        "large",
        "json",
        "duplicates",
        "array",
    ],
)
async def test_subscription_lookup_fails_closed_and_never_follows_redirects(monkeypatch, failure):
    calls, options = [], []
    real_client = httpx.AsyncClient

    def handle(request):
        calls.append(request)
        if failure == "timeout":
            raise httpx.ReadTimeout("PRIVATE-ACCESS-TOKEN")
        if failure == "tls":
            raise ssl.SSLError("untrusted certificate")
        if isinstance(failure, int):
            return httpx.Response(failure, headers={"Location": "https://evil.test/stolen"})
        body = {
            "large": b"x" * 65537,
            "json": b"invalid",
            "duplicates": b'{"id":"a","id":"b"}',
            "array": b"[]",
        }[failure]
        return httpx.Response(200, content=body)

    def client(**kwargs):
        options.append(kwargs)
        return real_client(transport=httpx.MockTransport(handle), **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", client)
    with pytest.raises(Rejection) as rejected:
        await SubscriptionVerifier().check(REQUEST, "PRIVATE-ACCESS-TOKEN", (CALLBACK,))
    assert rejected.value.reason == "subscription_unavailable"
    assert len(calls) == 1
    assert options[0]["verify"] is True
    assert options[0]["trust_env"] is False
    assert options[0]["follow_redirects"] is False
