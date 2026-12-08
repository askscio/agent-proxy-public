import httpx
import pytest

from agent_proxy.downloads import Downloads
from agent_proxy.models import ProxyRequest, Rejection


@pytest.mark.parametrize("partial", [False, True])
async def test_redirect_drops_credentials_cookies_and_preserves_bytes(monkeypatch, partial):
    original_client = httpx.AsyncClient
    calls = []

    def handle(request):
        calls.append(request)
        if request.url.host == "graph.test":
            assert request.headers["authorization"] == "Bearer graph-secret"
            assert request.headers["accept"] == "application/json"
            return httpx.Response(
                302,
                headers={
                    "location": "https://tenant.test/file?temporary=secret",
                    "set-cookie": "secret=cookie; Path=/",
                },
            )
        assert request.url.host == "tenant.test"
        assert request.headers["accept"] == "*/*"
        assert "authorization" not in request.headers and "cookie" not in request.headers
        assert "x-agent-signature" not in request.headers
        assert request.headers.get("range") == ("bytes=0-3" if partial else None)
        return httpx.Response(
            206 if partial else 200,
            stream=httpx.ByteStream(b"file"),
            headers={"content-range": "bytes 0-3/4", "x-glean-agent-proxy-error": "spoof"},
        )

    def client(**kwargs):
        assert kwargs["verify"] is True
        assert kwargs["trust_env"] is False and kwargs["follow_redirects"] is False
        return original_client(transport=httpx.MockTransport(handle), **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", client)
    request = ProxyRequest(
        "GET",
        "graph.test",
        "/content",
        (
            ("accept", "application/json"),
            ("range", "bytes=0-3" if partial else ""),
        ),
    )
    response = await Downloads().fetch(request, "graph-secret", ("tenant.test",))
    assert b"".join([chunk async for chunk in response.body_iterator]) == b"file"
    assert response.status_code == (206 if partial else 200)
    assert (
        "location" not in response.headers and "x-glean-agent-proxy-error" not in response.headers
    )
    assert len(calls) == 2


@pytest.mark.parametrize("failure", ["loop", "missing", "duplicate", "expired", "tls", "range"])
async def test_redirect_failures_are_bounded_and_not_microsoft_deletion_errors(
    monkeypatch, failure
):
    original_client = httpx.AsyncClient
    calls = []

    def handle(request):
        calls.append(request)
        if failure == "tls":
            raise httpx.ConnectError("private-temporary-url")
        if request.url.host == "graph.test" or failure == "loop":
            headers = [("location", "https://tenant.test/file?temporary=secret")]
            if failure == "missing":
                headers = []
            if failure == "duplicate":
                headers *= 2
            return httpx.Response(302, headers=headers)
        return httpx.Response(404 if failure == "expired" else 200)

    monkeypatch.setattr(
        httpx,
        "AsyncClient",
        lambda **kw: original_client(
            transport=httpx.MockTransport(handle),
            **kw,
        ),
    )
    request = ProxyRequest(
        "GET",
        "graph.test",
        "/content",
        (
            ("accept", "application/json"),
            ("range", "bytes=0-3" if failure == "range" else ""),
        ),
    )
    with pytest.raises(Rejection) as error:
        await Downloads().fetch(request, "graph-secret", ("tenant.test",))
    assert error.value.status not in (404, 401)
    assert "secret" not in str(error.value) and "private" not in str(error.value)
    assert len(calls) <= 4


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.test/file",
        "https://tenant.test.evil.test/file",
        "http://tenant.test/file",
        "https://user:secret@tenant.test/file",
        "https://tenant.test:444/file",
        "https://tenant.test/file#fragment",
        "//tenant.test/file",
        "https://tenant.test/\r\nheader",
    ],
)
def test_redirect_destination_requires_exact_https_host(url):
    with pytest.raises(Rejection):
        Downloads.destination(url, ("tenant.test",))


@pytest.mark.parametrize("failure", ["truncated", "oversized", "timeout"])
async def test_stream_failure_aborts_and_closes_without_exposing_temporary_url(
    monkeypatch, failure
):
    original_client = httpx.AsyncClient
    clients = []

    class Stream(httpx.AsyncByteStream):
        closed = False

        async def __aiter__(self):
            if failure == "timeout":
                raise httpx.ReadTimeout("https://tenant.test/file?temporary=secret")
            yield b"abc" if failure == "truncated" else b"abcde"

        async def aclose(self):
            self.closed = True

    stream = Stream()

    def client(**kwargs):
        result = original_client(
            transport=httpx.MockTransport(
                lambda _: httpx.Response(
                    206, headers={"content-range": "bytes 0-3/4"}, stream=stream
                )
            ),
            **kwargs,
        )
        clients.append(result)
        return result

    monkeypatch.setattr(httpx, "AsyncClient", client)
    request = ProxyRequest("GET", "graph.test", "/content", (("range", "bytes=0-3"),))
    response = await Downloads().fetch(request, "graph-secret", ("tenant.test",))
    with pytest.raises(RuntimeError, match="^download_stream_failed$"):
        b"".join([chunk async for chunk in response.body_iterator])
    assert stream.closed
    assert all(client.is_closed for client in clients)
