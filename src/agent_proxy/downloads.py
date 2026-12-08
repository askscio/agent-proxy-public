"""Keep Graph download redirects and their temporary credentials inside the proxy."""

import asyncio
import re
from contextlib import AsyncExitStack
from urllib.parse import urlsplit

import httpx
from fastapi.responses import Response, StreamingResponse
from starlette.background import BackgroundTask

from agent_proxy.models import ProxyRequest, Rejection

RESPONSE_HEADERS = (
    "content-type",
    "content-length",
    "content-range",
    "accept-ranges",
    "etag",
    "last-modified",
    "retry-after",
)


class Downloads:
    def __init__(self, ca_bundle: str | bool = True):
        self.ca_bundle = ca_bundle

    async def fetch(
        self, request: ProxyRequest, token: str, allowed_hosts: tuple[str, ...]
    ) -> Response:
        resources = AsyncExitStack()
        deadline = asyncio.get_running_loop().time() + 170
        try:
            client = await resources.enter_async_context(
                httpx.AsyncClient(
                    verify=self.ca_bundle,
                    trust_env=False,
                    follow_redirects=False,
                    timeout=httpx.Timeout(30, connect=5),
                )
            )
            url = "https://" + request.authority + request.target
            headers = {"accept": request.header("accept"), "accept-encoding": "identity"}
            if request.header("range"):
                headers["range"] = request.header("range")
            async with asyncio.timeout_at(deadline):
                for hop in range(4):
                    # Fresh requests keep both the token and the cookie jar off redirects.
                    outgoing = httpx.Request(
                        "GET",
                        url,
                        headers={
                            **headers,
                            # Graph's JSON preference does not describe the binary download.
                            "accept": headers["accept"] if hop == 0 else "*/*",
                            **({"authorization": "Bearer " + token} if hop == 0 else {}),
                        },
                    )
                    response = await client.send(outgoing, stream=True)
                    resources.push_async_callback(response.aclose)
                    if response.status_code not in (301, 302, 303, 307, 308):
                        break
                    locations = response.headers.get_list("location")
                    if hop == 3 or len(locations) != 1:
                        raise Rejection("download_redirect_denied")
                    url = self.destination(locations[0], allowed_hosts)
                    await response.aclose()
            if 300 <= response.status_code < 400:
                raise Rejection("download_redirect_denied")
            if response.status_code == 429:
                # Preserve backoff without exposing a temporary URL from the error body.
                await resources.aclose()
                return Response(
                    status_code=429,
                    headers={"retry-after": response.headers["retry-after"]}
                    if "retry-after" in response.headers
                    else {},
                )
            # Temporary download URL failures must not cause source deletion.
            if hop and response.status_code not in (200, 206):
                raise Rejection("download_unavailable", 503)
            expected_length = None
            if response.status_code in (200, 206):
                if response.headers.get("content-encoding", "identity") != "identity":
                    raise Rejection("download_response_invalid", 502)
                if request.header("range"):
                    match = re.fullmatch(
                        r"bytes 0-([0-9]+)/(?:[0-9]+|\*)", response.headers.get("content-range", "")
                    )
                    if (
                        response.status_code != 206
                        or not match
                        or int(match[1]) > int(request.header("range")[8:])
                    ):
                        raise Rejection("download_response_invalid", 502)
                    expected_length = int(match[1]) + 1
                elif response.status_code != 200:
                    raise Rejection("download_response_invalid", 502)
        except BaseException as error:
            await resources.aclose()
            if not isinstance(error, Exception) or isinstance(error, Rejection):
                raise
            raise Rejection("download_unavailable", 503) from None

        async def content():
            count = 0
            try:
                async with asyncio.timeout_at(deadline):
                    async for chunk in response.aiter_raw():
                        count += len(chunk)
                        if expected_length is not None and count > expected_length:
                            raise ValueError("invalid range size")
                        yield chunk
                    if expected_length is not None and count != expected_length:
                        raise ValueError("incomplete range")
            except Exception:
                # Headers have been sent: abort the stream, without logging a signed URL or token.
                raise RuntimeError("download_stream_failed") from None
            finally:
                await resources.aclose()

        return StreamingResponse(
            content(),
            status_code=response.status_code,
            headers={
                name: response.headers[name]
                for name in RESPONSE_HEADERS
                if name in response.headers
            },
            background=BackgroundTask(resources.aclose),
        )

    @staticmethod
    def destination(location: str, allowed_hosts: tuple[str, ...]) -> str:
        try:
            url = urlsplit(location)
            if (
                len(location) > 8192
                or any(ord(c) < 33 or ord(c) > 126 for c in location)
                or "\\" in location
                or url.scheme != "https"
                or url.hostname not in allowed_hosts
                or url.port not in (None, 443)
                or url.username is not None
                or url.password is not None
                or url.fragment
                or not url.path.startswith("/")
            ):
                raise ValueError("invalid redirect")
        except ValueError:
            raise Rejection("download_redirect_denied") from None
        return location
