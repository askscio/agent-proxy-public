"""Optional customer veto. A hook cannot mutate the request or inject credentials."""

import asyncio

import httpx

from agent_proxy.models import ProxyRequest, Rejection, strict_json


class CustomerPolicy:
    def __init__(self, url: str | None = None, timeout: float = 0.5):
        self.url, self.timeout = url, timeout

    async def check(self, request: ProxyRequest, profile: str, rule: str) -> None:
        if self.url is None:
            return
        try:
            async with (
                asyncio.timeout(self.timeout),
                httpx.AsyncClient(timeout=self.timeout, follow_redirects=False) as client,
                client.stream(
                    "POST", self.url, json=request.customer_context(profile, rule)
                ) as response,
            ):
                if response.status_code != 200:
                    raise ValueError("hook status")
                body = bytearray()
                async for chunk in response.aiter_bytes():
                    body.extend(chunk)
                    if len(body) > 1024:
                        raise ValueError("hook response too large")
            decision = strict_json(body)
            if type(decision) is not dict or set(decision) != {"allow"}:
                raise ValueError("hook may only return a decision")
            if type(decision["allow"]) is not bool:
                raise ValueError("hook decision type")
        except Exception:
            raise Rejection("customer_policy_unavailable", 503) from None
        if not decision["allow"]:
            raise Rejection("customer_denied")
