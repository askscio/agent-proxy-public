"""Privately verify current subscription metadata before releasing a renewal token."""

import asyncio

import httpx

from agent_proxy.crawl_bodies import sharepoint_list_resource
from agent_proxy.models import ProxyRequest, Rejection, strict_json


class SubscriptionVerifier:
    def __init__(self, ca_bundle: str | bool = True):
        self.ca_bundle = ca_bundle

    async def check(self, request: ProxyRequest, token: str, callbacks: tuple[str, ...]) -> None:
        # The policy has already validated the configured Graph authority and UUID-only path.
        try:
            async with (
                asyncio.timeout(1),
                httpx.AsyncClient(
                    verify=self.ca_bundle, trust_env=False, follow_redirects=False, timeout=1
                ) as client,
                client.stream(
                    "GET",
                    "https://" + request.authority + request.target,
                    headers={"Authorization": "Bearer " + token, "Accept": "application/json"},
                ) as response,
            ):
                if response.status_code != 200:
                    raise ValueError("subscription lookup failed")
                body = bytearray()
                async for chunk in response.aiter_bytes():
                    body.extend(chunk)
                    if len(body) > 65536:
                        raise ValueError("subscription metadata too large")
            metadata = strict_json(body)
            if type(metadata) is not dict:
                raise ValueError("subscription metadata object required")
        except Exception:
            raise Rejection("subscription_unavailable", 503) from None
        if (
            metadata.get("id") != request.target.rsplit("/", 1)[1]
            or metadata.get("changeType") != "updated"
            or not sharepoint_list_resource(metadata.get("resource"))
            or metadata.get("notificationUrl") not in callbacks
        ):
            raise Rejection("subscription_denied")
