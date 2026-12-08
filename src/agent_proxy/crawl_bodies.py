"""Validate the crawler's POST reads and subscription bodies before credential lookup."""

import re
from dataclasses import replace
from datetime import datetime
from email import policy as email_policy
from email.message import EmailMessage
from email.parser import BytesParser
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from agent_proxy.models import ProxyRequest, Rejection, strict_json

if TYPE_CHECKING:
    from agent_proxy.policy import Policy

UUID = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"


def sharepoint_list_resource(value: object) -> bool:
    return (
        isinstance(value, str)
        and re.fullmatch(rf"/?sites/[A-Za-z0-9.,_-]+/lists/{UUID}", value) is not None
    )


def json_object(body: bytes) -> dict:
    value = strict_json(body)
    if type(value) is not dict:
        raise ValueError("object required")
    return value


def validate_body(
    request: ProxyRequest,
    kind: str,
    policy: "Policy",
    hosts: dict[str, str],
    notification_urls: tuple[str, ...] = (),
) -> None:
    try:
        if kind == "web_part_export":
            value = json_object(request.body)
            if set(value) != {"webPartId"} or not isinstance(value["webPartId"], str):
                raise ValueError("web part shape")
            if not re.fullmatch(UUID, value["webPartId"]):
                raise ValueError("web part ID")
        elif kind == "sharepoint_batch":
            validate_batch(request, policy, hosts)
        elif kind in ("subscription_create", "subscription_renew"):
            validate_subscription(request, kind, notification_urls)
        else:
            raise ValueError("unsupported body validator")
    except (ValueError, TypeError, KeyError, UnicodeError, RecursionError):
        raise Rejection("body_denied") from None


def validate_subscription(
    request: ProxyRequest, kind: str, notification_urls: tuple[str, ...]
) -> None:
    value = json_object(request.body)
    if "@odata.type" in value and value.pop("@odata.type") != "#microsoft.graph.subscription":
        raise ValueError("subscription type")
    if kind == "subscription_create":
        if set(value) != {
            "changeType",
            "resource",
            "notificationUrl",
            "expirationDateTime",
            "clientState",
        }:
            raise ValueError("subscription fields")
        if value["changeType"] != "updated" or value["notificationUrl"] not in notification_urls:
            raise ValueError("subscription destination")
        # Only SharePoint list update notifications are permitted.
        if not sharepoint_list_resource(value["resource"]):
            raise ValueError("subscription resource")
        if not isinstance(value["clientState"], str) or not 1 <= len(value["clientState"]) <= 128:
            raise ValueError("subscription client state")
    else:
        if not notification_urls:
            raise ValueError("subscription callbacks disabled")
        if set(value) not in ({"expirationDateTime"}, {"id", "expirationDateTime"}):
            raise ValueError("renewal fields")
        if "id" in value and value["id"] != request.target.rsplit("/", 1)[1]:
            raise ValueError("renewal ID")
    if not isinstance(value["expirationDateTime"], str):
        raise ValueError("expiration type")
    expiration = datetime.fromisoformat(value["expirationDateTime"].replace("Z", "+00:00"))
    if expiration.tzinfo is None:
        raise ValueError("expiration timezone")


def validate_batch(request: ProxyRequest, policy: "Policy", hosts: dict[str, str]) -> None:
    raw = b"Content-Type: " + request.header("content-type").encode() + b"\r\n\r\n" + request.body
    message = BytesParser(policy=email_policy.default).parsebytes(raw)
    count = 0
    batch_web = urlsplit(request.target).path.removesuffix("/$batch") + "/web/"

    def walk(part: EmailMessage, depth: int) -> None:
        nonlocal count
        if depth > 2 or part.defects:
            raise ValueError("invalid MIME batch")
        if part.is_multipart():
            if (
                part.get_content_type() != "multipart/mixed"
                or (part.preamble or "").strip()
                or (part.epilogue or "").strip()
            ):
                raise ValueError("invalid changeset")
            if len(part.get_all("content-type", [])) != 1:
                raise ValueError("duplicate MIME type")
            for child in part.iter_parts():
                walk(child, depth + 1)
            return
        count += 1
        if count > 15 or part.get_content_type() != "application/http":
            raise ValueError("unsupported batch member")
        headers = [(k.lower(), v.strip()) for k, v in part.items()]
        if sorted(headers) != [
            ("content-transfer-encoding", "binary"),
            ("content-type", "application/http"),
        ]:
            raise ValueError("MIME headers")
        payload = part.get_payload(decode=True).replace(b"\r\n", b"\n")
        match = re.fullmatch(
            rb"POST ([^\s]+) HTTP/1\.1\nAccept: application/json\n"
            rb"Content-Type: application/json\n\n([^\r\n]+)\n*",
            payload,
        )
        if match is None:
            raise ValueError("batch HTTP member")
        url = urlsplit(match[1].decode("ascii"))
        if (
            url.scheme != "https"
            or url.netloc != request.authority
            or not url.path.startswith(batch_web)
        ):
            raise ValueError("batch destination")
        if url.query or url.fragment:
            raise ValueError("batch query")
        body = match[2]
        member = replace(
            request,
            target=url.path,
            body=body,
            headers=(
                ("accept", "application/json"),
                ("content-type", "application/json"),
                ("content-length", str(len(body))),
            ),
        )
        rule = policy.evaluate(member, hosts)
        if rule.body != "web_part_export":
            raise ValueError("batch operation")

    walk(message, 0)
    if not count:
        raise ValueError("empty batch")
