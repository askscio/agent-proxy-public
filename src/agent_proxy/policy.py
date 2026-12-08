"""Explicit crawler operations; credentials never turn an unknown path into an allow."""

import re
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, unquote, urlsplit

import yaml

from agent_proxy.crawl_bodies import validate_body
from agent_proxy.models import MAX_BODY_BYTES, ProxyRequest, Rejection
from agent_proxy.odata import validate_expansions

ALLOWED_HEADERS = frozenset(
    {
        "host",
        "accept",
        "accept-encoding",
        "content-type",
        "content-length",
        "user-agent",
        "connection",
        "x-agent-signature",
        "traceparent",
        "tracestate",
        "prefer",
        "range",
        "client-request-id",
        "return-client-request-id",
        "sdkversion",
        "consistencylevel",
    }
)


@dataclass(frozen=True)
class Rule:
    name: str
    resource: str
    path: str
    query: tuple[tuple[str, str], ...] = ()
    optional_query: dict[str, str] = field(default_factory=dict)
    methods: tuple[str, ...] = ("GET",)
    body: str = "empty"
    accept: tuple[str, ...] = ("application/json",)
    expansions: tuple[str, ...] = ()
    require_any_query_key: tuple[str, ...] = ()


class Policy:
    def __init__(self, rules: list[Rule]):
        self.rules = tuple(rules)
        for rule in rules:
            re.compile(rule.path)
            for pattern in rule.optional_query.values():
                re.compile(pattern)

    @classmethod
    def load(cls, path: str) -> "Policy":
        with open(path) as source:
            data = yaml.safe_load(source)
        rules = []
        for item in data["rules"]:
            pattern = item["path"]
            for name, value in data.get("patterns", {}).items():
                pattern = pattern.replace(f"@{name}@", value)
            rules.append(
                Rule(
                    item["name"],
                    item["resource"],
                    pattern,
                    tuple(sorted(item.get("query", {}).items())),
                    item.get("optional_query", {}),
                    tuple(item.get("methods", ["GET"])),
                    item.get("body", "empty"),
                    tuple(item.get("accept", ["application/json"])),
                    tuple(item.get("expansions", [])),
                    tuple(item.get("require_any_query_key", [])),
                )
            )
        return cls(rules)

    def evaluate(
        self, request: ProxyRequest, hosts: dict[str, str], notification_urls: tuple[str, ...] = ()
    ) -> Rule:
        if request.authority not in hosts:
            raise Rejection("destination_denied")
        if any(name not in ALLOWED_HEADERS for name, _ in request.headers):
            raise Rejection("headers_denied")
        if request.header("host") not in ("", request.authority, request.authority + ":443"):
            raise Rejection("authority_mismatch")
        length = request.header("content-length")
        if not re.fullmatch(r"0|[1-9][0-9]{0,6}", length) or int(length) != len(request.body):
            raise Rejection("body_denied")
        if len(request.body) > MAX_BODY_BYTES:
            raise Rejection("body_denied")
        url = urlsplit(request.target)
        # Accept escaped names, never escaped separators, unreserved aliases or double decoding.
        if re.search(r"%(?![0-9a-fA-F]{2})", url.path):
            raise Rejection("path_denied")
        for escape in re.findall(r"%([0-9a-fA-F]{2})", url.path):
            char = chr(int(escape, 16))
            if char in "/\\%?#" or re.fullmatch(r"[A-Za-z0-9._~-]", char):
                raise Rejection("path_denied")
        try:
            path = unquote(url.path, errors="strict")
            if "\\" in path or any(p in (".", "..") for p in path.split("/")):
                raise ValueError("ambiguous path")
            if any(ord(c) < 32 or ord(c) == 127 for c in path):
                raise ValueError("path control character")
        except (ValueError, UnicodeError):
            raise Rejection("path_denied") from None
        try:
            if re.search(r"%(?![0-9a-fA-F]{2})", url.query):
                raise ValueError("invalid percent escape")
            pairs = parse_qsl(
                url.query, keep_blank_values=True, strict_parsing=True, errors="strict"
            )
            if len({k for k, _ in pairs}) != len(pairs):
                raise ValueError("duplicate query parameter")
            if any(any(ord(c) < 32 or ord(c) == 127 for c in k + v) for k, v in pairs):
                raise ValueError("query control character")
        except (ValueError, UnicodeError):
            raise Rejection("query_denied") from None
        matched_path = False
        for rule in self.rules:
            if hosts[request.authority] != rule.resource or not re.fullmatch(rule.path, path):
                continue
            matched_path = True
            if request.method not in rule.methods:
                continue
            query = dict(pairs)
            if any(query.get(k) != v for k, v in rule.query):
                continue
            if rule.require_any_query_key and query.keys().isdisjoint(rule.require_any_query_key):
                continue
            remaining = {k: v for k, v in pairs if k not in dict(rule.query)}
            if any(
                k not in rule.optional_query or not re.fullmatch(rule.optional_query[k], v)
                for k, v in remaining.items()
            ):
                continue
            if "$expand" in query:
                validate_expansions(query["$expand"], rule.expansions)
            self._headers(request, rule)
            self._body(request, rule, hosts, notification_urls)
            return rule
        raise Rejection("query_denied" if matched_path else "path_denied")

    @staticmethod
    def _headers(request: ProxyRequest, rule: Rule) -> None:
        if request.header("accept") not in rule.accept:
            raise Rejection("headers_denied")
        if request.header("range") and (
            rule.name != "graph_file_content"
            or not re.fullmatch(r"bytes=0-[0-9]+", request.header("range"))
        ):
            raise Rejection("headers_denied")
        if request.header("consistencylevel") not in ("", "eventual"):
            raise Rejection("headers_denied")
        prefer = request.header("prefer")
        if prefer and any(
            p.strip()
            not in {
                "hierarchicalsharing",
                "deltashowremovedasdeleted",
                "deltatraversepermissiongaps",
                "deltashowsharingchanges",
                "includesecuritywebhooks",
            }
            for p in prefer.split(",")
        ):
            raise Rejection("headers_denied")
        content_type = request.header("content-type")
        if rule.body == "sharepoint_batch":
            if not re.fullmatch(r"multipart/mixed;\s*boundary=[A-Za-z0-9_-]{1,70}", content_type):
                raise Rejection("headers_denied")
        elif content_type not in ("", "application/json", "application/json; charset=utf-8"):
            raise Rejection("headers_denied")

    def _body(
        self,
        request: ProxyRequest,
        rule: Rule,
        hosts: dict[str, str],
        notification_urls: tuple[str, ...],
    ) -> None:
        if rule.body == "empty":
            if request.body:
                raise Rejection("operation_denied")
            return
        # Body-carrying operations have dedicated structural validation, never a generic POST allow.
        validate_body(request, rule.body, self, hosts, notification_urls)
