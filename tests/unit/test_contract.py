import base64
import dataclasses
import hashlib
import json
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from agent_proxy.models import ProxyRequest, Rejection, parse_envelope
from agent_proxy.policy import Policy
from agent_proxy.signing import SIGNATURE_HEADER, TrustedSigner, sign, verify

REQUEST = ProxyRequest(
    "GET",
    "graph.microsoft.test",
    "/v1.0/sites/site-id?$select=id,webUrl",
    (("accept", "application/json"), ("content-length", "0")),
)


def signed(request, keys, profile="primary", now=1000):
    return dataclasses.replace(
        request,
        headers=request.headers
        + ((SIGNATURE_HEADER, sign(request, profile, keys[0], "local", now)),),
    )


def test_signature_roundtrip_and_frozen_request(keys):
    request = signed(REQUEST, keys)
    assert (
        verify(request, {"local": TrustedSigner(keys[1], frozenset({"primary"}))}, 1001)
        == "primary"
    )
    with pytest.raises(dataclasses.FrozenInstanceError):
        request.target = "/other"


@pytest.mark.parametrize(
    "change",
    [
        {"method": "POST"},
        {"authority": "evil.test"},
        {"target": "/v1.0/sites/other?$select=id,webUrl"},
        {"body": b"secret"},
        {"headers": (("accept", "text/plain"),)},
    ],
)
def test_signature_binds_request(keys, change):
    request = signed(REQUEST, keys)
    if "headers" in change:
        change["headers"] += ((SIGNATURE_HEADER, request.header(SIGNATURE_HEADER)),)
    with pytest.raises(Rejection, match="invalid_signature"):
        verify(
            dataclasses.replace(request, **change),
            {"local": TrustedSigner(keys[1], frozenset({"primary"}))},
            1001,
        )


@pytest.mark.parametrize("now,profile", [(1060, "primary"), (994, "primary"), (1001, "unknown")])
def test_signature_time_and_profile(keys, now, profile):
    with pytest.raises(Rejection, match="invalid_signature"):
        verify(
            signed(REQUEST, keys, profile),
            {"local": TrustedSigner(keys[1], frozenset({"primary"}))},
            now,
        )


@pytest.mark.parametrize("token", ["", "broken", "a.b.c", "W10.W10.abc"])
def test_malformed_signature(keys, token):
    with pytest.raises(Rejection):
        verify(
            dataclasses.replace(REQUEST, headers=REQUEST.headers + ((SIGNATURE_HEADER, token),)),
            {"local": TrustedSigner(keys[1], frozenset({"primary"}))},
            1000,
        )


def test_duplicate_jwt_claims_rejected_even_with_valid_signature(keys):
    original = sign(REQUEST, "primary", keys[0], "local", 1000)
    header, payload, _ = original.split(".")
    decoded = jwt.utils.base64url_decode(payload).decode()
    payload = jwt.utils.base64url_encode((decoded[:-1] + ',"profile":"primary"}').encode()).decode()
    message = f"{header}.{payload}".encode()
    key = serialization.load_pem_private_key(keys[0].encode(), password=None)
    signature = jwt.utils.base64url_encode(
        key.sign(message, padding.PKCS1v15(), hashes.SHA256())
    ).decode()
    with pytest.raises(Rejection):
        verify(
            dataclasses.replace(
                REQUEST,
                headers=REQUEST.headers + ((SIGNATURE_HEADER, f"{header}.{payload}.{signature}"),),
            ),
            {"local": TrustedSigner(keys[1], frozenset({"primary"}))},
            1001,
        )


@pytest.mark.parametrize(
    "overrides",
    [
        {"headers": {"accept": ["application/json", "text/plain"]}},
        {"headers": {"Accept": "application/json", "accept": "text/plain"}},
        {"headers": {"accept": "a\r\nb"}},
        {"body": "%%%%"},
        {"body": base64.b64encode(b"x" * 131073).decode()},
        {"authority": "graph.microsoft.test:443"},
        {"target": "//evil.test/x"},
        {"target": "/x#y"},
        {"method": "get"},
    ],
)
def test_malformed_envelopes(overrides):
    envelope = dict(
        method="GET",
        authority=REQUEST.authority,
        target=REQUEST.target,
        headers=dict(REQUEST.headers),
        body="",
    )
    envelope.update(overrides)
    with pytest.raises(Rejection, match="malformed_request"):
        parse_envelope(json.dumps(envelope).encode())


def test_duplicate_json_keys():
    with pytest.raises(Rejection):
        parse_envelope(b'{"method":"GET","method":"POST"}')


@pytest.mark.parametrize(
    "target",
    [
        "/v1.0/$batch",
        "/v1.0/subscriptions",
        "/v1.0/sites/site-id?$select=id,webUrl&extra=1",
        "/v1.0/sites/site-id?$select=id,webUrl&$select=id,webUrl",
        "/v1.0/sites/%73ite-id?$select=id,webUrl",
        "/v1.0/sites/site-id?$select=id,webUrl%",
        "/v1.0/sites/site-id?$select=id,webUrl;other=1",
        "/v1.0/sites/../sites/site-id?$select=id,webUrl",
        "/v1.0/sites/site-id?$select=id,webUrl&",
    ],
)
def test_policy_rejects_ambiguous_and_unlisted_operations(target):
    policy = Policy.load("policies/microsoft.yaml")
    with pytest.raises(Rejection):
        policy.evaluate(dataclasses.replace(REQUEST, target=target), {REQUEST.authority: "graph"})


@pytest.mark.parametrize("path", ["docs/signing_fixture.json", "docs/signing_body_fixture.json"])
def test_fixture_portable_contract(path):
    fixture = json.loads(Path(path).read_text())
    request = ProxyRequest(
        **{
            **fixture["request"],
            "headers": tuple(tuple(h) for h in fixture["request"]["headers"]),
            "body": base64.b64decode(fixture["body_base64"]),
        }
    )
    request = dataclasses.replace(
        request, headers=request.headers + ((SIGNATURE_HEADER, fixture["jwt"]),)
    )
    assert (
        verify(
            request,
            {fixture["kid"]: TrustedSigner(fixture["public_key"], frozenset({fixture["profile"]}))},
            fixture["verify_at"],
        )
        == fixture["profile"]
    )
    assert hashlib.sha256(request.body).hexdigest() == fixture["claims"]["body_sha256"]


def test_valid_claims_signed_by_untrusted_key_are_rejected(keys):
    from scripts.prepare_local import key_pair, private_pem

    signature = sign(REQUEST, "primary", private_pem(key_pair()), "local", 1000)
    request = dataclasses.replace(
        REQUEST, headers=REQUEST.headers + ((SIGNATURE_HEADER, signature),)
    )
    with pytest.raises(Rejection, match="invalid_signature"):
        verify(request, {"local": TrustedSigner(keys[1], frozenset({"primary"}))}, 1001)


@pytest.mark.parametrize(
    "site_id",
    [
        ".",
        "..",
        "tenant.sharepoint.test,not-a-guid,not-a-guid",
        "tenant..sharepoint.test,2c712604-1370-44e7-a1f5-426573fda80a,2d2244c3-251a-49ea-93a8-39e1c3a060fe",
    ],
)
def test_graph_dot_segments_and_malformed_composite_ids_denied(site_id):
    policy = Policy.load("policies/microsoft.yaml")
    with pytest.raises(Rejection, match="path_denied"):
        policy.evaluate(
            dataclasses.replace(REQUEST, target=f"/v1.0/sites/{site_id}?$select=id,webUrl"),
            {REQUEST.authority: "graph"},
        )


@pytest.mark.parametrize(
    "host,resource,target",
    [
        ("graph.microsoft.test", "graph", "/v1.0/sites/site-id?$select=id,webUrl"),
        (
            "graph.microsoft.test",
            "graph",
            "/v1.0/sites/site-id?$select=id,displayName,name,webUrl,siteCollection&$expand=drives($select=id)",
        ),
        ("tenant.sharepoint.test", "sharepoint", "/sites/demo/_api/web?$select=welcomepage"),
        (
            "tenant.sharepoint.test",
            "sharepoint",
            "/sites/demo/_api/web?$select=welcomepage,classicwelcomepage",
        ),
        (
            "tenant.sharepoint.test",
            "sharepoint",
            "/_api/web?$select=welcomepage,classicwelcomepage",
        ),
    ],
)
def test_crawler_metadata_queries_reject_unknown_or_duplicate_keys(host, resource, target):
    policy = Policy.load("policies/microsoft.yaml")
    request = dataclasses.replace(REQUEST, authority=host, target=target)
    assert policy.evaluate(request, {host: resource}).resource == resource
    for forbidden in (
        target + "&extra=1",
        target + "&$select=id",
    ):
        with pytest.raises(Rejection, match="query_denied"):
            policy.evaluate(dataclasses.replace(request, target=forbidden), {host: resource})


@pytest.mark.parametrize(
    "method,authority",
    [
        ("GET", "example.test"),
        ("POST", "example.test:8443"),
        ("PATCH", "example.test:9443"),
        ("DELETE", "example.test:443"),
        ("HEAD", "[::1]:8443"),
    ],
)
def test_signer_authenticates_arbitrary_operations_without_authorizing_them(
    keys, method, authority
):
    request = ProxyRequest(
        method,
        authority,
        "/subscriptions",
        (
            ("content-type", "application/json"),
            ("x-api-key", "fixture-header-value"),
        ),
        b'{"resource":"example"}',
    )
    authenticated = signed(request, keys)
    claims = jwt.decode(authenticated.header(SIGNATURE_HEADER), options={"verify_signature": False})
    assert claims["authority"] == (authority if ":" in authority else authority + ":443")
    assert claims["headers"]["x-api-key"] == hashlib.sha256(b"fixture-header-value").hexdigest()
    assert "fixture-header-value" not in str(claims)
    assert (
        verify(authenticated, {"local": TrustedSigner(keys[1], frozenset({"primary"}))}, 1001)
        == "primary"
    )
    with pytest.raises(Rejection):
        Policy.load("policies/microsoft.yaml").evaluate(
            authenticated, {"graph.microsoft.test": "graph"}
        )


@pytest.mark.parametrize("change", ["port", "body", "header", "added_header", "missing_header"])
def test_signature_binds_port_body_and_arbitrary_application_headers(keys, change):
    request = ProxyRequest(
        "POST", "example.test:8443", "/subscriptions", (("x-policy-mode", "a"),), b"one"
    )
    request = signed(request, keys)
    altered = {
        "port": {"authority": "example.test:9443"},
        "body": {"body": b"two"},
        "header": {
            "headers": (
                ("x-policy-mode", "b"),
                (SIGNATURE_HEADER, request.header(SIGNATURE_HEADER)),
            )
        },
        "added_header": {"headers": request.headers + (("x-other", "a"),)},
        "missing_header": {"headers": ((SIGNATURE_HEADER, request.header(SIGNATURE_HEADER)),)},
    }[change]
    with pytest.raises(Rejection, match="invalid_signature"):
        verify(
            dataclasses.replace(request, **altered),
            {"local": TrustedSigner(keys[1], frozenset({"primary"}))},
            1001,
        )


def test_duplicate_application_headers_rejected_before_signing(keys):
    with pytest.raises(ValueError, match="duplicate request header"):
        sign(
            dataclasses.replace(REQUEST, headers=(("X-Policy", "a"), ("x-policy", "b"))),
            "primary",
            keys[0],
            "local",
            1000,
        )


@pytest.mark.parametrize(
    "authority", ["example.test:0", "example.test:65536", "@example.test", "example.test/path"]
)
def test_signing_rejects_invalid_authority(keys, authority):
    with pytest.raises(ValueError):
        sign(dataclasses.replace(REQUEST, authority=authority), "primary", keys[0], "local", 1000)
