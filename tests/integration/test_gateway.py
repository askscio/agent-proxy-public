"""The same black-box suite runs on each pinned gateway, on an isolated Docker network."""

import concurrent.futures
import contextlib
import itertools
import json
import socket
import ssl
import time
from pathlib import Path

import httpx
import pytest

from agent_proxy.models import ProxyRequest
from agent_proxy.signing import SIGNATURE_HEADER, sign

ROOT = Path("/fixtures")
SIGNATURES = []
ROTATIONS = itertools.count(1)
GRAPH = "/v1.0/sites/site-id?$select=id,webUrl"
ERROR_HEADER = "x-glean-agent-proxy-error"
GRAPH_TASK = (
    "/v1.0/sites/site-id?$select=id,displayName,name,webUrl,siteCollection"
    "&$expand=drives($select=id)"
)
SHAREPOINT_TASK = "/sites/demo/_api/web?$select=welcomepage,classicwelcomepage"
SHAREPOINT = "/sites/demo/_api/web?$select=welcomepage"
SDK_REQUESTS = json.loads(Path("tests/fixtures/graph_sdk_crawl_requests.json").read_text())[
    "requests"
]


def tls_context(ca="ca.pem"):
    return ssl.create_default_context(cafile=str(ROOT / ca))


def headers(host, target, method="GET", body=b"", profile="primary", now=None, extra=None):
    request_headers = {
        "accept": "application/json",
        "content-length": str(len(body)),
        **(extra or {}),
    }
    request = ProxyRequest(
        method,
        host,
        target,
        tuple(request_headers.items()),
        body,
    )
    signature = sign(request, profile, (ROOT / "signer.key").read_text(), "local", now)
    SIGNATURES.append(signature)
    return {
        **request_headers,
        SIGNATURE_HEADER: signature,
    }


def send(
    host="graph.microsoft.test",
    target=GRAPH,
    method="GET",
    body=b"",
    profile="primary",
    gateway="gateway",
    signed_headers=None,
    ca="ca.pem",
):
    signed_headers = (
        headers(host, target, method, body, profile) if signed_headers is None else signed_headers
    )
    with httpx.Client(
        proxy=f"http://{gateway}:13002",
        verify=tls_context(ca),
        trust_env=False,
        timeout=8,
        follow_redirects=False,
    ) as client:
        return client.request(
            method, f"https://{host}{target}", headers=signed_headers, content=body
        )


def state(**update):
    with httpx.Client(verify=tls_context(), trust_env=False, timeout=5) as client:
        if update:
            client.post("https://mock/__control__/state", json=update).raise_for_status()
        return client.get("https://mock/__control__/state").json()


@pytest.fixture(scope="module", autouse=True)
def ready():
    deadline = time.monotonic() + 25
    while time.monotonic() < deadline:
        try:
            with httpx.Client(trust_env=False, timeout=1) as client:
                if client.get("http://authz:9000/healthz").status_code == 200:
                    state()
                    for gateway in (
                        "gateway",
                        "gateway_bad_ca",
                        "gateway_bad_hostname",
                        "gateway_authz_down",
                        "gateway_client_hostname",
                        "gateway_public_roots",
                        "task_authz",
                    ):
                        with socket.create_connection((gateway, 13002), timeout=1):
                            pass
                    break
        except (httpx.HTTPError, OSError):
            pass
        time.sleep(0.2)
    else:
        pytest.fail("Local services did not start")
    yield
    (ROOT / "leak_markers.json").write_text(json.dumps(state()["issued"] + SIGNATURES))


@pytest.fixture(autouse=True)
def reset():
    original = (ROOT / "credential.json").read_text()
    state(
        reset=True,
        hook="allow",
        token_error=False,
        redirect=False,
        roles=["Sites.FullControl.All"],
        token_delay=0,
        upstream_status=200,
        download_status=200,
        subscription=None,
        subscription_status=200,
    )
    yield
    (ROOT / "credential.json").write_text(original)
    state(
        hook="allow",
        token_error=False,
        redirect=False,
        token_delay=0,
        download_redirect="https://tenant.sharepoint.test/__download__?temporary=download-secret",
    )


def rotate():
    path = ROOT / "credential.json"
    # Fixture teardown restores file contents, but the service's token cache persists.
    path.write_text(path.read_text().rstrip() + "\n" * next(ROTATIONS))


def test_task_gateway_uses_bootstrapped_ca_and_loopback_authz():
    response = send(gateway="task_authz", ca="task-gateway-ca.pem")
    assert response.status_code == 200
    assert "authorization" not in response.headers
    with pytest.raises(httpx.ConnectError, match="CERTIFICATE_VERIFY_FAILED"):
        send(gateway="task_authz", ca="ca.pem")
    with httpx.Client(trust_env=False, timeout=2) as client, pytest.raises(httpx.ConnectError):
        client.get("http://task_authz:9000/healthz")


@pytest.mark.parametrize(
    "host,target,profile,appid",
    [
        ("graph.microsoft.test", GRAPH, "primary", "22222222-2222-2222-2222-222222222222"),
        ("tenant.sharepoint.test", SHAREPOINT, "primary", "22222222-2222-2222-2222-222222222222"),
        ("graph.microsoft.test", GRAPH_TASK, "primary", "22222222-2222-2222-2222-222222222222"),
        (
            "tenant.sharepoint.test",
            SHAREPOINT_TASK,
            "primary",
            "22222222-2222-2222-2222-222222222222",
        ),
        (
            "tenant.sharepoint.test",
            "/_api/web?$select=welcomepage,classicwelcomepage",
            "primary",
            "22222222-2222-2222-2222-222222222222",
        ),
        ("graph.microsoft.test", GRAPH, "secondary", "33333333-3333-3333-3333-333333333333"),
    ],
)
def test_signed_reads_inject_correct_profile_and_audience(host, target, profile, appid):
    response = send(host, target, profile=profile)
    assert response.status_code == 200, response.text
    assert response.json()["appid"] == appid
    observed = state()
    assert len(observed["upstream"]) == 1
    request = observed["upstream"][0]
    assert request["body"] == ""
    assert request["headers"]["authorization"].startswith("Bearer ")
    assert SIGNATURE_HEADER not in request["headers"]
    assert "authorization" not in response.headers
    assert "Bearer " not in response.text
    hook = observed["hook_calls"][0]
    assert "authorization" not in json.dumps(hook)
    assert SIGNATURE_HEADER not in json.dumps(hook)


@pytest.mark.parametrize(
    "case",
    [
        "unsigned",
        "unknown_profile",
        "untrusted_key",
        "expired",
        "tampered_path",
        "write",
        "batch",
        "subscription",
        "extra_query",
        "duplicate_query",
        "user_token",
        "unknown_header",
        "body",
        "large_body",
        "encoded_body",
        "wrong_host",
    ],
)
def test_policy_and_signatures_deny_without_upstream_calls(case):
    host, target, method, body, profile = "graph.microsoft.test", GRAPH, "GET", b"", "primary"
    if case == "write":
        method = "PATCH"
    if case == "batch":
        target, method, body = "/v1.0/$batch", "POST", b'{"requests":[]}'
    if case == "subscription":
        target, method = "/v1.0/subscriptions", "POST"
    if case == "extra_query":
        target += "&extra=1"
    if case == "duplicate_query":
        target += "&$select=id,webUrl"
    if case == "wrong_host":
        host = "evil.test"
    if case == "unknown_profile":
        profile = "unknown"
    if case in ("body", "encoded_body"):
        body = b"binary\x00\xff\r\n"
    if case == "large_body":
        body = b"x" * 9000
    signed = headers(
        host, target, method, body, profile, int(time.time()) - 120 if case == "expired" else None
    )
    if case == "untrusted_key":
        original = ProxyRequest(
            method,
            host,
            target,
            tuple((k, v) for k, v in signed.items() if k != SIGNATURE_HEADER),
            body,
        )
        signed[SIGNATURE_HEADER] = sign(
            original, profile, (ROOT / "server.key").read_text(), "local"
        )
    if case == "unsigned":
        signed.pop(SIGNATURE_HEADER)
    if case == "tampered_path":
        target = target.replace("site-id", "other")
    if case == "user_token":
        signed["authorization"] = "Bearer caller-must-not-select-admin"
    if case == "unknown_header":
        signed["x-http-method-override"] = "DELETE"
    if case == "encoded_body":
        signed["content-encoding"] = "gzip"
    response = send(host, target, method, body, profile, signed_headers=signed)
    assert response.status_code >= 400, response.text
    assert response.headers[ERROR_HEADER] == "proxy_error"
    observed = state()
    assert observed["upstream"] == []
    assert observed["hook_calls"] == []
    assert observed["token_calls"] == []


@pytest.mark.parametrize("mode", ["deny", "error", "timeout", "mutation"])
def test_customer_hook_fails_closed(mode):
    state(hook=mode)
    response = send()
    assert response.status_code >= 400
    assert response.headers[ERROR_HEADER] == "proxy_error"
    observed = state()
    assert len(observed["hook_calls"]) == 1
    assert observed["upstream"] == []
    assert observed["token_calls"] == []


@pytest.mark.parametrize(
    "gateway",
    ["gateway_authz_down", "gateway_bad_ca", "gateway_bad_hostname", "gateway_public_roots"],
)
def test_dependency_and_upstream_tls_failures(gateway):
    response = send(gateway=gateway)
    assert response.status_code >= 400
    assert response.headers[ERROR_HEADER] == "proxy_error"
    assert state()["upstream"] == []


def test_client_leg_rejects_untrusted_interception_certificate():
    with pytest.raises(httpx.ConnectError):
        send(ca="untrusted.pem")
    assert state()["upstream"] == []


def test_client_leg_checks_hostname():
    with pytest.raises(httpx.ConnectError):
        send(gateway="gateway_client_hostname")
    assert state()["upstream"] == []


@contextlib.contextmanager
def tunnel(host="graph.microsoft.test", port=443):
    with socket.create_connection(("gateway", 13002), timeout=6) as connection:
        connection.sendall(
            f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode()
        )
        response = b""
        while not response.endswith(b"\r\n\r\n"):
            chunk = connection.recv(1)
            if not chunk:
                raise OSError("CONNECT closed")
            response += chunk
        assert b" 200 " in response.split(b"\r\n")[0], response
        yield connection


def raw_request(extra_headers="", body=b"", content_length=None, absolute_target=False):
    signed = headers("graph.microsoft.test", GRAPH, body=body)
    if content_length is not None:
        signed["content-length"] = str(content_length)
    lines = [
        f"GET {'https://graph.microsoft.test' if absolute_target else ''}{GRAPH} HTTP/1.1",
        "Host: graph.microsoft.test",
        *(f"{key}: {value}" for key, value in signed.items()),
        "Connection: close",
    ]
    with (
        tunnel() as connection,
        tls_context().wrap_socket(connection, server_hostname="graph.microsoft.test") as secured,
    ):
        secured.sendall(("\r\n".join(lines) + "\r\n" + extra_headers + "\r\n").encode() + body)
        response = b""
        while chunk := secured.recv(4096):
            response += chunk
        return response


@pytest.mark.parametrize(
    "extra", ["Accept: text/plain\r\n", "X-Agent-Signature: bogus\r\n", "Host: evil.test\r\n"]
)
def test_repeated_headers_rejected(extra):
    response = raw_request(extra_headers=extra)
    assert not response.startswith(b"HTTP/1.1 200")
    assert state()["upstream"] == []


def test_incomplete_body_is_bounded_by_buffering_timeout():
    start = time.monotonic()
    response = raw_request(body=b"x", content_length=10)
    assert time.monotonic() - start < 6
    assert not response.startswith(b"HTTP/1.1 200")
    assert state()["upstream"] == []


def test_nonstandard_connect_destination_cannot_reach_private_authz():
    # A CONNECT to the private service must not become an unrestricted TCP tunnel.
    with socket.create_connection(("gateway", 13002), timeout=5) as connection:
        connection.sendall(b"CONNECT authz:9000 HTTP/1.1\r\nHost: authz:9000\r\n\r\n")
        data = connection.recv(4096)
        if b" 200 " in data:
            connection.sendall(b"GET /healthz HTTP/1.1\r\nHost: authz\r\nConnection: close\r\n\r\n")
            with contextlib.suppress(ConnectionError):
                data += connection.recv(4096)
        assert b'"version"' not in data
    assert state()["upstream"] == []


def test_redirect_does_not_forward_credential_to_new_host():
    state(redirect=True)
    response = send()
    assert response.status_code == 502
    assert response.headers[ERROR_HEADER] == "proxy_error"
    assert "location" not in response.headers
    assert len(state()["upstream"]) == 1


@pytest.mark.parametrize("failure", ["secret", "token"])
def test_secret_and_token_failures_do_not_use_cached_credential(failure):
    assert send().status_code == 200
    state(reset=True)
    if failure == "secret":
        (ROOT / "credential.json").write_text("invalid-secret-marker")
    else:
        rotate()
        state(token_error=True)
    response = send()
    assert response.status_code >= 400
    assert response.headers[ERROR_HEADER] == "proxy_error"
    assert "invalid-secret-marker" not in response.text
    assert state()["upstream"] == []


def test_rotation_and_concurrent_refresh():
    rotate()
    state(token_delay=0.1)
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as executor:
        responses = list(executor.map(lambda _: send(), range(6)))
    assert all(r.status_code == 200 for r in responses)
    assert len(state()["token_calls"]) == 1
    (ROOT / "credential.json").write_text((ROOT / "rotated_credential.json").read_text())
    state(token_delay=0)
    assert send().status_code == 200
    assert len(state()["token_calls"]) == 2
    (ROOT / "credential.json").write_text("missing")
    before = len(state()["upstream"])
    assert send().status_code == 503
    assert len(state()["upstream"]) == before
    with httpx.Client(trust_env=False) as client:
        assert client.get("http://authz:9000/readyz").status_code == 503
        assert client.get("http://authz:9000/capabilities").status_code == 404


@pytest.mark.parametrize("host", ["127.0.0.1", "169.254.169.254"])
def test_ip_dynamic_destinations_cannot_select_admin(host):
    try:
        response = send(host=host)
        assert response.status_code >= 400
    except httpx.ConnectError:
        pass  # TLS may reject an IP SAN before the hostname policy runs.
    observed = state()
    assert observed["upstream"] == []
    assert observed["token_calls"] == []


def test_stalled_chunked_body_denied_before_buffering():
    started = time.monotonic()
    signed = headers("graph.microsoft.test", GRAPH)
    signed.pop("content-length")
    with (
        tunnel() as connection,
        tls_context().wrap_socket(connection, server_hostname="graph.microsoft.test") as secured,
    ):
        message = [
            f"GET {GRAPH} HTTP/1.1",
            "Host: graph.microsoft.test",
            "Transfer-Encoding: chunked",
            "Connection: close",
            *(f"{k}: {v}" for k, v in signed.items()),
        ]
        secured.sendall(("\r\n".join(message) + "\r\n\r\n").encode())
        response = secured.recv(4096)
        assert not response.startswith(b"HTTP/1.1 200")
    assert time.monotonic() - started < 6
    assert state()["upstream"] == []


@pytest.mark.parametrize("extra", ["Host: graph.microsoft.test\r\n", "hOsT: evil.test\r\n"])
@pytest.mark.parametrize("absolute_target", [False, True])
def test_duplicate_host_variants_rejected_before_authorization(extra, absolute_target):
    response = raw_request(extra_headers=extra, absolute_target=absolute_target)
    assert response.startswith(b"HTTP/1.1 400")
    assert b"x-glean-agent-proxy-error: proxy_error" in response.lower()
    observed = state()
    assert observed["upstream"] == []
    assert observed["hook_calls"] == []
    assert observed["token_calls"] == []


def test_graph_composite_site_id_read():
    target = (
        "/v1.0/sites/tenant.sharepoint.test,"
        "2c712604-1370-44e7-a1f5-426573fda80a,"
        "2d2244c3-251a-49ea-93a8-39e1c3a060fe?$select=id,webUrl"
    )
    response = send(target=target)
    assert response.status_code == 200
    observed = state()["upstream"]
    assert len(observed) == 1
    assert observed[0]["path"] == target.split("?")[0]


@pytest.mark.parametrize("status", [200, 403, 404, 429, 503])
def test_real_upstream_status_cannot_spoof_proxy_error(status):
    state(upstream_status=status)
    response = send()
    assert response.status_code == status
    assert ERROR_HEADER not in response.headers
    assert len(state()["upstream"]) == 1


@pytest.mark.parametrize("target", ["/authorize", "/healthz", "/readyz", "/capabilities"])
@pytest.mark.parametrize("host", ["proxy.internal", "graph.microsoft.test"])
def test_management_endpoints_are_not_exposed(host, target):
    response = send(host=host, target=target)
    assert response.status_code >= 400
    assert response.headers[ERROR_HEADER] == "proxy_error"
    observed = state()
    assert observed["upstream"] == observed["hook_calls"] == observed["token_calls"] == []
    assert "authorization" not in response.headers


@pytest.mark.parametrize(
    "host,target,extra",
    [
        ("graph.microsoft.test", "/v1.0/sites/getAllSites?$top=1000", {}),
        ("graph.microsoft.test", "/beta/sites/delta?token=latest", {}),
        (
            "graph.microsoft.test",
            "/v1.0/sites/tenant.sharepoint.test:/sites/Engineering%20Team?$select=id,webUrl",
            {},
        ),
        (
            "graph.microsoft.test",
            "/v1.0/sites/site-id/lists/list-id/items/delta?$expand=fields($select=Title)&$skiptoken=abc%2B",
            {},
        ),
        (
            "graph.microsoft.test",
            "/v1.0/drives/b!drive/root/delta?token=latest",
            {
                "prefer": (
                    "hierarchicalsharing,deltashowremovedasdeleted,"
                    "deltatraversepermissiongaps,deltashowsharingchanges"
                )
            },
        ),
        (
            "graph.microsoft.test",
            "/v1.0/drives/b!drive/items/item/content",
            {"range": "bytes=0-1023", "accept": "*/*"},
        ),
        ("graph.microsoft.test", "/v1.0/groups/group-id/members?$top=999", {}),
        (
            "graph.microsoft.test",
            "/v1.0/users/user-id/drives?$select=id,name,webUrl,owner&$expand=list",
            {},
        ),
        ("graph.microsoft.test", "/v1.0/users/user-id/mailFolders", {}),
        (
            "graph.microsoft.test",
            "/v1.0/users/user-id/mailFolders/AAMkFolder%3D%3D/childFolders?$skip=10",
            {},
        ),
        ("tenant.sharepoint.test", "/teams/Engineering%20Team/subsite/_api/site/rootWeb", {}),
        ("tenant.sharepoint.test", "/_api/web/nocrawl", {}),
    ],
)
def test_crawler_reads_through_gateway(host, target, extra):
    signed = headers(host, target, extra=extra)
    response = send(host, target, signed_headers=signed)
    assert response.status_code == (206 if "range" in extra else 200), response.text
    observed = state()
    assert len(observed["upstream"]) == (2 if "range" in extra else 1)
    assert len(observed["hook_calls"]) == 1
    assert observed["upstream"][0]["body"] == ""


@pytest.mark.parametrize(
    "target", ["/v1.0/users/user-id/drives", "/v1.0/users/user-id/mailFolders"]
)
def test_discovery_writes_denied_before_hooks_tokens_and_upstream(target):
    response = send(target=target, method="POST")
    assert response.status_code >= 400
    assert response.headers[ERROR_HEADER] == "proxy_error"
    observed = state()
    assert observed["upstream"] == []
    assert observed["hook_calls"] == []
    assert observed["token_calls"] == []


@pytest.mark.parametrize("case", SDK_REQUESTS)
def test_pinned_sdk_operations_through_gateway(case):
    target = case["url"].removeprefix("https://graph.microsoft.com")
    signed = headers("graph.microsoft.test", target, case["method"], extra={"accept": "*/*"})
    response = send(target=target, method=case["method"], signed_headers=signed)
    assert response.status_code == 200, response.text
    assert ERROR_HEADER not in response.headers
    observed = state()["upstream"]
    assert len(observed) == 1
    assert observed[0]["path"] == target.split("?")[0]
    assert observed[0]["body"] == ""


@pytest.mark.parametrize(
    "target,rule",
    [
        ("/v1.0/sites/delta?$select=id,webUrl", "graph_sites_delta"),
        ("/v1.0/sites/getAllSites?$select=id,webUrl", "graph_site_discovery"),
        ("/v1.0/groups/microsoft.graph.delta?$skiptoken=next", "graph_identity_groups_delta"),
        ("/v1.0/sites/site-id/lists/list-id/items/delta?$expand=fields", "graph_list_delta"),
    ],
)
def test_delta_hook_context_uses_specific_operation(target, rule):
    response = send(target=target)
    assert response.status_code == 200, response.text
    assert state()["hook_calls"][0]["rule"] == rule


def export_batch():
    # Multipart MIME batch wire shape for SharePoint web-part exports.
    guid = "2c712604-1370-44e7-a1f5-426573fda80a"
    export = (
        f"/sites/demo/_api/web/GetFileById('{guid}')/"
        "GetLimitedWebPartManager(scope=1)/ExportWebPart"
    )
    body = (
        "--batch_test\nContent-Type: multipart/mixed; boundary=changeset_test \n"
        "Content-Transfer-Encoding: binary\n\n--changeset_test\n"
        "Content-Type: application/http\nContent-Transfer-Encoding: binary\n\n"
        f"POST https://tenant.sharepoint.test{export} HTTP/1.1\nAccept: application/json\n"
        f'Content-Type: application/json\n\n{{"webPartId": "{guid}"}}\n'
        "--changeset_test--\n\n--batch_test--"
    ).encode()
    return body


@pytest.mark.parametrize("case", ["export", "subscription", "renew"])
def test_crawler_bodies_are_authorized_and_forwarded_exactly(case):
    guid = "2c712604-1370-44e7-a1f5-426573fda80a"
    if case == "export":
        host, target, method = "tenant.sharepoint.test", "/sites/demo/_api/$batch", "POST"
        body = export_batch()
        content_type = "multipart/mixed; boundary=batch_test"
    else:
        host, target, method = "graph.microsoft.test", "/v1.0/subscriptions", "POST"
        data = {"expirationDateTime": "2026-11-30T12:00:00Z"}
        if case == "subscription":
            data.update(
                {
                    "changeType": "updated",
                    "resource": f"/sites/site-id/lists/{guid}",
                    "clientState": "disposable-test-value",
                    "notificationUrl": "https://tenant.glean.test/datasources/microsoft/webhook/o365sharepoint",
                }
            )
        else:
            target, method = f"/v1.0/subscriptions/{guid}", "PATCH"
            data["id"] = guid
            state(
                subscription={
                    "id": guid,
                    "changeType": "updated",
                    "resource": f"/sites/site-id/lists/{guid}",
                    "notificationUrl": "https://tenant.glean.test/datasources/microsoft/webhook/o365sharepoint",
                }
            )
        body, content_type = json.dumps(data).encode(), "application/json"
    signed = headers(host, target, method, body, extra={"content-type": content_type})
    response = send(host, target, method, body, signed_headers=signed)
    assert response.status_code == 200, response.text
    observed = state()
    assert ERROR_HEADER not in response.headers
    assert len(observed["upstream"]) == (2 if case == "renew" else 1)
    assert observed["upstream"][-1]["body"].encode() == body
    assert observed["upstream"][-1]["method"] == method
    if case == "renew":
        assert observed["upstream"][0]["method"] == "GET"
        assert observed["upstream"][0]["path"] == target


@pytest.mark.parametrize("case", ["callback", "resource", "redirect", "missing"])
def test_subscription_metadata_checked_before_renewal(case):
    guid = "2c712604-1370-44e7-a1f5-426573fda80a"
    metadata = {
        "id": guid,
        "changeType": "updated",
        "resource": f"/sites/site-id/lists/{guid}",
        "notificationUrl": "https://tenant.glean.test/datasources/microsoft/webhook/o365sharepoint",
    }
    if case == "callback":
        metadata["notificationUrl"] = "https://evil.test/notifications"
    if case == "resource":
        metadata["resource"] = "/users/id/messages"
    state(
        subscription=metadata,
        subscription_status=404 if case == "missing" else 200,
        redirect=case == "redirect",
    )
    body = b'{"expirationDateTime":"2026-11-30T12:00:00Z"}'
    response = send(target=f"/v1.0/subscriptions/{guid}", method="PATCH", body=body)
    assert response.status_code >= 400
    assert response.headers[ERROR_HEADER] == "proxy_error"
    assert "authorization" not in response.headers
    observed = state()["upstream"]
    assert len(observed) == 1
    assert observed[0]["method"] == "GET"


@pytest.mark.parametrize(
    "target",
    [
        "/v1.0/users/id?$expand=ownedDevices",
        "/v1.0/users/microsoft.graph.delta?$select=id",
        "/v1.0/users/user-id/mailFolders/folder-id/messages",
        "/v1.0/users/user-id/mailFolders?$expand=messages",
        "/v1.0/users/user-id/mailFolders?extra=1",
        "/v1.0/users/user-id/drives?$expand=permissions",
        "/v1.0/users/user-id/drives?extra=1",
    ],
)
def test_unlisted_navigation_denied_before_hooks_tokens_and_upstream(target):
    response = send(target=target)
    assert response.status_code >= 400
    assert response.headers[ERROR_HEADER] == "proxy_error"
    observed = state()
    assert observed["upstream"] == observed["hook_calls"] == observed["token_calls"] == []


@pytest.mark.parametrize("case", ["tampered", "write", "cross_host", "oversized"])
def test_body_operations_deny_before_hooks_tokens_and_upstream(case):
    host, target, method = "tenant.sharepoint.test", "/sites/demo/_api/$batch", "POST"
    body = export_batch()
    if case == "write":
        body = body.replace(b"POST https", b"DELETE https")
    if case == "cross_host":
        body = body.replace(b"https://tenant.sharepoint.test", b"https://evil.test")
    if case == "oversized":
        body += b" " * 131073
    signed = headers(
        host, target, method, body, extra={"content-type": "multipart/mixed; boundary=batch_test"}
    )
    if case == "tampered":
        body = body.replace(b"webPartId", b"otherName")
    response = send(host, target, method, body, signed_headers=signed)
    assert response.status_code >= 400
    assert response.headers[ERROR_HEADER] == "proxy_error"
    observed = state()
    assert observed["upstream"] == []
    assert observed["hook_calls"] == []
    assert observed["token_calls"] == []


@pytest.mark.parametrize("versioned,partial", [(False, False), (False, True), (True, True)])
def test_content_download_redirect_stays_in_proxy(versioned, partial):
    target = (
        "/v1.0/drives/drive-id/items/item-id/" + ("versions/1.0/" if versioned else "") + "content"
    )
    extra = {"range": "bytes=0-9"} if partial else {}
    response = send(
        target=target, signed_headers=headers("graph.microsoft.test", target, extra=extra)
    )
    assert response.status_code == (206 if partial else 200)
    assert response.content == (b"disposable" if partial else b"disposable-download-content")
    assert "location" not in response.headers and ERROR_HEADER not in response.headers
    calls = state()["upstream"]
    assert len(calls) == 2
    assert calls[0]["host"] == "graph.microsoft.test"
    assert "authorization" in calls[0]["headers"]
    assert calls[1]["host"] == "tenant.sharepoint.test"
    assert "authorization" not in calls[1]["headers"]
    assert all("x-agent-signature" not in call["headers"] for call in calls)
    if partial:
        assert all(call["headers"]["range"] == "bytes=0-9" for call in calls)


@pytest.mark.parametrize("failure", ["host", "scheme", "veto", "signature"])
def test_download_denials_do_not_reach_download_host(failure):
    target = "/v1.0/drives/drive-id/items/item-id/content"
    if failure == "host":
        state(download_redirect="https://evil.test/__download__?temporary=download-secret")
    if failure == "scheme":
        state(download_redirect="http://tenant.sharepoint.test/__download__")
    if failure == "veto":
        state(hook="deny")
    signed = headers("graph.microsoft.test", target)
    if failure == "signature":
        signed["range"] = "bytes=0-3"
    response = send(target=target, signed_headers=signed)
    assert response.status_code >= 400 and ERROR_HEADER in response.headers
    calls = state()["upstream"]
    assert len(calls) == (1 if failure in ("host", "scheme") else 0)
    assert "download-secret" not in response.text


@pytest.mark.parametrize("status", [403, 404, 429, 503])
@pytest.mark.parametrize("redirected", [False, True])
def test_download_error_provenance(status, redirected):
    state(**{"download_status" if redirected else "upstream_status": status})
    response = send(target="/v1.0/drives/drive-id/items/item-id/content")
    proxy_error = redirected and status != 429
    assert response.status_code == (503 if proxy_error else status)
    assert (ERROR_HEADER in response.headers) == proxy_error
    assert len(state()["upstream"]) == (2 if redirected else 1)


def test_download_redirect_preserves_throttling_without_leaking_url():
    state(download_status=429)
    response = send(target="/v1.0/drives/drive-id/items/item-id/content")
    assert response.status_code == 429
    assert response.headers["retry-after"] == "37"
    assert response.content == b""
    assert "location" not in response.headers and ERROR_HEADER not in response.headers
    assert "download-secret" not in str(response.headers)
    assert len(state()["upstream"]) == 2


def test_download_redirect_verifies_tls_hostname():
    # This allowed DNS alias resolves to the mock, whose certificate excludes it.
    state(download_redirect="https://untrusted.sharepoint.test/__download__")
    response = send(target="/v1.0/drives/drive-id/items/item-id/content")
    assert response.status_code == 503
    assert ERROR_HEADER in response.headers
    assert len(state()["upstream"]) == 1
