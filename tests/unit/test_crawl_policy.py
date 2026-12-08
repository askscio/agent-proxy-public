"""Representative requests for the operations in docs/sharepoint_crawl.md."""

import dataclasses
import json
from pathlib import Path
from urllib.parse import urlencode

import pytest

from agent_proxy.models import ProxyRequest, Rejection
from agent_proxy.policy import Policy
from agent_proxy.signing import SIGNATURE_HEADER, TrustedSigner, sign, verify

GUID = "2c712604-1370-44e7-a1f5-426573fda80a"
SITE = f"tenant.sharepoint.test,{GUID},{GUID}"
WEB = "/sites/Engineering/subsite/_api/web"
LIST = f"{WEB}/lists('{GUID}')"
EXPORT = f"{WEB}/GetFileById('{GUID}')/GetLimitedWebPartManager(scope=1)/ExportWebPart"
CALLBACK = "https://tenant.glean.com/datasources/microsoft/webhook/o365sharepoint"
HOSTS = {"graph.microsoft.test": "graph", "tenant.sharepoint.test": "sharepoint"}
POLICY = Policy.load("policies/microsoft.yaml")
SDK_REQUESTS = json.loads(Path("tests/fixtures/graph_sdk_crawl_requests.json").read_text())[
    "requests"
]


def request(target, method="GET", body=b"", resource="graph", **headers):
    return ProxyRequest(
        method,
        next(host for host, kind in HOSTS.items() if kind == resource),
        target,
        tuple({"accept": "application/json", "content-length": str(len(body)), **headers}.items()),
        body,
    )


READS = [
    ("graph", "/v1.0/reports/getSharePointActivityUserCounts(period='D7')"),
    ("graph", "/v1.0/reports/getSharePointSiteUsageSiteCounts(period='D7')"),
    ("graph", "/v1.0/reports/getSharePointSiteUsagePages(period='D7')"),
    ("graph", "/v1.0/reports/getSharePointSiteUsageFileCounts(period='D7')"),
    ("graph", "/v1.0/reports/getOneDriveUsageFileCounts(period='D7')"),
    ("graph", f"/v1.0/groups/{GUID}/transitiveMembers/microsoft.graph.user?$top=999"),
    ("graph", f"/v1.0/users/{GUID}/transitiveMemberOf/microsoft.graph.group?$top=999"),
    ("graph", "/v1.0/security/dataSecurityAndGovernance/sensitivityLabels"),
    ("graph", "/v1.0/drives/b!drive/activities?$top=100&$expand=driveItem"),
    ("graph", f"/v1.0/sites/{SITE}/lists/{GUID}/activities?$top=100&$expand=listItem"),
    (
        "graph",
        f"/v1.0/users/{GUID}/insights/used?$orderby=lastUsed/lastAccessedDateTime%20desc&$top=999&$skip=0",
    ),
    ("graph", f"/v1.0/users/{GUID}/insights/shared?$top=999"),
    (
        "graph",
        "/v1.0/sites?$select=id,displayName,name,webUrl,root,siteCollection,isPersonalSite&$top=1000",
    ),
    ("graph", "/v1.0/sites/getAllSites?$skiptoken=abc%2B%2F%3D"),
    (
        "graph",
        "/v1.0/sites?search=%22https%3A%2F%2Ftenant.sharepoint.test%2Fsites%2Fdemo%22&$top=999",
    ),
    ("graph", "/v1.0/sites/delta?$top=999&token=latest"),
    ("graph", "/beta/sites/delta?$deltatoken=opaque%3D"),
    (
        "graph",
        f"/v1.0/sites/{SITE}?$select=id,displayName,name,webUrl,siteCollection&$expand=drives($select=id)",
    ),
    (
        "graph",
        "/v1.0/sites/tenant.sharepoint.test:/sites/Engineering%20Team/subsite?$select=id,webUrl",
    ),
    ("graph", "/v1.0/sites/tenant.sharepoint.test?$select=id,webUrl"),
    ("graph", f"/v1.0/sites/{SITE}/sites?$select=id,displayName,name,root,webUrl"),
    ("graph", f"/v1.0/sites/{SITE}/columns?$top=999"),
    (
        "graph",
        f"/v1.0/sites/{SITE}/drives?$expand=list($expand=columns)&$select=id,name,webUrl,system,sharepointIds",
    ),
    ("graph", f"/v1.0/sites/{SITE}/lists/{GUID}/columns"),
    ("graph", f"/v1.0/sites/{SITE}/lists/{GUID}/items?$expand=fields($select=Title,CustomColumn)"),
    ("graph", f"/v1.0/sites/{SITE}/lists/{GUID}/items/12?$expand=versions($expand=fields)"),
    ("graph", f"/beta/sites/{SITE}/lists/{GUID}/items/delta?$top=999&token=latest"),
    (
        "graph",
        f"/v1.0/sites/{SITE}/lists/{GUID}/items/delta?$expand=fields($select=Title)&$skiptoken=paged",
    ),
    ("graph", f"/beta/sites/{SITE}/lists/{GUID}/items/12/permissions?$skiptoken=next"),
    ("graph", "/v1.0/drives/b!drive_id?$select=id,owner,sharepointIds&$expand=list"),
    ("graph", "/v1.0/drives/b!drive_id/root/delta?token=latest&$top=999"),
    ("graph", "/v1.0/drives/b!drive_id/root/delta(token='opaque')"),
    (
        "graph",
        "/v1.0/drives/b!drive_id/items/item-id?$expand=listItem($expand=fields),versions($select=id)",
    ),
    ("graph", "/v1.0/drives/b!drive_id/items/item-id/permissions?$skiptoken=next"),
    ("graph", "/v1.0/drives/b!drive_id/items/item-id/content"),
    ("graph", "/v1.0/drives/b!drive_id/items/item-id/versions/1.0/content"),
    (
        "graph",
        "/v1.0/shares/u!aHR0cHM6Ly90ZW5hbnQ/listItem?$select=id,sharepointIds,parentReference",
    ),
    ("graph", "/v1.0/shares/u!aHR0cHM6Ly90ZW5hbnQ/driveItem"),
    ("graph", "/v1.0/users?$select=id,displayName,mail&$top=999"),
    ("graph", "/v1.0/users?$expand=manager"),
    ("graph", "/v1.0/users/user-id/drives?$select=id,name,webUrl,owner&$expand=list"),
    ("graph", "/v1.0/users/user-id/drives?$skiptoken=next"),
    ("graph", "/v1.0/users/user-id/mailFolders"),
    ("graph", "/v1.0/users/user-id/mailFolders/deleteditems"),
    ("graph", "/v1.0/users/user-id/mailFolders/AAMkFolder%3D%3D/childFolders?$skip=10"),
    (
        "graph",
        f"/v1.0/sites/{SITE}/lists/{GUID}/items/12?"
        "$expand=fields,versions($expand=fields($select=Title,_ModerationStatus))",
    ),
    (
        "graph",
        f"/v1.0/sites/{SITE}/lists/{GUID}/activities?"
        "$expand=listItem($select=id,sharepointIds,parentReference),"
        "driveItem($select=id;$expand=listItem($select=id,sharepointIds,parentReference))",
    ),
    ("graph", f"/v1.0/groups/{GUID}/members?$top=999"),
    ("graph", f"/v1.0/groups/{GUID}/owners?$top=999"),
    ("graph", "/v1.0/groups/delta?$deltatoken=latest"),
    ("graph", f"/v1.0/users/{GUID}/photo/$value"),
    ("sharepoint", "/_api/web"),
    ("sharepoint", "/teams/Engineering%20Team/_api/web?$select=welcomepage,classicwelcomepage"),
    ("sharepoint", f"{WEB}/nocrawl"),
    ("sharepoint", f"{WEB}/EffectiveBasePermissions"),
    ("sharepoint", f"{WEB}/SiteUsers?" + urlencode({"$filter": "IsSiteAdmin eq true"})),
    (
        "sharepoint",
        f"{WEB}/SiteGroups?"
        + urlencode(
            {
                "$expand": "Users",
                "$filter": (
                    "not(startswith(LoginName,'Limited Access System Group')"
                    " or startswith(LoginName,'SharingLinks.'))"
                ),
            }
        ),
    ),
    (
        "sharepoint",
        f"{WEB}/lists?"
        + urlencode(
            {
                "$select": "Id,RootFolder/ServerRelativeUrl",
                "$expand": "RootFolder",
                "$filter": "(BaseTemplate eq 100) and (Hidden eq false)",
            }
        ),
    ),
    ("sharepoint", f"{WEB}/lists(guid'{GUID}')"),
    ("sharepoint", f"{LIST}/items?$select=Id,Title&$expand=properties"),
    (
        "sharepoint",
        f"{LIST}/items?"
        + urlencode(
            {
                "$filter": "(ID eq 1) or (ID eq 2)",
                "$select": "ID,HasUniqueRoleAssignments",
                "$top": "2",
            }
        ),
    ),
    (
        "sharepoint",
        f"{LIST}/items('12')?$expand=RoleAssignments/Member/Users,RoleAssignments/RoleDefinitionBindings",
    ),
    ("sharepoint", f"{LIST}/items(12)/roleassignments?$expand=Member/Users,RoleDefinitionBindings"),
    ("sharepoint", f"{LIST}/roleassignments?$expand=Member/Users,RoleDefinitionBindings"),
    (
        "sharepoint",
        f"{WEB}/GetFileById('{GUID}')/GetLimitedWebPartManager(scope=1)/WebParts?$expand=WebPart/Properties",
    ),
    ("sharepoint", "/teams/Engineering/subsite/_api/site/rootWeb"),
]


@pytest.mark.parametrize("resource,target", READS)
def test_crawler_reads(resource, target):
    assert POLICY.evaluate(request(target, resource=resource), HOSTS)


@pytest.mark.parametrize("case", SDK_REQUESTS)
def test_pinned_sdk_operation_paths(case):
    target = case["url"].removeprefix("https://graph.microsoft.com")
    operation = request(target, case["method"], **{"accept": "*/*"})
    assert POLICY.evaluate(operation, HOSTS).name == case["rule"]
    with pytest.raises(Rejection):
        POLICY.evaluate(dataclasses.replace(operation, method="DELETE"), HOSTS)


@pytest.mark.parametrize("query", ["", "?$skiptoken=next", "?$deltatoken=next"])
@pytest.mark.parametrize("prefix", ["", "microsoft.graph."])
def test_group_delta_always_uses_delta_operation(query, prefix):
    target = f"/v1.0/groups/{prefix}delta{query}"
    assert POLICY.evaluate(request(target), HOSTS).name == "graph_identity_groups_delta"


@pytest.mark.parametrize("query", ["", "?$skiptoken=next", "?$expand=fields($select=Title)"])
def test_list_delta_always_uses_delta_operation(query):
    target = f"/v1.0/sites/{SITE}/lists/{GUID}/items/delta{query}"
    assert POLICY.evaluate(request(target), HOSTS).name == "graph_list_delta"


@pytest.mark.parametrize("prefix", ["", "microsoft.graph."])
def test_delta_cannot_fall_back_to_generic_item_expansions(prefix):
    target = f"/v1.0/sites/{SITE}/lists/{GUID}/items/{prefix}delta?$expand=versions"
    with pytest.raises(Rejection):
        POLICY.evaluate(request(target), HOSTS)


@pytest.mark.parametrize(
    "operation,rule",
    [
        ("delta", "graph_sites_delta"),
        ("getAllSites", "graph_site_discovery"),
    ],
)
@pytest.mark.parametrize("prefix", ["", "microsoft.graph."])
def test_site_operations_never_use_metadata_rule(operation, rule, prefix):
    target = f"/v1.0/sites/{prefix}{operation}?$select=id,webUrl"
    assert POLICY.evaluate(request(target), HOSTS).name == rule


def test_ordered_site_search_allows_continuation_without_search_term():
    target = "/v1.0/sites?$orderby=createdDateTime&$skiptoken=next"
    assert POLICY.evaluate(request(target), HOSTS).name == "graph_site_search_ordered"


@pytest.mark.parametrize("resource,target", READS)
@pytest.mark.parametrize("method", ["POST", "PATCH", "DELETE", "PUT"])
def test_read_paths_never_authorize_mutations(resource, target, method):
    with pytest.raises(Rejection):
        POLICY.evaluate(request(target, method, resource=resource), HOSTS)


@pytest.mark.parametrize(
    "target",
    [
        "/v1.0/me/messages",
        "/v1.0/users/user-id/mailFolders/delta",
        "/v1.0/users/user-id/mailFolders/folder-id/messages",
        "/v1.0/users/user-id/mailFolders?$expand=messages",
        "/v1.0/users/user-id/messages",
        "/v1.0/users/user-id/calendars",
        "/v1.0/users/user-id/drives?$expand=permissions",
        "/v1.0/users/delta",
        "/v1.0/users/DELTA",
        "/v1.0/users/Microsoft.Graph.Delta",
        "/v1.0/users/microsoft.graph.delta?$select=id",
        "/v1.0/$batch",
        "/v1.0/subscriptions",
        "/beta/users",
        "/v1.0/sites/%73ite-id",
        "/v1.0/sites/../sites/root",
        "/v1.0/sites/root?extra=1",
        "/v1.0/sites/root?$select=id&$select=webUrl",
        "/v1.0/sites/root?$select=id%0a",
        "/v1.0/sites?$orderby=createdDateTime",
        "/v1.0/sites?$orderby=createdDateTime&$skiptoken=",
        "/v1.0/sites?search=demo&$orderby=displayName",
        "/v1.0/sites?search=demo&$orderby=createdDateTime%20desc",
        "/v1.0/sites/getAllSites?$orderby=createdDateTime",
        "/v1.0/sites/host:/sites/%2e%2e",
        "/v1.0/sites/host:/sites/a%2Fb",
        "/v1.0/sites/host:/sites/a%252fb",
        "/v1.0/sites/host:/sites/a%5cb",
    ],
)
def test_unknown_and_ambiguous_requests_denied(target):
    with pytest.raises(Rejection):
        POLICY.evaluate(request(target), HOSTS)


def batch_body(export=EXPORT, method="POST", host="tenant.sharepoint.test", body=None):
    body = json.dumps({"webPartId": GUID}) if body is None else body
    return (
        "--batch_test\nContent-Type: multipart/mixed; boundary=changeset_test \n"
        "Content-Transfer-Encoding: binary\n\n--changeset_test\n"
        "Content-Type: application/http\nContent-Transfer-Encoding: binary\n\n"
        f"{method} https://{host}{export} HTTP/1.1\nAccept: application/json\n"
        f"Content-Type: application/json\n\n{body}\n--changeset_test--\n\n--batch_test--"
    ).encode()


def batch(body=None):
    return request(
        "/sites/Engineering/subsite/_api/$batch",
        "POST",
        batch_body() if body is None else body,
        resource="sharepoint",
        **{"content-type": "multipart/mixed; boundary=batch_test"},
    )


def test_crawler_export_changeset():
    assert POLICY.evaluate(batch(), HOSTS).name == "sharepoint_export_batch"
    assert (
        POLICY.evaluate(
            request(
                EXPORT, "POST", json.dumps({"webPartId": GUID}).encode(), resource="sharepoint"
            ),
            HOSTS,
        ).name
        == "sharepoint_export_web_part"
    )


@pytest.mark.parametrize(
    "body",
    [
        batch_body(export=WEB + "/lists"),
        batch_body(method="DELETE"),
        batch_body(host="evil.test"),
        batch_body(export=EXPORT.replace("Engineering", "Other")),
        batch_body(body='{"webPartId":"invalid"}'),
        batch_body(body=f'{{"webPartId":"{GUID}","webPartId":"{GUID}"}}'),
        batch_body().replace(b"application/http", b"message/http"),
        batch_body() + b"\nextra",
        b"--batch_test--",
        b"not a batch",
    ],
)
def test_batch_rejects_write_smuggling_and_cross_site_targets(body):
    with pytest.raises(Rejection):
        POLICY.evaluate(batch(body), HOSTS)


def subscription():
    return {
        "changeType": "updated",
        "resource": f"/sites/{SITE}/lists/{GUID}",
        "notificationUrl": CALLBACK,
        "expirationDateTime": "2026-11-30T12:00:00Z",
        "clientState": "disposable-test-value",
    }


def test_subscription_requires_profile_callback_and_list_resource():
    req = request("/v1.0/subscriptions", "POST", json.dumps(subscription()).encode())
    with pytest.raises(Rejection):
        POLICY.evaluate(req, HOSTS)
    assert POLICY.evaluate(req, HOSTS, (CALLBACK,)).name == "graph_subscription_create"
    renew = request(
        f"/v1.0/subscriptions/{GUID}",
        "PATCH",
        json.dumps({"id": GUID, "expirationDateTime": "2026-11-30T12:00:00Z"}).encode(),
    )
    with pytest.raises(Rejection):
        POLICY.evaluate(renew, HOSTS)
    assert POLICY.evaluate(renew, HOSTS, (CALLBACK,)).name == "graph_subscription_renew"


@pytest.mark.parametrize(
    "target",
    [
        "/v1.0/users/id?$expand=ownedDevices",
        "/v1.0/users/id?$expand=manager($expand=ownedDevices)",
        "/v1.0/users/id?$expand=*",
        f"/v1.0/sites/{SITE}/drives?$expand=list($expand=items)",
        f"/v1.0/sites/{SITE}/lists/{GUID}/items?$expand=fields,permissions",
        f"/v1.0/sites/{SITE}/lists/{GUID}/items?$expand=fields($levels=max)",
        f"/v1.0/sites/{SITE}/lists/{GUID}/items?$expand=fields($select=Title;$select=Other)",
        f"/v1.0/sites/{SITE}/lists/{GUID}/items?$expand=fields($select=Title;$expand=permissions)",
        f"/v1.0/sites/{SITE}/lists/{GUID}/items?$expand=fields($select=permissions/id)",
        f"/v1.0/sites/{SITE}/lists/{GUID}/items?$expand=fields($select=Title))",
        f"/v1.0/sites/{SITE}/lists/{GUID}/items?$expand=fields($select=Title),",
    ],
)
def test_expansions_cannot_navigate_outside_crawl_relationships(target):
    with pytest.raises(Rejection):
        POLICY.evaluate(request(target), HOSTS)


@pytest.mark.parametrize(
    "change",
    [
        {"resource": "/users/id/messages"},
        {"changeType": "created"},
        {"notificationUrl": "https://evil.test/notifications"},
        {"expirationDateTime": 123},
        {"expirationDateTime": "2026-11-30T12:00:00"},
        {"includeResourceData": True},
    ],
)
def test_subscription_rejects_other_resources_callbacks_and_fields(change):
    data = {**subscription(), **change}
    with pytest.raises(Rejection):
        POLICY.evaluate(
            request("/v1.0/subscriptions", "POST", json.dumps(data).encode()), HOSTS, (CALLBACK,)
        )


def test_range_is_signed_without_changing_the_empty_range_v1_fixture(keys):
    req = request("/v1.0/drives/b!drive/items/item/content", range="bytes=0-1023")
    signed = dataclasses.replace(
        req,
        headers=req.headers + ((SIGNATURE_HEADER, sign(req, "primary", keys[0], "local", 1000)),),
    )
    assert verify(signed, {"local": TrustedSigner(keys[1], frozenset({"primary"}))}, 1001)
    assert POLICY.evaluate(req, HOSTS).name == "graph_file_content"
    with pytest.raises(Rejection):
        verify(
            dataclasses.replace(
                signed,
                headers=tuple(
                    (k, "bytes=0-2047" if k == "range" else v) for k, v in signed.headers
                ),
            ),
            {"local": TrustedSigner(keys[1], frozenset({"primary"}))},
            1001,
        )


@pytest.mark.parametrize("prefix", ["", "microsoft.graph."])
def test_extract_sensitivity_labels_only_allows_empty_post(prefix):
    target = f"/v1.0/drives/b!drive/items/item/{prefix}extractSensitivityLabels"
    assert (
        POLICY.evaluate(request(target, "POST"), HOSTS).name == "graph_extract_sensitivity_labels"
    )
    with pytest.raises(Rejection):
        POLICY.evaluate(request(target, "POST", b'{"label":"changed"}'), HOSTS)


@pytest.mark.parametrize("second", ["valid", "mutation", "cross_host"])
def test_every_member_of_a_multi_export_batch_is_validated(second):
    first = batch_body().removesuffix(b"\n\n--batch_test--")
    later = batch_body(
        method="DELETE" if second == "mutation" else "POST",
        host="evil.test" if second == "cross_host" else "tenant.sharepoint.test",
    ).removeprefix(b"--batch_test\n")
    combined = first + b"\n\n--batch_test\n" + later
    if second == "valid":
        assert POLICY.evaluate(batch(combined), HOSTS).name == "sharepoint_export_batch"
    else:
        with pytest.raises(Rejection):
            POLICY.evaluate(batch(combined), HOSTS)


@pytest.mark.parametrize(
    "extra",
    [
        {"notificationUrl": CALLBACK},
        {"resource": f"/sites/{SITE}/lists/{GUID}"},
        {"id": "11111111-1111-1111-1111-111111111111"},
    ],
)
def test_subscription_renewal_cannot_change_resource_callback_or_id(extra):
    body = json.dumps({"expirationDateTime": "2026-11-30T12:00:00Z", **extra}).encode()
    with pytest.raises(Rejection):
        POLICY.evaluate(request(f"/v1.0/subscriptions/{GUID}", "PATCH", body), HOSTS, (CALLBACK,))


@pytest.mark.parametrize(
    "target,method,body",
    [
        ("/v1.0/sites/root?$select=id,webUrl", "GET", b""),
        ("/v1.0/drives/b!drive/items/item/extractSensitivityLabels", "POST", b""),
    ],
)
def test_graph_sdk_default_accept_header(target, method, body):
    assert POLICY.evaluate(request(target, method, body, accept="*/*"), HOSTS)
