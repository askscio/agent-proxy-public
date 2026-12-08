# SharePoint Online crawl greenlist

`policies/microsoft.yaml` enumerates the application-authenticated operations used
for SharePoint Online crawling, including optional crawl features. It does
not authorize a Graph or SharePoint path prefix wholesale. Destination hosts and
audiences still come from the selected credential profile, and every request
requires the existing request-bound signature and optional customer veto.

`{site}` includes opaque IDs and canonical `hostname,siteCollectionUUID,webUUID`
IDs; `{web}` is a tenant root, managed path, or nested subsite on a configured host.
`{id}` is a single resource identifier. Paths below are relative to Graph `/v1.0`
unless a version is explicitly shown; SharePoint REST paths are relative to the
configured tenant host.

Graph operation names also accept the exact `microsoft.graph.` namespace emitted
by the crawler's pinned Java SDK 5.80.0, alongside unqualified continuation-link
forms. The checked-in SDK request fixture records URLs produced by the real
`RequestBuilder.buildRequest().getRequestUrl()` methods for site discovery/delta,
drive/group delta, sensitivity extraction, and all five corpus reports. Unit and
gateway tests consume the same captured URLs.
Reserved operation names cannot match generic resource IDs. Specific discovery
and delta routes retain their own restrictions and customer-hook rule names.

| Crawl work | Allowed operation |
| --- | --- |
| Site discovery/search | GET `/sites`, `/sites/getAllSites` |
| Site lookup and subsites | GET `/sites/{site}`, `/sites/{hostname}:{path}`, `/sites/{site}/sites` |
| Site changes | GET `/{v1.0,beta}/sites/delta` |
| Drives and columns | GET `/sites/{site}/{drives,columns}`, `/sites/{site}/lists/{id}/columns` |
| List content and versions | GET `/sites/{site}/lists/{id}/items[/{id}]`, with selected fields and version expansions |
| List changes and permissions | GET `/{v1.0,beta}/sites/{site}/lists/{id}/items/delta`, `…/items/{id}/permissions` |
| Drive metadata, changes, versions, ACLs | GET `/drives/{id}`, `/drives/{id}/root`, `/drives/{id}/root/delta`, `/drives/{id}/items/{id}`, `…/permissions` |
| File and OneNote V2 binary content | GET `/drives/{id}/items/{id}/content`, `…/versions/{id}/content`, with an optional signed `Range: bytes=0-N` |
| Welcome-page and OneNote mapping | GET `/shares/u!{base64url}/{listItem,driveItem}` |
| Tenant users and groups | GET `/users[/{id}]`, `/groups[/{id}]`, `/groups/delta`, `/groups/{id}/{members,owners,transitiveMembers}` (including user casts), `/users/{id}/transitiveMemberOf/microsoft.graph.group`, `/users/{id}/photo/$value` |
| Sensitivity labels | GET `/security/dataSecurityAndGovernance/sensitivityLabels`; empty POST `/drives/{id}/items/{id}/extractSensitivityLabels` |
| Activity and insights | GET `/drives/{id}/activities`, `/sites/{site}/lists/{id}/activities`, `/users/{id}/insights/{used,shared}` |
| Optional corpus statistics | GET the five exact `/reports/get…(period='D7')` functions enumerated in the policy |
| Welcome pages, crawl settings, site admins/groups | GET `{web}/_api/web`, `…/{nocrawl,EffectiveBasePermissions,SiteUsers,SiteGroups}` |
| Root site collection | GET `{web}/_api/site/rootWeb` |
| REST lists, items and ACLs | GET `{web}/_api/web/lists`, `…/lists(guid'{uuid}')`, `…/lists('{uuid}')/items[('{id}')]`, `…/lists('{uuid}')[/items({id})]/roleassignments` |
| Web parts | GET `{web}/_api/web/GetFileById('{uuid}')/GetLimitedWebPartManager(scope=1)/WebParts`; POST the corresponding `/ExportWebPart` with exactly `{"webPartId":"{uuid}"}` |
| Batched web-part export | POST `{web}/_api/$batch`, at most 15 same-host, same-site export operations with individually validated JSON bodies |
| List webhook lifecycle | POST `/subscriptions`, PATCH `/subscriptions/{uuid}` |

## OneDrive and Outlook discovery

The policy also allows the following bodyless Graph GET operations.

- OneDrive `/users/{id}/drives`, including the crawler's `$select=id,name,webUrl,owner`
  and `$expand=list`, plus continuation queries.
- Outlook `/users/{id}/mailFolders`, `/users/{id}/mailFolders/{folder}` and
  `.../{folder}/childFolders`, with selection and paging. Folder identifiers support
  URL-encoded base64 padding and well-known names such as `deleteditems`.

These reads do not authorize folder mutations, message/calendar APIs, mailbox delta,
message expansions, or Outlook subscriptions. Complete O365/OneDrive crawls still
require endpoint qualification. The configured profile selects the app credentials;
the proxy does not infer credentials from the URL.

## Query, header, and body constraints

Each operation lists its permitted query keys. OData field selections, expansions,
filters, and paging values vary with tenant columns and Microsoft continuation
links; their values have bounded syntax rather than a fixed query.
Expansions additionally follow an explicit per-operation relationship tree. Only
nested `$select` and `$expand` are supported; wildcard expansion, `$levels`, and
unlisted relationships are denied, including unrelated directory resources. User
expansion supports the default `manager` relationship; additional configured user
relationships require an explicit policy addition.
Duplicate keys, unknown keys, malformed escapes and control characters are denied.
Site names may contain UTF-8 escapes or escaped spaces; escaped path separators,
unreserved aliases, double decoding, and dot segments are denied.

Graph accepts the SDK's `Accept: */*` as well as `application/json`; content,
photos, and reports have their own response types. The crawl's delta `Prefer`
values and `includesecuritywebhooks` are explicit. A nonempty `Range` participates
in the signature and is permitted only on file-content reads. Requests without
Range retain the original version-1 signing fixture. Callers must provide an exact,
signed Content-Length (including `0` on empty requests).

Most operations have no body. The allowed exceptions are the specific read-only
web-part export POST, its structurally validated MIME changesets, and list
subscription creation/renewal. The full body is signed, passed to authorization,
and limited to 128 KiB; the authorization envelope is limited to 256 KiB. The
gateway patch installs the route deadline before CEL inspects a body, so incomplete
bodies cannot wait indefinitely before authorization.

## Subscription destinations

Configure exact callback URLs separately for each credential profile:

```yaml
profiles:
  primary:
    # Other existing profile fields...
    notification_urls:
      - https://crawler.example.com/datasources/microsoft/webhook/o365sharepoint
```

With no `notification_urls`, creation and renewal are denied. The caller cannot nominate an
unconfigured callback or subscribe to Outlook/Teams resources. Only `updated`
notifications for SharePoint lists are allowed. PATCH accepts an expiration and
an optional matching subscription ID; it cannot change resource or destination.
Before releasing a renewal token, authorization performs an uncached HTTPS GET
of the existing subscription with the selected profile's Graph token. Its ID,
`updated` change type, SharePoint-list resource, and exact currently configured
callback must match. The private lookup verifies TLS using `microsoft.ca_bundle`,
rejects redirects, and limits the response to 64 KiB within one second. Lookup
failure denies renewal. This metadata GET is private to authorization; callers
cannot use the proxy to read arbitrary subscriptions.
Callbacks require HTTPS and cannot contain credentials, query strings, fragments,
or nonstandard ports. No callback is contacted by the proxy itself.

## Scope and qualification

This is a greenlist for the application-authenticated SharePoint Online crawler.
Legacy OneNote V1 uses per-user delegated tokens and `/me/onenote`; it continues
to require its separate delegated authentication path. OneNote V2 uses the drive
and share-mapping paths above. SharePoint on-premises, federated/live search,
MCP/action mutations, and unrestricted Graph batches are outside this crawl policy.

Graph file-content reads use the [private download relay](configuration.md#file-downloads),
including versioned and ranged reads. Temporary URLs stay inside the proxy and require
exact per-profile `download_hosts`. Other redirects, including CSV reports, remain denied.
Real-tenant qualification and deployment remain integration work.

`tests/unit/test_crawl_policy.py` exercises representative crawl requests,
rejects mutations on the read paths, and checks batch members, callback fields,
and signature integrity. `tests/integration/test_gateway.py` also sends discovery,
pagination, content, MIME changesets, subscription bodies, and malformed bodies
through the patched gateway against local HTTPS mocks.
