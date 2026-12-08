# Gateway qualification

## Local test history

**Download relay qualification: 671 local gateway/unit cases passed**, including
full/ranged/versioned downloads, approved-host redirects, error provenance, TLS
hostname verification, and credential isolation.

**Signing and discovery qualification, 2026-11-18 UTC: 636 local
gateway/unit cases passed on `v1.7.0-agent-proxy.3`.** Explicit profiles, generic
method/header/body signatures, OneDrive drive discovery, Outlook folder reads,
and zero-forwarding policy denials are covered. Credential log scans and Ruff pass.

**SharePoint crawl greenlist evidence, 2026-11-16 UTC: 556 local Python tests and
3 gateway Rust regressions passed.** `./scripts/test_local.sh` exercised the
patched `v1.7.0-agent-proxy.2` gateway, including incomplete fixed-length and
stalled chunked-body deadlines, captured Java SDK 5.80.0 request URLs, bounded
expansion trees, subscription metadata checks before renewal, and reserved-operation
routing with the correct customer-hook names. The build verified revision
`26f5aebe99a36a037fe54f8080a608aca5547e15+duplicate-host+body-deadline`.
The service-log credential scan, Ruff lint/format checks, and `git diff --check`
also passed. This is local HTTPS mock qualification; hosted CI and a Microsoft
tenant crawl remain separate checks.

**Initial local qualification: 109 local tests passed on the patched v1.7 gateway.**
The expanded crawl greenlist and body support are described in
[SharePoint crawl coverage](sharepoint_crawl.md).
Duplicate-Host rejection is enforced before normalization. No acceptance
requirement has been waived. Hosted CI results are tracked in GitHub Actions.

Final local evidence recorded on 2026-11-13 (America/Los_Angeles), Linux amd64, Docker/Compose v5, Python 3.12:

| Run | Result |
| --- | --- |
| Python unit suite | 64 passed |
| Patched gateway Rust regressions | 3 passed |
| Patched v1.7.0-agent-proxy.1, full suite | 109 passed |
| Unmodified pinned v1.7.0, identical full suite | 104 passed, 5 duplicate-Host failures |
| Unmodified pinned v1.5.0, identical full suite | 104 passed, 5 duplicate-Host failures |
| Patched v1.7 standalone signing CLI/demo | Graph read 200; forbidden subscriptions read 403; exactly one upstream call |
| All service-log scans | Passed: no exercised access tokens/signatures/private-key markers |
| Ruff lint and formatting | Passed |
| Hosted GitHub Actions | Configured for push/PR; see Actions for the commit result |

Upstream image digests are in [`docker/versions.env`](../docker/versions.env).
The default is now the explicitly patched local `v1.7.0-agent-proxy.3` build.
The runner resolves its immutable Docker image ID before starting the containers.
`--upstream` and `--baseline` run unchanged v1.7.0/v1.5.0 images and retain the
strict duplicate-Host failures. There is no silent downgrade.

## Duplicate Host validation

The local fix checks for a second Host value **before** `HeaderMap::remove`, then
maps normalization failures to HTTP 400. Both identical and conflicting values
are rejected, including mixed-case header names and absolute request targets.
Three Rust unit tests protect the normalization boundary, and additional raw-wire
acceptance cases check rejection before customer hooks, tokens, or upstream calls.

[`reject_duplicate_host.patch`](../docker/gateway_patches/reject_duplicate_host.patch)
is applied by [`Dockerfile.gateway`](../docker/Dockerfile.gateway) to source commit
`26f5aebe99a36a037fe54f8080a608aca5547e15`, verified against archive SHA-256
`7ce83a53e1bb8cc9a5a057ed09c568e7969c769bf6bfbbd3543973f9e11742d4`.
The Rust compiler image and upstream runtime image are digest-pinned. Cargo uses
upstream's unchanged lockfile and default crypto/allocator features. The build
runs the three Rust regressions and uses the `ci` development profile without the
admin UI. It is a local qualification image, not a production release artifact.

The patch is intentionally small and removable. Once a released gateway rejects
duplicate Host, rerun the strict suite, pin that image, and remove the local build.
No upstream PR or registry publication has been performed. Required CI runs the
patched build; manually dispatched CI also runs strict upstream comparisons,
which remain failing diagnostics until the upstream releases include the fix.

## Body buffering for the expanded crawl greenlist

The original adapter supported only empty requests because eager CEL body
inspection ran before the route deadline. The `bound_authz_body.patch` now installs
the selected route's deadline on the body before CEL inspection. The renderer
passes the actual body to authorization; both gateway buffering and policy enforce
128 KiB, and signatures bind the body bytes. The new gateway is explicitly tagged
`v1.7.0-agent-proxy.2`.

Body-carrying operations are limited to validated web-part exports/changesets and
list-subscription creation/renewal. The existing incomplete fixed-length and
stalled chunked-body regressions remain part of the strict gateway suite, alongside
new successful body forwarding and rejection-before-upstream cases. See the crawl
inventory for callback requirements and limits of the local mock qualification.

## Other locally verified behavior

| Requirement | Local evidence |
| --- | --- |
| CONNECT/interception/injection | Signed Graph and SharePoint reads traverse the actual gateway and receive distinct audience/profile tokens |
| Signatures and allowlist | Wrong/expired signatures, unknown profiles, destination/method/path/query/header/body violations never reach the upstream |
| Customer hooks | Policy runs first; allow/deny/error/timeout/mutation attempts tested; no secret/signature in context |
| Dependency failures | Unreachable authz, failed hook, invalid secret and failed token acquisition deny without upstream calls |
| MSAL | Real library discovery/assertion/client-credentials flow tested over fake HTTPS, plus controlled responses for opaque tokens, errors, redirects, header injection |
| Secret adapters | File rotation; mocked GCP version resolution, CRC32C check and SDK failures; matching key/cert validation |
| Cache isolation | Profile/application, tenant, audience, version, expiry, refresh coalescing and rotation tested |
| Private readiness | Profile/resource token availability and dependency failures tested; management routes denied through CONNECT; no credentials or token roles exposed |
| TLS | Trusted successful requests; wrong client trust, wrong client hostname, wrong upstream CA and wrong upstream hostname fail |
| Dynamic destinations | Unknown hosts, loopback/link-local destinations and CONNECT to a private nonstandard port cannot select the admin path |
| Redirects | Graph file-content redirects relayed only to approved HTTPS hosts without forwarding credentials; other upstream 3xx become 502; temporary URLs never returned |
| Logs | Token/signature markers collected from actual runs and scanned across all service logs at supported INFO level |
| Cleanup | Runner removes its project containers and network on success or failure |

The Graph read tests include real-shaped composite site IDs. Signature rejection
also covers a valid-looking request signed by a different RSA key using the trusted
key ID.

The mock uses actual HTTPS, verifies MSAL client assertions, records upstream
calls, and validates token audience against the request's destination. These tests
prove controlled behavior, not real Microsoft/GCP compatibility or cloud hosting.
The fixtures include private test material only under ignored `.local`; do not
upload those directories as CI artifacts.

## Completion checklist

- [x] Standalone application, lockfile, runtime image and local mocks.
- [x] Signing CLI, public Java verification fixtures, explicit operation allowlist.
- [x] Secret adapters, MSAL tokens, rotation/cache isolation, hook and private readiness.
- [x] Repeatable one-command suite and demo, with cleanup and credential log scans.
- [x] Identical v1.7/v1.5 comparison; upstream images/source/compiler pinned.
- [x] CI workflow configured to run the strict suite.
- [x] Validate the patched gateway against the full acceptance suite (109 passed).
- [x] Configure hosted CI to build and test the patched image on push/PR.
- [ ] Confirm hosted CI completes successfully for the published commit.

## Crawler gateway contract

The gateway exposes only configured Microsoft destinations. Private health and readiness
endpoints remain inaccessible through CONNECT; `/capabilities` is not implemented.
Rotation and concurrent-refresh tests exercise actual signed API requests.

The final-response gateway patch marks native proxy failures, including early
authorization/routing failures and upstream TLS errors. The private service marks
its own failures; data routes strip upstream attempts to spoof the marker and
mark blocked redirects. Real upstream 403/404/429/503 responses keep their source
semantics. Public upstream roots are the renderer default; the isolated harness
explicitly selects its disposable CA.
