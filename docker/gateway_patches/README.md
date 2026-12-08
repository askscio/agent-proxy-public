# Gateway patch provenance

`reject_duplicate_host.patch` applies to agentgateway v1.7.0, commit
`26f5aebe99a36a037fe54f8080a608aca5547e15`. The upstream source included in
these patches is distributed under the [Apache 2.0 license](LICENSE.agentgateway).

The patch rejects a second Host value before normalization discards it, returns
HTTP 400 for malformed normalization input, and adds three Rust unit tests. It
changes no request allowlist, signature logic, credential selection, or TLS policy.

`../Dockerfile.gateway` verifies the upstream source archive SHA-256, applies this
patch, runs its Rust tests, and builds the binary with upstream's locked Cargo
dependencies. The compiler and runtime base images are digest-pinned. The resulting
image is labeled `v1.7.0-agent-proxy.3`; the local test runner uses its immutable
image ID. The image includes the upstream Apache-2.0 license.

This is a development/qualification build using upstream's `ci` profile, default
crypto and allocator features, and no embedded admin UI. No container-registry publication or upstream PR is included. Replace it with a pinned upstream release once that release
passes the complete duplicate-Host and proxy acceptance suite, then remove this
patch and the custom build step.


`proxy_error_marker.patch` applies after the duplicate-Host patch to the same pinned
source. It adds `x-glean-agent-proxy-error: proxy_error` to non-upstream failures at
the final response boundary, after response policies. Authorization runs before
route transformations are registered, so a transformation-only configuration
cannot identify every denial or unavailable dependency. The patch preserves HTTP
status/body and does not include exception text in the marker.

The data-route response header filter removes that header from actual upstream
responses; the redirect conversion explicitly marks its synthetic 502. The private
authorization service marks its own failures. Black-box Docker tests cover authz-down,
policy/profile rejection, secret/token failure, missing management routes, upstream
TLS failure, redirect blocking, and spoofed markers on upstream 200/403/404/429/503.
The upstream replacement must pass these cases as well as duplicate Host rejection
before either patch can be removed.


## Authorization body deadline

`bound_authz_body.patch` applies to the same pinned source. It installs the selected
route request deadline on the body before eager CEL request-body inspection. This
uses upstream's existing body deadline support and closes the pre-policy buffering
gap exercised by incomplete fixed-length and stalled chunked-body integration tests.
All three patches are applied and rustfmt-checked by `Dockerfile.gateway`; the combined
image is labeled `v1.7.0-agent-proxy.3`.

The Cargo target cache is locked for the entire test/build/copy step. Entry crates
and the upstream build-info script are refreshed before compilation because other
checkouts may have left newer artifacts in that cache. The build also checks the
resulting binary's revision against the requested revision before copying it into
the runtime image.
