# Request signing v1

The request signing key authenticates the caller; it is separate from datasource
credentials. Signing authenticates any method and body. The configured proxy policy
decides which destinations, operations, headers, and body shapes are permitted.

This is an unreleased contract: callers and verifiers must update together. There
is no compatibility mode for the earlier hostname-only/selected-header format.

Send `x-agent-signature: <JWT>`. Only RS256 is accepted. The protected JWT header
has exactly `alg=RS256`, `kid=<configured signer>`, and `typ=agent-proxy+jwt`.
The claims have exactly these fields:

| Claim | Value |
| --- | --- |
| `v` | integer `1` |
| `aud` | `glean-agent-proxy` |
| `iat`, `exp` | integer UTC epoch seconds; positive lifetime at most 60 seconds |
| `profile` | explicit configured profile allowed for this signing key |
| `method` | exact uppercase HTTP method |
| `authority` | lowercase destination hostname and explicit numeric port; HTTPS defaults to `443`; IPv6 hosts are bracketed |
| `target` | exact path and query string as sent; no URL reordering or decoding |
| `headers` | lowercase application-header names mapped to SHA-256 of each exact UTF-8 value; absent headers are omitted |
| `body_sha256` | lowercase hexadecimal SHA-256 of request body bytes |

Most enabled operations are empty-body reads. The [crawl policy](sharepoint_crawl.md)
also permits an empty sensitivity-extraction POST, validated web-part exports and
batches, and constrained subscription POST/PATCH requests. The body digest always
covers the exact bytes forwarded. An exact Content-Length is required; chunked
input is rejected. Bodies are limited to 128 KiB and the gateway installs its route
deadline before buffering for authorization.

`Host` is bound through `authority`. Hashing header values avoids copying credentials
or other sensitive values into the JWT; adding, removing, or changing an application
header invalidates the signature. Header ordering and name casing do not matter.
Duplicate headers are rejected before signing and at gateway ingress.

The excluded headers are `host`, `x-agent-signature`, `connection`, `proxy-connection`,
`keep-alive`, `transfer-encoding`, `te`, `trailer`, `upgrade`, `user-agent`,
`accept-encoding`, `traceparent`, and `tracestate`. Intermediaries can change these
transport/diagnostic fields. Policy must not use excluded headers to select an
operation, resource, credential profile, or token; framing is separately validated.
The patched gateway rejects duplicate Host before normalization; unmodified
v1.7/v1.5 do not. The acceptance tests enforce this boundary.

A signer can authenticate a POST or a destination on port 8443 without authorizing
it. The current gateway deployment still accepts only its configured HTTPS/443
destinations. The proxy policy still checks the operation. For signed requests with bodies,
clients must provide a bounded, repeatable body and send the same bytes they
signed. Recalculate the signature when retrying.

Verifier rules:

- Verify the JWS over its encoded header/payload; JSON serialization order need
  not match across languages. Compare decoded claims to the actual request.
- Reject duplicate JSON keys, unexpected claims/headers, wrong algorithms,
  unknown keys, unauthorized profiles, wrong types, and request mismatches.
- Allow at most five seconds of future clock skew; expiration has no grace period.
- Signatures are replayable until expiry. The service is stateless and has no nonce
  database. Subscription creation/renewal can therefore be repeated during that
  window. Configure callback URLs and distribute signing keys with this constraint
  in mind; this protocol does not provide write replay protection.

[signing_fixture.json](signing_fixture.json) and
[signing_body_fixture.json](signing_body_fixture.json) cover a metadata GET and a
nonempty POST on port 8443, with fixed-time signatures, public RSA keys, claims, and
verification times. The private fixture key was discarded. A
Java implementation can verify the JWS, recompute the body digest, then alter each
bound field and assert rejection. Do not verify this historical fixture using
wall-clock time; use its `verify_at` field.

Example signing CLI (run against your generated disposable local fixture):

```sh
agent-proxy-sign 'https://graph.microsoft.test/v1.0/sites/site-id?$select=id,webUrl' \
  --key .local/run.EXAMPLE/signer.key --kid local --profile primary
```

It prints JSON headers, including Content-Length, for curl or another HTTP client.
`./scripts/test_local.sh --demo` invokes this installed CLI and sends its output
through the real gateway. Signatures are short-lived credentials; do not log them.

## Application headers and bodies

`range`, `prefer`, `consistencylevel`, and custom application headers are bound by
the same digest map. Signing them does not add them to the proxy allowlist. Only
qualified file-content reads accept `Range: bytes=0-N` under the current policy.
For the CLI, use `--method POST --body request.json --content-type application/json`
to sign the bytes read once from that file. Send those exact bytes unchanged.
