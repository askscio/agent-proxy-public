# Configuration and service contracts

`agent-proxy --config /config/service.yaml` loads trusted operator configuration
at startup. Configuration/signing-key changes require restart; credential contents
are re-read on each token lookup to detect rotation and fail closed on provider
failure. Runtime secret state and token caches are process-local and ephemeral.

Example shape (values are illustrative, not a deployment recipe):

```yaml
policy_file: /app/policies/microsoft.yaml
secret_provider: gcp
profiles:
  O365SHAREPOINT:
    tenant_id: 11111111-1111-1111-1111-111111111111
    client_id: 22222222-2222-2222-2222-222222222222
    secret_reference: projects/PROJECT/secrets/microsoft-app/versions/latest
    hosts:
      graph.microsoft.com: graph
      contoso.sharepoint.com: sharepoint
    download_hosts:
      - contoso.sharepoint.com
    notification_urls:
      - https://crawler.example.com/datasources/microsoft/webhook/o365sharepoint
    scopes:
      graph: https://graph.microsoft.com/.default
      sharepoint: https://contoso.sharepoint.com/.default
signers:
  glean-crawler:
    public_key_file: /config/crawler_public.pem
    profiles: [O365SHAREPOINT]
customer_hook:
  url: https://policy.example.com/check
  timeout: 0.5
```

The signing client selects a profile and sends the key ID of a trusted signer.
Register each profile in `profiles` and allow it under the corresponding key in
`signers`. Configure the client with the same profile name and signer key ID.
The standalone harness uses its own explicit `primary` profile and `local` signer.

Omit `customer_hook` to disable it. A configured hook must never fall back to allow
if unreachable. Microsoft authority defaults to `login.microsoftonline.com`,
with system certificate roots. Only the local harness overrides authority and CA.
TLS verification cannot be disabled. Profile application/tenant IDs must be UUIDs;
each scope must match its configured destination (`https://HOST/.default`).

Graph site metadata accepts opaque site IDs or the canonical
`hostname,siteCollectionUUID,webUUID` form. Dot segments, ambiguous encodings and malformed composite IDs are denied. Escaped
site names are supported. The [crawl inventory](sharepoint_crawl.md) lists all
operations, query/header constraints, and exact callback configuration.

## File downloads

`download_hosts` is an optional per-profile list of exact HTTPS hostnames, empty by
default. Populate it with the tenant's approved download destinations; wildcards,
HTTP, alternate ports, userinfo, and fragments are rejected. A Graph content read
requires this setting even when Graph returns bytes without a redirect.

The gateway routes `GET /v1.0/drives/{drive}/items/{item}/content` and
`.../versions/{version}/content` to the private Python download relay. It preserves
the original authority, path, query, headers, and signature. The relay runs the same
signature, operation-policy, and customer-hook checks before acquiring a Graph token.
It follows at most three redirects, verifies TLS on every hop, and sends the token
only to the original Graph URL. Redirect requests carry only Accept, identity
Accept-Encoding, and the signed Range when present. Cookies, signatures, and tokens
are never forwarded to a download destination, even if it uses the same hostname.
Temporary URLs never leave the proxy; Location and Set-Cookie are not returned.

Responses stream without buffering the file, under a 170-second total deadline
(30-second read timeout, 5-second connect timeout). The gateway route allows 180
seconds so the relay can fail first. Range reads must return matching 206 content;
truncated or excessive bodies abort the stream. Graph errors keep their upstream
status without a proxy marker; temporary download URL errors become marked proxy
failures so they cannot trigger source deletion. Midstream failures abort the
connection and must not be treated as successful downloads.

## Secrets and tokens

A secret is UTF-8 JSON with exactly `certificate` and `private_key`, both PEM
strings. The certificate must match the private key. An encrypted key is currently
unsupported. The development adapter reads a mounted JSON file; the GCP adapter
uses Application Default Credentials and `access_secret_version` (5-second timeout,
no SDK retry), verifies the payload checksum, and keys rotation by resolved version
and content digest. Grant the deployed workload access to the configured Secret Manager secret.

For AWS, set `secret_provider: aws` and use the full Secrets Manager ARN as each
profile's `secret_reference`, for example
`arn:aws:secretsmanager:eu-central-1:123456789012:secret:microsoft-app-AbCdEf`.
Store the credential JSON as the secret's `SecretString`. All configured secrets
must be in the SDK client's region. Set `AWS_DEFAULT_REGION` in the service
environment if the runtime does not already set it. The SDK uses the workload's
AWS credentials; on Fargate, grant the ECS task role `secretsmanager:GetSecretValue`
on the configured secret ARNs and `kms:Decrypt` on the key if it is customer-managed.
Provide network access to the regional Secrets Manager endpoint, for example via
a VPC interface endpoint. Deployment configuration carries only the ARN.

The AWS adapter reads `AWSCURRENT` with one SDK attempt, a one-second connect
timeout, and a one-second read timeout. It uses the returned `VersionId` to
invalidate cached tokens when `AWSCURRENT` moves. Keep the ARN stable when rotating
the Microsoft certificate. The gateway's TLS interception CA is configured separately.

The standard ECS task role, supplied through `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`,
refreshes in a background worker. The service starts before the first role credentials
arrive and stays unready until AWS access is available. During a refresh failure, it
can still read Secrets Manager with the last valid role credentials until they expire.
Every token lookup still reads `AWSCURRENT`, so a denied secret read rejects the request
even if a Microsoft token is cached. Other AWS credential sources retain the SDK's
default behavior.

The fake adapter exists for dependency injection in unit tests; it cannot be
selected accidentally through deployment configuration. Local containers use a
file of newly generated disposable material and a fake HTTPS token endpoint.

MSAL 1.x performs discovery and certificate client-credentials token acquisition.
The current PEM adapter uses MSAL's supported SHA-1 certificate thumbprint/RS256
assertion convention (`x5t`). The local fake verifies the assertion generated
by MSAL. Verify certificate authentication in your Microsoft test tenant before
deploying.

Caches distinguish profile, tenant, client/application, resource audience, and
credential version. A per-profile lock coalesces concurrent refreshes. Tokens are
refreshed 60 seconds before expiration. Provider failure denies even if a previous
token remains cached; refresh failure does not serve an expired or old-version token.
No credentials are baked into the runtime image or stored persistently by MSAL.

## Customer policy

After signature and Glean policy validation, POST the following immutable context
to the configured hook:

```json
{"method":"GET","authority":"graph.microsoft.com","target":"/v1.0/sites/site-id?$select=id,webUrl","headers":{"accept":"application/json","content-type":"","content-length":"0","prefer":""},"profile":"O365SHAREPOINT","rule":"graph_site_metadata"}
```

The hook receives no token, signature, private key or certificate. Its only valid
response is HTTP 200 with exactly `{"allow": true}` or `{"allow": false}`.
Additional fields, non-booleans, duplicate keys, redirects, responses above 1024
bytes, exceptions and total timeouts deny. The hook cannot change a request,
choose credentials, or override an earlier denial.

## Management and observability

- Private `GET /healthz`: process health and package version, no credential lookup.
- Private `GET /readyz`: returns 200 only if all configured profile/resource tokens can be
  obtained. Returns 503 with `{"ready":false}` on dependency failure.
Both health endpoints are private to the authorization service. The CONNECT gateway
routes only configured Microsoft destinations and exposes no management endpoint.
Callers learn about unavailable profiles or credentials from their API requests.

Denials use fixed reason codes such as `invalid_signature`, `profile_denied`,
`path_denied`, `query_denied`, `headers_denied`, `body_denied`, `customer_denied`,
`subscription_denied`, `subscription_unavailable`,
`download_denied`, `download_redirect_denied`, `download_response_invalid`, `download_unavailable`,
`customer_policy_unavailable`, `secret_unavailable`, `secret_invalid`,
`token_unavailable`, and `token_lifetime_too_short`. Policy/signature failures are
403; dependency failures are 503 internally. Proxy-origin HTTP errors carry
`x-glean-agent-proxy-error: proxy_error`. The fixed marker covers policy denials,
missing routes, unavailable authz/token/secret dependencies, upstream connection
and TLS failures reported over HTTP, and blocked redirects. Connection or client
TLS failures without an HTTP response must also fail closed. Gateway error status/body may differ;
clients must check marker presence before Microsoft 403/404 or deletion handling,
and must never fall back to a direct credential-bearing request. Clients should
retain the fixed code rather than log response bodies as diagnostic reasons.

Real upstream responses have this header stripped, including upstream 403, 404,
429, and 503 responses. The marker cannot be supplied by Microsoft or another
upstream to impersonate a proxy error. The gateway source patch marks native errors
at its final response boundary: route transformations alone do not run for all
early authorization and routing failures.

Application logs contain event/rule/reason only. Dependency debug logging and HTTP
access logging are disabled. Gateway log level is pinned to INFO in the harness;
do not enable debug/trace in a credential-bearing deployment without auditing its
logging. The suite scans all service logs for exercised token and key material.

## Gateway trust boundary

The authz service is a private credential injection API. Keep it on a private
network; clients contact the CONNECT gateway. The gateway removes the signature
before forwarding and consumes the authz response Authorization header internally.
The HTTPS customer hook and token endpoint verify certificates and hostnames.
The gateway verifies the upstream certificate and hostname independently of the
client's trust in the interception CA. The CA private key is also customer-managed
material in a deployment; local fixtures are disposable and never production keys.

The renderer uses public certificate roots for upstream TLS by default, separately
from the interception CA trusted by the caller. Only the local harness passes
`--upstream-ca` / `upstream_ca` to trust its disposable Microsoft mock CA. Never use
the interception CA as the production upstream root. Cloud hosting, CA issuance,
private connectivity, ingress limits, and image publication are separate deployment work.

## Fargate gateway CA bootstrap

Store a dedicated interception CA as a separate Secrets Manager `SecretString`.
Its JSON has exactly `certificate` and `private_key`, both PEM strings. The certificate
must be currently valid and marked as a CA. If it has a key usage extension, it must
permit certificate signing. The pinned gateway requires a nonempty subject with
one attribute per relative distinguished name and unique attribute types. Use a
matching unencrypted RSA private key of 2048–8192 bits and a certificate whose
public-key algorithm is `rsaEncryption`. Use UTF8String, PrintableString, IA5String,
BMPString, T61String, or UniversalString for subject attributes. If the CA declares
extended key usage, include TLS server authentication. Any DNS name constraints
must permit all configured gateway hosts. Configure Glean to trust the public CA
certificate and restrict use of the private key to the gateway task.

Run the following containers in the same `awsvpc` task. An ECS task definition and
customer networking are still required for deployment.

| Container | Startup and mounts |
| --- | --- |
| `gateway-ca-init` | Use the Python runtime image with command `agent-proxy-gateway-bootstrap`. Run as UID 0 with permission to change file ownership. Mount a fresh task volume at `/run/agent-proxy` with write access. Set `AGENT_PROXY_GATEWAY_CA` through ECS `secrets[].valueFrom` using the CA secret ARN. Set `AGENT_PROXY_GATEWAY_HOSTS` to a JSON array of exact lowercase DNS names derived from the same profile host inventory as the authorization service. The bootstrap exits after writing the files. |
| `authz` | Run `agent-proxy --config-env --host 127.0.0.1`. Supply nonsecret JSON configuration with `AGENT_PROXY_SERVICE_CONFIG` and each trusted signer's public key as `public_key_pem`. Its task role reads the Microsoft application secret. Configure a container health check against `http://127.0.0.1:9000/healthz`. |
| `gateway` | Use the gateway image as UID/GID `65532:65532`. Depend on `gateway-ca-init` with ECS condition `SUCCESS` and `authz` with condition `HEALTHY`. Mount the bootstrap volume read-only at `/run/agent-proxy` and start with `-f /run/agent-proxy/gateway/gateway.yaml`. Expose only the CONNECT port, `13002`. |

Make the init container nonessential so it can complete successfully before the
gateway starts. The bootstrap writes `gateway.yaml`, `ca.pem`, and `ca.key` together
in a new directory accessible only to the gateway user. Missing, invalid, or
mismatched CA material fails startup. The gateway calls authz on `127.0.0.1:9000`
and continues to use public roots for upstream TLS. The test harness alone passes
`--test-upstream-ca` for its separate mock upstream CA.

Grant the ECS **execution role** `secretsmanager:GetSecretValue` on the CA secret
and `kms:Decrypt` if it uses a customer-managed KMS key. ECS injects that secret
only into the init container. The gateway reads the resulting files, and the authz
container needs no CA volume or CA secret permissions. Keep secret values out of
task definitions, Terraform inputs and state, and container images.

ECS fetches the injected secret at startup. To rotate the CA, coordinate the public
trust change with Glean and launch new tasks with fresh volumes. Existing tasks use
the CA they loaded at startup. Overlapping old and new tasks requires clients to
trust both CAs during the rollout.

The [AWS sandbox module](../terraform/aws/README.md) renders this configuration
from the credential profiles and public signing keys. The authorization service
also supports a mounted YAML file through `--config`. Use one of `public_key_file`
or `public_key_pem` for each signer.
