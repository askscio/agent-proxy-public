# Agent Proxy

Agent Proxy runs in the customer's network and lets the Glean crawler access
Microsoft Graph and SharePoint. The crawler signs each request. Agent Proxy
verifies the signature and checks the request against policy before calling
Microsoft with the customer-managed app credential.

## Start here

- [AWS sandbox deployment](terraform/aws/README.md) covers running a private
  Fargate task with registry images and AWS Secrets Manager.
- [Configuration](docs/configuration.md) explains credential profiles, trusted
  signers, secrets, and TLS trust.
- [SharePoint crawl coverage](docs/sharepoint_crawl.md) lists the supported
  operations and their constraints.

## Run from a fresh checkout

Requirements: Docker Engine with Compose v2+ (Compose v5 also works). Python 3.12
and uv are optional for host-side development. The first run downloads pinned
images/source and locked dependencies, then compiles the patched gateway. The test
containers run on an internal Docker network without internet access.

```sh
git clone https://github.com/askscio/agent-proxy-public.git
cd agent-proxy-public
./scripts/test_local.sh           # patched v1.7, entire suite, strict acceptance
./scripts/test_local.sh --demo    # signing CLI, successful read, policy denial
./scripts/test_local.sh --upstream # unmodified v1.7 comparison (strict gateway regressions fail)
./scripts/test_local.sh --baseline # unmodified v1.5 comparison (strict gateway regressions fail)
```

Each command builds the images, generates disposable TLS and signing keys, starts
the mock Microsoft/token server and services, and removes its containers/network
on exit. Output and log-scan inputs remain under ignored `.local/run.*` directories.
The suite returns nonzero for **any** failure; no skipped or expected-failure
marker masks upstream comparison failures. The first Rust build takes longer than
subsequent cached runs. `AGENT_PROXY_BUILD_JOBS` controls compilation parallelism
(default 4). This image uses upstream's development CI build profile and omits the
admin UI; it is not a production release image. The runner also scans service logs
for the credentials exercised by the run.

For Python-only development:

```sh
uv sync --frozen
uv run pytest tests/unit
uv run ruff check .
uv run ruff format --check .
```

## What is implemented

- CONNECT and TLS interception; independently verified TLS to upstream.
- Exact destination/profile/operation allowlist with default denial.
- Request-bound RS256 signatures, explicit profile selection, key-to-profile
  authorization, 60-second validity, and public Java interoperability fixtures.
- Immutable customer request context and an optional HTTPS deny-only hook.
- MSAL certificate client credentials; separate profile/audience/version caches,
  early refresh, concurrent refresh coalescing, and credential rotation.
- Development-file, in-memory fake, GCP Secret Manager, and AWS Secrets Manager
  secret adapters. Both cloud providers use versioned SDK responses; GCP also
  verifies CRC32C integrity. Cloud provider tests stub the SDKs.
- Private readiness
  and version reporting, and a fixed proxy-error response marker. Credentials are
  returned only over the private gateway/authz link.
- Digest-pinned gateway/Python/uv images, dependency lock, non-root application
  image, isolated Docker harness, signing demo, and CI configuration.

The greenlist covers SharePoint Online application-authenticated crawl operations:
Graph and REST discovery, metadata, content, permissions, identity, sensitivity
labels, activity, and list subscriptions. Web-part exports and their batches have
validated bodies; subscription destinations require an exact per-profile callback
allowlist. See [the operation inventory and constraints](docs/sharepoint_crawl.md).
It also permits OneDrive user-drive discovery and Outlook mail-folder reads;
Outlook message/calendar crawling and full O365/OneDrive qualification remain separate work.
Every request requires an explicit signature, profile, and exact Content-Length.
Graph file-content redirects are followed inside the proxy, only to explicitly configured
HTTPS download hosts, without forwarding Graph credentials or crawler signatures.
Unknown operations, content mutations, user-token passthrough, and other redirects
are rejected. CSV report redirects and legacy delegated OneNote remain separate work.

## Repository layout

| Path | Purpose |
| --- | --- |
| `src/agent_proxy/` | Policy, signatures, secrets, MSAL tokens, hooks, HTTP service |
| `policies/microsoft.yaml` | Explicit SharePoint crawl operation rules |
| `docker/` | Runtime/test images, gateway pins, isolated Compose harness |
| `scripts/` | Config/certificate generation, signing demo, test runner, log checks |
| `tests/unit/` | Request/authentication/rotation/SDK/service tests |
| `tests/integration/` | Real gateway tests against local HTTPS mocks |
| `docs/signing.md` | Signing contract and public interoperability fixture |
| `docs/configuration.md` | Profiles, secrets, hooks, readiness and trust boundary |
| `docs/qualification.md` | Evidence, gateway limitations, and deferred work |

## Deployment

The AWS sandbox runs the gateway and authorization images together in one Fargate
task. It uses the built-in policy and runs a
[one-shot CA bootstrap](docs/configuration.md#fargate-gateway-ca-bootstrap) before
starting the gateway. For deployments that use an external HTTPS customer hook,
set `customer_hook` in the [authorization service configuration](docs/configuration.md).

The local signing CLI stands in for the crawler. The mock token endpoint verifies MSAL's actual signed
client assertion before issuing disposable tokens for Graph/SharePoint audiences.

Expose the gateway as the crawler-facing endpoint. Keep `/authorize` on the
private gateway-to-authorization connection because it returns an access token.
