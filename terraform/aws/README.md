# AWS Fargate sandbox

This module runs one private Agent Proxy task for an AWS smoke test. A test
client connects directly to the task's private address. The service replaces
tasks as needed, so that address can change.

## Prerequisites

- An existing VPC and private IPv4 subnets with DNS and HTTPS access to Microsoft,
  Secrets Manager, CloudWatch Logs, and the image registry. For ECR, the subnet
  also needs access to the registry's S3 image layers. Supply the security group
  of a test client that can reach the subnets.
- Two Linux AMD64 images in a registry the task execution role can pull from.
  The authorization image must contain `--config-env` and
  `agent-proxy-gateway-bootstrap`. Use the patched gateway built by
  `docker/Dockerfile.gateway` or a replacement that passes the
  [full gateway qualification suite](../../docs/qualification.md). Supply both
  images by digest.
- A test interception CA secret and one or more test Microsoft application
  secrets in the same region as the task. Use the
  [documented PEM formats](../../docs/configuration.md#fargate-gateway-ca-bootstrap)
  and configure the Microsoft test tenant to accept the application certificate.
- The test crawler's RSA public signing key in SubjectPublicKeyInfo or PKCS#1 PEM
  format. Keep the matching private key and a copy of the public interception CA
  certificate on the test client.

Terraform sends the CA ARN through ECS secret injection and grants the task
execution role access to it. The running task role can fetch only the configured
Microsoft secrets. Set `gateway_ca_kms_key_arn` or
`microsoft_secret_kms_key_arns` for secrets encrypted with a customer-managed key,
and ensure its key policy allows the corresponding role. The task definition and
Terraform state contain public configuration and secret references.

The task security group accepts TCP 13002 from the supplied client security
groups. Outbound TCP 443 uses the existing subnet routing and egress controls.
Set `https_egress_ipv4_cidrs` if the sandbox routes HTTPS through a restricted
set of IPv4 destinations. For custom VPC DNS, set `dns_resolver_ipv4_addresses`
to the resolver IPs. The module opens TCP and UDP 53 to those addresses.
AmazonProvidedDNS works without a security group DNS rule. The gateway's host list
and token audiences come from the same profile settings. Authorization binds to
task-local loopback. ECS checks the authorization health endpoint and the
gateway's CONNECT listener before counting the task as healthy.

## Validate and deploy

Run the following from `terraform/aws`. The tests use a mocked AWS provider.

```sh
terraform init
terraform validate
terraform test
```

Copy `sandbox.tfvars.example` to `sandbox.tfvars` and replace the example values,
including the public signing key and image digests. Select your sandbox AWS
credentials and region before planning. The default resource prefix is
`agent-proxy-sandbox`.

```sh
terraform plan -var-file=sandbox.tfvars -out=sandbox.tfplan
terraform apply sandbox.tfplan
```

Rotate Microsoft credentials within the existing secret ARN when possible. If
a rollout changes secret or KMS key ARNs, include the old ARNs under
`previous_revision` in the same apply. Its fields are `gateway_ca_secret_arns`,
`gateway_ca_kms_key_arns`, `microsoft_secret_arns`, and
`microsoft_secret_kms_key_arns`. Keep the old secrets, key policies, and these
grants in place until the old tasks have drained and the rollback window has
closed. ECS task definitions remain registered so you can roll back to an
earlier revision. After the rollback window, remove the retained grants with a
subsequent apply and deregister unused task definition revisions in ECS. This
also applies when tearing down the sandbox.

## Smoke test

Find the running task's private IPv4 address after the service stabilizes.
These commands use the deployment's configured AWS account and region.

```sh
cluster=$(terraform output -raw cluster_name)
service=$(terraform output -raw service_name)
task=$(aws ecs list-tasks --cluster "$cluster" --service-name "$service" \
  --desired-status RUNNING --query 'taskArns[0]' --output text)
aws ecs describe-tasks --cluster "$cluster" --tasks "$task" \
  | jq -er '.tasks[0].attachments[].details[] | select(.name == "privateIPv4Address").value'
```

On the test client, set `TASK_IP`, `TEST_SITE_ID`, `SIGNING_KEY` and `CA_CERT` to
the task IP, a readable test site ID, the signing private key path and the public
interception CA path. The signer ID and profile must match `sandbox.tfvars`.
Disable shell tracing before sending the request.

```sh
url="https://graph.microsoft.com/v1.0/sites/${TEST_SITE_ID}?\$select=id,webUrl"
agent-proxy-sign "$url" --key "$SIGNING_KEY" --kid sandbox --profile O365 \
  | jq -r 'to_entries[] | "\(.key): \(.value)"' \
  | curl --silent --show-error --fail --noproxy '' --proxy "http://${TASK_IP}:13002" \
      --cacert "$CA_CERT" --header @- "$url"
```

Confirm that the signed read returns the site metadata. Send the same request
without a signature and verify rejection. For startup and permission failure
checks, use dedicated sandbox secrets. An invalid CA must stop the init and block
gateway startup. A task role denied Microsoft secret access must cause the proxy
to reject the request, including after a token was cached. Check ECS service
events and the CloudWatch log group from `terraform output -raw log_group_name`.
