mock_provider "aws" {
  mock_data "aws_region" {
    defaults = { region = "eu-central-1" }
  }

  mock_data "aws_caller_identity" {
    defaults = { account_id = "123456789012" }
  }

  mock_data "aws_partition" {
    defaults = { partition = "aws", dns_suffix = "amazonaws.com" }
  }
}

variables {
  vpc_id                         = "vpc-0123456789abcdef0"
  private_subnet_ids             = ["subnet-0123456789abcdef0"]
  test_client_security_group_ids = ["sg-0123456789abcdef0"]
  dns_resolver_ipv4_addresses    = ["10.0.0.53"]
  authz_image                    = "123456789012.dkr.ecr.eu-central-1.amazonaws.com/authz@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  gateway_image                  = "123456789012.dkr.ecr.eu-central-1.amazonaws.com/gateway@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  gateway_ca_secret_arn          = "arn:aws:secretsmanager:eu-central-1:123456789012:secret:gateway-ca-AbCdEf"
  gateway_ca_kms_key_arn         = "arn:aws:kms:eu-central-1:123456789012:key/11111111-1111-1111-1111-111111111111"
  microsoft_secret_kms_key_arns  = ["arn:aws:kms:eu-central-1:123456789012:key/22222222-2222-2222-2222-222222222222"]

  profiles = {
    O365 = {
      tenant_id  = "11111111-1111-1111-1111-111111111111"
      client_id  = "22222222-2222-2222-2222-222222222222"
      secret_arn = "arn:aws:secretsmanager:eu-central-1:123456789012:secret:microsoft-app-AbCdEf"
      hosts      = { "graph.microsoft.com" = "graph", "sandbox.sharepoint.com" = "sharepoint" }
    }
  }
  signers = {
    sandbox = {
      public_key_pem = "-----BEGIN RSA PUBLIC KEY-----\nVEVTVC1QTEFDRUhPTERFUg==\n-----END RSA PUBLIC KEY-----"
      profiles       = ["O365"]
    }
  }
}

run "private_task" {
  command = plan

  assert {
    condition = toset([
      for rule in values(aws_vpc_security_group_egress_rule.dns) :
      "${rule.cidr_ipv4}:${rule.ip_protocol}:${rule.from_port}-${rule.to_port}"
    ]) == toset(["10.0.0.53/32:tcp:53-53", "10.0.0.53/32:udp:53-53"])
    error_message = "Custom DNS egress must allow only TCP and UDP 53 to the configured resolver IPs."
  }

  assert {
    condition = (
      aws_ecs_service.proxy.desired_count == 1 &&
      aws_ecs_task_definition.proxy.skip_destroy &&
      !aws_ecs_service.proxy.network_configuration[0].assign_public_ip &&
      toset([for rule in values(aws_vpc_security_group_ingress_rule.test_client) : rule.from_port]) == toset([13002]) &&
      toset([for rule in values(aws_vpc_security_group_ingress_rule.test_client) : rule.referenced_security_group_id]) == var.test_client_security_group_ids
    )
    error_message = "The sandbox must run one private task, retain prior task definitions, and limit CONNECT ingress to the supplied client security groups."
  }

  assert {
    condition = alltrue([
      for container in jsondecode(aws_ecs_task_definition.proxy.container_definitions) :
      container.name == "gateway-ca-init" ? (
        !container.essential &&
        container.secrets[0].valueFrom == var.gateway_ca_secret_arn &&
        !container.mountPoints[0].readOnly
        ) : (
        length(try(container.secrets, [])) == 0 && container.readonlyRootFilesystem &&
        (container.name == "gateway" ? (
          container.mountPoints[0].readOnly &&
          toset([for dep in container.dependsOn : "${dep.containerName}:${dep.condition}"]) == toset(["gateway-ca-init:SUCCESS", "authz:START"])
        ) : true)
      )
    ])
    error_message = "Only the nonessential init container receives the CA secret. Gateway startup must wait for init and read its output through a read-only mount."
  }

  assert {
    condition = (
      toset(jsondecode(aws_iam_role_policy.gateway_ca.policy).Statement[0].Resource) == toset([var.gateway_ca_secret_arn]) &&
      toset(jsondecode(aws_iam_role_policy.microsoft_credentials.policy).Statement[0].Resource) == toset([var.profiles.O365.secret_arn]) &&
      toset(jsondecode(aws_iam_role_policy.gateway_ca.policy).Statement[1].Resource) == toset([var.gateway_ca_kms_key_arn]) &&
      toset(jsondecode(aws_iam_role_policy.microsoft_credentials.policy).Statement[1].Resource) == var.microsoft_secret_kms_key_arns &&
      jsondecode(aws_iam_role_policy.gateway_ca.policy).Statement[1].Condition.StringEquals["kms:ViaService"] == "secretsmanager.eu-central-1.amazonaws.com" &&
      jsondecode(aws_iam_role_policy.microsoft_credentials.policy).Statement[1].Condition.StringEquals["kms:ViaService"] == "secretsmanager.eu-central-1.amazonaws.com"
    )
    error_message = "The execution and task roles must have different scoped Secrets Manager and KMS permissions."
  }

  assert {
    condition = alltrue([
      for container in jsondecode(aws_ecs_task_definition.proxy.container_definitions) :
      container.name == "authz" ? (
        contains(container.command, "--config-env") && contains(container.command, "127.0.0.1") &&
        length(try(container.portMappings, [])) == 0 && length(try(container.mountPoints, [])) == 0 &&
        strcontains(container.healthCheck.command[3], "/healthz") &&
        strcontains(container.healthCheck.command[3], "create_connection(('127.0.0.1', 13002)") &&
        alltrue([
          for env in container.environment : env.name == "AGENT_PROXY_SERVICE_CONFIG" ? (
            jsondecode(env.value).profiles.O365.secret_reference == var.profiles.O365.secret_arn &&
            jsondecode(env.value).profiles.O365.scopes.graph == "https://graph.microsoft.com/.default" &&
            jsondecode(env.value).signers.sandbox.public_key_pem == var.signers.sandbox.public_key_pem
          ) : true
        ])
        ) : container.name == "gateway-ca-init" ? (
        toset(jsondecode(container.environment[0].value)) == toset(keys(var.profiles.O365.hosts))
      ) : true
    ])
    error_message = "The task must probe both loopback authorization and CONNECT. Gateway hosts and authorization config must share a profile inventory."
  }
}

run "retain_previous_revision_permissions" {
  command = plan

  variables {
    previous_revision = {
      gateway_ca_secret_arns        = ["arn:aws:secretsmanager:eu-central-1:123456789012:secret:previous-ca-AbCdEf"]
      gateway_ca_kms_key_arns       = ["arn:aws:kms:eu-central-1:123456789012:key/33333333-3333-3333-3333-333333333333"]
      microsoft_secret_arns         = ["arn:aws:secretsmanager:eu-central-1:123456789012:secret:previous-microsoft-app-AbCdEf"]
      microsoft_secret_kms_key_arns = ["arn:aws:kms:eu-central-1:123456789012:key/44444444-4444-4444-4444-444444444444"]
    }
  }

  assert {
    condition = (
      toset(jsondecode(aws_iam_role_policy.gateway_ca.policy).Statement[0].Resource) == setunion([var.gateway_ca_secret_arn], var.previous_revision.gateway_ca_secret_arns) &&
      toset(jsondecode(aws_iam_role_policy.gateway_ca.policy).Statement[1].Resource) == setunion([var.gateway_ca_kms_key_arn], var.previous_revision.gateway_ca_kms_key_arns) &&
      toset(jsondecode(aws_iam_role_policy.microsoft_credentials.policy).Statement[0].Resource) == setunion([var.profiles.O365.secret_arn], var.previous_revision.microsoft_secret_arns) &&
      toset(jsondecode(aws_iam_role_policy.microsoft_credentials.policy).Statement[1].Resource) == setunion(var.microsoft_secret_kms_key_arns, var.previous_revision.microsoft_secret_kms_key_arns)
    )
    error_message = "Both task revisions need their scoped secret permissions during deployment and rollback."
  }
}

run "reject_shared_secret" {
  command = plan

  variables {
    gateway_ca_secret_arn = "arn:aws:secretsmanager:eu-central-1:123456789012:secret:microsoft-app-AbCdEf"
  }

  expect_failures = [aws_ecs_task_definition.proxy]
}

run "aws_managed_secrets_and_dns" {
  command = plan

  variables {
    gateway_ca_kms_key_arn        = null
    microsoft_secret_kms_key_arns = []
    dns_resolver_ipv4_addresses   = []
  }

  assert {
    condition = (
      length(jsondecode(aws_iam_role_policy.gateway_ca.policy).Statement) == 1 &&
      length(jsondecode(aws_iam_role_policy.microsoft_credentials.policy).Statement) == 1
    )
    error_message = "AWS-managed secret keys should not add KMS grants to either role."
  }

  assert {
    condition     = length(aws_vpc_security_group_egress_rule.dns) == 0
    error_message = "AmazonProvidedDNS should work without adding security group egress rules."
  }
}

run "reject_wildcard_microsoft_secret" {
  command = plan

  variables {
    profiles = {
      O365 = {
        tenant_id  = "11111111-1111-1111-1111-111111111111"
        client_id  = "22222222-2222-2222-2222-222222222222"
        secret_arn = "arn:aws:secretsmanager:eu-central-1:123456789012:secret:microsoft-*-AbCdEf"
        hosts      = { "graph.microsoft.com" = "graph" }
      }
    }
  }

  expect_failures = [var.profiles]
}
