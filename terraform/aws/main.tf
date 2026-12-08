data "aws_region" "current" {}

locals {
  region       = data.aws_region.current.region
  gateway_port = 13002
  volume_name  = "gateway_runtime"
  volume_path  = "/run/agent-proxy"

  gateway_hosts = sort(distinct(flatten([for profile in values(var.profiles) : keys(profile.hosts)])))
  authz_config = {
    policy_file     = "/app/policies/microsoft.yaml"
    secret_provider = "aws"
    profiles = {
      for name, profile in var.profiles : name => {
        tenant_id         = profile.tenant_id
        client_id         = profile.client_id
        secret_reference  = profile.secret_arn
        hosts             = profile.hosts
        scopes            = { for host, resource in profile.hosts : resource => "https://${host}/.default" }
        download_hosts    = sort(tolist(profile.download_hosts))
        notification_urls = sort(tolist(profile.notification_urls))
      }
    }
    signers = {
      for name, signer in var.signers : name => {
        public_key_pem = trimspace(signer.public_key_pem)
        profiles       = sort(tolist(signer.profiles))
      }
    }
  }

  logs = {
    logDriver = "awslogs"
    options = {
      "awslogs-group"         = aws_cloudwatch_log_group.proxy.name
      "awslogs-region"        = local.region
      "awslogs-stream-prefix" = "proxy"
    }
  }
}

resource "aws_cloudwatch_log_group" "proxy" {
  name              = "/ecs/${var.name}"
  retention_in_days = 30
  tags              = var.tags
}

resource "aws_security_group" "task" {
  name        = var.name
  description = "Private agent-proxy Fargate sandbox task"
  vpc_id      = var.vpc_id
  tags        = var.tags
}

resource "aws_vpc_security_group_ingress_rule" "test_client" {
  for_each                     = var.test_client_security_group_ids
  security_group_id            = aws_security_group.task.id
  referenced_security_group_id = each.value
  ip_protocol                  = "tcp"
  from_port                    = local.gateway_port
  to_port                      = local.gateway_port
  description                  = "CONNECT gateway access for a sandbox test client"
}

resource "aws_vpc_security_group_egress_rule" "https" {
  for_each          = var.https_egress_ipv4_cidrs
  security_group_id = aws_security_group.task.id
  cidr_ipv4         = each.value
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  description       = "HTTPS through the sandbox VPC's outbound network"
}

resource "aws_vpc_security_group_egress_rule" "dns" {
  for_each = {
    for pair in setproduct(var.dns_resolver_ipv4_addresses, ["tcp", "udp"]) :
    "${pair[0]}/${pair[1]}" => { address = pair[0], protocol = pair[1] }
  }
  security_group_id = aws_security_group.task.id
  cidr_ipv4         = "${each.value.address}/32"
  ip_protocol       = each.value.protocol
  from_port         = 53
  to_port           = 53
  description       = "DNS to a configured VPC resolver"
}

resource "aws_ecs_cluster" "proxy" {
  name = var.name
  tags = var.tags
}

resource "aws_ecs_task_definition" "proxy" {
  family                   = var.name
  network_mode             = "awsvpc"
  requires_compatibilities = ["FARGATE"]
  cpu                      = "512"
  memory                   = "1024"
  execution_role_arn       = aws_iam_role.execution.arn
  task_role_arn            = aws_iam_role.task.arn
  skip_destroy             = true # Keep the previous revision available for rollback.
  tags                     = var.tags

  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = "X86_64"
  }

  volume {
    name = local.volume_name
  }

  container_definitions = jsonencode([
    {
      name                   = "gateway-ca-init"
      image                  = var.authz_image
      command                = ["agent-proxy-gateway-bootstrap"]
      essential              = false
      user                   = "0:0"
      readonlyRootFilesystem = true
      logConfiguration       = local.logs
      environment = [{
        name  = "AGENT_PROXY_GATEWAY_HOSTS"
        value = jsonencode(local.gateway_hosts)
      }]
      secrets = [{
        name      = "AGENT_PROXY_GATEWAY_CA"
        valueFrom = var.gateway_ca_secret_arn
      }]
      # The bootstrap needs the default CHOWN capability to hand off the volume.
      mountPoints = [{
        sourceVolume  = local.volume_name
        containerPath = local.volume_path
        readOnly      = false
      }]
    },
    {
      name                   = "authz"
      image                  = var.authz_image
      command                = ["agent-proxy", "--config-env", "--host", "127.0.0.1"]
      essential              = true
      user                   = "65532:65532"
      readonlyRootFilesystem = true
      logConfiguration       = local.logs
      linuxParameters        = { capabilities = { drop = ["ALL"] } }
      environment = [
        { name = "AGENT_PROXY_SERVICE_CONFIG", value = jsonencode(local.authz_config) },
        { name = "AWS_DEFAULT_REGION", value = local.region },
      ]
      healthCheck = {
        command = [
          "CMD", "python", "-c",
          <<-PYTHON
            from http.client import HTTPConnection
            from socket import create_connection

            authz = HTTPConnection('127.0.0.1', 9000, timeout=1)
            authz.request('GET', '/healthz')
            if authz.getresponse().status != 200:
                raise SystemExit(1)
            create_connection(('127.0.0.1', ${local.gateway_port}), timeout=1).close()
          PYTHON
        ]
        interval    = 5
        timeout     = 3
        retries     = 3
        startPeriod = 30
      }
    },
    {
      name                   = "gateway"
      image                  = var.gateway_image
      command                = ["-f", "${local.volume_path}/gateway/gateway.yaml"]
      essential              = true
      user                   = "65532:65532"
      readonlyRootFilesystem = true
      logConfiguration       = local.logs
      linuxParameters        = { capabilities = { drop = ["ALL"] } }
      environment            = [{ name = "RUST_LOG", value = "info" }]
      dependsOn = [
        { containerName = "gateway-ca-init", condition = "SUCCESS" },
        # The task-local authz probe also checks the gateway listener.
        { containerName = "authz", condition = "START" },
      ]
      mountPoints = [{
        sourceVolume  = local.volume_name
        containerPath = local.volume_path
        readOnly      = true
      }]
      portMappings = [{ containerPort = local.gateway_port, protocol = "tcp" }]
    },
  ])

  lifecycle {
    precondition {
      condition     = length(setintersection(local.microsoft_secret_arns, local.gateway_ca_secret_arns)) == 0
      error_message = "The interception CA and Microsoft application credentials require separate secrets."
    }
    precondition {
      condition = alltrue([
        for arn in concat(local.microsoft_secret_arns, local.gateway_ca_secret_arns) :
        split(":", arn)[3] == local.region
      ])
      error_message = "All profile and CA secrets must be in the task's AWS region."
    }
  }
}

resource "aws_ecs_service" "proxy" {
  name                               = var.name
  cluster                            = aws_ecs_cluster.proxy.id
  task_definition                    = aws_ecs_task_definition.proxy.arn
  launch_type                        = "FARGATE"
  platform_version                   = "1.4.0"
  desired_count                      = 1
  deployment_maximum_percent         = 200
  deployment_minimum_healthy_percent = 100
  wait_for_steady_state              = true
  tags                               = var.tags

  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }

  network_configuration {
    subnets          = sort(tolist(var.private_subnet_ids))
    security_groups  = [aws_security_group.task.id]
    assign_public_ip = false
  }

  depends_on = [
    aws_iam_role_policy_attachment.execution,
    aws_iam_role_policy.gateway_ca,
    aws_iam_role_policy.microsoft_credentials,
    aws_vpc_security_group_ingress_rule.test_client,
    aws_vpc_security_group_egress_rule.https,
    aws_vpc_security_group_egress_rule.dns,
  ]
}
