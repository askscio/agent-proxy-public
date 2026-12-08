data "aws_partition" "current" {}
data "aws_caller_identity" "current" {}

locals {
  gateway_ca_secret_arns = sort(tolist(setunion(
    [var.gateway_ca_secret_arn], var.previous_revision.gateway_ca_secret_arns,
  )))
  gateway_ca_kms_key_arns = sort(tolist(setunion(
    var.gateway_ca_kms_key_arn == null ? [] : [var.gateway_ca_kms_key_arn],
    var.previous_revision.gateway_ca_kms_key_arns,
  )))
  microsoft_secret_arns = sort(tolist(setunion(
    [for profile in values(var.profiles) : profile.secret_arn],
    var.previous_revision.microsoft_secret_arns,
  )))
  microsoft_secret_kms_key_arns = sort(tolist(setunion(
    var.microsoft_secret_kms_key_arns, var.previous_revision.microsoft_secret_kms_key_arns,
  )))

  ecs_task_trust = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
      Condition = {
        StringEquals = { "aws:SourceAccount" = data.aws_caller_identity.current.account_id }
        ArnLike      = { "aws:SourceArn" = "arn:${data.aws_partition.current.partition}:ecs:${local.region}:${data.aws_caller_identity.current.account_id}:*" }
      }
    }]
  })

  secrets_manager_kms_condition = {
    # KMS uses this suffix for ViaService in every AWS partition.
    StringEquals = { "kms:ViaService" = "secretsmanager.${local.region}.amazonaws.com" }
  }
}

resource "aws_iam_role" "execution" {
  name               = "${var.name}-execution"
  assume_role_policy = local.ecs_task_trust
  tags               = var.tags
}

resource "aws_iam_role_policy_attachment" "execution" {
  role       = aws_iam_role.execution.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

resource "aws_iam_role_policy" "gateway_ca" {
  name = "read-gateway-ca"
  role = aws_iam_role.execution.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat([{
      Effect   = "Allow"
      Action   = ["secretsmanager:GetSecretValue"]
      Resource = local.gateway_ca_secret_arns
      }], length(local.gateway_ca_kms_key_arns) == 0 ? [] : [{
      Effect    = "Allow"
      Action    = ["kms:Decrypt"]
      Resource  = local.gateway_ca_kms_key_arns
      Condition = local.secrets_manager_kms_condition
    }])
  })
}

resource "aws_iam_role" "task" {
  name               = "${var.name}-task"
  assume_role_policy = local.ecs_task_trust
  tags               = var.tags
}

resource "aws_iam_role_policy" "microsoft_credentials" {
  name = "read-microsoft-credentials"
  role = aws_iam_role.task.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat([{
      Effect   = "Allow"
      Action   = ["secretsmanager:GetSecretValue"]
      Resource = local.microsoft_secret_arns
      }], length(local.microsoft_secret_kms_key_arns) == 0 ? [] : [{
      Effect    = "Allow"
      Action    = ["kms:Decrypt"]
      Resource  = local.microsoft_secret_kms_key_arns
      Condition = local.secrets_manager_kms_condition
    }])
  })
}
