output "cluster_name" {
  description = "ECS cluster that runs the sandbox task."
  value       = aws_ecs_cluster.proxy.name
}

output "service_name" {
  description = "ECS service that maintains one sandbox task."
  value       = aws_ecs_service.proxy.name
}

output "gateway_port" {
  description = "TCP CONNECT listener port on the private task address."
  value       = local.gateway_port
}

output "log_group_name" {
  description = "CloudWatch log group for the bootstrap, authorization service, and gateway."
  value       = aws_cloudwatch_log_group.proxy.name
}
