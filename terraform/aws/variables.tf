variable "name" {
  description = "Prefix for the sandbox task and its AWS resources."
  type        = string
  default     = "agent-proxy-sandbox"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{0,39}$", var.name))
    error_message = "Use at most 40 lowercase letters, numbers, or hyphens, starting with a letter."
  }
}

variable "vpc_id" {
  description = "Existing VPC that contains the task subnets and test client."
  type        = string
}

variable "private_subnet_ids" {
  description = "Existing private subnets with outbound access to AWS and Microsoft services."
  type        = set(string)

  validation {
    condition     = length(var.private_subnet_ids) > 0
    error_message = "Supply at least one private subnet."
  }
}

variable "test_client_security_group_ids" {
  description = "Existing security groups whose test clients can connect to the gateway."
  type        = set(string)

  validation {
    condition     = length(var.test_client_security_group_ids) > 0
    error_message = "Supply at least one test client security group."
  }
}

variable "https_egress_ipv4_cidrs" {
  description = "IPv4 CIDRs reachable on port 443 through the sandbox VPC's outbound network."
  type        = set(string)
  default     = ["0.0.0.0/0"]

  validation {
    condition = length(var.https_egress_ipv4_cidrs) > 0 && alltrue([
      for cidr in var.https_egress_ipv4_cidrs : can(cidrnetmask(cidr))
    ])
    error_message = "Supply at least one IPv4 CIDR for HTTPS egress."
  }
}

variable "dns_resolver_ipv4_addresses" {
  description = "Custom VPC resolver IPv4 addresses that require UDP and TCP 53 egress. Leave empty for AmazonProvidedDNS."
  type        = set(string)
  default     = []

  validation {
    condition = alltrue([
      for address in var.dns_resolver_ipv4_addresses : can(cidrnetmask("${address}/32"))
    ])
    error_message = "Supply individual IPv4 addresses for custom DNS resolvers."
  }
}

variable "gateway_image" {
  description = "Registry URI for a gateway image that passes the full proxy qualification suite, pinned by SHA-256 digest."
  type        = string

  validation {
    condition     = can(regex("^.+@sha256:[0-9a-f]{64}$", var.gateway_image))
    error_message = "The gateway image must be pinned by SHA-256 digest."
  }
}

variable "authz_image" {
  description = "Registry URI for the authorization and CA bootstrap image pinned by SHA-256 digest."
  type        = string

  validation {
    condition     = can(regex("^.+@sha256:[0-9a-f]{64}$", var.authz_image))
    error_message = "The authorization image must be pinned by SHA-256 digest."
  }
}

variable "gateway_ca_secret_arn" {
  description = "ARN of the existing interception CA secret."
  type        = string

  validation {
    condition     = can(regex("^arn:[a-z0-9-]+:secretsmanager:[a-z0-9-]+:[0-9]{12}:secret:[A-Za-z0-9/_+=.@-]+-[A-Za-z0-9]{6}$", var.gateway_ca_secret_arn))
    error_message = "Supply the full ARN of the interception CA secret, without a version suffix."
  }
}

variable "gateway_ca_kms_key_arn" {
  description = "Customer-managed KMS key ARN for the CA secret, if applicable."
  type        = string
  default     = null

  validation {
    condition     = var.gateway_ca_kms_key_arn == null || can(regex("^arn:[a-z0-9-]+:kms:[a-z0-9-]+:[0-9]{12}:key/[a-z0-9-]+$", var.gateway_ca_kms_key_arn))
    error_message = "Supply the full KMS key ARN for the interception CA secret."
  }
}

variable "microsoft_secret_kms_key_arns" {
  description = "Customer-managed KMS key ARNs for the Microsoft application secrets, if applicable."
  type        = set(string)
  default     = []

  validation {
    condition = alltrue([
      for arn in var.microsoft_secret_kms_key_arns : can(regex("^arn:[a-z0-9-]+:kms:[a-z0-9-]+:[0-9]{12}:key/[a-z0-9-]+$", arn))
    ])
    error_message = "Supply full KMS key ARNs for the Microsoft application secrets."
  }
}

variable "previous_revision" {
  description = "Secret and KMS key ARNs to retain for the previous task definition during a rollout and its rollback window."
  type = object({
    gateway_ca_secret_arns        = optional(set(string), [])
    gateway_ca_kms_key_arns       = optional(set(string), [])
    microsoft_secret_arns         = optional(set(string), [])
    microsoft_secret_kms_key_arns = optional(set(string), [])
  })
  default  = {}
  nullable = false

  validation {
    condition = alltrue([
      for arn in setunion(var.previous_revision.gateway_ca_secret_arns, var.previous_revision.microsoft_secret_arns) :
      can(regex("^arn:[a-z0-9-]+:secretsmanager:[a-z0-9-]+:[0-9]{12}:secret:[A-Za-z0-9/_+=.@-]+-[A-Za-z0-9]{6}$", arn))
      ]) && alltrue([
      for arn in setunion(var.previous_revision.gateway_ca_kms_key_arns, var.previous_revision.microsoft_secret_kms_key_arns) :
      can(regex("^arn:[a-z0-9-]+:kms:[a-z0-9-]+:[0-9]{12}:key/[a-z0-9-]+$", arn))
    ])
    error_message = "Supply full Secrets Manager and KMS key ARNs for the previous revision."
  }
}

variable "profiles" {
  description = "Microsoft credential profiles, with an existing secret ARN and a map of HTTPS hostnames to token audiences."
  type = map(object({
    tenant_id         = string
    client_id         = string
    secret_arn        = string
    hosts             = map(string)
    download_hosts    = optional(set(string), [])
    notification_urls = optional(set(string), [])
  }))

  validation {
    condition = length(var.profiles) > 0 && alltrue([
      for name, profile in var.profiles :
      can(regex("^[A-Za-z0-9_-]{1,64}$", name)) &&
      can(regex("^arn:[a-z0-9-]+:secretsmanager:[a-z0-9-]+:[0-9]{12}:secret:[A-Za-z0-9/_+=.@-]+-[A-Za-z0-9]{6}$", profile.secret_arn)) &&
      length(profile.hosts) > 0 && length(profile.hosts) == length(distinct(values(profile.hosts))) &&
      alltrue([
        for host, audience in profile.hosts : length(host) <= 253 &&
        can(regex("^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$", host)) &&
        contains(["graph", "sharepoint"], audience)
      ])
    ])
    error_message = "Each profile needs a valid name, a full Microsoft secret ARN, and exact lowercase hostnames with distinct graph or sharepoint audience labels."
  }
}

variable "signers" {
  description = "Trusted Glean signing key IDs, their public PEM keys, and the profiles each key may authorize."
  type = map(object({
    public_key_pem = string
    profiles       = set(string)
  }))

  validation {
    condition = length(var.signers) > 0 && alltrue([
      for signer in values(var.signers) :
      anytrue([
        for label in ["PUBLIC KEY", "RSA PUBLIC KEY"] :
        can(regex("^-----BEGIN ${label}-----\\r?\\n([A-Za-z0-9+/=]+\\r?\\n)+-----END ${label}-----$", trimspace(signer.public_key_pem)))
      ]) &&
      length(signer.profiles) > 0 && length(setsubtract(signer.profiles, keys(var.profiles))) == 0
    ])
    error_message = "Each signer needs a public PEM key and at least one configured profile."
  }
}

variable "tags" {
  description = "Tags for resources created by this module."
  type        = map(string)
  default     = {}
}
