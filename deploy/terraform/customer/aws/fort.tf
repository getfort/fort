variable "fort" {
  description = "Shared Fort settings. Secrets are fetched by reference at boot, never supplied here."
  type = object({
    hostname               = string
    environment_name       = optional(string, "Production")
    fort_url               = string
    fort_sha256            = string
    fortd_url              = string
    fortd_sha256           = string
    oidc_issuer            = optional(string)
    oidc_client_id         = optional(string)
    oidc_audience          = optional(string, "")
    oidc_groups_claim      = optional(string)
    console_oidc_client_id = optional(string, "")
    step_up_client_id      = optional(string, "")
    admin_group            = optional(string, "")
    admin_subject          = optional(string, "")
  })
  validation {
    condition     = can(regex("^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$", var.fort.hostname)) && length(var.fort.hostname) <= 253 && !strcontains(var.fort.hostname, "..")
    error_message = "hostname must be a lowercase DNS hostname without scheme, port or path."
  }
  validation {
    condition     = alltrue([for u in concat([var.fort.fort_url, var.fort.fortd_url], var.auth_mode == "local" ? [] : [var.fort.oidc_issuer]) : can(regex("^https://[^/?#@[:space:]]+(/[^?#[:space:]]*)?$", u))])
    error_message = "Artifact and issuer URLs must be direct HTTPS URLs without credentials, query or fragment."
  }
  validation {
    condition     = alltrue([for h in [var.fort.fort_sha256, var.fort.fortd_sha256] : can(regex("^[a-f0-9]{64}$", h))])
    error_message = "Both binaries require lowercase SHA-256 pins, 64 hexadecimal characters each."
  }
  validation {
    condition     = var.auth_mode == "local" || (var.fort.admin_group != "") != (var.fort.admin_subject != "")
    error_message = "Set exactly one admin_group or immutable admin_subject (OIDC sub, not email)."
  }
  validation {
    condition     = alltrue([for v in concat([var.fort.environment_name], var.auth_mode == "local" ? [] : [var.fort.oidc_client_id, var.fort.oidc_groups_claim == null ? "groups" : var.fort.oidc_groups_claim]) : try(trimspace(v) != "", false)]) && length(var.fort.environment_name) <= 64
    error_message = "Environment, OIDC client and groups claim must be nonblank; environment is at most 64 characters."
  }
  validation {
    // The raw value is checked: in local mode each company sign-in input is unset or empty.
    condition     = var.auth_mode != "local" || alltrue([for k in ["oidc_issuer", "oidc_client_id", "oidc_audience", "oidc_groups_claim", "console_oidc_client_id", "step_up_client_id", "admin_group", "admin_subject"] : var.fort[k] == null || var.fort[k] == ""])
    error_message = "Local mode takes no company sign-in settings: remove every oidc_* setting, console_oidc_client_id, step_up_client_id, admin_group and admin_subject."
  }
}

variable "auth_mode" {
  description = "How people sign in: \"oidc\" (company sign-in, the default) or \"local\" (Fort usernames and passwords, no identity provider)."
  type        = string
  default     = "oidc"
  nullable    = false
  validation {
    condition     = contains(["oidc", "local"], var.auth_mode)
    error_message = "auth_mode is \"oidc\" or \"local\"."
  }
}

variable "local_admin_username" {
  description = "Local mode: the first administrator's username (2 to 63 lowercase letters, digits or dashes, a letter first)."
  type        = string
  default     = "admin"
  nullable    = false
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,62}$", var.local_admin_username))
    error_message = "local_admin_username is 2 to 63 lowercase letters, digits or dashes and starts with a letter."
  }
}

variable "name" {
  description = "Resource name prefix (3–24 lowercase letters, digits or hyphens)."
  type        = string
  default     = "fort"
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,22}[a-z0-9]$", var.name))
    error_message = "name must be 3–24 lowercase letters/digits/hyphens, beginning with a letter."
  }
}

variable "console_cidrs" {
  description = "IPv4 source networks allowed to reach the HTTPS console on 7451."
  type        = set(string)
  validation {
    condition     = length(var.console_cidrs) > 0 && alltrue([for c in var.console_cidrs : try(cidrnetmask(c) != "0.0.0.0", false)])
    error_message = "Supply explicit IPv4 console CIDRs; an empty list or 0.0.0.0/0 is refused."
  }
}

variable "ssh_cidrs" {
  description = "Optional IPv4 SSH source networks; empty means no SSH ingress."
  type        = set(string)
  default     = []
  validation {
    condition     = alltrue([for c in var.ssh_cidrs : try(cidrnetmask(c) != "0.0.0.0", false)])
    error_message = "SSH CIDRs must be explicit IPv4 networks, never 0.0.0.0/0."
  }
}

variable "disk_size_gb" {
  description = "Encrypted retained root disk; back up Fort before any intentional replacement."
  type        = number
  default     = 120
  validation {
    condition     = var.disk_size_gb >= 120 && floor(var.disk_size_gb) == var.disk_size_gb
    error_message = "Use an integer disk size of at least 120 GiB."
  }
}

variable "docker_version" {
  description = "Exact Docker apt version; this is the version qualified in the M0 GCP spike."
  type        = string
  default     = "5:29.9.2-1~ubuntu.24.04~noble"
  validation {
    condition     = can(regex("^[0-9]+:[0-9.]+-[0-9]+~ubuntu[.]24[.]04~noble$", var.docker_version))
    error_message = "Use an exact Docker Ubuntu 24.04 apt package version."
  }
}

variable "credential_reader_arns" {
  description = "Local mode: the IAM users or roles that may read the first administrator's temporary password from the output secret."
  type        = set(string)
  default     = []
  nullable    = false
  validation {
    condition     = var.auth_mode != "local" || length(var.credential_reader_arns) > 0
    error_message = "Local mode needs at least one credential_reader_arns entry: who may read the first password."
  }
  validation {
    // One exact user or role each: never the account root, a wildcard, a service or a group.
    condition     = alltrue([for a in var.credential_reader_arns : can(regex("^arn:aws:iam::[0-9]{12}:(user|role)/([A-Za-z0-9+=,.@_-]+/)*[A-Za-z0-9+=,.@_-]+$", a)) && !strcontains(a, ":role/aws-service-role/")])
    error_message = "Each reader is one IAM user or role ARN; the account root, wildcards, service principals and other ARN kinds are refused."
  }
}

variable "credential_secret_recovery_days" {
  description = "Local mode: days a deleted output secret stays recoverable (7 to 30)."
  type        = number
  default     = 7
  nullable    = false
  validation {
    condition     = var.credential_secret_recovery_days >= 7 && var.credential_secret_recovery_days <= 30 && floor(var.credential_secret_recovery_days) == var.credential_secret_recovery_days
    error_message = "credential_secret_recovery_days is a whole number from 7 to 30."
  }
}
