// Local mode (M25e, design/18 §2): Fort's own sign-in, no identity provider. The VM publishes
// the first administrator's temporary password into an empty output secret that only the named
// readers can read. Terraform creates the secret's metadata only: never a version, a generated
// password or a value data source, so no credential reaches state, plans or outputs.
locals {
  local_mode = var.auth_mode == "local"
  // OIDC mode keeps today's configuration byte for byte: the groups claim default is filled
  // here now that the variable no longer carries it.
  oidc_config = {
    cloud          = "aws"
    region         = var.region
    secret_id      = var.bootstrap_secret_arn
    secret_version = var.bootstrap_secret_version
    fort           = merge(var.fort, { oidc_groups_claim = var.fort.oidc_groups_claim == null ? "groups" : var.fort.oidc_groups_claim })
  }
  local_config = {
    cloud          = "aws"
    region         = var.region
    secret_id      = var.bootstrap_secret_arn
    secret_version = var.bootstrap_secret_version
    auth_mode      = "local"
    local = {
      admin_username      = var.local_admin_username
      output_secret       = one(aws_secretsmanager_secret.local_admin[*].arn)
      output_secret_cloud = "aws"
    }
    fort = { for k, v in var.fort : k => v if !contains(["oidc_issuer", "oidc_client_id", "oidc_audience", "oidc_groups_claim", "console_oidc_client_id", "step_up_client_id", "admin_group", "admin_subject"], k) }
  }
  boot_config = [local.oidc_config, local.local_config][local.local_mode ? 1 : 0]
  local_files = local.local_mode ? {
    "cloud_publish.py"   = filebase64("${path.module}/../shared/cloud_publish.py")
    "local_bootstrap.py" = filebase64("${path.module}/../shared/local_bootstrap.py")
  } : {}
  // Write only: one new version of that one secret. No read, list, delete, policy or tag action.
  local_vm_statements = concat(local.local_mode ? [
    { Effect = "Allow", Action = ["secretsmanager:PutSecretValue"], Resource = one(aws_secretsmanager_secret.local_admin[*].arn) }
    ] : [], local.local_mode && var.secret_kms_key_arn != null ? [
    { Effect = "Allow", Action = ["kms:GenerateDataKey", "kms:Decrypt"], Resource = var.secret_kms_key_arn,
    Condition = { StringEquals = { "kms:ViaService" = "secretsmanager.${var.region}.amazonaws.com" } } }
  ] : [])
}

resource "aws_secretsmanager_secret" "local_admin" {
  count                   = local.local_mode ? 1 : 0
  name                    = "${var.name}-local-admin"
  description             = "Fort's first administrator temporary password, written once by the VM. Delete it after the first sign-in."
  kms_key_id              = var.secret_kms_key_arn
  recovery_window_in_days = var.credential_secret_recovery_days
}

resource "aws_secretsmanager_secret_policy" "local_admin" {
  count               = local.local_mode ? 1 : 0
  secret_arn          = aws_secretsmanager_secret.local_admin[0].arn
  block_public_policy = true
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "NamedReaders"
      Effect    = "Allow"
      Principal = { AWS = sort(tolist(var.credential_reader_arns)) }
      Action    = ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"]
      Resource  = "*"
    }]
  })
  lifecycle {
    precondition {
      condition     = !contains(var.credential_reader_arns, aws_iam_role.vm.arn)
      error_message = "The VM's own role may write the password but never read it; name a person or operator role instead."
    }
  }
}
