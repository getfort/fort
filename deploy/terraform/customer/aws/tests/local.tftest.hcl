// M25e local mode, mocked: no cloud credentials and no real resources. `apply` runs only make the
// mock provider fill in computed values (the output secret's and the VM role's ARNs).
mock_provider "aws" {
  mock_data "aws_ami" {
    defaults = { id = "ami-0123456789abcdef0" }
  }
  mock_data "aws_subnet" {
    defaults = { vpc_id = "vpc-0123456789abcdef0" }
  }
  mock_resource "aws_secretsmanager_secret" {
    defaults = { arn = "arn:aws:secretsmanager:us-east-1:123456789012:secret:fort-local-admin-AbCdEf" }
  }
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::123456789012:role/fort-20261118000000000000000001" }
  }
}
variables {
  region                   = "us-east-1"
  vpc_id                   = "vpc-0123456789abcdef0"
  subnet_id                = "subnet-0123456789abcdef0"
  ami_id                   = "ami-0123456789abcdef0"
  bootstrap_secret_arn     = "arn:aws:secretsmanager:us-east-1:123456789012:secret:fort-abcdef"
  bootstrap_secret_version = "12345678-1234-1234-1234-123456789012"
  console_cidrs            = ["203.0.113.4/32"]
  auth_mode                = "local"
  credential_reader_arns   = ["arn:aws:iam::123456789012:role/fort-operators", "arn:aws:iam::123456789012:user/alice"]
  // A local launch sets no company sign-in input at all.
  fort = {
    hostname     = "fort.example.com"
    fort_url     = "https://builds.example.com/fort"
    fort_sha256  = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    fortd_url    = "https://builds.example.com/fortd"
    fortd_sha256 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  }
}

// contract: RBAC-010
run "rbac_010_oidc_template_binding_unchanged" {
  // OIDC mode renders the boot script and user data exactly as before M25e; the hashes were
  // taken from the module before the change, with oidc_groups_claim omitted.
  command = plan
  variables {
    auth_mode = "oidc"
    fort      = merge(var.fort, { oidc_issuer = "https://idp.example.com", oidc_client_id = "fort", admin_group = "fort-admins" })
  }
  assert {
    condition     = sha256(module.bootstrap.script) == "069371918957e26ccdf49d30d1082aed1780af884918775665318759c82f9226" && sha256(aws_instance.fort.user_data_base64) == "1b4c6981acca572f49d967381d9632f38a0e870c9a5c59610ef58f11e09e2e0d"
    error_message = "The OIDC boot script changed; got ${sha256(module.bootstrap.script)}."
  }
  assert {
    condition     = length(aws_secretsmanager_secret.local_admin) == 0 && length(aws_secretsmanager_secret_policy.local_admin) == 0 && length(jsondecode(aws_iam_role_policy.bootstrap.policy).Statement) == 1 && output.local_credential_secret == null && output.local_credential_retrieval == null
    error_message = "OIDC mode creates no output secret and grants nothing new."
  }
}

// contract: RBAC-010
run "oidc_mode_with_every_setting_renders_as_before" {
  command = plan
  variables {
    auth_mode = "oidc"
    fort      = merge(var.fort, { oidc_issuer = "https://idp.example.com", oidc_client_id = "fort", oidc_audience = "aud", oidc_groups_claim = "roles", console_oidc_client_id = "web", step_up_client_id = "dev", admin_subject = "sub-1" })
  }
  assert {
    condition     = sha256(module.bootstrap.script) == "1182ff6b3a34b00431e4f10cc2892c37febc51d26647558613b3d16511cb914e"
    error_message = "The OIDC boot script changed; got ${sha256(module.bootstrap.script)}."
  }
}

run "oidc_mode_still_refuses_a_missing_issuer" {
  command = plan
  variables {
    auth_mode = "oidc"
    fort      = merge(var.fort, { oidc_client_id = "fort", admin_group = "fort-admins" })
  }
  expect_failures = [var.fort]
}
run "oidc_mode_still_refuses_a_blank_groups_claim" {
  command = plan
  variables {
    auth_mode = "oidc"
    fort      = merge(var.fort, { oidc_issuer = "https://idp.example.com", oidc_client_id = "fort", oidc_groups_claim = "", admin_group = "fort-admins" })
  }
  expect_failures = [var.fort]
}

run "aws_local_launch_plans_without_oidc_inputs" {
  command = apply
  variables { local_admin_username = "ops-admin" }
  assert {
    // The whole configuration the VM receives: references only, and no OIDC key at all.
    condition = strcontains(module.bootstrap.script, base64encode(jsonencode({
      auth_mode      = "local"
      cloud          = "aws"
      region         = "us-east-1"
      secret_id      = var.bootstrap_secret_arn
      secret_version = var.bootstrap_secret_version
      local          = { admin_username = "ops-admin", output_secret = "arn:aws:secretsmanager:us-east-1:123456789012:secret:fort-local-admin-AbCdEf", output_secret_cloud = "aws" }
      fort = {
        hostname         = "fort.example.com"
        environment_name = "Production"
        fort_url         = "https://builds.example.com/fort"
        fort_sha256      = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        fortd_url        = "https://builds.example.com/fortd"
        fortd_sha256     = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
      }
    })))
    error_message = "The local-mode configuration must carry only non-secret references."
  }
  assert {
    condition     = strcontains(module.bootstrap.script, "python3 /var/lib/fort-onboarding/local_bootstrap.py") && strcontains(module.bootstrap.script, filebase64("${path.module}/../shared/cloud_publish.py")) && strcontains(module.bootstrap.script, filebase64("${path.module}/../shared/local_bootstrap.py"))
    error_message = "Local mode runs the local entry point with both helper files."
  }
  assert {
    condition     = aws_secretsmanager_secret.local_admin[0].name == "fort-local-admin" && aws_secretsmanager_secret.local_admin[0].recovery_window_in_days == 7 && aws_secretsmanager_secret.local_admin[0].kms_key_id == null
    error_message = "One empty output secret named <name>-local-admin, recoverable for 7 days."
  }
}

run "aws_local_vm_has_write_only_output_permission" {
  command = apply
  assert {
    condition     = jsondecode(aws_iam_role_policy.bootstrap.policy).Statement == [{ Effect = "Allow", Action = ["secretsmanager:GetSecretValue"], Resource = var.bootstrap_secret_arn }, { Effect = "Allow", Action = ["secretsmanager:PutSecretValue"], Resource = aws_secretsmanager_secret.local_admin[0].arn }]
    error_message = "The VM keeps its TLS-secret read and gains exactly PutSecretValue on the output secret: no read, list, delete, policy or tag action."
  }
}
run "aws_local_vm_kms_use_is_through_secrets_manager_only" {
  command = apply
  variables { secret_kms_key_arn = "arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012" }
  assert {
    condition     = length(jsondecode(aws_iam_role_policy.bootstrap.policy).Statement) == 4 && jsondecode(aws_iam_role_policy.bootstrap.policy).Statement[3] == { Effect = "Allow", Action = ["kms:GenerateDataKey", "kms:Decrypt"], Resource = var.secret_kms_key_arn, Condition = { StringEquals = { "kms:ViaService" = "secretsmanager.us-east-1.amazonaws.com" } } } && aws_secretsmanager_secret.local_admin[0].kms_key_id == var.secret_kms_key_arn
    error_message = "With a named key the VM may use it through Secrets Manager only, as for the bootstrap secret."
  }
}

run "aws_local_readers_are_separate" {
  command = apply
  assert {
    condition     = jsondecode(aws_secretsmanager_secret_policy.local_admin[0].policy).Statement == [{ Sid = "NamedReaders", Effect = "Allow", Principal = { AWS = ["arn:aws:iam::123456789012:role/fort-operators", "arn:aws:iam::123456789012:user/alice"] }, Action = ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"], Resource = "*" }] && aws_secretsmanager_secret_policy.local_admin[0].block_public_policy
    error_message = "Only the named readers may read the output secret, and the policy blocks public access."
  }
  assert {
    condition     = !contains(jsondecode(aws_secretsmanager_secret_policy.local_admin[0].policy).Statement[0].Principal.AWS, aws_iam_role.vm.arn) && length([for s in jsondecode(aws_iam_role_policy.bootstrap.policy).Statement : s if s.Resource == aws_secretsmanager_secret.local_admin[0].arn && s.Action != ["secretsmanager:PutSecretValue"]]) == 0
    error_message = "The VM is never a reader of the output secret."
  }
}

// Each refused reader form, on its own.
run "aws_local_refuses_each_bad_reader" {
  command = plan
  variables { credential_reader_arns = ["arn:aws:iam::123456789012:root"] }
  expect_failures = [var.credential_reader_arns]
}
run "aws_local_refuses_each_bad_reader_wildcard" {
  command = plan
  variables { credential_reader_arns = ["*"] }
  expect_failures = [var.credential_reader_arns]
}
run "aws_local_refuses_each_bad_reader_wildcard_name" {
  command = plan
  variables { credential_reader_arns = ["arn:aws:iam::123456789012:role/*"] }
  expect_failures = [var.credential_reader_arns]
}
run "aws_local_refuses_each_bad_reader_service_principal" {
  command = plan
  variables { credential_reader_arns = ["ec2.amazonaws.com"] }
  expect_failures = [var.credential_reader_arns]
}
run "aws_local_refuses_each_bad_reader_service_role" {
  command = plan
  variables { credential_reader_arns = ["arn:aws:iam::123456789012:role/aws-service-role/ec2.amazonaws.com/AWSServiceRoleForEC2"] }
  expect_failures = [var.credential_reader_arns]
}
run "aws_local_refuses_each_bad_reader_not_user_or_role" {
  command = plan
  variables { credential_reader_arns = ["arn:aws:iam::123456789012:group/fort-operators"] }
  expect_failures = [var.credential_reader_arns]
}
run "aws_local_refuses_each_bad_reader_empty_set" {
  command = plan
  variables { credential_reader_arns = [] }
  expect_failures = [var.credential_reader_arns]
}
run "aws_local_refuses_each_bad_reader_the_vm_role" {
  command = plan
  variables { credential_reader_arns = ["arn:aws:iam::123456789012:role/fort-20261118000000000000000001"] }
  expect_failures = [aws_secretsmanager_secret_policy.local_admin]
}

// Each company sign-in input, on its own, is refused in local mode.
run "aws_local_refuses_each_oidc_input_in_local_mode" {
  command = plan
  variables { fort = merge(var.fort, { oidc_issuer = "https://idp.example.com" }) }
  expect_failures = [var.fort]
}
run "aws_local_refuses_each_oidc_input_in_local_mode_client_id" {
  command = plan
  variables { fort = merge(var.fort, { oidc_client_id = "fort" }) }
  expect_failures = [var.fort]
}
run "aws_local_refuses_each_oidc_input_in_local_mode_audience" {
  command = plan
  variables { fort = merge(var.fort, { oidc_audience = "fort" }) }
  expect_failures = [var.fort]
}
run "aws_local_refuses_each_oidc_input_in_local_mode_groups_claim" {
  command = plan
  variables { fort = merge(var.fort, { oidc_groups_claim = "groups" }) }
  expect_failures = [var.fort]
}
run "aws_local_refuses_each_oidc_input_in_local_mode_console_client" {
  command = plan
  variables { fort = merge(var.fort, { console_oidc_client_id = "fort-web" }) }
  expect_failures = [var.fort]
}
run "aws_local_refuses_each_oidc_input_in_local_mode_step_up_client" {
  command = plan
  variables { fort = merge(var.fort, { step_up_client_id = "fort-device" }) }
  expect_failures = [var.fort]
}
run "aws_local_refuses_each_oidc_input_in_local_mode_admin_group" {
  command = plan
  variables { fort = merge(var.fort, { admin_group = "fort-admins" }) }
  expect_failures = [var.fort]
}
run "aws_local_refuses_each_oidc_input_in_local_mode_admin_subject" {
  command = plan
  variables { fort = merge(var.fort, { admin_subject = "subject-1" }) }
  expect_failures = [var.fort]
}
run "aws_local_refuses_a_bad_username" {
  command = plan
  variables { local_admin_username = "Admin" }
  expect_failures = [var.local_admin_username]
}
run "aws_refuses_an_unknown_auth_mode" {
  command = plan
  variables { auth_mode = "saml" }
  expect_failures = [var.auth_mode]
}

// contract: ARC-007
run "arc_007_local_launch_preserves_ingress" {
  command = plan
  assert {
    condition     = length(aws_vpc_security_group_ingress_rule.console) == 1 && length(aws_vpc_security_group_ingress_rule.ssh) == 0 && alltrue([for r in aws_vpc_security_group_ingress_rule.console : r.from_port == 7451 && r.to_port == 7451 && r.cidr_ipv4 == "203.0.113.4/32"])
    error_message = "Local mode keeps the OIDC mode's ingress: the console CIDRs on 7451 only; SSH and internal ports stay closed."
  }
  assert {
    condition     = aws_instance.fort.metadata_options[0].http_tokens == "required" && aws_instance.fort.metadata_options[0].http_put_response_hop_limit == 1
    error_message = "Require IMDSv2 with a single-hop response limit."
  }
}

// contract: CON-006
run "con_006_local_remote_console_requires_tls" {
  command = apply
  assert {
    condition     = output.console_url == "https://fort.example.com:7451" && strcontains(output.local_credential_retrieval, "https://fort.example.com:7451/auth/local/login")
    error_message = "The local sign-in is the HTTPS console on 7451."
  }
}

// contract: SEC-002
run "sec_002_no_cloud_password_in_state_metadata_logs_outputs" {
  command = apply
  assert {
    condition     = output.local_credential_secret == aws_secretsmanager_secret.local_admin[0].arn && output.local_credential_retrieval == "After 'Fort bootstrap ready' appears, a named reader runs: aws secretsmanager get-secret-value --region us-east-1 --secret-id ${aws_secretsmanager_secret.local_admin[0].arn} --query SecretString --output text. Sign in at https://fort.example.com:7451/auth/local/login within 24 hours, choose a permanent password. The password is then void. Keep the secret itself: Terraform manages it, and deleting it would break later applies. To clear the old value, see the customer README (Local mode, cleanup)."
    error_message = "Outputs are a reference and the retrieval steps, never a value."
  }
  assert {
    condition     = !strcontains(jsonencode(aws_secretsmanager_secret.local_admin[0]), "password\":") && !strcontains(aws_secretsmanager_secret_policy.local_admin[0].policy, "password")
    error_message = "No credential in the secret's metadata or policy."
  }
}

run "aws_local_apply_before_cleanup" {
  command = apply
}

// contract: OPS-019
run "aws_local_documented_cleanup_keeps_later_applies_working" {
  // The documented cleanup keeps the secret and removes only its versions, which Terraform does
  // not manage. So the next plan keeps the same secret ARN in the VM's policy and config, and
  // never asks to replace the VM (which prevent_destroy blocks).
  command = plan
  assert {
    condition     = aws_secretsmanager_secret.local_admin[0].arn == run.aws_local_apply_before_cleanup.local_credential_secret && strcontains(aws_iam_role_policy.bootstrap.policy, run.aws_local_apply_before_cleanup.local_credential_secret)
    error_message = "A plan after cleanup must keep the output secret, so the VM's user data does not change."
  }
  assert {
    condition     = strcontains(output.local_credential_retrieval, "Keep the secret itself") && !strcontains(output.local_credential_retrieval, "delete the secret")
    error_message = "The retrieval text must never tell operators to delete the Terraform-managed secret."
  }
}

run "aws_local_user_data_fits_with_longest_inputs" {
  // The longest accepted name, hostname, environment and username; 500-character artifact
  // URLs and a 512-character bootstrap secret name (AWS's maximum), all incompressible.
  command = apply
  variables {
    name                     = "a234567890123456789012-z"
    local_admin_username     = "a${substr(sha256("username"), 0, 62)}"
    bootstrap_secret_arn     = "arn:aws:secretsmanager:us-east-1:123456789012:secret:${substr(join("", [for i in range(8) : sha256("secret${i}")]), 0, 512)}"
    bootstrap_secret_version = substr(sha256("version"), 0, 64)
    fort = {
      hostname         = join(".", [for i in range(4) : substr(sha256("host${i}"), 0, 62)])
      environment_name = substr(sha256("environment"), 0, 64)
      fort_url         = "https://${substr(join("", [for i in range(8) : sha256("fort${i}")]), 0, 492)}"
      fort_sha256      = sha256("fort")
      fortd_url        = "https://${substr(join("", [for i in range(8) : sha256("fortd${i}")]), 0, 491)}"
      fortd_sha256     = sha256("fortd")
    }
  }
  assert {
    condition     = length(aws_instance.fort.user_data_base64) * 3 / 4 <= 16384
    error_message = "Compressed user data is ${length(aws_instance.fort.user_data_base64) * 3 / 4} bytes, over EC2's 16,384."
  }
}
