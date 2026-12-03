mock_provider "aws" {
  mock_data "aws_ami" {
    defaults = { id = "ami-0123456789abcdef0" }
  }
  mock_data "aws_subnet" {
    defaults = { vpc_id = "vpc-0123456789abcdef0" }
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
  fort = {
    hostname       = "fort.example.com"
    fort_url       = "https://builds.example.com/fort"
    fort_sha256    = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    fortd_url      = "https://builds.example.com/fortd"
    fortd_sha256   = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    oidc_issuer    = "https://idp.example.com"
    oidc_client_id = "fort"
    admin_group    = "fort-admins"
  }
}

run "arc_007_only_console_and_optional_ssh_ingress" {
  // contract: ARC-007
  command = plan
  assert {
    condition     = length(aws_vpc_security_group_ingress_rule.console) == 1 && length(aws_vpc_security_group_ingress_rule.ssh) == 0 && alltrue([for r in aws_vpc_security_group_ingress_rule.console : r.from_port == 7451 && r.to_port == 7451 && r.cidr_ipv4 == "203.0.113.4/32"])
    error_message = "Only the explicit console CIDRs may have ingress; SSH and internal/API ports stay closed."
  }
  assert {
    condition     = aws_instance.fort.metadata_options[0].http_tokens == "required" && aws_instance.fort.metadata_options[0].http_put_response_hop_limit == 1
    error_message = "Require IMDSv2 with a single-hop response limit."
  }
  assert {
    condition     = one(aws_instance.fort.root_block_device).encrypted && !one(aws_instance.fort.root_block_device).delete_on_termination && aws_instance.fort.disable_api_termination
    error_message = "The encrypted disk and VM need deletion protection."
  }
  assert {
    condition     = jsondecode(aws_iam_role_policy.bootstrap.policy).Statement[0].Resource == var.bootstrap_secret_arn && length(jsondecode(aws_iam_role_policy.bootstrap.policy).Statement) == 1
    error_message = "The VM may only read the configured bootstrap secret, without broad cloud permissions."
  }
  assert {
    condition     = output.console_url == "https://fort.example.com:7451" && output.oidc_callback_url == "https://fort.example.com:7451/auth/callback"
    error_message = "The outputs must match the configured console listener and OIDC callback."
  }
}

run "optional_ssh_dns_and_kms" {
  command = plan
  variables {
    ssh_cidrs          = ["203.0.113.8/32"]
    key_name           = "existing-key"
    dns_zone_id        = "Z123456789"
    secret_kms_key_arn = "arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012"
  }
  assert {
    condition     = length(aws_vpc_security_group_ingress_rule.ssh) == 1 && length(aws_route53_record.console) == 1 && length(jsondecode(aws_iam_role_policy.bootstrap.policy).Statement) == 2
    error_message = "Optional SSH, DNS and exact-key KMS access should be explicitly enabled."
  }
}
run "refuse_ssh_without_key" {
  command = plan
  variables { ssh_cidrs = ["203.0.113.8/32"] }
  expect_failures = [aws_instance.fort]
}

run "refuse_world_console" {
  command = plan
  variables { console_cidrs = ["0.0.0.0/0"] }
  expect_failures = [var.console_cidrs]
}
run "refuse_world_ssh" {
  command = plan
  variables { ssh_cidrs = ["0.0.0.0/0"] }
  expect_failures = [var.ssh_cidrs]
}
run "refuse_empty_console" {
  command = plan
  variables { console_cidrs = [] }
  expect_failures = [var.console_cidrs]
}

run "refuse_noncanonical_world_console" {
  command = plan
  variables { console_cidrs = ["10.1.2.3/0"] }
  expect_failures = [var.console_cidrs]
}
