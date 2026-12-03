// contract: ARC-006
// The boot script rendered for the AWS and GCP modules is part of their instance user data, so a
// change to it asks Terraform to replace an existing VM (which prevent_destroy blocks). These
// hashes were computed from the shared template and bootstrap.py as they were before M15g; the
// OCI-only additions must leave both unchanged. Update them only for a deliberate change to the
// AWS and GCP boot script, with the replacement it causes understood.
variables {
  docker_version = "5:29.9.2-1~ubuntu.24.04~noble"
}

run "aws_script_is_unchanged" {
  command = plan
  variables {
    config = {
      cloud          = "aws"
      region         = "us-east-1"
      secret_id      = "arn:aws:secretsmanager:us-east-1:111122223333:secret:fort-AbCdEf"
      secret_version = "11111111-2222-3333-4444-555555555555"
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
  }
  assert {
    condition     = sha256(output.script) == "03c1a7425e42ac00a6bbd1915ac0cfff2177392601266f49888676bb2f987845"
    error_message = "The AWS boot script changed; got ${sha256(output.script)}."
  }
}

run "gcp_script_is_unchanged" {
  command = plan
  variables {
    config = {
      cloud          = "gcp"
      region         = "us-central1"
      secret_id      = "projects/customer-fort/secrets/fort-bootstrap"
      secret_version = "1"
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
  }
  assert {
    condition     = sha256(output.script) == "a99622a77017bdaa232525b68e6a4c9a16d817ca38a192b4d548b1e2722bf0f0"
    error_message = "The GCP boot script changed; got ${sha256(output.script)}."
  }
}
