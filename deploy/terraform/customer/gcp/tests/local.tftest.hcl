// M25e local mode, mocked: no cloud credentials and no real resources.
mock_provider "google" {
  mock_resource "google_service_account" {
    defaults = { email = "fort-vm@customer-fort.iam.gserviceaccount.com" }
  }
}
variables {
  project_id               = "customer-fort"
  region                   = "us-central1"
  zone                     = "us-central1-a"
  image_name               = "ubuntu-2404-noble-amd64-v20261001"
  bootstrap_secret_id      = "fort-bootstrap"
  bootstrap_secret_version = "1"
  console_cidrs            = ["203.0.113.4/32"]
  auth_mode                = "local"
  credential_readers       = ["group:fort-operators@company.com", "user:alice@company.com"]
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
  // OIDC mode renders the boot script exactly as before M25e; the hashes were taken from the
  // module before the change, with oidc_groups_claim omitted.
  command = plan
  variables {
    auth_mode = "oidc"
    fort      = merge(var.fort, { oidc_issuer = "https://idp.example.com", oidc_client_id = "fort", admin_group = "fort-admins" })
  }
  assert {
    condition     = sha256(module.bootstrap.script) == "7d3bbf71303bc81ebd0752c7a2312a49e6e00bbce4ad539052e6e0f66f8da1de" && google_compute_instance.fort.metadata["startup-script"] == module.bootstrap.script
    error_message = "The OIDC boot script changed; got ${sha256(module.bootstrap.script)}."
  }
  assert {
    condition     = length(google_secret_manager_secret.local_admin) == 0 && length(google_secret_manager_secret_iam_member.local_admin_writer) == 0 && length(google_secret_manager_secret_iam_member.local_admin_reader) == 0 && output.local_credential_secret == null && output.local_credential_retrieval == null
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
    condition     = sha256(module.bootstrap.script) == "bc47c1c903995eb6ed4804d7af0d8276ad71fab159c6b488c9a01a3ea7376e7f"
    error_message = "The OIDC boot script changed; got ${sha256(module.bootstrap.script)}."
  }
}

run "oidc_mode_still_refuses_a_missing_client" {
  command = plan
  variables {
    auth_mode = "oidc"
    fort      = merge(var.fort, { oidc_issuer = "https://idp.example.com", admin_group = "fort-admins" })
  }
  expect_failures = [var.fort]
}

run "gcp_local_launch_plans_without_oidc_inputs" {
  command = plan
  variables { local_admin_username = "ops-admin" }
  assert {
    // The whole configuration the VM receives: references only, and no OIDC key at all.
    condition = strcontains(google_compute_instance.fort.metadata["startup-script"], base64encode(jsonencode({
      auth_mode      = "local"
      cloud          = "gcp"
      region         = "us-central1"
      secret_id      = "projects/customer-fort/secrets/fort-bootstrap"
      secret_version = "1"
      local          = { admin_username = "ops-admin", output_secret = "projects/customer-fort/secrets/fort-local-admin", output_secret_cloud = "gcp" }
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
    condition     = google_secret_manager_secret.local_admin[0].secret_id == "fort-local-admin" && length(google_secret_manager_secret.local_admin[0].replication[0].auto) == 1
    error_message = "One empty output secret named <name>-local-admin with automatic replication."
  }
}

run "gcp_local_vm_has_write_only_output_permission" {
  command = apply # mock provider only
  assert {
    condition     = google_secret_manager_secret_iam_member.local_admin_writer[0].role == "roles/secretmanager.secretVersionAdder" && google_secret_manager_secret_iam_member.local_admin_writer[0].member == "serviceAccount:fort-vm@customer-fort.iam.gserviceaccount.com" && google_secret_manager_secret_iam_member.local_admin_writer[0].secret_id == "fort-local-admin"
    error_message = "The VM may only add versions to the output secret: no read, list, delete or IAM permission."
  }
  assert {
    condition     = length([for m in google_secret_manager_secret_iam_member.local_admin_reader : m if m.member == "serviceAccount:fort-vm@customer-fort.iam.gserviceaccount.com"]) == 0 && google_secret_manager_secret_iam_member.bootstrap.secret_id == "fort-bootstrap" && google_secret_manager_secret_iam_member.bootstrap.role == "roles/secretmanager.secretAccessor"
    error_message = "The VM reads only the TLS input secret, never the output secret."
  }
}

run "gcp_local_readers_are_separate" {
  command = apply # mock provider only
  assert {
    condition     = toset([for m in google_secret_manager_secret_iam_member.local_admin_reader : m.member]) == toset(["group:fort-operators@company.com", "user:alice@company.com"]) && alltrue([for m in google_secret_manager_secret_iam_member.local_admin_reader : m.role == "roles/secretmanager.secretAccessor" && m.secret_id == "fort-local-admin"])
    error_message = "Only the named readers may read, and only this secret."
  }
}

// Each refused reader form, on its own.
run "gcp_local_refuses_each_bad_reader" {
  command = plan
  variables { credential_readers = ["allUsers"] }
  expect_failures = [var.credential_readers]
}
run "gcp_local_refuses_each_bad_reader_all_authenticated" {
  command = plan
  variables { credential_readers = ["allAuthenticatedUsers"] }
  expect_failures = [var.credential_readers]
}
run "gcp_local_refuses_each_bad_reader_domain" {
  command = plan
  variables { credential_readers = ["domain:company.com"] }
  expect_failures = [var.credential_readers]
}
run "gcp_local_refuses_each_bad_reader_wildcard" {
  command = plan
  variables { credential_readers = ["user:*@company.com"] }
  expect_failures = [var.credential_readers]
}
run "gcp_local_refuses_each_bad_reader_principal_set" {
  command = plan
  variables { credential_readers = ["principalSet://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/*"] }
  expect_failures = [var.credential_readers]
}
run "gcp_local_refuses_each_bad_reader_the_vm_account" {
  command = plan
  variables { credential_readers = ["serviceAccount:fort-vm@customer-fort.iam.gserviceaccount.com"] }
  expect_failures = [var.credential_readers]
}
run "gcp_local_refuses_each_bad_reader_empty_set" {
  command = plan
  variables { credential_readers = [] }
  expect_failures = [var.credential_readers]
}

// Each company sign-in input, on its own, is refused in local mode.
run "gcp_local_refuses_each_oidc_input_in_local_mode" {
  command = plan
  variables { fort = merge(var.fort, { oidc_issuer = "https://idp.example.com" }) }
  expect_failures = [var.fort]
}
run "gcp_local_refuses_each_oidc_input_in_local_mode_client_id" {
  command = plan
  variables { fort = merge(var.fort, { oidc_client_id = "fort" }) }
  expect_failures = [var.fort]
}
run "gcp_local_refuses_each_oidc_input_in_local_mode_audience" {
  command = plan
  variables { fort = merge(var.fort, { oidc_audience = "fort" }) }
  expect_failures = [var.fort]
}
run "gcp_local_refuses_each_oidc_input_in_local_mode_groups_claim" {
  command = plan
  variables { fort = merge(var.fort, { oidc_groups_claim = "groups" }) }
  expect_failures = [var.fort]
}
run "gcp_local_refuses_each_oidc_input_in_local_mode_console_client" {
  command = plan
  variables { fort = merge(var.fort, { console_oidc_client_id = "fort-web" }) }
  expect_failures = [var.fort]
}
run "gcp_local_refuses_each_oidc_input_in_local_mode_step_up_client" {
  command = plan
  variables { fort = merge(var.fort, { step_up_client_id = "fort-device" }) }
  expect_failures = [var.fort]
}
run "gcp_local_refuses_each_oidc_input_in_local_mode_admin_group" {
  command = plan
  variables { fort = merge(var.fort, { admin_group = "fort-admins" }) }
  expect_failures = [var.fort]
}
run "gcp_local_refuses_each_oidc_input_in_local_mode_admin_subject" {
  command = plan
  variables { fort = merge(var.fort, { admin_subject = "subject-1" }) }
  expect_failures = [var.fort]
}
run "gcp_local_refuses_a_bad_username" {
  command = plan
  variables { local_admin_username = "a" }
  expect_failures = [var.local_admin_username]
}

// contract: ARC-007
run "arc_007_local_launch_preserves_ingress" {
  command = plan
  assert {
    condition     = length(google_compute_firewall.ssh) == 0 && toset(google_compute_firewall.console.source_ranges) == toset(["203.0.113.4/32"]) && toset(one(google_compute_firewall.console.allow).ports) == toset(["7451"])
    error_message = "Local mode keeps the OIDC mode's ingress: console CIDRs on 7451 only; no SSH or internal ports."
  }
  assert {
    condition     = google_compute_instance.fort.metadata["enable-oslogin"] == "TRUE" && google_compute_instance.fort.shielded_instance_config[0].enable_secure_boot
    error_message = "Keep OS Login and Shielded VM protections enabled."
  }
}

// contract: CON-006
run "con_006_local_remote_console_requires_tls" {
  command = plan
  assert {
    condition     = output.console_url == "https://fort.example.com:7451" && strcontains(output.local_credential_retrieval, "https://fort.example.com:7451/auth/local/login")
    error_message = "The local sign-in is the HTTPS console on 7451."
  }
}

// contract: SEC-002
run "sec_002_no_cloud_password_in_state_metadata_logs_outputs" {
  command = plan
  assert {
    condition     = output.local_credential_secret == "projects/customer-fort/secrets/fort-local-admin" && output.local_credential_retrieval == "After 'Fort bootstrap ready' appears, a named reader runs: gcloud secrets versions access latest --secret fort-local-admin --project customer-fort. Sign in at https://fort.example.com:7451/auth/local/login within 24 hours, choose a permanent password. The password is then void. Keep the secret itself: Terraform manages it, and deleting it would break later applies. To clear the old value, see the customer README (Local mode, cleanup)."
    error_message = "Outputs are a reference and the retrieval steps, never a value."
  }
  assert {
    condition     = toset(keys(google_compute_instance.fort.metadata)) == toset(["block-project-ssh-keys", "enable-oslogin", "startup-script"])
    error_message = "The instance metadata holds the boot script only; it carries no credential."
  }
}

run "gcp_local_apply_before_cleanup" {
  command = apply
}

// contract: OPS-019
run "gcp_local_documented_cleanup_keeps_later_applies_working" {
  // The documented cleanup destroys only versions, which Terraform does not manage: the next plan
  // keeps the same secret, its bindings and the VM.
  command = plan
  assert {
    condition     = google_secret_manager_secret.local_admin[0].secret_id == "${var.name}-local-admin" && output.local_credential_secret == run.gcp_local_apply_before_cleanup.local_credential_secret
    error_message = "A plan after cleanup must keep the output secret."
  }
  assert {
    condition     = strcontains(output.local_credential_retrieval, "Keep the secret itself") && !strcontains(output.local_credential_retrieval, "delete the secret")
    error_message = "The retrieval text must never tell operators to delete the Terraform-managed secret."
  }
}
