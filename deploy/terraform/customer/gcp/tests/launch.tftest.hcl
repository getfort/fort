mock_provider "google" {}
variables {
  project_id               = "customer-fort"
  region                   = "us-central1"
  zone                     = "us-central1-a"
  image_name               = "ubuntu-2404-noble-amd64-v20261001"
  bootstrap_secret_id      = "fort-bootstrap"
  bootstrap_secret_version = "1"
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
    condition     = length(google_compute_firewall.ssh) == 0 && toset(google_compute_firewall.console.source_ranges) == toset(["203.0.113.4/32"]) && toset(one(google_compute_firewall.console.allow).ports) == toset(["7451"])
    error_message = "Only console ingress from explicit CIDRs; no SSH or internal/API ports."
  }
  assert {
    condition     = !google_compute_network.fort.auto_create_subnetworks && google_compute_firewall.console.network == "fort-net" && google_compute_network.fort.name != "default"
    error_message = "Use a new dedicated VPC so broad default-network rules do not apply."
  }
  assert {
    condition     = !google_compute_instance.fort.boot_disk[0].auto_delete && google_compute_instance.fort.deletion_protection
    error_message = "Retain Fort's disk and protect the VM."
  }
  assert {
    condition     = google_secret_manager_secret_iam_member.bootstrap.role == "roles/secretmanager.secretAccessor" && google_secret_manager_secret_iam_member.bootstrap.secret_id == var.bootstrap_secret_id
    error_message = "Grant access on the one existing bootstrap secret, not project-wide."
  }
  assert {
    condition     = google_compute_instance.fort.metadata["enable-oslogin"] == "TRUE" && google_compute_instance.fort.shielded_instance_config[0].enable_secure_boot
    error_message = "Keep OS Login and Shielded VM protections enabled."
  }
  assert {
    condition     = output.console_url == "https://fort.example.com:7451" && output.oidc_callback_url == "https://fort.example.com:7451/auth/callback"
    error_message = "Return the exact HTTPS console and callback URLs."
  }
}
run "optional_ssh_and_dns" {
  command = plan
  variables {
    ssh_cidrs     = ["203.0.113.8/32"]
    dns_zone_name = "existing-public-zone"
  }
  assert {
    condition     = length(google_compute_firewall.ssh) == 1 && length(google_dns_record_set.console) == 1 && google_compute_firewall.ssh[0].network == "fort-net"
    error_message = "Optional rules must apply only to the dedicated Fort VPC."
  }
}
run "refuse_secret_alias" {
  command = plan
  variables { bootstrap_secret_version = "latest" }
  expect_failures = [var.bootstrap_secret_version]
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

run "dedicated_network_linkage" {
  command = apply # Mock provider only: no real resources or credentials.
  assert {
    condition     = google_compute_instance.fort.network_interface[0].subnetwork == google_compute_subnetwork.fort.id && google_compute_subnetwork.fort.network == google_compute_network.fort.id && google_compute_firewall.console.network == google_compute_network.fort.name
    error_message = "The VM, subnet and ingress rules must be linked to the newly created VPC, not an existing network."
  }
}

run "refuse_noncanonical_world_console" {
  command = plan
  variables { console_cidrs = ["10.1.2.3/0"] }
  expect_failures = [var.console_cidrs]
}
