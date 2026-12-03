mock_provider "oci" {}
mock_provider "oci" {
  alias = "home"
}

// The instance's address comes from its VNIC; a mock has none, so give it one.
override_data {
  target = data.oci_core_vnic_attachments.fort
  values = {
    vnic_attachments = [{ vnic_id = "ocid1.vnic.oc1.eu-frankfurt-1.aaaaaaaaexample" }]
  }
}
override_data {
  target = data.oci_core_private_ips.fort
  values = {
    private_ips = [
      { id = "ocid1.privateip.oc1.eu-frankfurt-1.secondary", is_primary = false },
      { id = "ocid1.privateip.oc1.eu-frankfurt-1.primary", is_primary = true },
    ]
  }
}

variables {
  tenancy_ocid             = "ocid1.tenancy.oc1..aaaaaaaatenancyexample"
  compartment_id           = "ocid1.compartment.oc1..aaaaaaaacompartmentexample"
  region                   = "eu-frankfurt-1"
  home_region              = "us-ashburn-1"
  availability_domain      = "Uocm:EU-FRANKFURT-1-AD-1"
  image_id                 = "ocid1.image.oc1.eu-frankfurt-1.aaaaaaaaimageexample"
  bootstrap_secret_id      = "ocid1.vaultsecret.oc1.eu-frankfurt-1.amaaaaaasecretexample"
  bootstrap_secret_version = "3"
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
  command = apply # Mock provider only: no real resources or credentials.
  assert {
    condition     = length(oci_core_network_security_group_security_rule.ssh) == 0 && keys(oci_core_network_security_group_security_rule.console) == ["203.0.113.4/32"]
    error_message = "Only console ingress from the explicit CIDRs; no SSH by default."
  }
  assert {
    condition     = oci_core_network_security_group_security_rule.console["203.0.113.4/32"].tcp_options[0].destination_port_range[0].min == 7451 && oci_core_network_security_group_security_rule.console["203.0.113.4/32"].tcp_options[0].destination_port_range[0].max == 7451 && oci_core_network_security_group_security_rule.console["203.0.113.4/32"].protocol == "6"
    error_message = "The console rule is TCP 7451 only."
  }
  assert {
    condition     = length(oci_core_vcn.fort) == 1 && length(oci_core_security_list.fort[0].ingress_security_rules) == 0 && one(oci_core_subnet.fort[0].security_list_ids) != null
    error_message = "A dedicated network with a security list that has no ingress, not the VCN default list."
  }
  assert {
    condition     = length(data.oci_core_subnet.existing) == 0
    error_message = "No existing network is read or used by default."
  }
}

run "sec_002_no_secret_values_in_metadata_state_or_logs" {
  // contract: SEC-002
  command = apply # Mock provider only: no real resources or credentials.
  assert {
    condition     = toset(keys(oci_core_instance.fort.metadata)) == toset(["user_data"])
    error_message = "Metadata carries the boot script only; no SSH keys unless asked."
  }
  assert {
    condition     = !strcontains(module.bootstrap.script, "PRIVATE KEY") && !strcontains(module.bootstrap.script, "client_secret") && !strcontains(module.bootstrap.script, "tls_private_key")
    error_message = "The boot script holds code and non-secret settings only."
  }
  assert {
    condition     = jsondecode(base64decode(regex("printf '%s' '([A-Za-z0-9+/=]+)' [|] base64 -d > /var/lib/fort-onboarding/config.json.new", module.bootstrap.script)[0])).secret_id == "ocid1.vaultsecret.oc1.eu-frankfurt-1.amaaaaaasecretexample"
    error_message = "The secret is referenced by OCID and version, never carried."
  }
  assert {
    condition     = !strcontains(output.readiness, "ocid1") && !strcontains(output.console_url, "ocid1")
    error_message = "Outputs name no secret."
  }
}

run "con_006_remote_console_requires_tls" {
  // contract: CON-006
  command = apply # Mock provider only: no real resources or credentials.
  assert {
    condition     = output.console_url == "https://fort.example.com:7451" && output.oidc_callback_url == "https://fort.example.com:7451/auth/callback"
    error_message = "Return the exact HTTPS console and callback URLs."
  }
}

run "oci_policy_is_scoped_to_one_secret_and_one_instance" {
  command = apply # Mock provider only: no real resources or credentials.
  assert {
    condition     = length(oci_identity_policy.fort.statements) == 1 && oci_identity_policy.fort.statements[0] == "Allow dynamic-group fort-instance to read secret-bundles in compartment id ocid1.compartment.oc1..aaaaaaaacompartmentexample where target.secret.id = 'ocid1.vaultsecret.oc1.eu-frankfurt-1.amaaaaaasecretexample'"
    error_message = "One read statement, for the one secret."
  }
  assert {
    condition     = startswith(oci_identity_dynamic_group.fort.matching_rule, "instance.id = '") && !strcontains(oci_identity_dynamic_group.fort.matching_rule, "ANY") && !strcontains(oci_identity_dynamic_group.fort.matching_rule, "compartment.id")
    error_message = "The group matches the one instance, not a compartment or everything."
  }
}

run "oci_boot_volume_retained_and_instance_protected" {
  command = apply # Mock provider only: no real resources or credentials.
  assert {
    condition     = oci_core_instance.fort.preserve_boot_volume
    error_message = "Retain the root volume when the instance is destroyed."
  }
  assert {
    condition     = oci_core_instance.fort.instance_options[0].are_legacy_imds_endpoints_disabled
    error_message = "IMDS v2 only."
  }
  assert {
    condition     = tonumber(oci_core_instance.fort.source_details[0].boot_volume_size_in_gbs) == 120
    error_message = "120 GiB root volume."
  }
  assert {
    condition     = !oci_core_instance.fort.create_vnic_details[0].assign_public_ip && oci_core_public_ip.console.lifetime == "RESERVED" && oci_core_public_ip.console.private_ip_id == "ocid1.privateip.oc1.eu-frankfurt-1.primary"
    error_message = "The reserved address is bound to the VNIC's primary private IP."
  }
}

run "oci_existing_subnet_creates_no_network" {
  command = apply # Mock provider only: no real resources or credentials.
  variables {
    subnet_id = "ocid1.subnet.oc1.eu-frankfurt-1.aaaaaaaaexistingsubnet"
  }
  override_data {
    target = data.oci_core_subnet.existing[0]
    values = {
      vcn_id                     = "ocid1.vcn.oc1.eu-frankfurt-1.aaaaaaaaexistingvcn"
      compartment_id             = "ocid1.compartment.oc1..aaaaaaaacompartmentexample"
      prohibit_public_ip_on_vnic = false
      security_list_ids          = ["ocid1.securitylist.oc1.eu-frankfurt-1.aaaaaaaasafe"]
    }
  }
  override_data {
    target = data.oci_core_security_lists.existing["ocid1.securitylist.oc1.eu-frankfurt-1.aaaaaaaasafe"]
    values = {
      security_lists = [{
        display_name = "safe"
        ingress_security_rules = [
          { protocol = "1", source = "0.0.0.0/0", tcp_options = [] },
          { protocol = "6", source = "0.0.0.0/0", tcp_options = [{ min = 443, max = 443 }] },
        ]
      }]
    }
  }
  assert {
    condition     = length(oci_core_vcn.fort) == 0 && length(oci_core_subnet.fort) == 0 && length(oci_core_security_list.fort) == 0 && length(oci_core_internet_gateway.fort) == 0 && length(oci_core_route_table.fort) == 0
    error_message = "A supplied subnet creates no network of its own."
  }
  assert {
    condition     = oci_core_instance.fort.create_vnic_details[0].subnet_id == "ocid1.subnet.oc1.eu-frankfurt-1.aaaaaaaaexistingsubnet" && oci_core_network_security_group.fort.vcn_id == "ocid1.vcn.oc1.eu-frankfurt-1.aaaaaaaaexistingvcn"
    error_message = "The VM and the security group use the supplied subnet's network."
  }
}

run "oci_existing_subnet_with_open_ssh_rule_is_refused" {
  command = plan
  variables {
    subnet_id = "ocid1.subnet.oc1.eu-frankfurt-1.aaaaaaaaexistingsubnet"
  }
  override_data {
    target = data.oci_core_subnet.existing[0]
    values = {
      vcn_id                     = "ocid1.vcn.oc1.eu-frankfurt-1.aaaaaaaaexistingvcn"
      compartment_id             = "ocid1.compartment.oc1..aaaaaaaacompartmentexample"
      prohibit_public_ip_on_vnic = false
      security_list_ids          = ["ocid1.securitylist.oc1.eu-frankfurt-1.aaaaaaaaopen"]
    }
  }
  override_data {
    target = data.oci_core_security_lists.existing["ocid1.securitylist.oc1.eu-frankfurt-1.aaaaaaaaopen"]
    values = {
      security_lists = [{
        display_name           = "default"
        ingress_security_rules = [{ protocol = "6", source = "0.0.0.0/0", tcp_options = [{ min = 22, max = 22 }] }]
      }]
    }
  }
  expect_failures = [oci_core_instance.fort]
}

run "oci_existing_subnet_with_all_protocols_rule_is_refused" {
  command = plan
  variables {
    subnet_id = "ocid1.subnet.oc1.eu-frankfurt-1.aaaaaaaaexistingsubnet"
  }
  override_data {
    target = data.oci_core_subnet.existing[0]
    values = {
      vcn_id                     = "ocid1.vcn.oc1.eu-frankfurt-1.aaaaaaaaexistingvcn"
      compartment_id             = "ocid1.compartment.oc1..aaaaaaaacompartmentexample"
      prohibit_public_ip_on_vnic = false
      security_list_ids          = ["ocid1.securitylist.oc1.eu-frankfurt-1.aaaaaaaaopen"]
    }
  }
  override_data {
    target = data.oci_core_security_lists.existing["ocid1.securitylist.oc1.eu-frankfurt-1.aaaaaaaaopen"]
    values = {
      security_lists = [{
        display_name           = "wide"
        ingress_security_rules = [{ protocol = "all", source = "10.0.0.0/8", tcp_options = [] }]
      }]
    }
  }
  expect_failures = [oci_core_instance.fort]
}

run "oci_existing_subnet_with_console_port_rule_is_refused" {
  command = plan
  variables {
    subnet_id = "ocid1.subnet.oc1.eu-frankfurt-1.aaaaaaaaexistingsubnet"
  }
  override_data {
    target = data.oci_core_subnet.existing[0]
    values = {
      vcn_id                     = "ocid1.vcn.oc1.eu-frankfurt-1.aaaaaaaaexistingvcn"
      compartment_id             = "ocid1.compartment.oc1..aaaaaaaacompartmentexample"
      prohibit_public_ip_on_vnic = false
      security_list_ids          = ["ocid1.securitylist.oc1.eu-frankfurt-1.aaaaaaaaopen"]
    }
  }
  override_data {
    target = data.oci_core_security_lists.existing["ocid1.securitylist.oc1.eu-frankfurt-1.aaaaaaaaopen"]
    values = {
      security_lists = [{
        display_name           = "range"
        ingress_security_rules = [{ protocol = "6", source = "198.51.100.0/24", tcp_options = [{ min = 7000, max = 8000 }] }]
      }]
    }
  }
  expect_failures = [oci_core_instance.fort]
}

run "oci_existing_subnet_with_a_source_port_only_rule_is_refused" {
  command = plan
  variables {
    subnet_id = "ocid1.subnet.oc1.eu-frankfurt-1.aaaaaaaaexistingsubnet"
  }
  override_data {
    target = data.oci_core_subnet.existing[0]
    values = {
      vcn_id                     = "ocid1.vcn.oc1.eu-frankfurt-1.aaaaaaaaexistingvcn"
      compartment_id             = "ocid1.compartment.oc1..aaaaaaaacompartmentexample"
      prohibit_public_ip_on_vnic = false
      security_list_ids          = ["ocid1.securitylist.oc1.eu-frankfurt-1.aaaaaaaasourceonly"]
    }
  }
  // The provider shows a rule that limits only the source port with destination min 0, max 0:
  // every destination port, so 22 and 7451 are open.
  override_data {
    target = data.oci_core_security_lists.existing["ocid1.securitylist.oc1.eu-frankfurt-1.aaaaaaaasourceonly"]
    values = {
      security_lists = [{
        display_name           = "source-port-only"
        ingress_security_rules = [{ protocol = "6", source = "198.51.100.0/24", tcp_options = [{ min = 0, max = 0 }] }]
      }]
    }
  }
  expect_failures = [oci_core_instance.fort]
}

run "oci_existing_subnet_with_an_unreadable_security_list_is_refused" {
  command = plan
  variables {
    subnet_id = "ocid1.subnet.oc1.eu-frankfurt-1.aaaaaaaaexistingsubnet"
  }
  override_data {
    target = data.oci_core_subnet.existing[0]
    values = {
      vcn_id                     = "ocid1.vcn.oc1.eu-frankfurt-1.aaaaaaaaexistingvcn"
      compartment_id             = "ocid1.compartment.oc1..aaaaaaaacompartmentexample"
      prohibit_public_ip_on_vnic = false
      security_list_ids          = ["ocid1.securitylist.oc1.eu-frankfurt-1.aaaaaaaaelsewhere"]
    }
  }
  // A list in another compartment is not returned by the lookup: it must not count as safe.
  override_data {
    target = data.oci_core_security_lists.existing["ocid1.securitylist.oc1.eu-frankfurt-1.aaaaaaaaelsewhere"]
    values = {
      security_lists = []
    }
  }
  expect_failures = [oci_core_instance.fort]
}

run "oci_existing_subnet_that_prohibits_public_ips_is_refused" {
  command = plan
  variables {
    subnet_id = "ocid1.subnet.oc1.eu-frankfurt-1.aaaaaaaaexistingsubnet"
  }
  override_data {
    target = data.oci_core_subnet.existing[0]
    values = {
      vcn_id                     = "ocid1.vcn.oc1.eu-frankfurt-1.aaaaaaaaexistingvcn"
      compartment_id             = "ocid1.compartment.oc1..aaaaaaaacompartmentexample"
      prohibit_public_ip_on_vnic = true
      security_list_ids          = []
    }
  }
  expect_failures = [oci_core_instance.fort]
}

run "oci_optional_ssh_and_dns" {
  command = apply # Mock provider only: no real resources or credentials.
  variables {
    ssh_cidrs           = ["203.0.113.8/32"]
    ssh_authorized_keys = ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample fort@example"]
    dns_zone_id         = "example.com"
  }
  assert {
    condition     = keys(oci_core_network_security_group_security_rule.ssh) == ["203.0.113.8/32"] && oci_core_network_security_group_security_rule.ssh["203.0.113.8/32"].tcp_options[0].destination_port_range[0].min == 22 && length(oci_dns_rrset.console) == 1
    error_message = "SSH from the explicit CIDR only, and the A record, when asked."
  }
  assert {
    condition     = contains(keys(oci_core_instance.fort.metadata), "ssh_authorized_keys")
    error_message = "The SSH public key is set at launch."
  }
}

run "oci_ssh_cidrs_without_a_key_is_refused" {
  command = plan
  variables {
    ssh_cidrs = ["203.0.113.8/32"]
  }
  expect_failures = [oci_core_instance.fort]
}

run "oci_dynamic_group_and_policy_use_the_tenancy" {
  command = apply # Mock provider only: no real resources or credentials.
  assert {
    condition     = oci_identity_dynamic_group.fort.compartment_id == var.tenancy_ocid && oci_identity_policy.fort.compartment_id == var.tenancy_ocid && var.tenancy_ocid != var.compartment_id
    error_message = "Both are created in the tenancy; the policy names the deployment compartment."
  }
  assert {
    condition     = strcontains(oci_identity_policy.fort.statements[0], "compartment id ${var.compartment_id}") && !strcontains(oci_identity_policy.fort.statements[0], var.tenancy_ocid)
    error_message = "The statement scopes to the deployment compartment, not the tenancy."
  }
}

// Incompressible filler (hex of SHA-512), so the measurement is the real worst case after gzip.
run "oci_metadata_stays_within_the_32000_byte_limit" {
  command = apply # Mock provider only: no real resources or credentials.
  variables {
    ssh_cidrs           = ["203.0.113.8/32"]
    ssh_authorized_keys = [for i in range(4) : "ssh-rsa ${substr(join("", [for j in range(6) : sha512("key${i}-${j}")]), 0, 740)} k${i}"]
    fort = {
      hostname               = join(".", [for i in range(4) : substr(sha512("host${i}"), 0, 60)])
      environment_name       = substr(sha512("env"), 0, 64)
      fort_url               = "https://${substr(join("", [for i in range(4) : sha512("fort${i}")]), 0, 500)}"
      fort_sha256            = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
      fortd_url              = "https://${substr(join("", [for i in range(4) : sha512("fortd${i}")]), 0, 500)}"
      fortd_sha256           = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
      oidc_issuer            = "https://${substr(join("", [for i in range(4) : sha512("issuer${i}")]), 0, 500)}"
      oidc_client_id         = join("", [sha512("client0"), sha512("client1")])
      oidc_audience          = join("", [sha512("aud0"), sha512("aud1")])
      oidc_groups_claim      = join("", [sha512("claim0"), sha512("claim1")])
      console_oidc_client_id = join("", [sha512("web0"), sha512("web1")])
      step_up_client_id      = join("", [sha512("step0"), sha512("step1")])
      admin_group            = join("", [sha512("admin0"), sha512("admin1")])
    }
  }
  assert {
    condition     = sum([for k, v in oci_core_instance.fort.metadata : length(k) + length(v)]) <= 28000
    error_message = "The largest accepted settings must fit OCI's 32,000-byte metadata limit with headroom."
  }
}

run "oci_oversized_metadata_fails_at_plan_time" {
  command = plan
  override_module {
    target = module.bootstrap
    outputs = {
      script            = join("", [for i in range(400) : sha512("filler${i}")])
      console_url       = "https://x"
      oidc_callback_url = "https://x"
    }
  }
  expect_failures = [oci_core_instance.fort]
}

run "oci_input_bounds_are_enforced" {
  command = plan
  variables {
    fort = {
      hostname       = "fort.example.com"
      fort_url       = "https://${join("", [for i in range(509) : "u"])}"
      fort_sha256    = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
      fortd_url      = "https://builds.example.com/fortd"
      fortd_sha256   = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
      oidc_issuer    = "https://idp.example.com"
      oidc_client_id = "fort"
      admin_group    = "fort-admins"
    }
  }
  expect_failures = [var.fort]
}

run "oci_client_id_over_256_is_refused" {
  command = plan
  variables {
    fort = {
      hostname       = "fort.example.com"
      fort_url       = "https://builds.example.com/fort"
      fort_sha256    = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
      fortd_url      = "https://builds.example.com/fortd"
      fortd_sha256   = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
      oidc_issuer    = "https://idp.example.com"
      oidc_client_id = join("", [for i in range(257) : "c"])
      admin_group    = "fort-admins"
    }
  }
  expect_failures = [var.fort]
}

run "oci_long_ssh_key_is_refused" {
  command = plan
  variables {
    ssh_cidrs           = ["203.0.113.8/32"]
    ssh_authorized_keys = ["ssh-rsa ${substr(join("", [for j in range(7) : sha512("long${j}")]), 0, 770)} k"]
  }
  expect_failures = [var.ssh_authorized_keys]
}

run "oci_too_many_ssh_keys_are_refused" {
  command = plan
  variables {
    ssh_cidrs           = ["203.0.113.8/32"]
    ssh_authorized_keys = [for i in range(5) : "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample k${i}"]
  }
  expect_failures = [var.ssh_authorized_keys]
}

run "refuse_world_console" {
  command = plan
  variables { console_cidrs = ["0.0.0.0/0"] }
  expect_failures = [var.console_cidrs]
}

run "refuse_noncanonical_world_console" {
  command = plan
  variables { console_cidrs = ["10.1.2.3/0"] }
  expect_failures = [var.console_cidrs]
}

run "refuse_empty_console" {
  command = plan
  variables { console_cidrs = [] }
  expect_failures = [var.console_cidrs]
}

run "refuse_world_ssh" {
  command = plan
  variables { ssh_cidrs = ["0.0.0.0/0"] }
  expect_failures = [var.ssh_cidrs]
}

run "refuse_secret_alias" {
  command = plan
  variables { bootstrap_secret_version = "latest" }
  expect_failures = [var.bootstrap_secret_version]
}

run "refuse_malformed_ocids" {
  command = plan
  variables {
    tenancy_ocid   = "ocid1.compartment.oc1..aaaa"
    compartment_id = "not-an-ocid"
    image_id       = "ocid1.instance.oc1..aaaa"
  }
  expect_failures = [var.tenancy_ocid, var.compartment_id, var.image_id]
}

run "refuse_missing_or_both_admin_fields" {
  command = plan
  variables {
    fort = {
      hostname       = "fort.example.com"
      fort_url       = "https://builds.example.com/fort"
      fort_sha256    = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
      fortd_url      = "https://builds.example.com/fortd"
      fortd_sha256   = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
      oidc_issuer    = "https://idp.example.com"
      oidc_client_id = "fort"
      admin_group    = "fort-admins"
      admin_subject  = "also-set"
    }
  }
  expect_failures = [var.fort]
}

run "refuse_short_disk" {
  command = plan
  variables { boot_volume_size_in_gbs = 100 }
  expect_failures = [var.boot_volume_size_in_gbs]
}

run "refuse_missing_home_region" {
  command = plan
  variables { home_region = "" }
  expect_failures = [var.home_region]
}
