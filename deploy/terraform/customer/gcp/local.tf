// Local mode (M25e, design/18 §2): Fort's own sign-in, no identity provider. The VM publishes
// the first administrator's temporary password into an empty output secret that only the named
// readers can read. Terraform creates the secret's metadata only: never a version, a generated
// password or a value data source, so no credential reaches state, plans or outputs.
locals {
  local_mode   = var.auth_mode == "local"
  local_secret = "projects/${var.project_id}/secrets/${var.name}-local-admin"
  // OIDC mode keeps today's configuration byte for byte: the groups claim default is filled
  // here now that the variable no longer carries it.
  oidc_config = {
    cloud          = "gcp"
    region         = var.region
    secret_id      = "projects/${var.project_id}/secrets/${var.bootstrap_secret_id}"
    secret_version = var.bootstrap_secret_version
    fort           = merge(var.fort, { oidc_groups_claim = var.fort.oidc_groups_claim == null ? "groups" : var.fort.oidc_groups_claim })
  }
  local_config = {
    cloud          = "gcp"
    region         = var.region
    secret_id      = "projects/${var.project_id}/secrets/${var.bootstrap_secret_id}"
    secret_version = var.bootstrap_secret_version
    auth_mode      = "local"
    local = {
      admin_username      = var.local_admin_username
      output_secret       = local.local_secret
      output_secret_cloud = "gcp"
    }
    fort = { for k, v in var.fort : k => v if !contains(["oidc_issuer", "oidc_client_id", "oidc_audience", "oidc_groups_claim", "console_oidc_client_id", "step_up_client_id", "admin_group", "admin_subject"], k) }
  }
  boot_config = [local.oidc_config, local.local_config][local.local_mode ? 1 : 0]
  local_files = local.local_mode ? {
    "cloud_publish.py"   = filebase64("${path.module}/../shared/cloud_publish.py")
    "local_bootstrap.py" = filebase64("${path.module}/../shared/local_bootstrap.py")
  } : {}
}

resource "google_secret_manager_secret" "local_admin" {
  count     = local.local_mode ? 1 : 0
  project   = var.project_id
  secret_id = "${var.name}-local-admin"
  replication {
    auto {}
  }
  depends_on = [google_project_service.required]
}

// Write only: versions.add on this one secret. No read, list, delete or IAM permission.
resource "google_secret_manager_secret_iam_member" "local_admin_writer" {
  count     = local.local_mode ? 1 : 0
  project   = var.project_id
  secret_id = google_secret_manager_secret.local_admin[0].secret_id
  role      = "roles/secretmanager.secretVersionAdder"
  member    = "serviceAccount:${google_service_account.vm.email}"
}

resource "google_secret_manager_secret_iam_member" "local_admin_reader" {
  for_each  = local.local_mode ? var.credential_readers : toset([])
  project   = var.project_id
  secret_id = google_secret_manager_secret.local_admin[0].secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = each.value
}
