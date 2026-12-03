output "console_url" {
  value = module.bootstrap.console_url
}
output "oidc_callback_url" {
  value = module.bootstrap.oidc_callback_url
}
output "public_ip" {
  value = google_compute_address.console.address
}
output "instance_name" {
  value = google_compute_instance.fort.name
}
output "service_account_email" {
  value = google_service_account.vm.email
}
output "network_name" {
  value = google_compute_network.fort.name
}
output "readiness" {
  value = "Infrastructure creation is not guest readiness. Check serial output for 'Fort bootstrap ready', then open console_url and sign in."
}
output "local_credential_secret" {
  description = "Local mode: the output secret's resource name (a reference, never a value)."
  value       = local.local_mode ? local.local_secret : null
}
output "local_credential_retrieval" {
  description = "Local mode: how a named reader gets the first password and where to sign in."
  value       = local.local_mode ? "After 'Fort bootstrap ready' appears, a named reader runs: gcloud secrets versions access latest --secret ${var.name}-local-admin --project ${var.project_id}. Sign in at ${module.bootstrap.console_url}/auth/local/login within 24 hours, choose a permanent password. The password is then void. Keep the secret itself: Terraform manages it, and deleting it would break later applies. To clear the old value, see the customer README (Local mode, cleanup)." : null
}
