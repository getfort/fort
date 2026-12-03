output "console_url" {
  value = module.bootstrap.console_url
}
output "oidc_callback_url" {
  value = module.bootstrap.oidc_callback_url
}
output "public_ip" {
  value = aws_eip.console.public_ip
}
output "instance_id" {
  value = aws_instance.fort.id
}
output "retained_disk_id" {
  value = one(aws_instance.fort.root_block_device).volume_id
}
output "readiness" {
  value = "Infrastructure creation is not guest readiness. Check EC2 console output for 'Fort bootstrap ready', then open console_url and sign in."
}
output "local_credential_secret" {
  description = "Local mode: the output secret's ARN (a reference, never a value)."
  value       = one(aws_secretsmanager_secret.local_admin[*].arn)
}
output "local_credential_retrieval" {
  description = "Local mode: how a named reader gets the first password and where to sign in."
  value       = local.local_mode ? "After 'Fort bootstrap ready' appears, a named reader runs: aws secretsmanager get-secret-value --region ${var.region} --secret-id ${one(aws_secretsmanager_secret.local_admin[*].arn)} --query SecretString --output text. Sign in at ${module.bootstrap.console_url}/auth/local/login within 24 hours, choose a permanent password. The password is then void. Keep the secret itself: Terraform manages it, and deleting it would break later applies. To clear the old value, see the customer README (Local mode, cleanup)." : null
}
