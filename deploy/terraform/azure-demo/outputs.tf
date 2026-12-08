output "gw_public_ip" {
  description = "Public IPv4 address of vm-smsg-gw."
  value       = azurerm_public_ip.gw.ip_address
}

output "sim_public_ip" {
  description = "Public IPv4 address of vm-smsg-sim."
  value       = azurerm_public_ip.sim.ip_address
}

output "dns_records" {
  description = "Cloudflare DNS A records to create (set Proxy Status = DNS only / gray cloud)."
  value = {
    (local.gw_fqdn)    = azurerm_public_ip.gw.ip_address
    (local.admin_fqdn) = azurerm_public_ip.gw.ip_address
    (local.sim_fqdn)   = azurerm_public_ip.sim.ip_address
  }
}

output "urls" {
  description = "Demo environment URLs (available after DNS propagation and Caddy ACME issuance)."
  value = {
    admin_ui      = "https://${local.admin_fqdn}/ui"
    gateway_https = "https://${local.gw_fqdn}"
    gateway_ping  = "https://${local.gw_fqdn}/ping"
    gateway_smpp  = "${local.gw_fqdn}:2775"
    sim_load_ui   = "https://${local.sim_fqdn}"
  }
}

output "ssh_commands" {
  description = "SSH commands for both VMs."
  value = {
    gw  = "ssh ${var.admin_username}@${azurerm_public_ip.gw.ip_address}"
    sim = "ssh ${var.admin_username}@${azurerm_public_ip.sim.ip_address}"
  }
}

output "admin_token" {
  description = "Bearer token for https://admin.<domain>/ui and smsgctl."
  value       = local.admin_token
  sensitive   = true
}

output "demo_password" {
  description = "Password for the bootstrapped demo SMS/SMPP user."
  value       = local.demo_password
  sensitive   = true
}

output "sim_web_basic_auth_password" {
  description = "HTTP Basic Auth password for https://sim.<domain> (when sim_web_basic_auth_enabled = true)."
  value       = local.sim_web_password
  sensitive   = true
}

output "credentials_summary" {
  description = "All generated demo credentials (inspect via `terraform output -json credentials_summary`)."
  sensitive   = true
  value = {
    admin_ui_url                = "https://${local.admin_fqdn}/ui"
    admin_bearer_token          = local.admin_token
    demo_sms_username           = var.demo_username
    demo_sms_password           = local.demo_password
    sim_web_url                 = "https://${local.sim_fqdn}"
    sim_web_basic_auth_enabled  = var.sim_web_basic_auth_enabled
    sim_web_basic_auth_username = var.sim_web_basic_auth_user
    sim_web_basic_auth_password = var.sim_web_basic_auth_enabled ? local.sim_web_password : null
  }
}
