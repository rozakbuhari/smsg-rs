resource "random_id" "admin_token" {
  byte_length = 32
}

resource "random_id" "webhook_secret" {
  byte_length = 32
}

resource "random_password" "demo_password" {
  length           = 20
  special          = true
  override_special = "-_."
}

resource "random_password" "sim_web_password" {
  length           = 20
  special          = true
  override_special = "-_."
}

resource "random_password" "smsc_connector_password" {
  length           = 20
  special          = true
  override_special = "-_."
}

locals {
  gw_fqdn    = "${var.gw_subdomain}.${var.domain}"
  admin_fqdn = "${var.admin_subdomain}.${var.domain}"
  sim_fqdn   = "${var.sim_subdomain}.${var.domain}"

  ssh_public_key = trimspace(
    var.ssh_public_key != null ? var.ssh_public_key : file(pathexpand(var.ssh_public_key_path))
  )

  admin_token      = var.admin_token != null ? var.admin_token : random_id.admin_token.hex
  webhook_secret   = random_id.webhook_secret.hex
  demo_password    = var.demo_password != null ? var.demo_password : random_password.demo_password.result
  sim_web_password = var.sim_web_basic_auth_password != null ? var.sim_web_basic_auth_password : random_password.sim_web_password.result

  gw_image_sku  = var.gw_arch == "arm64" ? "server-arm64" : "server"
  sim_image_sku = var.sim_arch == "arm64" ? "server-arm64" : "server"
}

resource "azurerm_linux_virtual_machine" "sim" {
  name                            = "vm-smsg-sim"
  resource_group_name             = azurerm_resource_group.demo.name
  location                        = azurerm_resource_group.demo.location
  zone                            = var.availability_zone
  size                            = var.sim_vm_size
  admin_username                  = var.admin_username
  disable_password_authentication = true
  network_interface_ids           = [azurerm_network_interface.sim.id]
  tags                            = merge(var.tags, { role = "sim" })

  admin_ssh_key {
    username   = var.admin_username
    public_key = local.ssh_public_key
  }

  os_disk {
    name                 = "osdisk-smsg-sim"
    caching              = "ReadWrite"
    storage_account_type = var.sim_os_disk_type
    disk_size_gb         = 30
  }

  source_image_reference {
    publisher = "Canonical"
    offer     = "ubuntu-24_04-lts"
    sku       = local.sim_image_sku
    version   = "latest"
  }

  custom_data = base64encode(templatefile("${path.module}/templates/cloud-init-sim.sh.tftpl", {
    smsg_version                = var.smsg_version
    sim_fqdn                    = local.sim_fqdn
    sim_private_ip              = local.sim_private_ip
    gw_private_ip               = local.gw_private_ip
    gw_public_ip                = azurerm_public_ip.gw.ip_address
    demo_username               = var.demo_username
    demo_password_b64           = base64encode(local.demo_password)
    sim_smsc_latency_ms         = var.sim_smsc_latency_ms
    sim_smsc_window             = var.sim_smsc_window
    sim_smsc_dlr                = var.sim_smsc_dlr
    sim_web_basic_auth_enabled  = var.sim_web_basic_auth_enabled
    sim_web_basic_auth_user     = var.sim_web_basic_auth_user
    sim_web_basic_auth_pass_b64 = base64encode(local.sim_web_password)
  }))

  depends_on = [azurerm_network_interface_security_group_association.sim]
}

resource "azurerm_linux_virtual_machine" "gw" {
  name                            = "vm-smsg-gw"
  resource_group_name             = azurerm_resource_group.demo.name
  location                        = azurerm_resource_group.demo.location
  zone                            = var.availability_zone
  size                            = var.gw_vm_size
  admin_username                  = var.admin_username
  disable_password_authentication = true
  network_interface_ids           = [azurerm_network_interface.gw.id]
  tags                            = merge(var.tags, { role = "gw" })

  admin_ssh_key {
    username   = var.admin_username
    public_key = local.ssh_public_key
  }

  os_disk {
    name                 = "osdisk-smsg-gw"
    caching              = "ReadWrite"
    storage_account_type = var.gw_os_disk_type
    disk_size_gb         = 30
  }

  source_image_reference {
    publisher = "Canonical"
    offer     = "ubuntu-24_04-lts"
    sku       = local.gw_image_sku
    version   = "latest"
  }

  custom_data = base64encode(templatefile("${path.module}/templates/cloud-init-gw.sh.tftpl", {
    smsg_version            = var.smsg_version
    domain                  = var.domain
    gw_fqdn                 = local.gw_fqdn
    admin_fqdn              = local.admin_fqdn
    gw_private_ip           = local.gw_private_ip
    sim_private_ip          = local.sim_private_ip
    admin_token             = local.admin_token
    webhook_secret          = local.webhook_secret
    demo_username           = var.demo_username
    demo_password_b64       = base64encode(local.demo_password)
    smsc_connector_password = random_password.smsc_connector_password.result
    gw_upstream_binds       = var.gw_upstream_binds
    gw_demo_balance         = format("%.2f", var.gw_demo_balance)
    gw_demo_http_tps        = format("%.1f", var.gw_demo_http_tps)
    gw_demo_smpp_tps        = format("%.1f", var.gw_demo_smpp_tps)
    enable_smpp_tls         = var.enable_smpp_tls
  }))

  depends_on = [
    azurerm_network_interface_security_group_association.gw,
    azurerm_linux_virtual_machine.sim,
  ]
}

resource "azurerm_dev_test_global_vm_shutdown_schedule" "gw" {
  count = var.enable_auto_shutdown ? 1 : 0

  virtual_machine_id    = azurerm_linux_virtual_machine.gw.id
  location              = azurerm_resource_group.demo.location
  enabled               = true
  daily_recurrence_time = var.auto_shutdown_time
  timezone              = var.auto_shutdown_timezone

  notification_settings {
    enabled = false
  }

  # Allow ./demo.sh start/extend to update the shutdown clock without Terraform drift.
  lifecycle {
    ignore_changes = [daily_recurrence_time, timezone]
  }
}

resource "azurerm_dev_test_global_vm_shutdown_schedule" "sim" {
  count = var.enable_auto_shutdown ? 1 : 0

  virtual_machine_id    = azurerm_linux_virtual_machine.sim.id
  location              = azurerm_resource_group.demo.location
  enabled               = true
  daily_recurrence_time = var.auto_shutdown_time
  timezone              = var.auto_shutdown_timezone

  notification_settings {
    enabled = false
  }

  # Allow ./demo.sh start/extend to update the shutdown clock without Terraform drift.
  lifecycle {
    ignore_changes = [daily_recurrence_time, timezone]
  }
}
