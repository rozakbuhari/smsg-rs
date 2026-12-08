locals {
  vnet_cidr      = "10.10.0.0/24"
  gw_private_ip  = "10.10.0.4"
  sim_private_ip = "10.10.0.5"
}

resource "azurerm_resource_group" "demo" {
  name     = var.resource_group_name
  location = var.location
  tags     = var.tags
}

resource "azurerm_virtual_network" "demo" {
  name                = "vnet-smsg-demo"
  location            = azurerm_resource_group.demo.location
  resource_group_name = azurerm_resource_group.demo.name
  address_space       = [local.vnet_cidr]
  tags                = var.tags
}

resource "azurerm_subnet" "demo" {
  name                 = "snet-demo"
  resource_group_name  = azurerm_resource_group.demo.name
  virtual_network_name = azurerm_virtual_network.demo.name
  address_prefixes     = [local.vnet_cidr]
}

resource "azurerm_public_ip" "gw" {
  name                = "pip-smsg-gw"
  location            = azurerm_resource_group.demo.location
  resource_group_name = azurerm_resource_group.demo.name
  allocation_method   = "Static"
  sku                 = "Standard"
  tags                = var.tags
}

resource "azurerm_public_ip" "sim" {
  name                = "pip-smsg-sim"
  location            = azurerm_resource_group.demo.location
  resource_group_name = azurerm_resource_group.demo.name
  allocation_method   = "Static"
  sku                 = "Standard"
  tags                = var.tags
}

# --- NSG for Gateway VM (vm-smsg-gw) ---

resource "azurerm_network_security_group" "gw" {
  name                = "nsg-smsg-gw"
  location            = azurerm_resource_group.demo.location
  resource_group_name = azurerm_resource_group.demo.name
  tags                = var.tags

  security_rule {
    name                       = "allow-ssh"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "22"
    source_address_prefixes    = var.admin_ssh_cidrs
    destination_address_prefix = "*"
  }

  security_rule {
    name                       = "allow-http-https"
    priority                   = 110
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_ranges    = ["80", "443"]
    source_address_prefix      = "Internet"
    destination_address_prefix = "*"
  }

  dynamic "security_rule" {
    for_each = var.expose_public_smpp ? [1] : []
    content {
      name                       = "allow-smpp-public"
      priority                   = 120
      direction                  = "Inbound"
      access                     = "Allow"
      protocol                   = "Tcp"
      source_port_range          = "*"
      destination_port_ranges    = ["2775", "2776"]
      source_address_prefix      = "Internet"
      destination_address_prefix = "*"
    }
  }

  security_rule {
    name                       = "allow-sim-vnet"
    priority                   = 130
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_ranges    = ["1401", "1402", "2775", "2776", "50051"]
    source_address_prefix      = "${local.sim_private_ip}/32"
    destination_address_prefix = "*"
  }
}

# --- NSG for Simulator VM (vm-smsg-sim) ---

resource "azurerm_network_security_group" "sim" {
  name                = "nsg-smsg-sim"
  location            = azurerm_resource_group.demo.location
  resource_group_name = azurerm_resource_group.demo.name
  tags                = var.tags

  security_rule {
    name                       = "allow-ssh"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "22"
    source_address_prefixes    = var.admin_ssh_cidrs
    destination_address_prefix = "*"
  }

  security_rule {
    name                       = "allow-http-https"
    priority                   = 110
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_ranges    = ["80", "443"]
    source_address_prefix      = "Internet"
    destination_address_prefix = "*"
  }

  security_rule {
    name                       = "allow-gw-to-smsc-and-sink"
    priority                   = 120
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_ranges    = ["2776", "18080"]
    source_address_prefix      = "${local.gw_private_ip}/32"
    destination_address_prefix = "*"
  }

  # Outbound guardrails: prevent smsg sim web from being abused to flood arbitrary hosts.
  security_rule {
    name                       = "out-allow-gw-vnet"
    priority                   = 100
    direction                  = "Outbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_ranges    = ["1401", "1402", "2775", "2776", "50051"]
    source_address_prefix      = "*"
    destination_address_prefix = "${local.gw_private_ip}/32"
  }

  security_rule {
    name                       = "out-allow-azure-wireserver"
    priority                   = 105
    direction                  = "Outbound"
    access                     = "Allow"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_ranges    = ["53", "80", "32526"]
    source_address_prefix      = "*"
    destination_address_prefix = "168.63.129.16/32"
  }

  security_rule {
    name                       = "out-allow-web-dns"
    priority                   = 110
    direction                  = "Outbound"
    access                     = "Allow"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_ranges    = ["53", "80", "443"]
    source_address_prefix      = "*"
    destination_address_prefix = "Internet"
  }

  security_rule {
    name                       = "out-deny-internet-other"
    priority                   = 200
    direction                  = "Outbound"
    access                     = "Deny"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "*"
    destination_address_prefix = "Internet"
  }
}

# --- Network Interfaces ---

resource "azurerm_network_interface" "gw" {
  name                = "nic-smsg-gw"
  location            = azurerm_resource_group.demo.location
  resource_group_name = azurerm_resource_group.demo.name
  tags                = var.tags

  ip_configuration {
    name                          = "internal"
    subnet_id                     = azurerm_subnet.demo.id
    private_ip_address_allocation = "Static"
    private_ip_address            = local.gw_private_ip
    public_ip_address_id          = azurerm_public_ip.gw.id
  }
}

resource "azurerm_network_interface_security_group_association" "gw" {
  network_interface_id      = azurerm_network_interface.gw.id
  network_security_group_id = azurerm_network_security_group.gw.id
}

resource "azurerm_network_interface" "sim" {
  name                = "nic-smsg-sim"
  location            = azurerm_resource_group.demo.location
  resource_group_name = azurerm_resource_group.demo.name
  tags                = var.tags

  ip_configuration {
    name                          = "internal"
    subnet_id                     = azurerm_subnet.demo.id
    private_ip_address_allocation = "Static"
    private_ip_address            = local.sim_private_ip
    public_ip_address_id          = azurerm_public_ip.sim.id
  }
}

resource "azurerm_network_interface_security_group_association" "sim" {
  network_interface_id      = azurerm_network_interface.sim.id
  network_security_group_id = azurerm_network_security_group.sim.id
}
