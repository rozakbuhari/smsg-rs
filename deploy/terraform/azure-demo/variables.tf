variable "subscription_id" {
  description = "Azure subscription ID. Leave null to use ARM_SUBSCRIPTION_ID env var or the active `az login` subscription."
  type        = string
  default     = null
}

variable "resource_group_name" {
  description = "Azure Resource Group name for the smsg-rs demo environment."
  type        = string
  default     = "rg-smsg-demo"
}

variable "location" {
  description = "Azure region (e.g. indonesiacentral, eastasia, southeastasia)."
  type        = string
  default     = "southeastasia"
}

variable "availability_zone" {
  description = "Optional Azure Availability Zone (e.g. '1') when a VM SKU is only available in specific zones."
  type        = string
  default     = null
}

variable "domain" {
  description = "Base domain name for the demo environment."
  type        = string
  default     = "smsg-rs.dev"
}

variable "gw_subdomain" {
  description = "Subdomain label for the public HTTP/REST/SMPP gateway endpoint."
  type        = string
  default     = "gw"
}

variable "admin_subdomain" {
  description = "Subdomain label for the embedded Admin Web UI and Admin REST API."
  type        = string
  default     = "admin"
}

variable "sim_subdomain" {
  description = "Subdomain label for the browser-based SMPP Load Test UI (smsg sim web)."
  type        = string
  default     = "sim"
}

variable "smsg_version" {
  description = "GitHub release tag of smsg-rs to install on both VMs (e.g. v0.5.4)."
  type        = string
  default     = "v0.5.4"
}

variable "admin_ssh_cidrs" {
  description = "List of source CIDRs permitted to SSH (port 22) into both VMs, e.g. [\"203.0.113.10/32\"]."
  type        = list(string)

  validation {
    condition     = length(var.admin_ssh_cidrs) > 0
    error_message = "admin_ssh_cidrs must contain at least one CIDR (e.g. your public IP /32)."
  }
}

variable "admin_username" {
  description = "Linux admin username created on both VMs."
  type        = string
  default     = "azureuser"
}

variable "ssh_public_key_path" {
  description = "Path to an SSH public key file (ignored if ssh_public_key is set)."
  type        = string
  default     = "~/.ssh/id_ed25519.pub"
}

variable "ssh_public_key" {
  description = "Optional inline SSH public key string (takes precedence over ssh_public_key_path)."
  type        = string
  default     = null
}

variable "gw_vm_size" {
  description = "Azure VM size for the Gateway VM (e.g. Standard_B2ms, Standard_D4s_v5, Standard_D4ps_v5)."
  type        = string
  default     = "Standard_B2ms"
}

variable "gw_arch" {
  description = "CPU architecture for gw_vm_size: 'amd64' or 'arm64' (use arm64 for *ps_v5 / *pls_v5 Cobalt/Ampere SKUs)."
  type        = string
  default     = "amd64"

  validation {
    condition     = contains(["amd64", "arm64"], var.gw_arch)
    error_message = "gw_arch must be either 'amd64' or 'arm64'."
  }
}

variable "gw_os_disk_type" {
  description = "Managed disk SKU for the Gateway VM OS disk (Premium_LRS recommended for fast fjall WAL fsyncs)."
  type        = string
  default     = "Premium_LRS"
}

variable "sim_vm_size" {
  description = "Azure VM size for the Simulator VM (e.g. Standard_B2s, Standard_D2s_v5, Standard_D2ps_v5)."
  type        = string
  default     = "Standard_B2s"
}

variable "sim_arch" {
  description = "CPU architecture for sim_vm_size: 'amd64' or 'arm64'."
  type        = string
  default     = "amd64"

  validation {
    condition     = contains(["amd64", "arm64"], var.sim_arch)
    error_message = "sim_arch must be either 'amd64' or 'arm64'."
  }
}

variable "sim_os_disk_type" {
  description = "Managed disk SKU for the Simulator VM OS disk."
  type        = string
  default     = "StandardSSD_LRS"
}

variable "expose_public_smpp" {
  description = "Allow inbound TCP 2775/2776 from the Internet to vm-smsg-gw so external ESMEs can bind to gw.smsg-rs.dev."
  type        = bool
  default     = true
}

variable "enable_smpp_tls" {
  description = "Enable native SMPP-over-TLS (:2776) on vm-smsg-gw and sync Caddy's Let's Encrypt certificate via a systemd timer."
  type        = bool
  default     = false
}

variable "demo_username" {
  description = "Bootstrapped demo gateway username (used for HTTP, REST, gRPC, and SMPP binds)."
  type        = string
  default     = "demo"
}

variable "demo_password" {
  description = "Optional password for the bootstrapped demo user. Auto-generated when null."
  type        = string
  sensitive   = true
  default     = null
}

variable "admin_token" {
  description = "Optional Bearer token for Admin API & Web UI (/ui). Auto-generated (64 hex chars) when null."
  type        = string
  sensitive   = true
  default     = null
}

variable "sim_web_basic_auth_enabled" {
  description = "Protect https://sim.<domain> with Caddy HTTP Basic Auth (strongly recommended for public demos)."
  type        = bool
  default     = true
}

variable "sim_web_basic_auth_user" {
  description = "HTTP Basic Auth username for https://sim.<domain>."
  type        = string
  default     = "demo"
}

variable "sim_web_basic_auth_password" {
  description = "Optional HTTP Basic Auth password for https://sim.<domain>. Auto-generated when null."
  type        = string
  sensitive   = true
  default     = null
}

variable "sim_smsc_latency_ms" {
  description = "Simulated upstream SMSC response latency in milliseconds."
  type        = number
  default     = 5
}

variable "sim_smsc_window" {
  description = "Simulated upstream SMSC max in-flight window."
  type        = number
  default     = 512
}

variable "sim_smsc_dlr" {
  description = "Enable simulated delivery receipts (DELIVRD) from smsg sim smsc."
  type        = bool
  default     = true
}

variable "gw_upstream_binds" {
  description = "Number of SMPP transceiver binds from vm-smsg-gw to vm-smsg-sim's mock SMSC."
  type        = number
  default     = 8
}

variable "gw_demo_balance" {
  description = "Initial billing credit balance for the bootstrapped demo user."
  type        = number
  default     = 1000000.0
}

variable "gw_demo_http_tps" {
  description = "Max HTTP/REST submit throughput (msg/s) for the bootstrapped demo user."
  type        = number
  default     = 5000.0
}

variable "gw_demo_smpp_tps" {
  description = "Max SMPP Server submit throughput (msg/s) for the bootstrapped demo user."
  type        = number
  default     = 50000.0
}

variable "enable_auto_shutdown" {
  description = "Configure Azure VM daily auto-shutdown on both VMs to avoid burning credits when idle."
  type        = bool
  default     = true
}

variable "auto_shutdown_time" {
  description = "Daily auto-shutdown time in HHMM 24-hour format (e.g. 2300)."
  type        = string
  default     = "2300"
}

variable "auto_shutdown_timezone" {
  description = "Windows timezone name for Azure auto-shutdown (e.g. 'SE Asia Standard Time', 'UTC')."
  type        = string
  default     = "SE Asia Standard Time"
}

variable "tags" {
  description = "Tags applied to all Azure resources."
  type        = map(string)
  default = {
    project    = "smsg-rs"
    env        = "demo"
    managed_by = "terraform"
  }
}
