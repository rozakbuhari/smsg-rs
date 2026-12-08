# `smsg-rs` Azure Demo Environment (Terraform)

Provisions a turnkey two-VM demo environment on **Azure** under **`smsg-rs.dev`** (leaving the apex docs site on Cloudflare Pages untouched) so you can spin up and tear down the full stack with a single `terraform apply` / `terraform destroy`.

## What This Creates

Both VMs share a single VNet (`10.10.0.0/24`) so all gateway ↔ simulator SMPP traffic stays on low-latency private Azure networking:

| VM | Private IP | Services | Exposed Endpoints |
|---|---|---|---|
| **`vm-smsg-gw`** | `10.10.0.4` | `smsg` standalone (`fjall` WAL + SQLite + CDR `submit_log`), Caddy auto-HTTPS | `https://admin.smsg-rs.dev/ui` (Admin UI), `https://gw.smsg-rs.dev` (Legacy HTTP `:1401` + REST/v2 `:1402`), TCP `gw.smsg-rs.dev:2775` (SMPP) |
| **`vm-smsg-sim`** | `10.10.0.5` | `smsg sim smsc` (`:2776`, `--dlr`), `smsg sim web` (`127.0.0.1:8999`), `smsg sim sink` (`:18080`), Caddy auto-HTTPS + Basic Auth | `https://sim.smsg-rs.dev` (Browser SMPP Load Test UI with live SSE charts) |

Security guardrails baked in:
- **Zero plaintext user passwords** in `/etc/smsg/smsg.toml` (cloud-init hashes `demo_password` with `smsg user hash-password --stdin`).
- **Defense-in-depth on `vm-smsg-sim`:** Both the Azure NSG outbound rules and systemd cgroup BPF (`IPAddressDeny=any` + `IPAddressAllow`) restrict `smsg sim web` so it can only target `vm-smsg-gw` — preventing SSRF to Azure IMDS (`169.254.169.254`) or abuse against external hosts.
- **Auto-generated random secrets** for `SMSG_ADMIN_TOKEN`, `SMSG_WEBHOOK_SIGNING_SECRET`, demo user password, and `sim.smsg-rs.dev` Basic Auth.
- **Daily Azure VM auto-shutdown** enabled by default (`23:00` `SE Asia Standard Time`) to protect your Azure credits.

---

## Prerequisites

1. **Terraform** `>= 1.6` (or OpenTofu `>= 1.6`)
2. **Azure CLI** logged in to your target subscription:
   ```bash
   az login
   az account show --query id -o tsv
   ```
3. An SSH key pair (defaults to `~/.ssh/id_ed25519.pub`).

---

## Quick Start

### 1. Configure `terraform.tfvars`

```bash
cd deploy/terraform/azure-demo
cp terraform.tfvars.example terraform.tfvars
```

Edit `terraform.tfvars` and set `admin_ssh_cidrs` to your current IP (e.g. `["$(curl -fsS https://api.ipify.org)/32"]`).

> **Optional — Automatic Cloudflare DNS:** If you want Terraform to also create and delete the `gw`, `admin`, and `sim` A records in Cloudflare automatically, copy `cloudflare-dns.tf.example` to `cloudflare-dns.tf`, export `CLOUDFLARE_API_TOKEN`, and add `cloudflare_zone_id = "<zone-id>"` to `terraform.tfvars`.

### 2. Deploy

```bash
export ARM_SUBSCRIPTION_ID="$(az account show --query id -o tsv)"
terraform init
terraform apply
```

Cloud-init finishes installing `smsg`, Caddy, and all systemd services ~2 minutes after `terraform apply` completes.

### 3. Point DNS (if not using `cloudflare-dns.tf`)

Read the generated A records:

```bash
terraform output dns_records
```

Create/update the three **A records** in Cloudflare DNS for `smsg-rs.dev` with **Proxy Status = DNS only (gray cloud)**:
- `gw` → `gw_public_ip`
- `admin` → `gw_public_ip`
- `sim` → `sim_public_ip`

> **Note:** Caddy automatically obtains Let's Encrypt certificates as soon as DNS resolves to the new IPs. If you updated DNS after cloud-init finished, wait ~1 minute or trigger an immediate reload:
> ```bash
> ssh azureuser@$(terraform output -raw gw_public_ip)  'sudo systemctl reload caddy'
> ssh azureuser@$(terraform output -raw sim_public_ip) 'sudo systemctl reload caddy'
> ```

### 4. View Generated Credentials & Verify

```bash
# Show URLs and SSH commands
terraform output urls
terraform output ssh_commands

# Show generated Bearer token, demo user password, and sim Basic Auth password
terraform output -json credentials_summary
```

Verify cloud-init completion and gateway health:

```bash
# Quick HTTPS ping
curl -fsS https://gw.smsg-rs.dev/ping
# Expected: smsg-rs/PONG

# Send a test SMS
DEMO_PASS="$(terraform output -raw demo_password)"
curl -fsS -u "demo:${DEMO_PASS}" \
  -H "Content-Type: application/json" \
  -d '{"to":"628123456789","from":"SMSG","content":"Hello Azure Demo"}' \
  https://gw.smsg-rs.dev/secure/send
```

Then open:
- **Admin Dashboard:** `https://admin.smsg-rs.dev/ui` (paste `terraform output -raw admin_token`)
- **SMPP Load Test UI:** `https://sim.smsg-rs.dev` (Basic Auth username `demo`, password `terraform output -raw sim_web_basic_auth_password`)

---

## On-Demand Demo Workflow (`demo.sh` — 4 hrs/day Credit Saver)

Once provisioned with `terraform apply`, keep compute costs near zero between demos using [`demo.sh`](demo.sh):

```bash
# Start both VMs and arm Azure cloud auto-shutdown for 4 hours from now (default: 4h)
./demo.sh start

# Or start for a custom duration (1..23 hours)
./demo.sh start 2

# Push the cloud auto-shutdown timer forward by 2 hours if a demo runs long
./demo.sh extend 2

# Check VM power states, IPs, and scheduled auto-shutdown time
./demo.sh status

# Deallocate immediately when your demo ends early (stops compute billing; keeps static IPs & DNS)
./demo.sh stop
```

> Because `./demo.sh start` updates Azure's native **cloud-side** `auto-shutdown` schedule on both VMs, Azure automatically deallocates them after 4 hours even if you close your terminal or power off your laptop.

---

## Tear Down Everything

```bash
terraform destroy
```

This deletes the entire Resource Group (`rg-smsg-demo`), both VMs, OS disks, NICs, NSGs, VNet, and static Public IPs (plus the Cloudflare A records if you enabled `cloudflare-dns.tf`).

---

## Troubleshooting Cloud-Init

If a service isn't responding yet right after `terraform apply`, check cloud-init progress on either VM:

```bash
# Gateway VM
ssh azureuser@$(terraform output -raw gw_public_ip)  'sudo tail -n 50 /var/log/smsg-cloud-init.log && sudo systemctl status smsg caddy --no-pager'

# Simulator VM
ssh azureuser@$(terraform output -raw sim_public_ip) 'sudo tail -n 50 /var/log/smsg-sim-cloud-init.log && sudo systemctl status smsg-sim-smsc smsg-sim-web caddy --no-pager'
```
