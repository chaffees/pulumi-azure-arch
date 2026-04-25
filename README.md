# Azure Web Application Architecture — Pulumi Program

This Pulumi Python program deploys the following Azure architecture:

```
User → HTTPS (443) → Application Gateway (WAF_v2) → App Service private endpoint
     → HTTP  (80)  → permanent redirect to HTTPS         → App Service (zone 1 / 2 / 3)
                                                                ↓ VNet integration
                                                          → SQL private endpoint → Azure SQL Database
                                                          → KV  private endpoint → Azure Key Vault
                                                          → Blob private endpoint → Azure Storage
On-premises (via ExpressRoute / VPN) → DNS Resolver inbound endpoint → Private DNS Zones
```

## Architecture components

| Component | Details |
|-----------|---------|
| **Virtual Network** | 10.0.0.0/16 with DDoS Protection Plan attached |
| **App Gateway subnet** | 10.0.1.0/24 |
| **App Service integration subnet** | 10.0.2.0/24 (delegated to `Microsoft.Web/serverFarms`) |
| **Private endpoint subnet** | 10.0.3.0/24 (network policies disabled) |
| **DNS Resolver inbound subnet** | 10.0.4.0/28 (delegated to `Microsoft.Network/dnsResolvers`) |
| **Application Gateway** | WAF_v2, zone-redundant (zones 1-2-3), OWASP 3.2 Prevention mode, HTTPS listener with KV cert, HTTP→HTTPS redirect, user-assigned managed identity |
| **App Service Plan** | PremiumV3 P1v3, 3-instance zone-redundant; autoscale enforces minimum 3 instances |
| **Web App** | System-assigned managed identity, VNet integration, HTTPS only |
| **Azure SQL Database** | GeneralPurpose GP_Gen5_2, zone-redundant, public access disabled, blob auditing + Threat Detection |
| **Azure Key Vault** | RBAC mode, soft-delete 90 days, public access disabled; stores App Gateway TLS certificate |
| **Azure Storage** | Standard ZRS, HTTPS only, public blob access disabled |
| **Private DNS Zones** | `privatelink.azurewebsites.net`, `privatelink.database.windows.net`, `privatelink.vaultcore.azure.net`, `privatelink.blob.core.windows.net` |
| **Private Endpoints** | App Service, SQL Server, Key Vault, Storage Blob |
| **Application Insights** | Workspace-based, connected to Log Analytics |
| **Log Analytics Workspace** | PerGB2018, 30-day retention; receives diagnostic logs from App Gateway, SQL, and Key Vault |
| **Diagnostic Settings** | App Gateway, SQL Server, Key Vault → Log Analytics (allLogs + AllMetrics) |
| **Autoscale** | App Service Plan — minimum 3 instances, maximum 10 |
| **Action Group** | Azure Monitor action group; add `alertEmail` config to receive e-mail notifications |
| **WAF Alert** | Metric alert fires when WAF blocks > 10 requests in 5 minutes (severity 2) |
| **SQL Auditing** | Server-level blob auditing routed to Azure Monitor, 90-day retention |
| **SQL Threat Detection** | Server-level security alert policy, alerts sent to account admins |
| **Private DNS Resolver** | Inbound endpoint in the DNS Resolver subnet for on-premises DNS forwarding |
| **Role Assignments** | Web App → Key Vault Secrets User; Web App → Storage Blob Data Contributor; App Gateway identity → Key Vault Secrets User |

## Prerequisites

- [Pulumi CLI](https://www.pulumi.com/docs/get-started/install/) ≥ 3.x
- Python 3.9+
- An Azure subscription with the following resource providers registered:
  - `Microsoft.Network`
  - `Microsoft.Web`
  - `Microsoft.Sql`
  - `Microsoft.KeyVault`
  - `Microsoft.Storage`
  - `Microsoft.Insights`
  - `Microsoft.OperationalInsights`

## Quick start

```bash
# 1. Install dependencies
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt

# 2. Log in to Azure
az login
pulumi login                    # or: pulumi login --local

# 3. Create a stack
pulumi stack init dev

# 4. Set required config
pulumi config set azure-native:location eastus
pulumi config set pulumi-azure-arch:location eastus   # optional, defaults to eastus
pulumi config set pulumi-azure-arch:prefix webapp      # optional, defaults to webapp
pulumi config set --secret pulumi-azure-arch:sqlAdminPassword <your-password>

# 5. Preview
pulumi preview

# 6. Deploy
pulumi up
```

## Configuration

| Key | Required | Default | Description |
|-----|----------|---------|-------------|
| `location` | No | `eastus` | Azure region |
| `prefix` | No | `webapp` | Resource name prefix (keep short, ≤ 10 chars) |
| `sqlAdminLogin` | No | `sqladmin` | SQL Server administrator login |
| `sqlAdminPassword` | **Yes** | — | SQL Server administrator password (stored as secret) |
| `alertEmail` | No | _(none)_ | E-mail address for WAF blocked-request alert notifications |

> **Note:** The `prefix` is used as part of all resource names.  
> The storage account name is `{prefix}stor` (max 24 chars, lowercase alphanumeric only — adjust if your prefix is long).  
> The Key Vault name is `{prefix}-kv` (max 24 chars).

## Stack outputs

| Output | Description |
|--------|-------------|
| `resource_group_name` | Name of the created resource group |
| `vnet_name` | Name of the virtual network |
| `application_gateway_public_ip` | Public IP address of the Application Gateway |
| `web_app_default_hostname` | Default hostname of the App Service |
| `sql_server_fqdn` | Fully-qualified domain name of the SQL Server |
| `key_vault_uri` | URI of the Key Vault |
| `storage_account_name` | Name of the Storage Account |
| `app_insights_connection_string` | Application Insights connection string |
| `dns_resolver_inbound_ip` | Private IP address of the DNS Resolver inbound endpoint — configure on-premises DNS forwarders to send `privatelink.*` queries to this address |

## Notes

### TLS certificate
The program creates a **self-signed** certificate in Key Vault for the Application Gateway HTTPS listener. For internet-facing deployments, replace it with a CA-signed certificate (e.g. from Let's Encrypt, DigiCert, or your internal PKI) by importing the certificate into the same Key Vault and updating the `certificate_name` reference.

### On-premises DNS resolution
Configure your on-premises DNS servers or forwarders to forward queries for the `privatelink.*` zones to the **DNS Resolver inbound endpoint** private IP address. This enables on-premises hosts connected via ExpressRoute or VPN to resolve private endpoint hostnames without a custom DNS solution inside Azure.
