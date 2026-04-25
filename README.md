# Azure Web Application Architecture — Pulumi Program

This Pulumi Python program deploys the following Azure architecture:

```
User → Application Gateway (WAF_v2) → App Service private endpoint
                                     → App Service (zone 1 / 2 / 3)
                                           ↓ VNet integration
                                     → SQL private endpoint → Azure SQL Database
                                     → KV  private endpoint → Azure Key Vault
                                     → Blob private endpoint → Azure Storage
```

## Architecture components

| Component | Details |
|-----------|---------|
| **Virtual Network** | 10.0.0.0/16 with DDoS Protection Plan attached |
| **App Gateway subnet** | 10.0.1.0/24 |
| **App Service integration subnet** | 10.0.2.0/24 (delegated to `Microsoft.Web/serverFarms`) |
| **Private endpoint subnet** | 10.0.3.0/24 (network policies disabled) |
| **Application Gateway** | WAF_v2, zone-redundant (zones 1-2-3), OWASP 3.2 Prevention mode |
| **App Service Plan** | PremiumV3 P1v3, 3-instance zone-redundant |
| **Web App** | System-assigned managed identity, VNet integration, HTTPS only |
| **Azure SQL Database** | GeneralPurpose GP_Gen5_2, zone-redundant, public access disabled |
| **Azure Key Vault** | RBAC mode, soft-delete 90 days, public access disabled |
| **Azure Storage** | Standard ZRS, HTTPS only, public blob access disabled |
| **Private DNS Zones** | `privatelink.azurewebsites.net`, `privatelink.database.windows.net`, `privatelink.vaultcore.azure.net`, `privatelink.blob.core.windows.net` |
| **Private Endpoints** | App Service, SQL Server, Key Vault, Storage Blob |
| **Application Insights** | Workspace-based, connected to Log Analytics |
| **Log Analytics Workspace** | PerGB2018, 30-day retention |
| **Role Assignments** | Web App → Key Vault Secrets User; Web App → Storage Blob Data Contributor |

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

## Production hardening checklist

- [ ] Add an HTTPS listener on the Application Gateway with a TLS certificate (from Key Vault)
- [ ] Replace the HTTP-only routing rule with an HTTPS rule and add HTTP → HTTPS redirect
- [ ] Enable diagnostic settings on Application Gateway, SQL, and Key Vault to send logs to Log Analytics
- [ ] Lock down the App Service Plan to avoid accidental scale-in below 3 instances
- [ ] Add Azure Monitor alert rules for Application Gateway WAF blocked requests
- [ ] Configure SQL Auditing and Threat Detection
- [ ] Use a Private DNS Resolver if connecting from on-premises via ExpressRoute or VPN
