# Azure Web Application Architecture — Pulumi

A production-ready, security-hardened Azure web application stack defined as code with [Pulumi](https://www.pulumi.com/) (Python). Clone this repository, set a few config values, and `pulumi up` to get a fully private, zone-redundant, WAF-protected web application running in Azure in minutes.

## What this deploys

| Layer | What you get |
|-------|--------------|
| **Networking** | Hub VNet (10.0.0.0/16), DDoS Protection Plan, NSGs on every subnet |
| **Ingress** | Application Gateway WAF_v2 — OWASP 3.2 Prevention, TLS 1.2+, HTTP→HTTPS redirect |
| **Compute** | App Service Environment v3 (ILB, IsolatedV2, min 2 instances, CPU autoscale, health check, upgrade preference, optional staging slot) |
| **Database** | Azure SQL (GeneralPurpose, zone-redundant, public access off, threat detection on) |
| **Secrets** | Azure Key Vault (RBAC, soft-delete, public access off) |
| **Storage** | Azure Storage (ZRS, public access off) |
| **Config** | Azure App Configuration (Standard, public access off) |
| **Private networking** | Private endpoints + Private DNS Zones for every PaaS service |
| **On-prem DNS** | Azure Private DNS Resolver inbound endpoint for ExpressRoute / VPN clients |
| **Observability** | Log Analytics Workspace, Application Insights, diagnostic settings, WAF metric alert |
| **Identity** | System-assigned MI (Web App), user-assigned MI (App Gateway); least-privilege role assignments |

## Architecture

```mermaid
graph TB
    subgraph Internet["Internet / Public"]
        USER([User / Browser])
    end

    subgraph OnPrem["On-Premises"]
        CORP([Corp DNS Clients])
    end

    subgraph Azure["Azure — Resource Group"]

        subgraph VNet["Virtual Network  10.0.0.0/16"]

            subgraph AppGWSub["App Gateway Subnet  10.0.1.0/24 — NSG: allow 80/443, GatewayManager, AzureLB"]
                APPGW["Application Gateway WAF_v2\n• WAF Policy OWASP 3.2 Prevention\n• SSL Policy AppGwSslPolicy20220101\n• HTTP → HTTPS redirect\n• TLS cert from Key Vault"]
            end

            subgraph IntSub["Integration Subnet  10.0.2.0/24 — NSG: deny internet inbound"]
                VNETINT["VNet Integration\n(delegated to Web/serverFarms)"]
            end

            subgraph PESub["Private Endpoint Subnet  10.0.3.0/24 — NSG: deny internet inbound"]
                PE_APP["PE: App Service"]
                PE_SQL["PE: SQL"]
                PE_KV["PE: Key Vault"]
                PE_STG["PE: Storage"]
                PE_CFG["PE: App Config"]
            end

            subgraph DNSSub["DNS Resolver Subnet  10.0.4.0/28 — NSG: deny internet inbound"]
                RESOLVER["Azure DNS Resolver\nInbound Endpoint"]
            end

        end

        DDOS["DDoS Protection Plan"]
        APPSVC["ASEv3 ILB · IsolatedV2\nMin 2 instances · CPU autoscale\nHealth check · System-assigned MI"]
        SQL["Azure SQL\nGeneralPurpose, zone-redundant\nAudit → Monitor · Threat Detection"]
        KV["Azure Key Vault\nRBAC · soft-delete\nTLS cert stored here"]
        STG["Azure Storage\nZRS · public disabled"]
        CFG["Azure App Configuration\nStandard SKU · public disabled"]

        subgraph DNS["Private DNS Zones"]
            DNS_APP["privatelink.azurewebsites.net"]
            DNS_SQL["privatelink.database.windows.net"]
            DNS_KV["privatelink.vaultcore.azure.net"]
            DNS_STG["privatelink.blob.core.windows.net"]
            DNS_CFG["privatelink.azconfig.io"]
        end

        subgraph Monitoring["Monitoring"]
            LAW["Log Analytics Workspace"]
            AI["Application Insights"]
            ALERT["Monitor Action Group\n+ WAF Metric Alert"]
        end

    end

    USER -->|HTTPS| APPGW
    CORP -->|DNS queries| RESOLVER
    DDOS -.->|protects| VNet

    APPGW -->|routes traffic| VNETINT
    VNETINT --- APPSVC

    APPSVC -->|private endpoint| PE_APP
    APPSVC -->|private endpoint| PE_SQL
    APPSVC -->|private endpoint| PE_KV
    APPSVC -->|private endpoint| PE_STG
    APPSVC -->|private endpoint| PE_CFG
    APPGW -->|cert lookup| PE_KV

    PE_APP --- DNS_APP
    PE_SQL --- DNS_SQL
    PE_KV --- DNS_KV
    PE_STG --- DNS_STG
    PE_CFG --- DNS_CFG

    DNS_APP -.->|resolves to| APPSVC
    DNS_SQL -.->|resolves to| SQL
    DNS_KV -.->|resolves to| KV
    DNS_STG -.->|resolves to| STG
    DNS_CFG -.->|resolves to| CFG

    AI -->|workspace-based| LAW
    APPGW -->|diag logs| LAW
    SQL -->|audit logs| LAW
    KV -->|diag logs| LAW
    APPSVC -->|app telemetry| AI
    APPGW -->|metrics| ALERT
```

## Prerequisites

| Tool | Minimum version | Install |
|------|----------------|---------|
| [Pulumi CLI](https://www.pulumi.com/docs/get-started/install/) | 3.x | `brew install pulumi` / [docs](https://www.pulumi.com/docs/get-started/install/) |
| Python | 3.9+ | [python.org](https://www.python.org/downloads/) |
| Azure CLI | any recent | `brew install azure-cli` / [docs](https://learn.microsoft.com/cli/azure/install-azure-cli) |

You also need an **Azure subscription** with the following resource providers registered (run once per subscription):

```bash
az provider register --namespace Microsoft.Network
az provider register --namespace Microsoft.Web
az provider register --namespace Microsoft.Sql
az provider register --namespace Microsoft.KeyVault
az provider register --namespace Microsoft.Storage
az provider register --namespace Microsoft.Insights
az provider register --namespace Microsoft.OperationalInsights
az provider register --namespace Microsoft.AppConfiguration
```

## Quick start

```bash
# 1. Clone and enter the repo
git clone <repo-url>
cd pulumi-azure-arch

# 2. Create and activate a Python virtual environment
python -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Authenticate
az login                          # Azure CLI
pulumi login                      # Pulumi (use --local for no Pulumi Cloud account)

# 5. Create a stack
pulumi stack init dev

# 6. Configure the stack
pulumi config set azure-native:location eastus
pulumi config set --secret pulumi-azure-arch:sqlAdminPassword <your-strong-password>

# Optional overrides (safe to leave as defaults)
# pulumi config set pulumi-azure-arch:location eastus
# pulumi config set pulumi-azure-arch:prefix webapp
# pulumi config set pulumi-azure-arch:sqlAdminLogin sqladmin
# pulumi config set pulumi-azure-arch:alertEmail you@example.com

# 7. Preview what will be created (~62 resources)
pulumi preview

# 8. Deploy
pulumi up
```

Deployment takes approximately **10–15 minutes** for the first run (Application Gateway provisioning is the slowest step).

## Configuration reference

| Key | Required | Default | Description |
|-----|----------|---------|-------------|
| `azure-native:location` | **Yes** | — | Azure region for all resources (e.g. `eastus`, `westeurope`) |
| `location` | No | `eastus` | Same region, Pulumi-program side; only needed if different from above |
| `prefix` | No | `webapp` | Short prefix for all resource names — keep to ≤ 10 lowercase chars |
| `sqlAdminLogin` | No | `sqladmin` | SQL Server administrator username |
| `sqlAdminPassword` | **Yes** | — | SQL Server administrator password (stored encrypted as a Pulumi secret) |
| `alertEmail` | No | _(empty)_ | Email address to receive WAF blocked-request notifications |
| `healthCheckPath` | No | `/health` | URL path the App Service platform pings to verify instance health |
| `upgradePreference` | No | `None` | When the ASE receives platform upgrades: `None` (automatic), `Early`, `Late`, or `Manual` |
| `enableStagingSlot` | No | `false` | Set `true` to create a `staging` deployment slot for zero-downtime swap-based deployments (production) |
| `aspCapacity` | No | `2` | Number of pre-warmed ASE worker instances (dev stack default; set to ≥ 3 for zone-redundant) |
| `autoscaleMinCapacity` | No | `2` | Autoscale minimum worker count |

> **Naming constraints:** The storage account is named `{prefix}stor` and the Key Vault `{prefix}-kv`. Both have Azure-imposed character limits (24 chars max, lowercase alphanumeric for storage). Keep your prefix short.

## Stack outputs

After `pulumi up` completes, the following values are printed and can be retrieved with `pulumi stack output <name>`:

| Output | Description |
|--------|-------------|
| `resource_group_name` | Name of the created resource group |
| `vnet_name` | Name of the virtual network |
| `application_gateway_public_ip` | Public IP to point your DNS A record at |
| `web_app_default_hostname` | App Service default hostname (used internally) |
| `sql_server_fqdn` | SQL Server fully-qualified domain name |
| `key_vault_uri` | Key Vault URI |
| `storage_account_name` | Storage account name |
| `app_config_endpoint` | App Configuration endpoint |
| `app_insights_connection_string` | Application Insights connection string — add to your app's environment |
| `dns_resolver_inbound_ip` | Private IP of the DNS Resolver inbound endpoint (see On-premises DNS below) |
| `web_app_staging_hostname` | Default hostname of the staging deployment slot (`null` when `enableStagingSlot=false`) |

## Reliability highlights

The compute layer (ASEv3 + App Service Plan) implements five practices aligned with the [Microsoft reliability guidance for App Service Environments](https://learn.microsoft.com/azure/reliability/reliability-app-service-environment):

| Practice | What is configured | Why it matters |
|----------|--------------------|----------------|
| **Minimum 2 instances** | `aspCapacity: "2"` and `autoscaleMinCapacity: "2"` | Ensures at least one healthy instance is always available during rolling platform maintenance or a single-instance failure. |
| **CPU-based autoscale rules** | Scale-out when average CPU > 70 % for 10 min; scale-in when < 30 % for 10 min | Removes manual capacity management. The plan expands automatically under load and contracts during quiet periods to control cost. |
| **Health check path** | `healthCheckPath: "/health"` (configurable) | The App Service platform pings this URL on every worker instance. Instances that fail the check are taken out of the load balancer rotation and replaced, preventing traffic from reaching unhealthy workers. |
| **ASE upgrade preference** | `upgradePreference: "None"` (configurable) | Controls the maintenance window in which the ASE receives Azure platform upgrades. `None` = automatic (earliest available window). Change to `Late` or `Manual` for production environments where you need a longer notice period before upgrades begin. |
| **Staging deployment slot** | `enableStagingSlot: "false"` in dev, set `true` in production | A staging slot lets you deploy and warm up a new application version before swapping it into production, achieving zero-downtime deployments and a fast rollback path. |

## Security highlights

- **No public endpoints** — all PaaS services (App Service, SQL, Key Vault, Storage, App Configuration) are reachable only via private endpoints inside the VNet.
- **WAF in Prevention mode** — OWASP 3.2 ruleset blocks malicious requests before they reach the app.
- **TLS 1.2+ enforced** — `AppGwSslPolicy20220101` on the Application Gateway removes weak cipher suites and older protocol versions.
- **NSGs on every subnet** — the App Gateway subnet allows only necessary inbound traffic; all other subnets deny inbound internet traffic.
- **Least-privilege role assignments** — managed identities are granted only the specific roles they need (Secrets User, Blob Contributor, App Config Data Reader).
- **DDoS Protection Plan** — network-layer protection attached to the VNet.
- **SQL Threat Detection** — alerts on suspicious database activity.

## Notes

### TLS certificate

The program generates a **self-signed** certificate and stores it in Key Vault for the Application Gateway HTTPS listener. This is sufficient for testing and internal use. For a public-facing deployment, import a CA-signed certificate (e.g. from Let's Encrypt, DigiCert, or your internal PKI) into the same Key Vault and update the `certificate_name` reference in `__main__.py`.

### On-premises DNS resolution

After deploying, retrieve the inbound endpoint IP:

```bash
pulumi stack output dns_resolver_inbound_ip
```

Configure your on-premises DNS servers to **forward all `privatelink.*` queries** to this IP address. This allows hosts connected via ExpressRoute or Site-to-Site VPN to resolve private endpoint hostnames without needing a custom DNS solution inside Azure.

### Destroying the stack

```bash
pulumi destroy
```

#### Resources with Azure-enforced soft-delete

Three resources are **not immediately destroyed** by `pulumi destroy` — Azure moves them to a soft-deleted state and holds the name reservation for a retention period. If you redeploy with the same `prefix` before the retention window expires, the deployment will fail with a name conflict.

| Resource | Retention | Configured in |
|---|---|---|
| Key Vault `{prefix}-kv` | 7 days (Azure minimum) | `soft_delete_retention_in_days=7` in `__main__.py` |
| App Configuration `{prefix}-appconfig` | 1 day (Azure minimum) | `soft_delete_retention_in_days=1` in `__main__.py` |
| Log Analytics Workspace `{prefix}-log-workspace` | 14 days | Azure platform default — no opt-out |

#### Purging immediately after destroy (for repeated deploy/destroy cycles)

**Option A — `purge.py` (recommended)**

`purge.py` is a helper script that runs `pulumi destroy` and then immediately purges all three soft-deleted resources in a single step. Use this whenever you intend to redeploy with the same `prefix`.

**Prerequisites**

- The Python virtual environment must be active (`source venv/bin/activate`).
- The Azure CLI must be authenticated (`az login`) — the purge commands run as `az` subprocesses.
- The Pulumi stack must already exist and be selected.

**Steps**

```bash
# 1. Activate the virtual environment (if not already active)
source venv/bin/activate          # Windows: venv\Scripts\activate

# 2. Run the script (targets the 'dev' stack by default)
python purge.py

# To target a different stack, pass --stack:
python purge.py --stack prod
```

The script will:
1. Print the `prefix`, `location`, and stack name it will operate on.
2. Prompt for confirmation before making any changes — type `y` and press Enter to proceed.
3. Run `pulumi destroy` (with live output).
4. Purge the soft-deleted Key Vault (`{prefix}-kv`).
5. Purge the soft-deleted App Configuration store (`{prefix}-appconfig`).
6. Force-delete the soft-deleted Log Analytics Workspace (`{prefix}-log-workspace`).

> **Note:** Steps 4–6 may print warnings if a resource was already purged or if its resource group no longer exists — these are expected and the script continues rather than aborting.

**Option B — manual `az` commands**

Run these commands **after** `pulumi destroy` completes to fully remove the soft-deleted resources and free their names:

```bash
PREFIX=$(pulumi config get prefix 2>/dev/null || echo "webapp")
LOCATION=$(pulumi config get location 2>/dev/null || echo "eastus")
RG="${PREFIX}-rg"

# 1. Purge Key Vault (90-day soft-delete)
az keyvault purge \
  --name "${PREFIX}-kv" \
  --location "${LOCATION}"

# 2. Purge App Configuration (7-day soft-delete)
az appconfig purge \
  --name "${PREFIX}-appconfig" \
  --location "${LOCATION}" \
  --yes

# 3. Force-delete Log Analytics Workspace (14-day soft-delete)
#    The resource group is already gone after pulumi destroy, so this only
#    applies if you destroyed resources individually rather than the full stack.
#    If the RG is gone this command will return a "not found" error — that is fine.
az monitor log-analytics workspace delete \
  --resource-group "${RG}" \
  --workspace-name "${PREFIX}-log-workspace" \
  --force true \
  --yes
```

> **Tip:** If you only want to avoid name conflicts without waiting out the retention window, set a different `prefix` for the new deployment: `pulumi config set prefix <newprefix>`.
