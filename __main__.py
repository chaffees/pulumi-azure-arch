"""Azure Web Application Architecture — component-based entry point.

Each architectural layer is encapsulated in a ComponentResource defined under
the components/ package.  This file orchestrates the components, wires their
outputs together, and owns the cross-component role assignments that span more
than one component boundary.

Components
----------
NetworkingComponent       — VNet, four subnets, per-subnet NSGs, optional DDoS
ObservabilityComponent    — Log Analytics Workspace + Application Insights
SecureKeyVaultComponent   — Key Vault, self-signed TLS cert, private endpoint, diagnostics
AppServiceComponent       — ASEv3, App Service Plan, Web App, autoscale, ASE DNS zone
ApplicationGatewayComponent — WAF_v2 App Gateway, WAF policy, managed identity, alerts
SecureDatabaseComponent   — SQL Server + DB, auditing, threat detection, private endpoint
SecureStorageComponent    — Storage Account, blob private endpoint
AppConfigComponent        — App Configuration, private endpoint
DnsResolverComponent      — Private DNS Resolver with inbound endpoint
"""

import pulumi
import pulumi_azure_native.authorization as authorization
import pulumi_azure_native.resources as resources

from pulumi_azure_components import (
    AppConfigArgs,
    AppConfigComponent,
    AppServiceArgs,
    AppServiceComponent,
    ApplicationGatewayArgs,
    ApplicationGatewayComponent,
    DnsResolverArgs,
    DnsResolverComponent,
    NetworkingArgs,
    NetworkingComponent,
    ObservabilityArgs,
    ObservabilityComponent,
    SecureDatabaseArgs,
    SecureDatabaseComponent,
    SecureKeyVaultArgs,
    SecureKeyVaultComponent,
    SecureStorageArgs,
    SecureStorageComponent,
)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
# pulumi.Config() reads values from Pulumi.<stack>.yaml (or the Pulumi ESC
# environment). Calling config.get("key") returns None if the key is absent,
# so we fall back to a sensible default with `or "value"`.  For sensitive
# data (passwords, API keys) we use config.require_secret() which keeps the
# value encrypted in the state file and never prints it in plain text.
config = pulumi.Config()

# The Azure region where every resource will be deployed.
location: str = config.get("location") or "eastus"

# Short identifier prepended to every resource name, e.g. "webapp" produces
# "webapp-rg", "webapp-vnet", "webapp-kv", etc.  Change per environment so
# multiple stacks can coexist in the same subscription without name clashes.
prefix: str = config.get("prefix") or "webapp"

# SQL Server administrator credentials.  The password is stored as a Pulumi
# secret so it is encrypted at rest and never logged during preview/up.
sql_admin_login: str = config.get("sqlAdminLogin") or "sqladmin"
sql_admin_password = config.require_secret("sqlAdminPassword")

# Optional: set to an e-mail address to receive WAF alert notifications.
alert_email: str = config.get("alertEmail") or ""

# ---------------------------------------------------------------------------
# Resource sizing
# ---------------------------------------------------------------------------
# All sizing values are read from Pulumi.<stack>.yaml so the same code can
# run as a small dev deployment (cheap SKUs, no zone redundancy) or a
# full production deployment (large SKUs, zone redundancy, DDoS) without
# any Python changes — just different config files.
asp_sku: str = config.get("aspSku") or "I1v2"           # I1v2 / I2v2 / I3v2
asp_sku_tier: str = config.get("aspSkuTier") or "IsolatedV2"
asp_sku_family: str = config.get("aspSkuFamily") or "Iv2"
asp_capacity: int = int(config.get("aspCapacity") or "3")
sql_sku_name: str = config.get("sqlSkuName") or "GP_Gen5_2"   # GP_Gen5_2 / BC_Gen5_2
sql_sku_tier: str = config.get("sqlSkuTier") or "GeneralPurpose"  # GeneralPurpose / BusinessCritical
storage_sku: str = config.get("storageSku") or "Standard_ZRS"    # Standard_ZRS / Standard_GRS
app_config_sku: str = config.get("appConfigSku") or "Standard"   # Standard / Free
kv_sku: str = config.get("kvSku") or "standard"                  # standard / premium
app_gw_capacity: int = int(config.get("appGwCapacity") or "2")
autoscale_min: str = config.get("autoscaleMinCapacity") or "3"
autoscale_max: str = config.get("autoscaleMaxCapacity") or "10"
log_retention_days: int = int(config.get("logRetentionDays") or "30")
kv_soft_delete_retention: int = int(config.get("kvSoftDeleteRetentionDays") or "7")     # min 7, max 90
app_config_soft_delete_retention: int = int(config.get("appConfigSoftDeleteRetentionDays") or "1")  # min 1, max 7
# Network addressing — use non-overlapping CIDRs per environment when deploying
# multiple stacks into the same subscription or connected via VNet peering.
vnet_address_prefix: str = config.get("vnetAddressPrefix") or "10.0.0.0/16"
subnet_appgw_cidr: str = config.get("subnetAppGwCidr") or "10.0.1.0/24"
subnet_ase_cidr: str = config.get("subnetAseCidr") or "10.0.2.0/24"
subnet_pe_cidr: str = config.get("subnetPeCidr") or "10.0.3.0/24"
subnet_dns_resolver_cidr: str = config.get("subnetDnsResolverCidr") or "10.0.4.0/28"
# DDoS Protection Plan — expensive (~$2,944/month flat fee); disable for dev/test
enable_ddos: bool = config.get_bool("enableDdos") or False
# Availability — disable zone redundancy for dev to reduce cost; enable for QA/prod
ase_zone_redundant: bool = config.get_bool("aseZoneRedundant") or False
sql_zone_redundant: bool = config.get_bool("sqlZoneRedundant") or False
# SQL audit log retention in days (0 = unlimited; use a small value for dev)
sql_audit_retention_days: int = int(config.get("sqlAuditRetentionDays") or "7")
# WAF alert — number of blocked requests in the window before firing
waf_alert_threshold: int = int(config.get("wafAlertThreshold") or "10")
# App Gateway backend request timeout in seconds
appgw_request_timeout: int = int(config.get("appGwRequestTimeoutSeconds") or "20")
# Linux runtime stack — format: RUNTIME|version (e.g. NODE|20-lts, PYTHON|3.12, DOTNETCORE|8.0)
linux_fx_version: str = config.get("linuxFxVersion") or "NODE|20-lts"
# Health check path — the URL the App Service platform pings to verify instance health.
health_check_path: str = config.get("healthCheckPath") or "/health"
# ASE upgrade preference — when the environment receives platform upgrades.
# Options: "None" (automatic), "Early", "Late", "Manual".
upgrade_preference: str = config.get("upgradePreference") or "None"
# Staging slot — set to True in production for zero-downtime swap-based deployments.
enable_staging_slot: bool = config.get_bool("enableStagingSlot") or False
# Log Analytics daily data cap in GB; set to -1 for unlimited (production).
# A low cap prevents runaway ingestion costs in dev/test environments.
log_daily_quota_gb: float = float(config.get("logDailyQuotaGb") or "1")
# HTTPS / TLS — set to False to run the Application Gateway in HTTP-only mode.
# When False: no TLS certificate is fetched from Key Vault, the HTTPS listener
# and HTTP→HTTPS redirect are omitted, and the AppGW→KV role assignment is
# skipped.  The Key Vault is still deployed (used by the Web App for secrets).
# Note: get_bool() returns None when the key is absent (not False), so the
# `is not None` guard is required — `None or True` would always be True,
# silently ignoring an explicit "false" in the config file.
_enable_https_cfg = config.get_bool("enableHttps")
enable_https: bool = _enable_https_cfg if _enable_https_cfg is not None else True
# Observability — set to False to skip Application Insights app settings and
# all DiagnosticSettings (Key Vault, App Gateway, SQL).  The Log Analytics
# Workspace and Application Insights resources are still deployed so they can
# be re-enabled later without destroying and recreating them.
_enable_obs_cfg = config.get_bool("enableObservability")
enable_observability: bool = _enable_obs_cfg if _enable_obs_cfg is not None else True

# ---------------------------------------------------------------------------
# Runtime Azure context
# ---------------------------------------------------------------------------
# get_client_config() queries the Azure API to discover the subscription and
# tenant that the current credential has access to.  We need both IDs at
# several points: the tenant ID goes into Key Vault configuration so it knows
# which Entra directory to use for RBAC; the subscription ID is concatenated
# into role-assignment scope strings.
client_config = authorization.get_client_config()
subscription_id: str = client_config.subscription_id
tenant_id: str = client_config.tenant_id

# ---------------------------------------------------------------------------
# Tagging Standard
# ---------------------------------------------------------------------------
environment: str = config.get("environment") or "dev"

# common_tags is a Python dictionary (key → value map) that every component
# receives.  Each component merges extra keys into it for each resource using
# the dict spread syntax: {**common_tags, "Component": "MyResource"}.
# The ** operator «unpacks» all key-value pairs from common_tags into the new
# dict, then the extra keys are appended.  This gives every resource the base
# tags PLUS a unique Component and Tier tag without repeating the common tags.
#
# Tag meanings:
#   Application: groups all resources that belong to this application
#   Component:   describes the specific role of a resource (set per-resource)
#   Environment: separates dev / staging / prod deployments
#   ManagedBy:   identifies Pulumi as the IaC tool that owns these resources
#   Project:     links resources back to this Pulumi project repository
#   Tier:        architectural layer (Networking / Security / Compute /
#                Data / Monitoring / Identity / Management)
common_tags: dict[str, str] = {
    "Application": prefix,
    "Environment": environment,
    "ManagedBy": "pulumi",
    "Project": "pulumi-azure-arch",
}

# ---------------------------------------------------------------------------
# Resource Group
# ---------------------------------------------------------------------------
# A Resource Group is an Azure container that holds all resources for this
# deployment.  It has its own location, but individual resources can be in
# different regions (useful for global DNS zones which use "Global").
# The f-string f"{prefix}-rg" produces e.g. "webapp-rg" — the leading "f"
# marks a Python f-string where {expressions} are evaluated at runtime.
rg = resources.ResourceGroup(
    f"{prefix}-rg",
    location=location,
    tags={**common_tags, "Component": "ResourceGroup", "Tier": "Management"},
)

# ---------------------------------------------------------------------------
# Components
# ---------------------------------------------------------------------------
# Each component below is a self-contained Pulumi ComponentResource that
# creates several Azure resources internally.  We pass an Args dataclass to
# each component instead of many individual keyword arguments — this makes
# function signatures stable and easy to read.
#
# Components are instantiated in dependency order: Networking first (VNet and
# subnets must exist before anything can attach to them), then Observability
# (Log Analytics workspace must exist before diagnostics are attached), then
# Key Vault, App Service, Application Gateway, and so on.
#
# Pulumi outputs such as ``net.vnet.id`` are *promises* — they resolve to the
# real Azure resource ID only after ``pulumi up`` runs.  Passing them to a
# subsequent component is fine because Pulumi tracks the dependency and waits
# for the first resource to be created before evaluating the output.

net = NetworkingComponent(
    "networking",
    NetworkingArgs(
        prefix=prefix,
        rg_name=rg.name,
        rg_location=rg.location,
        vnet_cidr=vnet_address_prefix,
        appgw_cidr=subnet_appgw_cidr,
        ase_cidr=subnet_ase_cidr,
        pe_cidr=subnet_pe_cidr,
        dns_resolver_cidr=subnet_dns_resolver_cidr,
        enable_ddos=enable_ddos,
        common_tags=common_tags,
    ),
)

obs = ObservabilityComponent(
    "observability",
    ObservabilityArgs(
        prefix=prefix,
        rg_name=rg.name,
        rg_location=rg.location,
        log_retention_days=log_retention_days,
        log_daily_quota_gb=log_daily_quota_gb,
        common_tags=common_tags,
    ),
)

kv = SecureKeyVaultComponent(
    "keyvault",
    SecureKeyVaultArgs(
        prefix=prefix,
        rg_name=rg.name,
        rg_location=rg.location,
        tenant_id=tenant_id,
        kv_sku=kv_sku,
        kv_soft_delete_retention=kv_soft_delete_retention,
        vnet_id=net.vnet.id,
        pe_subnet_id=net.pe_subnet.id,
        log_workspace_id=obs.log_workspace.id if enable_observability else None,
        common_tags=common_tags,
    ),
)

app = AppServiceComponent(
    "appservice",
    AppServiceArgs(
        prefix=prefix,
        rg_name=rg.name,
        rg_location=rg.location,
        ase_subnet_id=net.ase_subnet.id,
        asp_sku=asp_sku,
        asp_sku_tier=asp_sku_tier,
        asp_sku_family=asp_sku_family,
        asp_capacity=asp_capacity,
        ase_zone_redundant=ase_zone_redundant,
        linux_fx_version=linux_fx_version,
        app_insights_connection_string=obs.app_insights.connection_string if enable_observability else None,
        autoscale_min=autoscale_min,
        autoscale_max=autoscale_max,
        health_check_path=health_check_path,
        upgrade_preference=upgrade_preference,
        enable_staging_slot=enable_staging_slot,
        vnet_id=net.vnet.id,
        common_tags=common_tags,
    ),
)

gw = ApplicationGatewayComponent(
    "appgateway",
    ApplicationGatewayArgs(
        prefix=prefix,
        rg_name=rg.name,
        rg_location=rg.location,
        appgw_subnet_id=net.appgw_subnet.id,
        kv_cert_secret_url=kv.cert_secret_url if enable_https else None,
        web_app_hostname=app.web_app.default_host_name,
        log_workspace_id=obs.log_workspace.id if enable_observability else None,
        app_gw_capacity=app_gw_capacity,
        appgw_request_timeout=appgw_request_timeout,
        waf_alert_threshold=waf_alert_threshold,
        alert_email=alert_email,
        subscription_id=subscription_id,
        common_tags=common_tags,
    ),
)

db = SecureDatabaseComponent(
    "database",
    SecureDatabaseArgs(
        prefix=prefix,
        rg_name=rg.name,
        rg_location=rg.location,
        sql_admin_login=sql_admin_login,
        sql_admin_password=sql_admin_password,
        sql_sku_name=sql_sku_name,
        sql_sku_tier=sql_sku_tier,
        sql_zone_redundant=sql_zone_redundant,
        sql_audit_retention_days=sql_audit_retention_days,
        vnet_id=net.vnet.id,
        pe_subnet_id=net.pe_subnet.id,
        log_workspace_id=obs.log_workspace.id if enable_observability else None,
        common_tags=common_tags,
    ),
)

stor = SecureStorageComponent(
    "storage",
    SecureStorageArgs(
        prefix=prefix,
        rg_name=rg.name,
        rg_location=rg.location,
        storage_sku=storage_sku,
        vnet_id=net.vnet.id,
        pe_subnet_id=net.pe_subnet.id,
        common_tags=common_tags,
    ),
)

cfg = AppConfigComponent(
    "appconfig",
    AppConfigArgs(
        prefix=prefix,
        rg_name=rg.name,
        rg_location=rg.location,
        app_config_sku=app_config_sku,
        app_config_soft_delete_retention=app_config_soft_delete_retention,
        vnet_id=net.vnet.id,
        pe_subnet_id=net.pe_subnet.id,
        common_tags=common_tags,
    ),
)

dns_resolver = DnsResolverComponent(
    "dns-resolver",
    DnsResolverArgs(
        prefix=prefix,
        rg_name=rg.name,
        rg_location=rg.location,
        vnet_id=net.vnet.id,
        dns_resolver_subnet_id=net.dns_resolver_subnet.id,
        common_tags=common_tags,
    ),
)

# ---------------------------------------------------------------------------
# Cross-component Role Assignments
# ---------------------------------------------------------------------------
# Azure RBAC (Role-Based Access Control) grants identities permission to
# perform specific actions on specific resources.  Role assignments live here
# — in the orchestrator — rather than inside the individual components because
# they cross component boundaries: e.g. the App Service component does not
# know about the Key Vault component, but the orchestrator knows both.
#
# Each managed identity used here is a *service principal* automatically
# created by Azure when you enable "SystemAssigned" or "UserAssigned" identity
# on a resource.  Service principals can be granted roles just like human
# user accounts, but they authenticate automatically without passwords.
#
# Built-in role GUIDs never change across subscriptions — they are global
# Azure constants you can look up at:
# https://learn.microsoft.com/azure/role-based-access-control/built-in-roles

_web_app_principal_id = app.web_app.identity.principal_id

# App Gateway managed identity → Key Vault Secrets User
# Only needed when HTTPS is enabled — the gateway fetches the TLS certificate
# from Key Vault at runtime.  Skip when running in HTTP-only mode.
# Built-in role: Key Vault Secrets User (4633458b-17de-408a-b874-0445c86b69e6)
if enable_https:
    authorization.RoleAssignment(
        f"{prefix}-appgw-kv-secrets-user",
        scope=kv.key_vault.id,
        role_definition_id=(
            f"/subscriptions/{subscription_id}"
            "/providers/Microsoft.Authorization/roleDefinitions"
            "/4633458b-17de-408a-b874-0445c86b69e6"
        ),
        principal_id=gw.appgw_identity_principal_id,
        principal_type="ServicePrincipal",
    )

# Web App managed identity → Key Vault Secrets User
authorization.RoleAssignment(
    f"{prefix}-kv-secrets-user",
    scope=kv.key_vault.id,
    role_definition_id=(
        f"/subscriptions/{subscription_id}"
        "/providers/Microsoft.Authorization/roleDefinitions"
        "/4633458b-17de-408a-b874-0445c86b69e6"
    ),
    principal_id=_web_app_principal_id,
    principal_type="ServicePrincipal",
)

# Web App managed identity → Storage Blob Data Contributor
# Built-in role: Storage Blob Data Contributor (ba92f5b4-2d11-453d-a403-e96b0029c9fe)
authorization.RoleAssignment(
    f"{prefix}-storage-blob-contributor",
    scope=stor.storage_account.id,
    role_definition_id=(
        f"/subscriptions/{subscription_id}"
        "/providers/Microsoft.Authorization/roleDefinitions"
        "/ba92f5b4-2d11-453d-a403-e96b0029c9fe"
    ),
    principal_id=_web_app_principal_id,
    principal_type="ServicePrincipal",
)

# Web App managed identity → App Configuration Data Reader
# Built-in role: App Configuration Data Reader (516239f1-63e1-4d78-a4de-a74fb236a071)
authorization.RoleAssignment(
    f"{prefix}-appconfig-data-reader",
    scope=cfg.app_config.id,
    role_definition_id=(
        f"/subscriptions/{subscription_id}"
        "/providers/Microsoft.Authorization/roleDefinitions"
        "/516239f1-63e1-4d78-a4de-a74fb236a071"
    ),
    principal_id=_web_app_principal_id,
    principal_type="ServicePrincipal",
)

# ---------------------------------------------------------------------------
# Stack Outputs
# ---------------------------------------------------------------------------
# pulumi.export() registers a value as a named output of this stack.  After
# ``pulumi up`` completes, all exported values are printed in the terminal and
# are accessible via ``pulumi stack output <name>`` or as inputs to other
# Pulumi stacks that declare a StackReference to this one.
pulumi.export("resource_group_name", rg.name)
pulumi.export("vnet_name", net.vnet.name)
pulumi.export("application_gateway_public_ip", gw.public_ip.ip_address)
pulumi.export("ase_name", app.ase.name)
pulumi.export("ase_id", app.ase.id)
pulumi.export("web_app_default_hostname", app.web_app.default_host_name)
pulumi.export("sql_server_fqdn", db.sql_server.fully_qualified_domain_name)
pulumi.export(
    "key_vault_uri",
    kv.key_vault.properties.apply(lambda p: p.vault_uri),
)
pulumi.export("storage_account_name", stor.storage_account.name)
pulumi.export("app_config_endpoint", cfg.app_config.endpoint)
pulumi.export("app_insights_connection_string", obs.app_insights.connection_string)
pulumi.export("dns_resolver_inbound_ip", dns_resolver.inbound_ip)
pulumi.export("web_app_staging_hostname", app.staging_hostname)
