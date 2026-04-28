"""Azure Web Application Architecture

Implements the following components:
- Virtual Network with four subnets:
    • Application Gateway subnet
    • App Service Environment (ASE) subnet (delegated to
      Microsoft.Web/hostingEnvironments, /24 minimum required by ASEv3)
    • Private endpoint subnet
    • DNS Resolver inbound subnet (delegated to Microsoft.Network/dnsResolvers)
- DDoS Protection Plan (attached to the VNet)
- Network Security Groups on every subnet:
    • App Gateway subnet: allow 80/443 inbound, GatewayManager, AzureLoadBalancer
    • ASE, private-endpoint, and DNS-resolver subnets: deny internet inbound
- Azure Application Gateway (WAF_v2) with WAF Policy (OWASP 3.2, Prevention)
    • SSL policy: AppGwSslPolicy20220101 (TLS 1.2+, modern cipher suites)
    • HTTPS listener with a self-signed TLS certificate stored in Key Vault
      (replace with a CA-signed cert for production)
    • Permanent HTTP → HTTPS redirect
    • User-assigned managed identity for Key Vault certificate access
- App Service Environment v3 (ASEv3) — zone-redundant, ILB (internal VIP)
    • Dedicated subnet inside the VNet; apps are inherently VNet-native
    • Zone-redundant, ILB mode ("Web, Publishing") keeps the ASE inbound IP
      private — all inbound traffic flows through the Application Gateway
- Zone-redundant App Service Plan (IsolatedV2 I1v2) inside the ASE
    • System-assigned Managed Identity
    • Autoscale profile enforcing a minimum of 3 instances
- Web App running on the ASE App Service Plan
    • System-assigned Managed Identity
    • No separate VNet integration needed — the ASE subnet IS the VNet boundary
- Azure SQL Server + Database (zone-redundant GeneralPurpose)
    • Server-level blob auditing routed to Azure Monitor
    • Threat Detection / Security Alert Policy
- Azure Key Vault (RBAC-based, soft-delete, public access disabled)
    • Self-signed TLS certificate for the Application Gateway HTTPS listener
- Azure Storage Account (ZRS, public access disabled)
- Azure App Configuration (Standard SKU, public access disabled)
    • App Configuration Data Reader role for the Web App managed identity
- Private DNS Zones for each service, linked to the VNet
- Private Endpoints for SQL, Key Vault, Storage, and App Configuration
- Log Analytics Workspace + Application Insights (workspace-based)
    • Diagnostic settings on App Gateway, SQL Server, and Key Vault
- Azure Monitor Action Group + WAF Blocked Requests metric alert
- Role Assignments so the Web App identity can read Key Vault secrets
  and write to Storage blobs
- Azure Private DNS Resolver with an inbound endpoint for on-premises
  clients connected via ExpressRoute or VPN
"""

import base64

import pulumi
import pulumi_tls as tls
from pulumi_azure_native import (
    applicationinsights,
    appconfiguration,
    authorization,
    dnsresolver,
    keyvault,
    managedidentity,
    monitor,
    network,
    operationalinsights,
    privatedns,
    resources,
    sql,
    storage,
    web,
)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
config = pulumi.Config()
location: str = config.get("location") or "eastus"
prefix: str = config.get("prefix") or "webapp"
sql_admin_login: str = config.get("sqlAdminLogin") or "sqladmin"
sql_admin_password = config.require_secret("sqlAdminPassword")
# Optional: set to an e-mail address to receive WAF alert notifications
alert_email: str = config.get("alertEmail") or ""

# ---------------------------------------------------------------------------
# Resource sizing — set per environment in Pulumi.<stack>.yaml so sizes can
# be scaled down for dev/test and scaled up for staging/production without
# any code changes.
# ---------------------------------------------------------------------------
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
# Log Analytics daily data cap in GB; set to -1 for unlimited (production).
# A low cap prevents runaway ingestion costs in dev/test environments.
log_daily_quota_gb: float = float(config.get("logDailyQuotaGb") or "1")

client_config = authorization.get_client_config()
subscription_id: str = client_config.subscription_id
tenant_id: str = client_config.tenant_id

# ---------------------------------------------------------------------------
# Tagging Standard
# ---------------------------------------------------------------------------
environment: str = config.get("environment") or "dev"

# Common tags applied to every taggable resource.
# Cloudcraft reads these tags to group, label, and filter resources when
# building architecture diagrams of your Azure environment:
#   - Application: groups all resources that belong to this application
#   - Component:   describes the specific role of a resource (set per-resource)
#   - Environment: separates dev / staging / prod deployments
#   - ManagedBy:   identifies Pulumi as the IaC tool that owns these resources
#   - Project:     links resources back to this Pulumi project repository
#   - Tier:        architectural layer (Networking / Security / Compute /
#                  Data / Monitoring / Identity / Management)
common_tags: dict[str, str] = {
    "Application": prefix,
    "Environment": environment,
    "ManagedBy": "pulumi",
    "Project": "pulumi-azure-arch",
}

# ---------------------------------------------------------------------------
# Resource Group
# ---------------------------------------------------------------------------
rg = resources.ResourceGroup(
    f"{prefix}-rg",
    location=location,
    tags={**common_tags, "Component": "ResourceGroup", "Tier": "Management"},
)

# ---------------------------------------------------------------------------
# DDoS Protection Plan (optional — set enableDdos=true for QA/prod)
# ---------------------------------------------------------------------------
ddos_plan = (
    network.DdosProtectionPlan(
        f"{prefix}-ddos",
        resource_group_name=rg.name,
        location=rg.location,
        tags={**common_tags, "Component": "DDoSProtection", "Tier": "Security"},
    )
    if enable_ddos
    else None
)

# ---------------------------------------------------------------------------
# Virtual Network
# ---------------------------------------------------------------------------
vnet = network.VirtualNetwork(
    f"{prefix}-vnet",
    resource_group_name=rg.name,
    location=rg.location,
    address_space=network.AddressSpaceArgs(
        address_prefixes=[vnet_address_prefix],
    ),
    enable_ddos_protection=enable_ddos,
    ddos_protection_plan=(
        network.SubResourceArgs(id=ddos_plan.id) if ddos_plan else None
    ),
    tags={**common_tags, "Component": "VirtualNetwork", "Tier": "Networking"},
)

# ---------------------------------------------------------------------------
# Network Security Groups
# ---------------------------------------------------------------------------

# App Gateway subnet NSG — Azure requires these specific rules for WAF_v2:
#   • Inbound 80/443 from Internet (user traffic)
#   • Inbound 65200-65535 from GatewayManager (health-probe infrastructure)
#   • Inbound from AzureLoadBalancer (internal health probes)
nsg_appgw = network.NetworkSecurityGroup(
    f"{prefix}-nsg-appgw",
    resource_group_name=rg.name,
    location=rg.location,
    security_rules=[
        network.SecurityRuleArgs(
            name="allow-http-inbound",
            priority=100,
            direction="Inbound",
            access="Allow",
            protocol="Tcp",
            source_port_range="*",
            destination_port_range="80",
            source_address_prefix="Internet",
            destination_address_prefix="*",
        ),
        network.SecurityRuleArgs(
            name="allow-https-inbound",
            priority=110,
            direction="Inbound",
            access="Allow",
            protocol="Tcp",
            source_port_range="*",
            destination_port_range="443",
            source_address_prefix="Internet",
            destination_address_prefix="*",
        ),
        network.SecurityRuleArgs(
            name="allow-gateway-manager",
            priority=120,
            direction="Inbound",
            access="Allow",
            protocol="Tcp",
            source_port_range="*",
            destination_port_range="65200-65535",
            source_address_prefix="GatewayManager",
            destination_address_prefix="*",
        ),
        network.SecurityRuleArgs(
            name="allow-azure-load-balancer",
            priority=130,
            direction="Inbound",
            access="Allow",
            protocol="*",
            source_port_range="*",
            destination_port_range="*",
            source_address_prefix="AzureLoadBalancer",
            destination_address_prefix="*",
        ),
        network.SecurityRuleArgs(
            name="deny-internet-inbound",
            priority=4096,
            direction="Inbound",
            access="Deny",
            protocol="*",
            source_port_range="*",
            destination_port_range="*",
            source_address_prefix="Internet",
            destination_address_prefix="*",
        ),
    ],
    tags={**common_tags, "Component": "NSG-AppGateway", "Tier": "Security"},
)

# ASE subnet NSG — deny all inbound internet traffic.
# ASEv3 no longer requires the complex management-port rules needed by v1/v2;
# Azure's platform manages ASE health probes internally.
nsg_ase = network.NetworkSecurityGroup(
    f"{prefix}-nsg-ase",
    resource_group_name=rg.name,
    location=rg.location,
    security_rules=[
        network.SecurityRuleArgs(
            name="deny-internet-inbound",
            priority=4096,
            direction="Inbound",
            access="Deny",
            protocol="*",
            source_port_range="*",
            destination_port_range="*",
            source_address_prefix="Internet",
            destination_address_prefix="*",
        ),
    ],
    tags={**common_tags, "Component": "NSG-AppServiceEnvironment", "Tier": "Security"},
)

# Private endpoint subnet NSG — deny all inbound internet traffic
nsg_pe = network.NetworkSecurityGroup(
    f"{prefix}-nsg-pe",
    resource_group_name=rg.name,
    location=rg.location,
    security_rules=[
        network.SecurityRuleArgs(
            name="deny-internet-inbound",
            priority=4096,
            direction="Inbound",
            access="Deny",
            protocol="*",
            source_port_range="*",
            destination_port_range="*",
            source_address_prefix="Internet",
            destination_address_prefix="*",
        ),
    ],
    tags={**common_tags, "Component": "NSG-PrivateEndpoint", "Tier": "Security"},
)

# DNS Resolver inbound subnet NSG — deny all inbound internet traffic;
# only on-premises forwarders (via ExpressRoute/VPN) should reach this subnet
nsg_dns_resolver = network.NetworkSecurityGroup(
    f"{prefix}-nsg-dns-resolver",
    resource_group_name=rg.name,
    location=rg.location,
    security_rules=[
        network.SecurityRuleArgs(
            name="deny-internet-inbound",
            priority=4096,
            direction="Inbound",
            access="Deny",
            protocol="*",
            source_port_range="*",
            destination_port_range="*",
            source_address_prefix="Internet",
            destination_address_prefix="*",
        ),
    ],
    tags={**common_tags, "Component": "NSG-DNSResolver", "Tier": "Security"},
)

# ---------------------------------------------------------------------------
# Subnets (created after NSGs so associations can be set inline)
# ---------------------------------------------------------------------------

# Application Gateway subnet
appgw_subnet = network.Subnet(
    f"{prefix}-appgw-subnet",
    resource_group_name=rg.name,
    virtual_network_name=vnet.name,
    address_prefix=subnet_appgw_cidr,
    network_security_group=network.SubResourceArgs(id=nsg_appgw.id),
)

# App Service Environment subnet — must be a dedicated /24 (minimum) delegated
# to Microsoft.Web/hostingEnvironments; no other resources may share this subnet.
ase_subnet = network.Subnet(
    f"{prefix}-ase-subnet",
    resource_group_name=rg.name,
    virtual_network_name=vnet.name,
    address_prefix=subnet_ase_cidr,
    delegations=[
        network.DelegationArgs(
            name="ase-delegation",
            service_name="Microsoft.Web/hostingEnvironments",
        )
    ],
    network_security_group=network.SubResourceArgs(id=nsg_ase.id),
    opts=pulumi.ResourceOptions(depends_on=[appgw_subnet]),
)

# Private endpoint subnet — network policies must be disabled
private_endpoint_subnet = network.Subnet(
    f"{prefix}-pe-subnet",
    resource_group_name=rg.name,
    virtual_network_name=vnet.name,
    address_prefix=subnet_pe_cidr,
    private_endpoint_network_policies="Disabled",
    network_security_group=network.SubResourceArgs(id=nsg_pe.id),
    opts=pulumi.ResourceOptions(depends_on=[ase_subnet]),
)

# DNS Resolver inbound subnet — delegated to Microsoft.Network/dnsResolvers
dns_resolver_subnet = network.Subnet(
    f"{prefix}-dns-resolver-subnet",
    resource_group_name=rg.name,
    virtual_network_name=vnet.name,
    address_prefix=subnet_dns_resolver_cidr,
    delegations=[
        network.DelegationArgs(
            name="dns-resolver-delegation",
            service_name="Microsoft.Network/dnsResolvers",
        )
    ],
    network_security_group=network.SubResourceArgs(id=nsg_dns_resolver.id),
    opts=pulumi.ResourceOptions(depends_on=[private_endpoint_subnet]),
)

# ---------------------------------------------------------------------------
# Monitoring: Log Analytics Workspace + Application Insights
# ---------------------------------------------------------------------------
log_workspace = operationalinsights.Workspace(
    f"{prefix}-log-workspace",
    resource_group_name=rg.name,
    location=rg.location,
    sku=operationalinsights.WorkspaceSkuArgs(name="PerGB2018"),
    retention_in_days=log_retention_days,
    workspace_capping=operationalinsights.WorkspaceCappingArgs(
        daily_quota_gb=log_daily_quota_gb,
    ),
    tags={**common_tags, "Component": "LogAnalyticsWorkspace", "Tier": "Monitoring"},
)

app_insights = applicationinsights.Component(
    f"{prefix}-app-insights",
    resource_group_name=rg.name,
    location=rg.location,
    application_type="web",
    kind="web",
    workspace_resource_id=log_workspace.id,
    tags={**common_tags, "Component": "ApplicationInsights", "Tier": "Monitoring"},
)

# ---------------------------------------------------------------------------
# App Service Environment v3 (ASEv3)
# ---------------------------------------------------------------------------
# ASEv3 deploys a dedicated single-tenant hosting pool into the ASE subnet.
# Zone-redundant mode spreads the underlying infrastructure across three
# availability zones.  ILB mode ("Web, Publishing") assigns a private IP as the
# inbound VIP, so app traffic flows exclusively through the VNet — no direct
# internet exposure.  The Application Gateway acts as the public entry point
# and forwards HTTPS traffic to the apps via the Application Gateway's backend
# pool (hostname resolves to the ILB IP within the VNet).
ase = web.AppServiceEnvironment(
    f"{prefix}-ase",
    name=f"{prefix}-ase",
    resource_group_name=rg.name,
    location=rg.location,
    virtual_network=web.VirtualNetworkProfileArgs(
        id=ase_subnet.id,
    ),
    kind="ASEV3",
    zone_redundant=ase_zone_redundant,
    # ILB mode: inbound VIP is a private IP inside the ASE subnet; no public
    # IP is attached to the ASE itself.
    internal_load_balancing_mode="Web, Publishing",
    tags={**common_tags, "Component": "AppServiceEnvironment", "Tier": "Compute"},
)

# ---------------------------------------------------------------------------
# App Service Plan (IsolatedV2 I1v2) — hosted inside the ASE
# ---------------------------------------------------------------------------
# App Service Plans inside an ASE use the IsolatedV2 SKU.  Zone redundancy is
# inherited from the ASE; do not set zone_redundant on the plan itself.
app_service_plan = web.AppServicePlan(
    f"{prefix}-asp",
    resource_group_name=rg.name,
    location=rg.location,
    kind="linux",
    # Pin the plan to the ASE; this implicitly selects the Isolated pricing tier.
    hosting_environment_profile=web.HostingEnvironmentProfileArgs(id=ase.id),
    sku=web.SkuDescriptionArgs(
        name=asp_sku,
        tier=asp_sku_tier,
        size=asp_sku,
        family=asp_sku_family,
        capacity=asp_capacity,
    ),
    tags={**common_tags, "Component": "AppServicePlan", "Tier": "Compute"},
)

web_app = web.WebApp(
    f"{prefix}-app",
    resource_group_name=rg.name,
    location=rg.location,
    kind="app,linux",
    server_farm_id=app_service_plan.id,
    # System-assigned Managed Identity — used for Key Vault + Storage access
    identity=web.ManagedServiceIdentityArgs(type="SystemAssigned"),
    https_only=True,
    site_config=web.SiteConfigArgs(
        always_on=True,
        min_tls_version="1.2",
        ftps_state="Disabled",
        http20_enabled=True,
        linux_fx_version=linux_fx_version,
        app_settings=[
            web.NameValuePairArgs(
                name="APPLICATIONINSIGHTS_CONNECTION_STRING",
                value=app_insights.connection_string,
            ),
            web.NameValuePairArgs(
                name="ApplicationInsightsAgent_EXTENSION_VERSION",
                value="~3",
            ),
        ],
    ),
    # VNet integration (virtual_network_subnet_id) is not required for apps
    # inside an ASE — the ASE subnet IS the VNet boundary; all outbound traffic
    # from ASE apps is already routed within the VNet without any additional
    # integration configuration.
    tags={**common_tags, "Component": "WebApp", "Tier": "Compute"},
)

# ---------------------------------------------------------------------------
# User-assigned managed identity for the Application Gateway
# The gateway uses this identity to pull the TLS certificate from Key Vault
# at runtime without storing credential material in the configuration.
# ---------------------------------------------------------------------------
appgw_identity = managedidentity.UserAssignedIdentity(
    f"{prefix}-appgw-identity",
    resource_group_name=rg.name,
    location=rg.location,
    tags={**common_tags, "Component": "ManagedIdentity-AppGateway", "Tier": "Identity"},
)

# ---------------------------------------------------------------------------
# Azure Key Vault (RBAC mode, soft-delete, public access disabled)
# ---------------------------------------------------------------------------
key_vault = keyvault.Vault(
    f"{prefix}-kv",
    resource_group_name=rg.name,
    location=rg.location,
    properties=keyvault.VaultPropertiesArgs(
        tenant_id=tenant_id,
        sku=keyvault.SkuArgs(name=kv_sku, family="A"),
        enable_rbac_authorization=True,
        enabled_for_template_deployment=True,
        enable_soft_delete=True,
        soft_delete_retention_in_days=kv_soft_delete_retention,
        public_network_access="Disabled",
        network_acls=keyvault.NetworkRuleSetArgs(
            default_action="Deny",
            bypass="AzureServices",
        ),
    ),
    tags={**common_tags, "Component": "KeyVault", "Tier": "Security"},
)

# Grant the App Gateway managed identity read access to Key Vault secrets so
# it can retrieve the TLS certificate at runtime.
# Built-in role: Key Vault Secrets User (4633458b-17de-408a-b874-0445c86b69e6)
authorization.RoleAssignment(
    f"{prefix}-appgw-kv-secrets-user",
    scope=key_vault.id,
    role_definition_id=(
        f"/subscriptions/{subscription_id}"
        "/providers/Microsoft.Authorization/roleDefinitions"
        "/4633458b-17de-408a-b874-0445c86b69e6"
    ),
    principal_id=appgw_identity.principal_id,
    principal_type="ServicePrincipal",
)

# Self-signed TLS certificate stored in Key Vault.
# The certificate is created using the pulumi-tls provider and stored as a
# Key Vault secret via the ARM management plane so it is not blocked by the
# Key Vault network ACLs.
# Replace with a CA-signed certificate (e.g. from Let's Encrypt or an
# internal PKI) before exposing this endpoint to the internet.
_tls_key = tls.PrivateKey(
    f"{prefix}-appgw-cert-key",
    algorithm="RSA",
    rsa_bits=2048,
)

_tls_cert = tls.SelfSignedCert(
    f"{prefix}-appgw-cert-crt",
    private_key_pem=_tls_key.private_key_pem,
    subject=tls.SelfSignedCertSubjectArgs(
        common_name="appgateway",
    ),
    validity_period_hours=8760,  # 365 days
    allowed_uses=["digital_signature", "key_encipherment", "server_auth"],
)


def _pkcs12_b64(private_key_pem: str, cert_pem: str) -> str:
    """Bundle a PEM private key and certificate into a base64-encoded PKCS12."""
    from cryptography.hazmat.primitives.serialization import (
        NoEncryption,
        load_pem_private_key,
    )
    from cryptography.hazmat.primitives.serialization import pkcs12 as _pkcs12
    from cryptography.x509 import load_pem_x509_certificate

    key = load_pem_private_key(private_key_pem.encode(), password=None)
    cert = load_pem_x509_certificate(cert_pem.encode())
    p12 = _pkcs12.serialize_key_and_certificates(
        name=b"appgateway",
        key=key,
        cert=cert,
        cas=None,
        encryption_algorithm=NoEncryption(),
    )
    return base64.b64encode(p12).decode("utf-8")


# Store the PKCS12 bundle as a Key Vault secret so the Application Gateway
# can retrieve it via the secrets/ URL at runtime.
kv_cert = keyvault.Secret(
    f"{prefix}-appgw-cert",
    resource_group_name=rg.name,
    vault_name=key_vault.name,
    secret_name=f"{prefix}-appgw-cert",
    properties=keyvault.SecretPropertiesArgs(
        value=pulumi.Output.all(
            _tls_key.private_key_pem, _tls_cert.cert_pem
        ).apply(lambda args: _pkcs12_b64(args[0], args[1])),
        content_type="application/x-pkcs12",
    ),
    tags={**common_tags, "Component": "KeyVaultSecret-TLSCert", "Tier": "Security"},
)

# Versionless secret URL — the App Gateway always fetches the latest version,
# enabling seamless certificate rotation without a gateway reconfiguration.
kv_cert_secret_url = pulumi.Output.all(
    key_vault.properties.apply(lambda p: p.vault_uri),
    kv_cert.name,
).apply(lambda args: f"{args[0].rstrip('/')}/secrets/{args[1]}")

# ---------------------------------------------------------------------------
# Application Gateway (WAF_v2) with WAF Policy
# ---------------------------------------------------------------------------
appgw_pip = network.PublicIPAddress(
    f"{prefix}-appgw-pip",
    resource_group_name=rg.name,
    location=rg.location,
    sku=network.PublicIPAddressSkuArgs(name="Standard"),
    public_ip_allocation_method="Static",
    zones=["1", "2", "3"],
    tags={**common_tags, "Component": "PublicIP-AppGateway", "Tier": "Networking"},
)

waf_policy = network.WebApplicationFirewallPolicy(
    f"{prefix}-waf-policy",
    resource_group_name=rg.name,
    location=rg.location,
    policy_settings=network.PolicySettingsArgs(
        state="Enabled",
        mode="Prevention",
        request_body_check=True,
        max_request_body_size_in_kb=128,
        file_upload_limit_in_mb=100,
    ),
    managed_rules=network.ManagedRulesDefinitionArgs(
        managed_rule_sets=[
            network.ManagedRuleSetArgs(
                rule_set_type="OWASP",
                rule_set_version="3.2",
            )
        ]
    ),
    tags={**common_tags, "Component": "WAFPolicy", "Tier": "Security"},
)

# Application Gateway internal sub-resource IDs must be full ARM IDs.
# We know the name up-front so we build them from the (known) subscription ID
# and the (Output) resource group name.
_appgw_name = f"{prefix}-appgw"


def _appgw_sub_id(rg_name: str, component: str, component_name: str) -> str:
    return (
        f"/subscriptions/{subscription_id}/resourceGroups/{rg_name}"
        f"/providers/Microsoft.Network/applicationGateways/{_appgw_name}"
        f"/{component}/{component_name}"
    )


app_gateway = network.ApplicationGateway(
    _appgw_name,
    application_gateway_name=_appgw_name,
    resource_group_name=rg.name,
    location=rg.location,
    # User-assigned identity so the gateway can pull the TLS cert from Key Vault
    identity=network.ManagedServiceIdentityArgs(
        type="UserAssigned",
        user_assigned_identities=appgw_identity.id.apply(
            lambda id_: {id_: {}}
        ),
    ),
    sku=network.ApplicationGatewaySkuArgs(
        name="WAF_v2",
        tier="WAF_v2",
        capacity=app_gw_capacity,
    ),
    zones=["1", "2", "3"],
    gateway_ip_configurations=[
        network.ApplicationGatewayIPConfigurationArgs(
            name="appgw-ip-config",
            subnet=network.SubResourceArgs(id=appgw_subnet.id),
        )
    ],
    frontend_ip_configurations=[
        network.ApplicationGatewayFrontendIPConfigurationArgs(
            name="appgw-frontend-ip",
            public_ip_address=network.SubResourceArgs(id=appgw_pip.id),
        )
    ],
    frontend_ports=[
        network.ApplicationGatewayFrontendPortArgs(name="http-port", port=80),
        network.ApplicationGatewayFrontendPortArgs(name="https-port", port=443),
    ],
    # TLS certificate pulled from Key Vault at runtime via the managed identity
    ssl_certificates=[
        network.ApplicationGatewaySslCertificateArgs(
            name="appgw-tls-cert",
            key_vault_secret_id=kv_cert_secret_url,
        )
    ],
    # Backend pool points at the App Service hostname; DNS inside the VNet
    # resolves it to the private endpoint IP via the linked Private DNS Zone.
    backend_address_pools=[
        network.ApplicationGatewayBackendAddressPoolArgs(
            name="appservice-backend",
            backend_addresses=[
                network.ApplicationGatewayBackendAddressArgs(
                    fqdn=web_app.default_host_name,
                )
            ],
        )
    ],
    backend_http_settings_collection=[
        network.ApplicationGatewayBackendHttpSettingsArgs(
            name="appservice-http-settings",
            port=443,
            protocol="Https",
            cookie_based_affinity="Disabled",
            # Preserve the original host header so App Service accepts the request
            pick_host_name_from_backend_address=True,
            request_timeout=appgw_request_timeout,
        )
    ],
    http_listeners=[
        # HTTP listener — receives port-80 traffic then redirects to HTTPS
        network.ApplicationGatewayHttpListenerArgs(
            name="http-listener",
            frontend_ip_configuration=network.SubResourceArgs(
                id=rg.name.apply(
                    lambda r: _appgw_sub_id(
                        r, "frontendIPConfigurations", "appgw-frontend-ip"
                    )
                )
            ),
            frontend_port=network.SubResourceArgs(
                id=rg.name.apply(
                    lambda r: _appgw_sub_id(r, "frontendPorts", "http-port")
                )
            ),
            protocol="Http",
        ),
        # HTTPS listener — terminates TLS using the Key Vault certificate
        network.ApplicationGatewayHttpListenerArgs(
            name="https-listener",
            frontend_ip_configuration=network.SubResourceArgs(
                id=rg.name.apply(
                    lambda r: _appgw_sub_id(
                        r, "frontendIPConfigurations", "appgw-frontend-ip"
                    )
                )
            ),
            frontend_port=network.SubResourceArgs(
                id=rg.name.apply(
                    lambda r: _appgw_sub_id(r, "frontendPorts", "https-port")
                )
            ),
            protocol="Https",
            ssl_certificate=network.SubResourceArgs(
                id=rg.name.apply(
                    lambda r: _appgw_sub_id(
                        r, "sslCertificates", "appgw-tls-cert"
                    )
                )
            ),
        ),
    ],
    # Permanent HTTP → HTTPS redirect preserving path and query string
    redirect_configurations=[
        network.ApplicationGatewayRedirectConfigurationArgs(
            name="http-to-https",
            redirect_type="Permanent",
            target_listener=network.SubResourceArgs(
                id=rg.name.apply(
                    lambda r: _appgw_sub_id(
                        r, "httpListeners", "https-listener"
                    )
                )
            ),
            include_path=True,
            include_query_string=True,
        )
    ],
    request_routing_rules=[
        # Priority 100: HTTP traffic permanently redirected to HTTPS
        network.ApplicationGatewayRequestRoutingRuleArgs(
            name="http-to-https-rule",
            rule_type="Basic",
            priority=100,
            http_listener=network.SubResourceArgs(
                id=rg.name.apply(
                    lambda r: _appgw_sub_id(r, "httpListeners", "http-listener")
                )
            ),
            redirect_configuration=network.SubResourceArgs(
                id=rg.name.apply(
                    lambda r: _appgw_sub_id(
                        r, "redirectConfigurations", "http-to-https"
                    )
                )
            ),
        ),
        # Priority 200: HTTPS traffic routed to the App Service backend
        network.ApplicationGatewayRequestRoutingRuleArgs(
            name="https-routing-rule",
            rule_type="Basic",
            priority=200,
            http_listener=network.SubResourceArgs(
                id=rg.name.apply(
                    lambda r: _appgw_sub_id(
                        r, "httpListeners", "https-listener"
                    )
                )
            ),
            backend_address_pool=network.SubResourceArgs(
                id=rg.name.apply(
                    lambda r: _appgw_sub_id(
                        r, "backendAddressPools", "appservice-backend"
                    )
                )
            ),
            backend_http_settings=network.SubResourceArgs(
                id=rg.name.apply(
                    lambda r: _appgw_sub_id(
                        r,
                        "backendHttpSettingsCollection",
                        "appservice-http-settings",
                    )
                )
            ),
        ),
    ],
    firewall_policy=network.SubResourceArgs(id=waf_policy.id),
    enable_http2=True,
    # Enforce TLS 1.2+ with a modern cipher suite set (no RC4, no TLS 1.0/1.1)
    ssl_policy=network.ApplicationGatewaySslPolicyArgs(
        policy_type="Predefined",
        policy_name="AppGwSslPolicy20220101",
    ),
    tags={**common_tags, "Component": "ApplicationGateway", "Tier": "Networking"},
)

# ---------------------------------------------------------------------------
# Azure SQL Server + Database
# ---------------------------------------------------------------------------
sql_server = sql.Server(
    f"{prefix}-sql",
    resource_group_name=rg.name,
    location=rg.location,
    administrator_login=sql_admin_login,
    administrator_login_password=sql_admin_password,
    minimal_tls_version="1.2",
    # Disable public endpoint — all access is through the private endpoint
    public_network_access="Disabled",
    identity=sql.ResourceIdentityArgs(type="SystemAssigned"),
    tags={**common_tags, "Component": "SQLServer", "Tier": "Data"},
)

# Zone-redundant database (GeneralPurpose, Gen5, 2 vCores).
# If your target region does not yet support GP zone redundancy, change the
# SKU to BusinessCritical (BC_Gen5_2 / BusinessCritical).
sql_database = sql.Database(
    f"{prefix}-sqldb",
    resource_group_name=rg.name,
    location=rg.location,
    server_name=sql_server.name,
    sku=sql.SkuArgs(
        name=sql_sku_name,
        tier=sql_sku_tier,
    ),
    zone_redundant=sql_zone_redundant,
    tags={**common_tags, "Component": "SQLDatabase", "Tier": "Data"},
)

# ---------------------------------------------------------------------------
# Azure Storage Account (zone-redundant, public access disabled)
# ---------------------------------------------------------------------------
storage_account = storage.StorageAccount(
    f"{prefix}-stor",
    # Azure Storage account names must be lowercase alphanumeric only (no hyphens)
    account_name=f"{prefix}stor",
    resource_group_name=rg.name,
    location=rg.location,
    sku=storage.SkuArgs(name=storage_sku),
    kind="StorageV2",
    enable_https_traffic_only=True,
    minimum_tls_version="TLS1_2",
    allow_blob_public_access=False,
    network_rule_set=storage.NetworkRuleSetArgs(
        default_action="Deny",
        bypass="AzureServices",
    ),
    tags={**common_tags, "Component": "StorageAccount", "Tier": "Data"},
)

# ---------------------------------------------------------------------------
# Azure App Configuration (Standard SKU, public network access disabled)
# ---------------------------------------------------------------------------
app_config = appconfiguration.ConfigurationStore(
    f"{prefix}-appconfig",
    config_store_name=f"{prefix}-appconfig",
    resource_group_name=rg.name,
    location=rg.location,
    sku=appconfiguration.SkuArgs(name=app_config_sku),
    public_network_access="Disabled",
    disable_local_auth=True,
    soft_delete_retention_in_days=app_config_soft_delete_retention,
    tags={**common_tags, "Component": "AppConfiguration", "Tier": "Data"},
)

# ---------------------------------------------------------------------------
# Private DNS Zones + VNet Links
# ---------------------------------------------------------------------------
_dns_zone_names: dict[str, str] = {
    "sql": "privatelink.database.windows.net",
    "keyvault": "privatelink.vaultcore.azure.net",
    "blob": "privatelink.blob.core.windows.net",
    "appconfig": "privatelink.azconfig.io",
}

_private_dns_zones: dict[str, privatedns.PrivateZone] = {}

for _key, _zone_name in _dns_zone_names.items():
    _dns_zone = privatedns.PrivateZone(
        f"{prefix}-dns-{_key}",
        resource_group_name=rg.name,
        location="Global",
        private_zone_name=_zone_name,
        tags={**common_tags, "Component": "PrivateDNSZone", "Tier": "Networking"},
    )
    _private_dns_zones[_key] = _dns_zone

    # Link each zone to the VNet so name resolution is automatic inside the VNet
    privatedns.VirtualNetworkLink(
        f"{prefix}-dns-link-{_key}",
        resource_group_name=rg.name,
        private_zone_name=_dns_zone.name,
        virtual_network_link_name=f"{prefix}-link-{_key}",
        location="Global",
        virtual_network=network.SubResourceArgs(id=vnet.id),
        registration_enabled=False,
        tags={**common_tags, "Component": "VNetLink", "Tier": "Networking"},
    )

# ---------------------------------------------------------------------------
# Private DNS Zone for ILB ASEv3
# ---------------------------------------------------------------------------
# ILB ASEv3 requires a dedicated private DNS zone so every resource in the VNet
# (including App Gateway backend health probes) resolves app hostnames to the
# ASE's internal load balancer IP.
# Zone: {aseName}.appserviceenvironment.net
# Records: *  → ILB IP (all apps)
#          @  → ILB IP (zone apex)
#          *.scm → ILB IP (Kudu/SCM endpoints)
# Note: the ILB IP is only known after the ASE is fully provisioned;
# these records will show [unknown] during `pulumi preview` on a fresh deploy.
_ase_ilb_ip = ase.networking_configuration.apply(
    lambda nc: nc.internal_inbound_ip_addresses[0]
    if nc and nc.internal_inbound_ip_addresses
    else None
)

_ase_dns_zone = privatedns.PrivateZone(
    f"{prefix}-dns-ase",
    resource_group_name=rg.name,
    location="Global",
    private_zone_name=ase.name.apply(
        lambda n: f"{n}.appserviceenvironment.net"
    ),
    tags={**common_tags, "Component": "PrivateDNSZone-ASE", "Tier": "Networking"},
)

privatedns.VirtualNetworkLink(
    f"{prefix}-dns-link-ase",
    resource_group_name=rg.name,
    private_zone_name=_ase_dns_zone.name,
    virtual_network_link_name=f"{prefix}-link-ase",
    location="Global",
    virtual_network=network.SubResourceArgs(id=vnet.id),
    registration_enabled=False,
    tags={**common_tags, "Component": "VNetLink", "Tier": "Networking"},
)

# Wildcard — {appName}.{aseName}.appserviceenvironment.net
privatedns.PrivateRecordSet(
    f"{prefix}-dns-ase-wildcard",
    resource_group_name=rg.name,
    private_zone_name=_ase_dns_zone.name,
    relative_record_set_name="*",
    record_type="A",
    ttl=3600,
    a_records=[privatedns.ARecordArgs(ipv4_address=_ase_ilb_ip)],
)

# Apex — zone apex direct queries
privatedns.PrivateRecordSet(
    f"{prefix}-dns-ase-apex",
    resource_group_name=rg.name,
    private_zone_name=_ase_dns_zone.name,
    relative_record_set_name="@",
    record_type="A",
    ttl=3600,
    a_records=[privatedns.ARecordArgs(ipv4_address=_ase_ilb_ip)],
)

# SCM wildcard — *.scm.{aseName}.appserviceenvironment.net
privatedns.PrivateRecordSet(
    f"{prefix}-dns-ase-scm",
    resource_group_name=rg.name,
    private_zone_name=_ase_dns_zone.name,
    relative_record_set_name="*.scm",
    record_type="A",
    ttl=3600,
    a_records=[privatedns.ARecordArgs(ipv4_address=_ase_ilb_ip)],
)

# ---------------------------------------------------------------------------
# Private Endpoints
# ---------------------------------------------------------------------------


def _create_private_endpoint(
    name: str,
    resource_id: pulumi.Output,
    subresource: str,
    dns_zone: privatedns.PrivateZone,
) -> network.PrivateEndpoint:
    """Create a private endpoint and attach a Private DNS Zone Group to it."""
    pe = network.PrivateEndpoint(
        f"{prefix}-pe-{name}",
        resource_group_name=rg.name,
        location=rg.location,
        subnet=network.SubResourceArgs(id=private_endpoint_subnet.id),
        private_link_service_connections=[
            network.PrivateLinkServiceConnectionArgs(
                name=f"{name}-plsc",
                private_link_service_id=resource_id,
                group_ids=[subresource],
            )
        ],
        # Component is static so Cloudcraft can filter all private endpoints together;
        # Service identifies which backend service this endpoint fronts.
        tags={**common_tags, "Component": "PrivateEndpoint", "Service": name, "Tier": "Networking"},
    )

    network.PrivateDnsZoneGroup(
        f"{prefix}-pdns-group-{name}",
        resource_group_name=rg.name,
        private_endpoint_name=pe.name,
        private_dns_zone_group_name="default",
        private_dns_zone_configs=[
            network.PrivateDnsZoneConfigArgs(
                name=f"{name}-dns-config",
                private_dns_zone_id=dns_zone.id,
            )
        ],
    )
    return pe


_create_private_endpoint(
    "sql",
    sql_server.id,
    "sqlServer",
    _private_dns_zones["sql"],
)

_create_private_endpoint(
    "keyvault",
    key_vault.id,
    "vault",
    _private_dns_zones["keyvault"],
)

_create_private_endpoint(
    "storage",
    storage_account.id,
    "blob",
    _private_dns_zones["blob"],
)

_create_private_endpoint(
    "appconfig",
    app_config.id,
    "configurationStores",
    _private_dns_zones["appconfig"],
)

# ---------------------------------------------------------------------------
# Role Assignments — grant the Web App's managed identity access to
# Key Vault secrets and Storage blobs
# ---------------------------------------------------------------------------
_principal_id = web_app.identity.principal_id

# Key Vault Secrets User (4633458b-17de-408a-b874-0445c86b69e6)
authorization.RoleAssignment(
    f"{prefix}-kv-secrets-user",
    scope=key_vault.id,
    role_definition_id=(
        f"/subscriptions/{subscription_id}"
        "/providers/Microsoft.Authorization/roleDefinitions"
        "/4633458b-17de-408a-b874-0445c86b69e6"
    ),
    principal_id=_principal_id,
    principal_type="ServicePrincipal",
)

# Storage Blob Data Contributor (ba92f5b4-2d11-453d-a403-e96b0029c9fe)
authorization.RoleAssignment(
    f"{prefix}-storage-blob-contributor",
    scope=storage_account.id,
    role_definition_id=(
        f"/subscriptions/{subscription_id}"
        "/providers/Microsoft.Authorization/roleDefinitions"
        "/ba92f5b4-2d11-453d-a403-e96b0029c9fe"
    ),
    principal_id=_principal_id,
    principal_type="ServicePrincipal",
)

# App Configuration Data Reader (516239f1-63e1-4d78-a4de-a74fb236a071)
authorization.RoleAssignment(
    f"{prefix}-appconfig-data-reader",
    scope=app_config.id,
    role_definition_id=(
        f"/subscriptions/{subscription_id}"
        "/providers/Microsoft.Authorization/roleDefinitions"
        "/516239f1-63e1-4d78-a4de-a74fb236a071"
    ),
    principal_id=_principal_id,
    principal_type="ServicePrincipal",
)

# ---------------------------------------------------------------------------
# Diagnostic Settings — stream logs and metrics to Log Analytics
# ---------------------------------------------------------------------------

# Application Gateway: all log categories + AllMetrics
monitor.DiagnosticSetting(
    f"{prefix}-appgw-diag",
    resource_uri=app_gateway.id,
    name=f"{prefix}-appgw-diag",
    workspace_id=log_workspace.id,
    logs=[
        monitor.LogSettingsArgs(
            category_group="allLogs",
            enabled=True,
        )
    ],
    metrics=[
        monitor.MetricSettingsArgs(
            category="AllMetrics",
            enabled=True,
        )
    ],
)

# SQL Server: all log categories + AllMetrics
monitor.DiagnosticSetting(
    f"{prefix}-sql-diag",
    resource_uri=sql_server.id,
    name=f"{prefix}-sql-diag",
    workspace_id=log_workspace.id,
    logs=[
        monitor.LogSettingsArgs(
            category_group="allLogs",
            enabled=True,
        )
    ],
    metrics=[
        monitor.MetricSettingsArgs(
            category="AllMetrics",
            enabled=True,
        )
    ],
)

# Key Vault: all log categories + AllMetrics
monitor.DiagnosticSetting(
    f"{prefix}-kv-diag",
    resource_uri=key_vault.id,
    name=f"{prefix}-kv-diag",
    workspace_id=log_workspace.id,
    logs=[
        monitor.LogSettingsArgs(
            category_group="allLogs",
            enabled=True,
        )
    ],
    metrics=[
        monitor.MetricSettingsArgs(
            category="AllMetrics",
            enabled=True,
        )
    ],
)

# ---------------------------------------------------------------------------
# Autoscale — enforce a minimum of 3 instances on the App Service Plan so
# that zone-redundancy is preserved and accidental scale-in is prevented
# ---------------------------------------------------------------------------
monitor.AutoscaleSetting(
    f"{prefix}-asp-autoscale",
    resource_group_name=rg.name,
    autoscale_setting_name=f"{prefix}-asp-autoscale",
    location=rg.location,
    enabled=True,
    target_resource_uri=app_service_plan.id,
    profiles=[
        monitor.AutoscaleProfileArgs(
            name="default",
            capacity=monitor.ScaleCapacityArgs(
                default=autoscale_min,
                minimum=autoscale_min,
                maximum=autoscale_max,
            ),
            rules=[],
        )
    ],
    tags={**common_tags, "Component": "AutoscaleSetting", "Tier": "Compute"},
)

# ---------------------------------------------------------------------------
# Azure Monitor Action Group + WAF Blocked Requests alert
# ---------------------------------------------------------------------------
action_group = monitor.ActionGroup(
    f"{prefix}-action-group",
    resource_group_name=rg.name,
    action_group_name=f"{prefix}-action-group",
    location="global",
    group_short_name="waf-alrt",
    enabled=True,
    email_receivers=(
        [
            monitor.EmailReceiverArgs(
                name="admin-email",
                email_address=alert_email,
                use_common_alert_schema=True,
            )
        ]
        if alert_email
        else []
    ),
    tags={**common_tags, "Component": "ActionGroup", "Tier": "Monitoring"},
)

# Alert fires when WAF blocks more than 10 requests in any 5-minute window
monitor.MetricAlert(
    f"{prefix}-waf-blocked-alert",
    resource_group_name=rg.name,
    rule_name=f"{prefix}-waf-blocked-alert",
    description=(
        "Fires when the Application Gateway WAF blocks more than 10 "
        "requests in a 5-minute window"
    ),
    enabled=True,
    severity=2,
    window_size="PT5M",  # 5-minute evaluation window
    evaluation_frequency="PT1M",
    scopes=[app_gateway.id],
    criteria=monitor.MetricAlertSingleResourceMultipleMetricCriteriaArgs(
        odata_type=(
            "Microsoft.Azure.Monitor.SingleResourceMultipleMetricCriteria"
        ),
        all_of=[
            monitor.MetricCriteriaArgs(
                name="waf-blocked-requests",
                metric_name="BlockedRequestCount",
                metric_namespace="Microsoft.Network/applicationGateways",
                operator="GreaterThan",
                threshold=waf_alert_threshold,
                time_aggregation="Total",
                criterion_type="StaticThresholdCriterion",
            )
        ],
    ),
    actions=[
        monitor.MetricAlertActionArgs(
            action_group_id=action_group.id,
        )
    ],
    auto_mitigate=True,
    tags={**common_tags, "Component": "WAFBlockedAlert", "Tier": "Monitoring"},
)

# ---------------------------------------------------------------------------
# SQL Auditing and Threat Detection
# ---------------------------------------------------------------------------

# Server-level blob auditing — results are routed to Azure Monitor / Log Analytics
sql.ServerBlobAuditingPolicy(
    f"{prefix}-sql-audit",
    resource_group_name=rg.name,
    server_name=sql_server.name,
    blob_auditing_policy_name="default",
    state="Enabled",
    is_azure_monitor_target_enabled=True,
    audit_actions_and_groups=[
        "SUCCESSFUL_DATABASE_AUTHENTICATION_GROUP",
        "FAILED_DATABASE_AUTHENTICATION_GROUP",
        "BATCH_COMPLETED_GROUP",
    ],
    retention_days=sql_audit_retention_days,
)

# Server-level security alert policy (Threat Detection / Advanced Threat Protection)
sql.ServerSecurityAlertPolicy(
    f"{prefix}-sql-threat",
    resource_group_name=rg.name,
    server_name=sql_server.name,
    security_alert_policy_name="default",
    state="Enabled",
    disabled_alerts=[],
    email_account_admins=True,
    retention_days=90,
)

# ---------------------------------------------------------------------------
# Private DNS Resolver — provides an inbound endpoint so on-premises clients
# connected via ExpressRoute or VPN can resolve Azure private DNS zones.
# Point your on-premises DNS forwarders at the inbound endpoint IP address
# (exported as `dns_resolver_inbound_ip`) for the privatelink.* zones.
# ---------------------------------------------------------------------------
dns_resolver = dnsresolver.DnsResolver(
    f"{prefix}-dns-resolver",
    dns_resolver_name=f"{prefix}-dns-resolver",
    resource_group_name=rg.name,
    location=rg.location,
    virtual_network=dnsresolver.SubResourceArgs(id=vnet.id),
    tags={**common_tags, "Component": "DNSResolver", "Tier": "Networking"},
)

dns_inbound_endpoint = dnsresolver.InboundEndpoint(
    f"{prefix}-dns-inbound",
    dns_resolver_name=dns_resolver.name,
    inbound_endpoint_name=f"{prefix}-dns-inbound",
    resource_group_name=rg.name,
    location=rg.location,
    ip_configurations=[
        dnsresolver.IpConfigurationArgs(
            subnet=dnsresolver.SubResourceArgs(id=dns_resolver_subnet.id),
            private_ip_allocation_method="Dynamic",
        )
    ],
    tags={**common_tags, "Component": "DNSResolverInboundEndpoint", "Tier": "Networking"},
)

# ---------------------------------------------------------------------------
# Stack Outputs
# ---------------------------------------------------------------------------
pulumi.export("resource_group_name", rg.name)
pulumi.export("vnet_name", vnet.name)
pulumi.export("application_gateway_public_ip", appgw_pip.ip_address)
pulumi.export("ase_name", ase.name)
pulumi.export("ase_id", ase.id)
pulumi.export("web_app_default_hostname", web_app.default_host_name)
pulumi.export("sql_server_fqdn", sql_server.fully_qualified_domain_name)
pulumi.export(
    "key_vault_uri",
    key_vault.properties.apply(lambda p: p.vault_uri),
)
pulumi.export("storage_account_name", storage_account.name)
pulumi.export("app_config_endpoint", app_config.endpoint)
pulumi.export(
    "app_insights_connection_string", app_insights.connection_string
)
pulumi.export(
    "dns_resolver_inbound_ip",
    dns_inbound_endpoint.ip_configurations.apply(
        lambda configs: configs[0].private_ip_address if configs else None
    ),
)
