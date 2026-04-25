"""Azure Web Application Architecture

Implements the following components:
- Virtual Network with three subnets:
    • Application Gateway subnet
    • App Service integration subnet (delegated to Microsoft.Web/serverFarms)
    • Private endpoint subnet
- DDoS Protection Plan (attached to the VNet)
- Azure Application Gateway (WAF_v2) with WAF Policy (OWASP 3.2, Prevention)
- Zone-redundant App Service Plan (PremiumV3 P1v3) and Web App
    • System-assigned Managed Identity
    • VNet integration via the integration subnet
- Azure SQL Server + Database (zone-redundant GeneralPurpose)
- Azure Key Vault (RBAC-based, soft-delete, public access disabled)
- Azure Storage Account (ZRS, public access disabled)
- Private DNS Zones for each service, linked to the VNet
- Private Endpoints for App Service, SQL, Key Vault, and Storage
- Log Analytics Workspace + Application Insights (workspace-based)
- Role Assignments so the Web App identity can read Key Vault secrets
  and write to Storage blobs
"""

import pulumi
import pulumi_azure_native as azure_native
from pulumi_azure_native import (
    authorization,
    insights,
    keyvault,
    network,
    operationalinsights,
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

client_config = authorization.get_client_config()
subscription_id: str = client_config.subscription_id
tenant_id: str = client_config.tenant_id

# ---------------------------------------------------------------------------
# Resource Group
# ---------------------------------------------------------------------------
rg = resources.ResourceGroup(
    f"{prefix}-rg",
    location=location,
)

# ---------------------------------------------------------------------------
# DDoS Protection Plan
# ---------------------------------------------------------------------------
ddos_plan = network.DdosProtectionPlan(
    f"{prefix}-ddos",
    resource_group_name=rg.name,
    location=rg.location,
)

# ---------------------------------------------------------------------------
# Virtual Network
# ---------------------------------------------------------------------------
vnet = network.VirtualNetwork(
    f"{prefix}-vnet",
    resource_group_name=rg.name,
    location=rg.location,
    address_space=network.AddressSpaceArgs(
        address_prefixes=["10.0.0.0/16"],
    ),
    enable_ddos_protection=True,
    ddos_protection_plan=network.SubResourceArgs(id=ddos_plan.id),
)

# Application Gateway subnet
appgw_subnet = network.Subnet(
    f"{prefix}-appgw-subnet",
    resource_group_name=rg.name,
    virtual_network_name=vnet.name,
    address_prefix="10.0.1.0/24",
)

# App Service VNet-integration subnet — must be delegated
integration_subnet = network.Subnet(
    f"{prefix}-integration-subnet",
    resource_group_name=rg.name,
    virtual_network_name=vnet.name,
    address_prefix="10.0.2.0/24",
    delegations=[
        network.DelegationArgs(
            name="app-service-delegation",
            service_name="Microsoft.Web/serverFarms",
        )
    ],
    opts=pulumi.ResourceOptions(depends_on=[appgw_subnet]),
)

# Private endpoint subnet — network policies must be disabled
private_endpoint_subnet = network.Subnet(
    f"{prefix}-pe-subnet",
    resource_group_name=rg.name,
    virtual_network_name=vnet.name,
    address_prefix="10.0.3.0/24",
    private_endpoint_network_policies="Disabled",
    opts=pulumi.ResourceOptions(depends_on=[integration_subnet]),
)

# ---------------------------------------------------------------------------
# Monitoring: Log Analytics Workspace + Application Insights
# ---------------------------------------------------------------------------
log_workspace = operationalinsights.Workspace(
    f"{prefix}-log-workspace",
    resource_group_name=rg.name,
    location=rg.location,
    sku=operationalinsights.WorkspaceSkuArgs(name="PerGB2018"),
    retention_in_days=30,
)

app_insights = insights.Component(
    f"{prefix}-app-insights",
    resource_group_name=rg.name,
    location=rg.location,
    application_type="web",
    kind="web",
    workspace_resource_id=log_workspace.id,
)

# ---------------------------------------------------------------------------
# App Service Plan (zone-redundant, Premium v3) + Web App
# ---------------------------------------------------------------------------
app_service_plan = web.AppServicePlan(
    f"{prefix}-asp",
    resource_group_name=rg.name,
    location=rg.location,
    sku=web.SkuDescriptionArgs(
        name="P1v3",
        tier="PremiumV3",
        size="P1v3",
        family="Pv3",
        capacity=3,
    ),
    zone_redundant=True,
)

web_app = web.WebApp(
    f"{prefix}-app",
    resource_group_name=rg.name,
    location=rg.location,
    server_farm_id=app_service_plan.id,
    # System-assigned Managed Identity — used for Key Vault + Storage access
    identity=web.ManagedServiceIdentityArgs(type="SystemAssigned"),
    https_only=True,
    site_config=web.SiteConfigArgs(
        always_on=True,
        min_tls_version="1.2",
        ftps_state="Disabled",
        http20_enabled=True,
        app_settings=[
            web.NameValuePairArgs(
                name="APPLICATIONINSIGHTS_CONNECTION_STRING",
                value=app_insights.connection_string,
            ),
            web.NameValuePairArgs(
                name="ApplicationInsightsAgent_EXTENSION_VERSION",
                value="~3",
            ),
            # Route all outbound traffic through the VNet integration
            web.NameValuePairArgs(name="WEBSITE_VNET_ROUTE_ALL", value="1"),
        ],
    ),
    # VNet integration: outbound traffic leaves via the integration subnet
    virtual_network_subnet_id=integration_subnet.id,
)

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
)

waf_policy = network.WebApplicationFirewallPolicy(
    f"{prefix}-waf-policy",
    resource_group_name=rg.name,
    location=rg.location,
    policy_settings=network.PolicySettingsArgs(
        enabled_state="Enabled",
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
    sku=network.ApplicationGatewaySkuArgs(
        name="WAF_v2",
        tier="WAF_v2",
        capacity=2,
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
            request_timeout=30,
        )
    ],
    http_listeners=[
        # NOTE: For production, add an HTTPS listener with a TLS certificate.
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
        )
    ],
    request_routing_rules=[
        network.ApplicationGatewayRequestRoutingRuleArgs(
            name="http-routing-rule",
            rule_type="Basic",
            priority=100,
            http_listener=network.SubResourceArgs(
                id=rg.name.apply(
                    lambda r: _appgw_sub_id(r, "httpListeners", "http-listener")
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
        )
    ],
    firewall_policy=network.SubResourceArgs(id=waf_policy.id),
    enable_http2=True,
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
        name="GP_Gen5_2",
        tier="GeneralPurpose",
    ),
    zone_redundant=True,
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
        sku=keyvault.SkuArgs(name="standard", family="A"),
        enable_rbac_authorization=True,
        enabled_for_template_deployment=True,
        enable_soft_delete=True,
        soft_delete_retention_in_days=90,
        public_network_access="Disabled",
        network_acls=keyvault.NetworkRuleSetArgs(
            default_action="Deny",
            bypass="AzureServices",
        ),
    ),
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
    sku=storage.SkuArgs(name="Standard_ZRS"),
    kind="StorageV2",
    enable_https_traffic_only=True,
    minimum_tls_version="TLS1_2",
    allow_blob_public_access=False,
    network_rule_set=storage.NetworkRuleSetArgs(
        default_action="Deny",
        bypass=["AzureServices"],
    ),
)

# ---------------------------------------------------------------------------
# Private DNS Zones + VNet Links
# ---------------------------------------------------------------------------
_dns_zone_names: dict[str, str] = {
    "appservice": "privatelink.azurewebsites.net",
    "sql": "privatelink.database.windows.net",
    "keyvault": "privatelink.vaultcore.azure.net",
    "blob": "privatelink.blob.core.windows.net",
}

_private_dns_zones: dict[str, network.PrivateDnsZone] = {}

for _key, _zone_name in _dns_zone_names.items():
    _dns_zone = network.PrivateDnsZone(
        f"{prefix}-dns-{_key}",
        resource_group_name=rg.name,
        location="Global",
        private_zone_name=_zone_name,
    )
    _private_dns_zones[_key] = _dns_zone

    # Link each zone to the VNet so name resolution is automatic inside the VNet
    network.VirtualNetworkLink(
        f"{prefix}-dns-link-{_key}",
        resource_group_name=rg.name,
        private_zone_name=_dns_zone.name,
        virtual_network_link_name=f"{prefix}-link-{_key}",
        location="Global",
        virtual_network=network.SubResourceArgs(id=vnet.id),
        registration_enabled=False,
    )

# ---------------------------------------------------------------------------
# Private Endpoints
# ---------------------------------------------------------------------------


def _create_private_endpoint(
    name: str,
    resource_id: pulumi.Output,
    subresource: str,
    dns_zone: network.PrivateDnsZone,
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
    "appservice",
    web_app.id,
    "sites",
    _private_dns_zones["appservice"],
)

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

# ---------------------------------------------------------------------------
# Stack Outputs
# ---------------------------------------------------------------------------
pulumi.export("resource_group_name", rg.name)
pulumi.export("vnet_name", vnet.name)
pulumi.export("application_gateway_public_ip", appgw_pip.ip_address)
pulumi.export("web_app_default_hostname", web_app.default_host_name)
pulumi.export("sql_server_fqdn", sql_server.fully_qualified_domain_name)
pulumi.export(
    "key_vault_uri",
    key_vault.properties.apply(lambda p: p.vault_uri),
)
pulumi.export("storage_account_name", storage_account.name)
pulumi.export(
    "app_insights_connection_string", app_insights.connection_string
)
