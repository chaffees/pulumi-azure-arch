import pulumi
import pulumi_azure_native.monitor as monitor
import pulumi_azure_native.network as network
import pulumi_azure_native.privatedns as privatedns
import pulumi_azure_native.sql as sql


class SecureDatabaseArgs:
    def __init__(
        self,
        prefix: str,
        rg_name: pulumi.Input[str],
        rg_location: pulumi.Input[str],
        sql_admin_login: str,
        sql_admin_password: pulumi.Input[str],
        sql_sku_name: str,
        sql_sku_tier: str,
        sql_zone_redundant: bool,
        sql_audit_retention_days: int,
        vnet_id: pulumi.Input[str],
        pe_subnet_id: pulumi.Input[str],
        log_workspace_id: pulumi.Input[str],
        common_tags: dict,
    ):
        self.prefix = prefix
        self.rg_name = rg_name
        self.rg_location = rg_location
        self.sql_admin_login = sql_admin_login
        self.sql_admin_password = sql_admin_password
        self.sql_sku_name = sql_sku_name
        self.sql_sku_tier = sql_sku_tier
        self.sql_zone_redundant = sql_zone_redundant
        self.sql_audit_retention_days = sql_audit_retention_days
        self.vnet_id = vnet_id
        self.pe_subnet_id = pe_subnet_id
        self.log_workspace_id = log_workspace_id
        self.common_tags = common_tags


class SecureDatabaseComponent(pulumi.ComponentResource):
    """SQL Server and Database with auditing, threat detection, private endpoint, and diagnostics.

    Public network access is disabled; all connectivity is through the private
    endpoint. Server-level blob auditing routes to Azure Monitor (Log Analytics).

    Outputs:
        sql_server   — sql.Server resource
        sql_database — sql.Database resource
    """

    def __init__(
        self,
        name: str,
        args: SecureDatabaseArgs,
        opts: pulumi.ResourceOptions = None,
    ):
        super().__init__("azure-arch:index:SecureDatabaseComponent", name, {}, opts)

        child_opts = pulumi.ResourceOptions(parent=self)
        p = args.prefix

        self.sql_server = sql.Server(
            f"{p}-sql",
            resource_group_name=args.rg_name,
            location=args.rg_location,
            administrator_login=args.sql_admin_login,
            administrator_login_password=args.sql_admin_password,
            minimal_tls_version="1.2",
            public_network_access="Disabled",
            identity=sql.ResourceIdentityArgs(type="SystemAssigned"),
            tags={**args.common_tags, "Component": "SQLServer", "Tier": "Data"},
            opts=child_opts,
        )

        self.sql_database = sql.Database(
            f"{p}-sqldb",
            resource_group_name=args.rg_name,
            location=args.rg_location,
            server_name=self.sql_server.name,
            sku=sql.SkuArgs(
                name=args.sql_sku_name,
                tier=args.sql_sku_tier,
            ),
            zone_redundant=args.sql_zone_redundant,
            tags={**args.common_tags, "Component": "SQLDatabase", "Tier": "Data"},
            opts=child_opts,
        )

        sql.ServerBlobAuditingPolicy(
            f"{p}-sql-audit",
            resource_group_name=args.rg_name,
            server_name=self.sql_server.name,
            blob_auditing_policy_name="default",
            state="Enabled",
            is_azure_monitor_target_enabled=True,
            audit_actions_and_groups=[
                "SUCCESSFUL_DATABASE_AUTHENTICATION_GROUP",
                "FAILED_DATABASE_AUTHENTICATION_GROUP",
                "BATCH_COMPLETED_GROUP",
            ],
            retention_days=args.sql_audit_retention_days,
            opts=child_opts,
        )

        sql.ServerSecurityAlertPolicy(
            f"{p}-sql-threat",
            resource_group_name=args.rg_name,
            server_name=self.sql_server.name,
            security_alert_policy_name="default",
            state="Enabled",
            disabled_alerts=[],
            email_account_admins=True,
            retention_days=90,
            opts=child_opts,
        )

        dns_zone = privatedns.PrivateZone(
            f"{p}-dns-sql",
            resource_group_name=args.rg_name,
            location="Global",
            private_zone_name="privatelink.database.windows.net",
            tags={**args.common_tags, "Component": "PrivateDNSZone", "Tier": "Networking"},
            opts=child_opts,
        )

        privatedns.VirtualNetworkLink(
            f"{p}-dns-link-sql",
            resource_group_name=args.rg_name,
            private_zone_name=dns_zone.name,
            virtual_network_link_name=f"{p}-link-sql",
            location="Global",
            virtual_network=network.SubResourceArgs(id=args.vnet_id),
            registration_enabled=False,
            tags={**args.common_tags, "Component": "VNetLink", "Tier": "Networking"},
            opts=child_opts,
        )

        pe = network.PrivateEndpoint(
            f"{p}-pe-sql",
            resource_group_name=args.rg_name,
            location=args.rg_location,
            subnet=network.SubResourceArgs(id=args.pe_subnet_id),
            private_link_service_connections=[
                network.PrivateLinkServiceConnectionArgs(
                    name="sql-plsc",
                    private_link_service_id=self.sql_server.id,
                    group_ids=["sqlServer"],
                )
            ],
            tags={
                **args.common_tags,
                "Component": "PrivateEndpoint",
                "Service": "sql",
                "Tier": "Networking",
            },
            opts=child_opts,
        )

        network.PrivateDnsZoneGroup(
            f"{p}-pdns-group-sql",
            resource_group_name=args.rg_name,
            private_endpoint_name=pe.name,
            private_dns_zone_group_name="default",
            private_dns_zone_configs=[
                network.PrivateDnsZoneConfigArgs(
                    name="sql-dns-config",
                    private_dns_zone_id=dns_zone.id,
                )
            ],
            opts=child_opts,
        )

        monitor.DiagnosticSetting(
            f"{p}-sql-diag",
            resource_uri=self.sql_server.id,
            name=f"{p}-sql-diag",
            workspace_id=args.log_workspace_id,
            logs=[monitor.LogSettingsArgs(category_group="allLogs", enabled=True)],
            metrics=[monitor.MetricSettingsArgs(category="AllMetrics", enabled=True)],
            opts=child_opts,
        )

        self.register_outputs({
            "sql_server_fqdn": self.sql_server.fully_qualified_domain_name,
        })
