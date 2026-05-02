import pulumi
import pulumi_azure_native.appconfiguration as appconfiguration
import pulumi_azure_native.network as network
import pulumi_azure_native.privatedns as privatedns


class AppConfigArgs:
    def __init__(
        self,
        prefix: str,
        rg_name: pulumi.Input[str],
        rg_location: pulumi.Input[str],
        app_config_sku: str,
        app_config_soft_delete_retention: int,
        vnet_id: pulumi.Input[str],
        pe_subnet_id: pulumi.Input[str],
        common_tags: dict,
    ):
        self.prefix = prefix
        self.rg_name = rg_name
        self.rg_location = rg_location
        self.app_config_sku = app_config_sku
        self.app_config_soft_delete_retention = app_config_soft_delete_retention
        self.vnet_id = vnet_id
        self.pe_subnet_id = pe_subnet_id
        self.common_tags = common_tags


class AppConfigComponent(pulumi.ComponentResource):
    """App Configuration store with private endpoint and local auth disabled.

    Public network access is disabled; all connectivity is through the private
    endpoint. Callers should grant identities the App Configuration Data Reader
    role on ``app_config.id`` after instantiation.

    Outputs:
        app_config — appconfiguration.ConfigurationStore resource
    """

    def __init__(
        self,
        name: str,
        args: AppConfigArgs,
        opts: pulumi.ResourceOptions = None,
    ):
        super().__init__("azure-arch:index:AppConfigComponent", name, {}, opts)

        child_opts = pulumi.ResourceOptions(parent=self)
        p = args.prefix

        self.app_config = appconfiguration.ConfigurationStore(
            f"{p}-appconfig",
            config_store_name=f"{p}-appconfig",
            resource_group_name=args.rg_name,
            location=args.rg_location,
            sku=appconfiguration.SkuArgs(name=args.app_config_sku),
            public_network_access="Disabled",
            disable_local_auth=True,
            soft_delete_retention_in_days=args.app_config_soft_delete_retention,
            tags={**args.common_tags, "Component": "AppConfiguration", "Tier": "Data"},
            opts=child_opts,
        )

        dns_zone = privatedns.PrivateZone(
            f"{p}-dns-appconfig",
            resource_group_name=args.rg_name,
            location="Global",
            private_zone_name="privatelink.azconfig.io",
            tags={**args.common_tags, "Component": "PrivateDNSZone", "Tier": "Networking"},
            opts=child_opts,
        )

        privatedns.VirtualNetworkLink(
            f"{p}-dns-link-appconfig",
            resource_group_name=args.rg_name,
            private_zone_name=dns_zone.name,
            virtual_network_link_name=f"{p}-link-appconfig",
            location="Global",
            virtual_network=network.SubResourceArgs(id=args.vnet_id),
            registration_enabled=False,
            tags={**args.common_tags, "Component": "VNetLink", "Tier": "Networking"},
            opts=child_opts,
        )

        pe = network.PrivateEndpoint(
            f"{p}-pe-appconfig",
            resource_group_name=args.rg_name,
            location=args.rg_location,
            subnet=network.SubResourceArgs(id=args.pe_subnet_id),
            private_link_service_connections=[
                network.PrivateLinkServiceConnectionArgs(
                    name="appconfig-plsc",
                    private_link_service_id=self.app_config.id,
                    group_ids=["configurationStores"],
                )
            ],
            tags={
                **args.common_tags,
                "Component": "PrivateEndpoint",
                "Service": "appconfig",
                "Tier": "Networking",
            },
            opts=child_opts,
        )

        network.PrivateDnsZoneGroup(
            f"{p}-pdns-group-appconfig",
            resource_group_name=args.rg_name,
            private_endpoint_name=pe.name,
            private_dns_zone_group_name="default",
            private_dns_zone_configs=[
                network.PrivateDnsZoneConfigArgs(
                    name="appconfig-dns-config",
                    private_dns_zone_id=dns_zone.id,
                )
            ],
            opts=child_opts,
        )

        self.register_outputs({
            "app_config_endpoint": self.app_config.endpoint,
        })
