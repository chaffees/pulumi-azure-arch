import pulumi
import pulumi_azure_native.monitor as monitor
import pulumi_azure_native.network as network
import pulumi_azure_native.privatedns as privatedns
import pulumi_azure_native.web as web


class AppServiceArgs:
    def __init__(
        self,
        prefix: str,
        rg_name: pulumi.Input[str],
        rg_location: pulumi.Input[str],
        ase_subnet_id: pulumi.Input[str],
        asp_sku: str,
        asp_sku_tier: str,
        asp_sku_family: str,
        asp_capacity: int,
        ase_zone_redundant: bool,
        linux_fx_version: str,
        app_insights_connection_string: pulumi.Input[str],
        autoscale_min: str,
        autoscale_max: str,
        vnet_id: pulumi.Input[str],
        common_tags: dict,
    ):
        self.prefix = prefix
        self.rg_name = rg_name
        self.rg_location = rg_location
        self.ase_subnet_id = ase_subnet_id
        self.asp_sku = asp_sku
        self.asp_sku_tier = asp_sku_tier
        self.asp_sku_family = asp_sku_family
        self.asp_capacity = asp_capacity
        self.ase_zone_redundant = ase_zone_redundant
        self.linux_fx_version = linux_fx_version
        self.app_insights_connection_string = app_insights_connection_string
        self.autoscale_min = autoscale_min
        self.autoscale_max = autoscale_max
        self.vnet_id = vnet_id
        self.common_tags = common_tags


class AppServiceComponent(pulumi.ComponentResource):
    """ASEv3, App Service Plan, Web App, autoscale, and ASE private DNS zone.

    The ASE uses ILB mode so its inbound VIP is a private IP inside the VNet.
    The component provisions the private DNS zone required for name resolution
    within the VNet (wildcard, apex, and *.scm records).

    Outputs:
        ase              — web.AppServiceEnvironment resource
        app_service_plan — web.AppServicePlan resource
        web_app          — web.WebApp resource (system-assigned managed identity)
    """

    def __init__(
        self,
        name: str,
        args: AppServiceArgs,
        opts: pulumi.ResourceOptions = None,
    ):
        super().__init__("azure-arch:index:AppServiceComponent", name, {}, opts)

        child_opts = pulumi.ResourceOptions(parent=self)
        p = args.prefix

        self.ase = web.AppServiceEnvironment(
            f"{p}-ase",
            name=f"{p}-ase",
            resource_group_name=args.rg_name,
            location=args.rg_location,
            virtual_network=web.VirtualNetworkProfileArgs(
                id=args.ase_subnet_id,
            ),
            kind="ASEV3",
            zone_redundant=args.ase_zone_redundant,
            internal_load_balancing_mode="Web, Publishing",
            tags={**args.common_tags, "Component": "AppServiceEnvironment", "Tier": "Compute"},
            opts=child_opts,
        )

        self.app_service_plan = web.AppServicePlan(
            f"{p}-asp",
            resource_group_name=args.rg_name,
            location=args.rg_location,
            kind="linux",
            hosting_environment_profile=web.HostingEnvironmentProfileArgs(id=self.ase.id),
            sku=web.SkuDescriptionArgs(
                name=args.asp_sku,
                tier=args.asp_sku_tier,
                size=args.asp_sku,
                family=args.asp_sku_family,
                capacity=args.asp_capacity,
            ),
            tags={**args.common_tags, "Component": "AppServicePlan", "Tier": "Compute"},
            opts=child_opts,
        )

        self.web_app = web.WebApp(
            f"{p}-app",
            resource_group_name=args.rg_name,
            location=args.rg_location,
            kind="app,linux",
            server_farm_id=self.app_service_plan.id,
            identity=web.ManagedServiceIdentityArgs(type="SystemAssigned"),
            https_only=True,
            site_config=web.SiteConfigArgs(
                always_on=True,
                min_tls_version="1.2",
                ftps_state="Disabled",
                http20_enabled=True,
                linux_fx_version=args.linux_fx_version,
                app_settings=[
                    web.NameValuePairArgs(
                        name="APPLICATIONINSIGHTS_CONNECTION_STRING",
                        value=args.app_insights_connection_string,
                    ),
                    web.NameValuePairArgs(
                        name="ApplicationInsightsAgent_EXTENSION_VERSION",
                        value="~3",
                    ),
                ],
            ),
            tags={**args.common_tags, "Component": "WebApp", "Tier": "Compute"},
            opts=child_opts,
        )

        monitor.AutoscaleSetting(
            f"{p}-asp-autoscale",
            resource_group_name=args.rg_name,
            autoscale_setting_name=f"{p}-asp-autoscale",
            location=args.rg_location,
            enabled=True,
            target_resource_uri=self.app_service_plan.id,
            profiles=[
                monitor.AutoscaleProfileArgs(
                    name="default",
                    capacity=monitor.ScaleCapacityArgs(
                        default=args.autoscale_min,
                        minimum=args.autoscale_min,
                        maximum=args.autoscale_max,
                    ),
                    rules=[],
                )
            ],
            tags={**args.common_tags, "Component": "AutoscaleSetting", "Tier": "Compute"},
            opts=child_opts,
        )

        # ILB ASEv3 requires a private DNS zone so every resource in the VNet
        # resolves app hostnames to the ASE's internal load balancer IP.
        _ase_ilb_ip = self.ase.networking_configuration.apply(
            lambda nc: nc.internal_inbound_ip_addresses[0]
            if nc and nc.internal_inbound_ip_addresses
            else None
        )

        _ase_dns_zone = privatedns.PrivateZone(
            f"{p}-dns-ase",
            resource_group_name=args.rg_name,
            location="Global",
            private_zone_name=self.ase.name.apply(
                lambda n: f"{n}.appserviceenvironment.net"
            ),
            tags={**args.common_tags, "Component": "PrivateDNSZone-ASE", "Tier": "Networking"},
            opts=child_opts,
        )

        privatedns.VirtualNetworkLink(
            f"{p}-dns-link-ase",
            resource_group_name=args.rg_name,
            private_zone_name=_ase_dns_zone.name,
            virtual_network_link_name=f"{p}-link-ase",
            location="Global",
            virtual_network=network.SubResourceArgs(id=args.vnet_id),
            registration_enabled=False,
            tags={**args.common_tags, "Component": "VNetLink", "Tier": "Networking"},
            opts=child_opts,
        )

        privatedns.PrivateRecordSet(
            f"{p}-dns-ase-wildcard",
            resource_group_name=args.rg_name,
            private_zone_name=_ase_dns_zone.name,
            relative_record_set_name="*",
            record_type="A",
            ttl=3600,
            a_records=[privatedns.ARecordArgs(ipv4_address=_ase_ilb_ip)],
            opts=child_opts,
        )

        privatedns.PrivateRecordSet(
            f"{p}-dns-ase-apex",
            resource_group_name=args.rg_name,
            private_zone_name=_ase_dns_zone.name,
            relative_record_set_name="@",
            record_type="A",
            ttl=3600,
            a_records=[privatedns.ARecordArgs(ipv4_address=_ase_ilb_ip)],
            opts=child_opts,
        )

        privatedns.PrivateRecordSet(
            f"{p}-dns-ase-scm",
            resource_group_name=args.rg_name,
            private_zone_name=_ase_dns_zone.name,
            relative_record_set_name="*.scm",
            record_type="A",
            ttl=3600,
            a_records=[privatedns.ARecordArgs(ipv4_address=_ase_ilb_ip)],
            opts=child_opts,
        )

        self.register_outputs({
            "ase_id": self.ase.id,
            "web_app_default_hostname": self.web_app.default_host_name,
            "web_app_principal_id": self.web_app.identity.principal_id,
        })
