import pulumi
import pulumi_azure_native.dnsresolver as dnsresolver


class DnsResolverArgs:
    def __init__(
        self,
        prefix: str,
        rg_name: pulumi.Input[str],
        rg_location: pulumi.Input[str],
        vnet_id: pulumi.Input[str],
        dns_resolver_subnet_id: pulumi.Input[str],
        common_tags: dict,
    ):
        self.prefix = prefix
        self.rg_name = rg_name
        self.rg_location = rg_location
        self.vnet_id = vnet_id
        self.dns_resolver_subnet_id = dns_resolver_subnet_id
        self.common_tags = common_tags


class DnsResolverComponent(pulumi.ComponentResource):
    """Azure Private DNS Resolver with an inbound endpoint.

    Point on-premises DNS forwarders (connected via ExpressRoute or VPN) at the
    inbound endpoint IP (``inbound_ip``) to resolve Azure private DNS zones.

    Outputs:
        dns_resolver      — dnsresolver.DnsResolver resource
        inbound_endpoint  — dnsresolver.InboundEndpoint resource
        inbound_ip        — dynamically-assigned private IP of the inbound endpoint
    """

    def __init__(
        self,
        name: str,
        args: DnsResolverArgs,
        opts: pulumi.ResourceOptions = None,
    ):
        super().__init__("azure-arch:index:DnsResolverComponent", name, {}, opts)

        child_opts = pulumi.ResourceOptions(parent=self)
        p = args.prefix

        self.dns_resolver = dnsresolver.DnsResolver(
            f"{p}-dns-resolver",
            dns_resolver_name=f"{p}-dns-resolver",
            resource_group_name=args.rg_name,
            location=args.rg_location,
            virtual_network=dnsresolver.SubResourceArgs(id=args.vnet_id),
            tags={**args.common_tags, "Component": "DNSResolver", "Tier": "Networking"},
            opts=child_opts,
        )

        self.inbound_endpoint = dnsresolver.InboundEndpoint(
            f"{p}-dns-inbound",
            dns_resolver_name=self.dns_resolver.name,
            inbound_endpoint_name=f"{p}-dns-inbound",
            resource_group_name=args.rg_name,
            location=args.rg_location,
            ip_configurations=[
                dnsresolver.IpConfigurationArgs(
                    subnet=dnsresolver.SubResourceArgs(id=args.dns_resolver_subnet_id),
                    private_ip_allocation_method="Dynamic",
                )
            ],
            tags={**args.common_tags, "Component": "DNSResolverInboundEndpoint", "Tier": "Networking"},
            opts=child_opts,
        )

        self.inbound_ip = self.inbound_endpoint.ip_configurations.apply(
            lambda configs: configs[0].private_ip_address if configs else None
        )

        self.register_outputs({
            "dns_resolver_inbound_ip": self.inbound_ip,
        })
