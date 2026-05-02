import pulumi
import pulumi_azure_native.network as network


class NetworkingArgs:
    def __init__(
        self,
        prefix: str,
        rg_name: pulumi.Input[str],
        rg_location: pulumi.Input[str],
        vnet_cidr: str,
        appgw_cidr: str,
        ase_cidr: str,
        pe_cidr: str,
        dns_resolver_cidr: str,
        enable_ddos: bool,
        common_tags: dict,
    ):
        self.prefix = prefix
        self.rg_name = rg_name
        self.rg_location = rg_location
        self.vnet_cidr = vnet_cidr
        self.appgw_cidr = appgw_cidr
        self.ase_cidr = ase_cidr
        self.pe_cidr = pe_cidr
        self.dns_resolver_cidr = dns_resolver_cidr
        self.enable_ddos = enable_ddos
        self.common_tags = common_tags


class NetworkingComponent(pulumi.ComponentResource):
    """VNet, four subnets, and per-subnet NSGs.

    Outputs:
        vnet               — VirtualNetwork resource
        appgw_subnet       — Application Gateway subnet
        ase_subnet         — App Service Environment subnet
        pe_subnet          — Private Endpoint subnet
        dns_resolver_subnet — DNS Resolver inbound subnet
    """

    def __init__(
        self,
        name: str,
        args: NetworkingArgs,
        opts: pulumi.ResourceOptions = None,
    ):
        super().__init__("azure-arch:index:NetworkingComponent", name, {}, opts)

        child_opts = pulumi.ResourceOptions(parent=self)
        p = args.prefix

        ddos_plan = (
            network.DdosProtectionPlan(
                f"{p}-ddos",
                resource_group_name=args.rg_name,
                location=args.rg_location,
                tags={**args.common_tags, "Component": "DDoSProtection", "Tier": "Security"},
                opts=child_opts,
            )
            if args.enable_ddos
            else None
        )

        self.vnet = network.VirtualNetwork(
            f"{p}-vnet",
            resource_group_name=args.rg_name,
            location=args.rg_location,
            address_space=network.AddressSpaceArgs(
                address_prefixes=[args.vnet_cidr],
            ),
            enable_ddos_protection=args.enable_ddos,
            ddos_protection_plan=(
                network.SubResourceArgs(id=ddos_plan.id) if ddos_plan else None
            ),
            tags={**args.common_tags, "Component": "VirtualNetwork", "Tier": "Networking"},
            opts=child_opts,
        )

        nsg_appgw = network.NetworkSecurityGroup(
            f"{p}-nsg-appgw",
            resource_group_name=args.rg_name,
            location=args.rg_location,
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
            tags={**args.common_tags, "Component": "NSG-AppGateway", "Tier": "Security"},
            opts=child_opts,
        )

        nsg_ase = network.NetworkSecurityGroup(
            f"{p}-nsg-ase",
            resource_group_name=args.rg_name,
            location=args.rg_location,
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
            tags={**args.common_tags, "Component": "NSG-AppServiceEnvironment", "Tier": "Security"},
            opts=child_opts,
        )

        nsg_pe = network.NetworkSecurityGroup(
            f"{p}-nsg-pe",
            resource_group_name=args.rg_name,
            location=args.rg_location,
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
            tags={**args.common_tags, "Component": "NSG-PrivateEndpoint", "Tier": "Security"},
            opts=child_opts,
        )

        nsg_dns_resolver = network.NetworkSecurityGroup(
            f"{p}-nsg-dns-resolver",
            resource_group_name=args.rg_name,
            location=args.rg_location,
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
            tags={**args.common_tags, "Component": "NSG-DNSResolver", "Tier": "Security"},
            opts=child_opts,
        )

        self.appgw_subnet = network.Subnet(
            f"{p}-appgw-subnet",
            resource_group_name=args.rg_name,
            virtual_network_name=self.vnet.name,
            address_prefix=args.appgw_cidr,
            network_security_group=network.SubResourceArgs(id=nsg_appgw.id),
            opts=child_opts,
        )

        self.ase_subnet = network.Subnet(
            f"{p}-ase-subnet",
            resource_group_name=args.rg_name,
            virtual_network_name=self.vnet.name,
            address_prefix=args.ase_cidr,
            delegations=[
                network.DelegationArgs(
                    name="ase-delegation",
                    service_name="Microsoft.Web/hostingEnvironments",
                )
            ],
            network_security_group=network.SubResourceArgs(id=nsg_ase.id),
            opts=pulumi.ResourceOptions(parent=self, depends_on=[self.appgw_subnet]),
        )

        self.pe_subnet = network.Subnet(
            f"{p}-pe-subnet",
            resource_group_name=args.rg_name,
            virtual_network_name=self.vnet.name,
            address_prefix=args.pe_cidr,
            private_endpoint_network_policies="Disabled",
            network_security_group=network.SubResourceArgs(id=nsg_pe.id),
            opts=pulumi.ResourceOptions(parent=self, depends_on=[self.ase_subnet]),
        )

        self.dns_resolver_subnet = network.Subnet(
            f"{p}-dns-resolver-subnet",
            resource_group_name=args.rg_name,
            virtual_network_name=self.vnet.name,
            address_prefix=args.dns_resolver_cidr,
            delegations=[
                network.DelegationArgs(
                    name="dns-resolver-delegation",
                    service_name="Microsoft.Network/dnsResolvers",
                )
            ],
            network_security_group=network.SubResourceArgs(id=nsg_dns_resolver.id),
            opts=pulumi.ResourceOptions(parent=self, depends_on=[self.pe_subnet]),
        )

        self.register_outputs({
            "vnet_id": self.vnet.id,
            "appgw_subnet_id": self.appgw_subnet.id,
            "ase_subnet_id": self.ase_subnet.id,
            "pe_subnet_id": self.pe_subnet.id,
            "dns_resolver_subnet_id": self.dns_resolver_subnet.id,
        })
