import pulumi
import pulumi_azure_native.network as network
import pulumi_azure_native.privatedns as privatedns
import pulumi_azure_native.storage as storage


class SecureStorageArgs:
    def __init__(
        self,
        prefix: str,
        rg_name: pulumi.Input[str],
        rg_location: pulumi.Input[str],
        storage_sku: str,
        vnet_id: pulumi.Input[str],
        pe_subnet_id: pulumi.Input[str],
        common_tags: dict,
    ):
        self.prefix = prefix
        self.rg_name = rg_name
        self.rg_location = rg_location
        self.storage_sku = storage_sku
        self.vnet_id = vnet_id
        self.pe_subnet_id = pe_subnet_id
        self.common_tags = common_tags


class SecureStorageComponent(pulumi.ComponentResource):
    """Storage Account (StorageV2) with blob private endpoint and public access disabled.

    Outputs:
        storage_account — storage.StorageAccount resource
    """

    def __init__(
        self,
        name: str,
        args: SecureStorageArgs,
        opts: pulumi.ResourceOptions = None,
    ):
        super().__init__("azure-arch:index:SecureStorageComponent", name, {}, opts)

        child_opts = pulumi.ResourceOptions(parent=self)
        p = args.prefix

        self.storage_account = storage.StorageAccount(
            f"{p}-stor",
            account_name=f"{p}stor",
            resource_group_name=args.rg_name,
            location=args.rg_location,
            sku=storage.SkuArgs(name=args.storage_sku),
            kind="StorageV2",
            enable_https_traffic_only=True,
            minimum_tls_version="TLS1_2",
            allow_blob_public_access=False,
            network_rule_set=storage.NetworkRuleSetArgs(
                default_action="Deny",
                bypass="AzureServices",
            ),
            tags={**args.common_tags, "Component": "StorageAccount", "Tier": "Data"},
            opts=child_opts,
        )

        dns_zone = privatedns.PrivateZone(
            f"{p}-dns-blob",
            resource_group_name=args.rg_name,
            location="Global",
            private_zone_name="privatelink.blob.core.windows.net",
            tags={**args.common_tags, "Component": "PrivateDNSZone", "Tier": "Networking"},
            opts=child_opts,
        )

        privatedns.VirtualNetworkLink(
            f"{p}-dns-link-blob",
            resource_group_name=args.rg_name,
            private_zone_name=dns_zone.name,
            virtual_network_link_name=f"{p}-link-blob",
            location="Global",
            virtual_network=network.SubResourceArgs(id=args.vnet_id),
            registration_enabled=False,
            tags={**args.common_tags, "Component": "VNetLink", "Tier": "Networking"},
            opts=child_opts,
        )

        pe = network.PrivateEndpoint(
            f"{p}-pe-storage",
            resource_group_name=args.rg_name,
            location=args.rg_location,
            subnet=network.SubResourceArgs(id=args.pe_subnet_id),
            private_link_service_connections=[
                network.PrivateLinkServiceConnectionArgs(
                    name="storage-plsc",
                    private_link_service_id=self.storage_account.id,
                    group_ids=["blob"],
                )
            ],
            tags={
                **args.common_tags,
                "Component": "PrivateEndpoint",
                "Service": "storage",
                "Tier": "Networking",
            },
            opts=child_opts,
        )

        network.PrivateDnsZoneGroup(
            f"{p}-pdns-group-storage",
            resource_group_name=args.rg_name,
            private_endpoint_name=pe.name,
            private_dns_zone_group_name="default",
            private_dns_zone_configs=[
                network.PrivateDnsZoneConfigArgs(
                    name="storage-dns-config",
                    private_dns_zone_id=dns_zone.id,
                )
            ],
            opts=child_opts,
        )

        self.register_outputs({
            "storage_account_name": self.storage_account.name,
        })
