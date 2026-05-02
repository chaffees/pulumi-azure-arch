import base64

import pulumi
import pulumi_tls as tls
import pulumi_azure_native.keyvault as keyvault
import pulumi_azure_native.monitor as monitor
import pulumi_azure_native.network as network
import pulumi_azure_native.privatedns as privatedns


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


class SecureKeyVaultArgs:
    def __init__(
        self,
        prefix: str,
        rg_name: pulumi.Input[str],
        rg_location: pulumi.Input[str],
        tenant_id: str,
        kv_sku: str,
        kv_soft_delete_retention: int,
        vnet_id: pulumi.Input[str],
        pe_subnet_id: pulumi.Input[str],
        log_workspace_id: pulumi.Input[str],
        common_tags: dict,
    ):
        self.prefix = prefix
        self.rg_name = rg_name
        self.rg_location = rg_location
        self.tenant_id = tenant_id
        self.kv_sku = kv_sku
        self.kv_soft_delete_retention = kv_soft_delete_retention
        self.vnet_id = vnet_id
        self.pe_subnet_id = pe_subnet_id
        self.log_workspace_id = log_workspace_id
        self.common_tags = common_tags


class SecureKeyVaultComponent(pulumi.ComponentResource):
    """Key Vault with a self-signed TLS certificate, private endpoint, and diagnostics.

    The component does not create role assignments; callers are responsible for
    granting identities (App Gateway, Web App) the Key Vault Secrets User role
    on ``key_vault.id`` after instantiation.

    Outputs:
        key_vault       — keyvault.Vault resource
        cert_secret_url — versionless secrets/ URL of the PKCS12 TLS cert
    """

    def __init__(
        self,
        name: str,
        args: SecureKeyVaultArgs,
        opts: pulumi.ResourceOptions = None,
    ):
        super().__init__("azure-arch:index:SecureKeyVaultComponent", name, {}, opts)

        child_opts = pulumi.ResourceOptions(parent=self)
        p = args.prefix

        self.key_vault = keyvault.Vault(
            f"{p}-kv",
            resource_group_name=args.rg_name,
            location=args.rg_location,
            properties=keyvault.VaultPropertiesArgs(
                tenant_id=args.tenant_id,
                sku=keyvault.SkuArgs(name=args.kv_sku, family="A"),
                enable_rbac_authorization=True,
                enabled_for_template_deployment=True,
                enable_soft_delete=True,
                soft_delete_retention_in_days=args.kv_soft_delete_retention,
                public_network_access="Disabled",
                network_acls=keyvault.NetworkRuleSetArgs(
                    default_action="Deny",
                    bypass="AzureServices",
                ),
            ),
            tags={**args.common_tags, "Component": "KeyVault", "Tier": "Security"},
            opts=child_opts,
        )

        # Self-signed TLS certificate for the Application Gateway HTTPS listener.
        # Replace with a CA-signed certificate before production use.
        _tls_key = tls.PrivateKey(
            f"{p}-appgw-cert-key",
            algorithm="RSA",
            rsa_bits=2048,
            opts=child_opts,
        )

        _tls_cert = tls.SelfSignedCert(
            f"{p}-appgw-cert-crt",
            private_key_pem=_tls_key.private_key_pem,
            subject=tls.SelfSignedCertSubjectArgs(
                common_name="appgateway",
            ),
            validity_period_hours=8760,
            allowed_uses=["digital_signature", "key_encipherment", "server_auth"],
            opts=child_opts,
        )

        # Store the PKCS12 bundle as a Key Vault secret so the Application Gateway
        # can retrieve it via the secrets/ URL at runtime without storing credential
        # material in the gateway configuration.
        kv_cert = keyvault.Secret(
            f"{p}-appgw-cert",
            resource_group_name=args.rg_name,
            vault_name=self.key_vault.name,
            secret_name=f"{p}-appgw-cert",
            properties=keyvault.SecretPropertiesArgs(
                value=pulumi.Output.all(
                    _tls_key.private_key_pem, _tls_cert.cert_pem
                ).apply(lambda a: _pkcs12_b64(a[0], a[1])),
                content_type="application/x-pkcs12",
            ),
            tags={**args.common_tags, "Component": "KeyVaultSecret-TLSCert", "Tier": "Security"},
            opts=child_opts,
        )

        # Versionless secret URL — the App Gateway always fetches the latest version,
        # enabling seamless certificate rotation without a gateway reconfiguration.
        self.cert_secret_url = pulumi.Output.all(
            self.key_vault.properties.apply(lambda p: p.vault_uri),
            kv_cert.name,
        ).apply(lambda args: f"{args[0].rstrip('/')}/secrets/{args[1]}")

        # Private DNS Zone
        dns_zone = privatedns.PrivateZone(
            f"{p}-dns-keyvault",
            resource_group_name=args.rg_name,
            location="Global",
            private_zone_name="privatelink.vaultcore.azure.net",
            tags={**args.common_tags, "Component": "PrivateDNSZone", "Tier": "Networking"},
            opts=child_opts,
        )

        privatedns.VirtualNetworkLink(
            f"{p}-dns-link-keyvault",
            resource_group_name=args.rg_name,
            private_zone_name=dns_zone.name,
            virtual_network_link_name=f"{p}-link-keyvault",
            location="Global",
            virtual_network=network.SubResourceArgs(id=args.vnet_id),
            registration_enabled=False,
            tags={**args.common_tags, "Component": "VNetLink", "Tier": "Networking"},
            opts=child_opts,
        )

        pe = network.PrivateEndpoint(
            f"{p}-pe-keyvault",
            resource_group_name=args.rg_name,
            location=args.rg_location,
            subnet=network.SubResourceArgs(id=args.pe_subnet_id),
            private_link_service_connections=[
                network.PrivateLinkServiceConnectionArgs(
                    name="keyvault-plsc",
                    private_link_service_id=self.key_vault.id,
                    group_ids=["vault"],
                )
            ],
            tags={
                **args.common_tags,
                "Component": "PrivateEndpoint",
                "Service": "keyvault",
                "Tier": "Networking",
            },
            opts=child_opts,
        )

        network.PrivateDnsZoneGroup(
            f"{p}-pdns-group-keyvault",
            resource_group_name=args.rg_name,
            private_endpoint_name=pe.name,
            private_dns_zone_group_name="default",
            private_dns_zone_configs=[
                network.PrivateDnsZoneConfigArgs(
                    name="keyvault-dns-config",
                    private_dns_zone_id=dns_zone.id,
                )
            ],
            opts=child_opts,
        )

        monitor.DiagnosticSetting(
            f"{p}-kv-diag",
            resource_uri=self.key_vault.id,
            name=f"{p}-kv-diag",
            workspace_id=args.log_workspace_id,
            logs=[monitor.LogSettingsArgs(category_group="allLogs", enabled=True)],
            metrics=[monitor.MetricSettingsArgs(category="AllMetrics", enabled=True)],
            opts=child_opts,
        )

        self.register_outputs({
            "key_vault_id": self.key_vault.id,
            "key_vault_uri": self.key_vault.properties.apply(lambda p: p.vault_uri),
            "cert_secret_url": self.cert_secret_url,
        })
