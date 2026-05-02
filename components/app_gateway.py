import pulumi
import pulumi_azure_native.managedidentity as managedidentity
import pulumi_azure_native.monitor as monitor
import pulumi_azure_native.network as network


class ApplicationGatewayArgs:
    def __init__(
        self,
        prefix: str,
        rg_name: pulumi.Input[str],
        rg_location: pulumi.Input[str],
        appgw_subnet_id: pulumi.Input[str],
        kv_cert_secret_url: pulumi.Input[str],
        web_app_hostname: pulumi.Input[str],
        log_workspace_id: pulumi.Input[str],
        app_gw_capacity: int,
        appgw_request_timeout: int,
        waf_alert_threshold: int,
        alert_email: str,
        subscription_id: str,
        common_tags: dict,
    ):
        self.prefix = prefix
        self.rg_name = rg_name
        self.rg_location = rg_location
        self.appgw_subnet_id = appgw_subnet_id
        self.kv_cert_secret_url = kv_cert_secret_url
        self.web_app_hostname = web_app_hostname
        self.log_workspace_id = log_workspace_id
        self.app_gw_capacity = app_gw_capacity
        self.appgw_request_timeout = appgw_request_timeout
        self.waf_alert_threshold = waf_alert_threshold
        self.alert_email = alert_email
        self.subscription_id = subscription_id
        self.common_tags = common_tags


class ApplicationGatewayComponent(pulumi.ComponentResource):
    """WAF_v2 Application Gateway with user-assigned identity, WAF policy, and alerts.

    Creates a user-assigned managed identity for Key Vault certificate access.
    Callers must grant that identity the Key Vault Secrets User role on the
    vault after instantiation (``appgw_identity_principal_id`` exposes the
    principal ID needed for the role assignment).

    Outputs:
        public_ip                    — network.PublicIPAddress resource
        app_gateway                  — network.ApplicationGateway resource
        appgw_identity_principal_id  — principal ID of the user-assigned identity
    """

    def __init__(
        self,
        name: str,
        args: ApplicationGatewayArgs,
        opts: pulumi.ResourceOptions = None,
    ):
        super().__init__("azure-arch:index:ApplicationGatewayComponent", name, {}, opts)

        child_opts = pulumi.ResourceOptions(parent=self)
        p = args.prefix

        _appgw_identity = managedidentity.UserAssignedIdentity(
            f"{p}-appgw-identity",
            resource_group_name=args.rg_name,
            location=args.rg_location,
            tags={**args.common_tags, "Component": "ManagedIdentity-AppGateway", "Tier": "Identity"},
            opts=child_opts,
        )

        self.appgw_identity_principal_id = _appgw_identity.principal_id

        self.public_ip = network.PublicIPAddress(
            f"{p}-appgw-pip",
            resource_group_name=args.rg_name,
            location=args.rg_location,
            sku=network.PublicIPAddressSkuArgs(name="Standard"),
            public_ip_allocation_method="Static",
            zones=["1", "2", "3"],
            tags={**args.common_tags, "Component": "PublicIP-AppGateway", "Tier": "Networking"},
            opts=child_opts,
        )

        waf_policy = network.WebApplicationFirewallPolicy(
            f"{p}-waf-policy",
            resource_group_name=args.rg_name,
            location=args.rg_location,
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
            tags={**args.common_tags, "Component": "WAFPolicy", "Tier": "Security"},
            opts=child_opts,
        )

        # Application Gateway internal sub-resource IDs must be full ARM IDs.
        # The name is known up-front; the resource group name is resolved via Output.
        _appgw_name = f"{p}-appgw"
        _sub_id = args.subscription_id

        def _appgw_sub_id(rg_name: str, component: str, component_name: str) -> str:
            return (
                f"/subscriptions/{_sub_id}/resourceGroups/{rg_name}"
                f"/providers/Microsoft.Network/applicationGateways/{_appgw_name}"
                f"/{component}/{component_name}"
            )

        _rg = pulumi.Output.from_input(args.rg_name)

        self.app_gateway = network.ApplicationGateway(
            _appgw_name,
            application_gateway_name=_appgw_name,
            resource_group_name=args.rg_name,
            location=args.rg_location,
            identity=network.ManagedServiceIdentityArgs(
                type="UserAssigned",
                user_assigned_identities=_appgw_identity.id.apply(
                    lambda id_: {id_: {}}
                ),
            ),
            sku=network.ApplicationGatewaySkuArgs(
                name="WAF_v2",
                tier="WAF_v2",
                capacity=args.app_gw_capacity,
            ),
            zones=["1", "2", "3"],
            gateway_ip_configurations=[
                network.ApplicationGatewayIPConfigurationArgs(
                    name="appgw-ip-config",
                    subnet=network.SubResourceArgs(id=args.appgw_subnet_id),
                )
            ],
            frontend_ip_configurations=[
                network.ApplicationGatewayFrontendIPConfigurationArgs(
                    name="appgw-frontend-ip",
                    public_ip_address=network.SubResourceArgs(id=self.public_ip.id),
                )
            ],
            frontend_ports=[
                network.ApplicationGatewayFrontendPortArgs(name="http-port", port=80),
                network.ApplicationGatewayFrontendPortArgs(name="https-port", port=443),
            ],
            ssl_certificates=[
                network.ApplicationGatewaySslCertificateArgs(
                    name="appgw-tls-cert",
                    key_vault_secret_id=args.kv_cert_secret_url,
                )
            ],
            backend_address_pools=[
                network.ApplicationGatewayBackendAddressPoolArgs(
                    name="appservice-backend",
                    backend_addresses=[
                        network.ApplicationGatewayBackendAddressArgs(
                            fqdn=args.web_app_hostname,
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
                    pick_host_name_from_backend_address=True,
                    request_timeout=args.appgw_request_timeout,
                )
            ],
            http_listeners=[
                network.ApplicationGatewayHttpListenerArgs(
                    name="http-listener",
                    frontend_ip_configuration=network.SubResourceArgs(
                        id=_rg.apply(
                            lambda r: _appgw_sub_id(r, "frontendIPConfigurations", "appgw-frontend-ip")
                        )
                    ),
                    frontend_port=network.SubResourceArgs(
                        id=_rg.apply(
                            lambda r: _appgw_sub_id(r, "frontendPorts", "http-port")
                        )
                    ),
                    protocol="Http",
                ),
                network.ApplicationGatewayHttpListenerArgs(
                    name="https-listener",
                    frontend_ip_configuration=network.SubResourceArgs(
                        id=_rg.apply(
                            lambda r: _appgw_sub_id(r, "frontendIPConfigurations", "appgw-frontend-ip")
                        )
                    ),
                    frontend_port=network.SubResourceArgs(
                        id=_rg.apply(
                            lambda r: _appgw_sub_id(r, "frontendPorts", "https-port")
                        )
                    ),
                    protocol="Https",
                    ssl_certificate=network.SubResourceArgs(
                        id=_rg.apply(
                            lambda r: _appgw_sub_id(r, "sslCertificates", "appgw-tls-cert")
                        )
                    ),
                ),
            ],
            redirect_configurations=[
                network.ApplicationGatewayRedirectConfigurationArgs(
                    name="http-to-https",
                    redirect_type="Permanent",
                    target_listener=network.SubResourceArgs(
                        id=_rg.apply(
                            lambda r: _appgw_sub_id(r, "httpListeners", "https-listener")
                        )
                    ),
                    include_path=True,
                    include_query_string=True,
                )
            ],
            request_routing_rules=[
                network.ApplicationGatewayRequestRoutingRuleArgs(
                    name="http-to-https-rule",
                    rule_type="Basic",
                    priority=100,
                    http_listener=network.SubResourceArgs(
                        id=_rg.apply(
                            lambda r: _appgw_sub_id(r, "httpListeners", "http-listener")
                        )
                    ),
                    redirect_configuration=network.SubResourceArgs(
                        id=_rg.apply(
                            lambda r: _appgw_sub_id(r, "redirectConfigurations", "http-to-https")
                        )
                    ),
                ),
                network.ApplicationGatewayRequestRoutingRuleArgs(
                    name="https-routing-rule",
                    rule_type="Basic",
                    priority=200,
                    http_listener=network.SubResourceArgs(
                        id=_rg.apply(
                            lambda r: _appgw_sub_id(r, "httpListeners", "https-listener")
                        )
                    ),
                    backend_address_pool=network.SubResourceArgs(
                        id=_rg.apply(
                            lambda r: _appgw_sub_id(r, "backendAddressPools", "appservice-backend")
                        )
                    ),
                    backend_http_settings=network.SubResourceArgs(
                        id=_rg.apply(
                            lambda r: _appgw_sub_id(
                                r, "backendHttpSettingsCollection", "appservice-http-settings"
                            )
                        )
                    ),
                ),
            ],
            firewall_policy=network.SubResourceArgs(id=waf_policy.id),
            enable_http2=True,
            ssl_policy=network.ApplicationGatewaySslPolicyArgs(
                policy_type="Predefined",
                policy_name="AppGwSslPolicy20220101",
            ),
            tags={**args.common_tags, "Component": "ApplicationGateway", "Tier": "Networking"},
            opts=child_opts,
        )

        monitor.DiagnosticSetting(
            f"{p}-appgw-diag",
            resource_uri=self.app_gateway.id,
            name=f"{p}-appgw-diag",
            workspace_id=args.log_workspace_id,
            logs=[monitor.LogSettingsArgs(category_group="allLogs", enabled=True)],
            metrics=[monitor.MetricSettingsArgs(category="AllMetrics", enabled=True)],
            opts=child_opts,
        )

        action_group = monitor.ActionGroup(
            f"{p}-action-group",
            resource_group_name=args.rg_name,
            action_group_name=f"{p}-action-group",
            location="global",
            group_short_name="waf-alrt",
            enabled=True,
            email_receivers=(
                [
                    monitor.EmailReceiverArgs(
                        name="admin-email",
                        email_address=args.alert_email,
                        use_common_alert_schema=True,
                    )
                ]
                if args.alert_email
                else []
            ),
            tags={**args.common_tags, "Component": "ActionGroup", "Tier": "Monitoring"},
            opts=child_opts,
        )

        monitor.MetricAlert(
            f"{p}-waf-blocked-alert",
            resource_group_name=args.rg_name,
            rule_name=f"{p}-waf-blocked-alert",
            description=(
                f"Fires when the Application Gateway WAF blocks more than "
                f"{args.waf_alert_threshold} requests in a 5-minute window"
            ),
            enabled=True,
            severity=2,
            window_size="PT5M",
            evaluation_frequency="PT1M",
            scopes=[self.app_gateway.id],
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
                        threshold=args.waf_alert_threshold,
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
            tags={**args.common_tags, "Component": "WAFBlockedAlert", "Tier": "Monitoring"},
            opts=child_opts,
        )

        self.register_outputs({
            "app_gateway_id": self.app_gateway.id,
            "public_ip_address": self.public_ip.ip_address,
            "appgw_identity_principal_id": self.appgw_identity_principal_id,
        })
